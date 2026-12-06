//! Wi-Fi survey analysis: physical-AP grouping, channel advice, Wi-Fi findings (Phase 6, agent A).
//!
//! Pure over one `WifiSurvey`.
//!
//! **Physical-AP grouping (Inferred).** Two BSSIDs are joined when all of these hold:
//! 1. the addresses look like one radio family: identical except the low nibble of the last octet,
//!    or a difference of 1–8 in the low 40 bits (same first octet), or identical apart from the
//!    first octet where at least one has the locally-administered bit set (derived multi-BSSID
//!    addresses), allowing the last octet to differ by the same nibble / ≤8 rule;
//! 2. the vendor-specific IE OUI sets are equal;
//! 3. signal strengths are within 15 dB on the same band, or 25 dB across bands (higher bands
//!    lose more on the same path).
//!
//! Groups are the connected components (union-find); the id is the lowest BSSID.
//!
//! **Channel score (lower is better).** For a candidate channel c,
//! `score(c) = Σ 10^((rssi + 100) / 20) × overlap × (1 + utilization / 100)` over neighbouring
//! BSSes, excluding the observer's own physical AP. `10^((rssi+100)/20)` is the received amplitude
//! relative to −100 dBm (−100 → 1, −60 → 100, −40 → 1000). On 2.4 GHz a BSS on channel b affects
//! c when |b − c| ≤ 4 with overlap (5 − |b − c|) / 5; on 5 GHz a BSS affects every 20 MHz channel
//! inside its announced 40/80/160 MHz block with overlap 1. 5 GHz DFS channels (52–144) get
//! `+ 0.25 × score + 1` so non-DFS channels win ties. The current channel is kept when its score is
//! within 10% of the best.
use std::collections::{BTreeMap, BTreeSet};

use nc_model::{
    BssEntry, ChannelLoad, ChannelRecommendation, Epistemic, Finding, FindingCategory, PhysicalAp, PmfMode, SecurityMode, Severity, WifiAnalysis,
    WifiBand, WifiSurvey,
};

pub const ALGORITHM: (&str, &str) = ("wifi-analysis", "0.1.0");

/// Same-band RSSI tolerance for grouping, dB.
const RSSI_SAME_BAND_DB: i32 = 15;
/// Cross-band RSSI tolerance for grouping, dB.
const RSSI_CROSS_BAND_DB: i32 = 25;
/// Keep the current channel when its score is within this fraction of the best.
const KEEP_MARGIN: f64 = 0.10;

pub fn analyze(s: &WifiSurvey) -> WifiAnalysis {
    let aps = group_aps(&s.entries);
    let recommendations = recommend_channels(s, &aps);
    let findings = findings(s, &aps);
    WifiAnalysis { survey_at: s.at, aps, recommendations, findings, algorithm: format!("{} {}", ALGORITHM.0, ALGORITHM.1) }
}

// ---------------------------------------------------------------------------------------------
// Physical-AP grouping
// ---------------------------------------------------------------------------------------------

fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let mut out = [0u8; 6];
    let mut parts = s.split([':', '-']);
    for b in &mut out {
        *b = u8::from_str_radix(parts.next()?, 16).ok()?;
    }
    parts.next().is_none().then_some(out)
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum MacRel {
    /// Same except the low nibble of the last octet.
    LastNibble,
    /// Same first octet, low 40 bits differ by 1–8.
    Near(u64),
    /// Differ in the first octet (locally-administered variant), rest identical or nearly so.
    FirstOctet,
}

fn mac_rel(a: &[u8; 6], b: &[u8; 6]) -> Option<MacRel> {
    if a == b {
        return None;
    }
    let low = |m: &[u8; 6]| m[1..].iter().fold(0u64, |acc, &x| (acc << 8) | u64::from(x));
    let mid_eq = a[1..5] == b[1..5];
    let same_nibble = a[5] >> 4 == b[5] >> 4;
    let d = low(a).abs_diff(low(b));
    if a[0] == b[0] {
        if mid_eq && same_nibble {
            Some(MacRel::LastNibble)
        } else if (1..=8).contains(&d) {
            Some(MacRel::Near(d))
        } else {
            None
        }
    } else if (a[0] | b[0]) & 0x02 != 0 && mid_eq && (same_nibble || d <= 8) {
        Some(MacRel::FirstOctet)
    } else {
        None
    }
}

/// Edge between two BSSes judged to be the same box, with confidence and an evidence line.
fn same_ap(a: &BssEntry, b: &BssEntry) -> Option<(f64, String)> {
    let (ma, mb) = (parse_mac(&a.bssid)?, parse_mac(&b.bssid)?);
    let rel = mac_rel(&ma, &mb)?;
    if a.vendor_ouis != b.vendor_ouis {
        return None;
    }
    let tol = if a.band == b.band { RSSI_SAME_BAND_DB } else { RSSI_CROSS_BAND_DB };
    if (a.rssi_dbm - b.rssi_dbm).abs() > tol {
        return None;
    }
    let (mut conf, how) = match rel {
        MacRel::LastNibble => (0.9, "differ only in the last digit".to_string()),
        MacRel::Near(d) => (0.8, format!("are {d} apart in the last part of the address")),
        MacRel::FirstOctet => (0.75, "differ only in the first byte (a locally-administered copy of the same address)".to_string()),
    };
    let vendor = if a.vendor_ouis.is_empty() {
        conf -= 0.15;
        "neither advertises vendor elements".to_string()
    } else {
        "advertise the same vendor elements".to_string()
    };
    Some((conf, format!("BSSIDs {} and {} {how} and {vendor}; signals {} dBm and {} dBm are similar", a.bssid, b.bssid, a.rssi_dbm, b.rssi_dbm)))
}

fn find(p: &mut [usize], mut i: usize) -> usize {
    while p[i] != i {
        p[i] = p[p[i]];
        i = p[i];
    }
    i
}

fn group_aps(entries: &[BssEntry]) -> Vec<PhysicalAp> {
    let n = entries.len();
    let mut parent: Vec<usize> = (0..n).collect();
    let mut edges: Vec<(usize, usize, f64, String)> = vec![];
    for i in 0..n {
        for j in i + 1..n {
            if let Some((c, ev)) = same_ap(&entries[i], &entries[j]) {
                let (ri, rj) = (find(&mut parent, i), find(&mut parent, j));
                if ri != rj {
                    parent[ri.max(rj)] = ri.min(rj);
                }
                edges.push((i, j, c, ev));
            }
        }
    }
    let roots: Vec<usize> = (0..n).map(|i| find(&mut parent, i)).collect();
    let mut groups: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (i, &r) in roots.iter().enumerate() {
        groups.entry(r).or_default().push(i);
    }

    let mut aps: Vec<PhysicalAp> = groups
        .into_iter()
        .map(|(root, members)| {
            let mut bssids: Vec<String> = members.iter().map(|&i| entries[i].bssid.clone()).collect();
            bssids.sort();
            bssids.dedup();
            let ssids: BTreeSet<String> = members.iter().filter_map(|&i| entries[i].ssid.clone()).collect();
            let bands: BTreeSet<WifiBand> = members.iter().map(|&i| entries[i].band).collect();
            let loads: Vec<u32> = members.iter().filter_map(|&i| entries[i].bss_load.as_ref()).map(|l| u32::from(l.stations)).collect();
            let group_edges: Vec<&(usize, usize, f64, String)> = edges.iter().filter(|e| roots[e.0] == root).collect();
            let (confidence, mut evidence) = if members.len() == 1 {
                (0.95, vec![format!("BSSID {} has no sibling addresses in this scan", entries[members[0]].bssid)])
            } else {
                let c = group_edges.iter().map(|e| e.2).fold(1.0f64, f64::min);
                (c, group_edges.iter().map(|e| e.3.clone()).collect())
            };
            if members.len() > 1 {
                evidence.push("Alternative explanation: separate access points of the same model installed close together".to_string());
            }
            PhysicalAp {
                id: bssids[0].clone(),
                bssids,
                ssids: ssids.into_iter().collect(),
                bands: bands.into_iter().collect(),
                rssi_dbm: members.iter().map(|&i| entries[i].rssi_dbm).max().unwrap_or(-100),
                connected: members.iter().any(|&i| entries[i].connected),
                stations: (!loads.is_empty()).then(|| loads.iter().sum()),
                confidence,
                evidence,
            }
        })
        .collect();
    aps.sort_by(|a, b| b.connected.cmp(&a.connected).then(b.rssi_dbm.cmp(&a.rssi_dbm)).then_with(|| a.id.cmp(&b.id)));
    aps
}

// ---------------------------------------------------------------------------------------------
// Channel recommendation
// ---------------------------------------------------------------------------------------------

fn amplitude(rssi: i32) -> f64 {
    10f64.powf((f64::from(rssi) + 100.0) / 20.0)
}

fn is_dfs(ch: u32) -> bool {
    (52..=144).contains(&ch)
}

/// 20 MHz channels covered by a 5 GHz BSS given its primary channel and width.
fn block_5ghz(ch: u32, width: Option<u16>) -> Vec<u32> {
    let span = match width.unwrap_or(20) {
        w if w >= 160 => 32,
        w if w >= 80 => 16,
        w if w >= 40 => 8,
        _ => 4,
    };
    let base = if ch >= 149 { 149 } else { 36 };
    if ch < base || span == 4 {
        return vec![ch];
    }
    let start = base + (ch - base) / span * span;
    (start..start + span).step_by(4).collect()
}

/// Overlap factor of BSS `e` with candidate channel `c` in `band` (0 = no effect).
fn overlap(band: WifiBand, e: &BssEntry, c: u32) -> f64 {
    match band {
        WifiBand::Ghz2_4 => {
            let d = e.channel.abs_diff(c);
            if d <= 4 { f64::from(5 - d) / 5.0 } else { 0.0 }
        }
        WifiBand::Ghz5 => {
            if block_5ghz(e.channel, e.channel_width_mhz).contains(&c) {
                1.0
            } else {
                0.0
            }
        }
        _ => {
            if e.channel == c {
                1.0
            } else {
                0.0
            }
        }
    }
}

fn load_for(band: WifiBand, c: u32, others: &[&BssEntry]) -> ChannelLoad {
    let mut score = 0.0;
    let mut networks = 0;
    let mut strongest: Option<i32> = None;
    let mut util: Option<f32> = None;
    for e in others {
        let o = overlap(band, e, c);
        if o <= 0.0 {
            continue;
        }
        let u = e.bss_load.as_ref().map(|l| l.utilization_pct);
        score += amplitude(e.rssi_dbm) * o * (1.0 + f64::from(u.unwrap_or(0.0)) / 100.0);
        networks += 1;
        strongest = Some(strongest.map_or(e.rssi_dbm, |s| s.max(e.rssi_dbm)));
        if let Some(u) = u {
            util = Some(util.map_or(u, |x: f32| x.max(u)));
        }
    }
    if band == WifiBand::Ghz5 && is_dfs(c) {
        score += 0.25 * score + 1.0;
    }
    ChannelLoad { channel: c, networks, strongest_dbm: strongest, utilization_pct: util, score }
}

fn describe(l: &ChannelLoad) -> String {
    match (l.networks, l.strongest_dbm) {
        (0, _) | (_, None) => format!("Channel {}: no other networks overlap it.", l.channel),
        (n, Some(s)) => format!(
            "Channel {}: {n} other network{} overlap it, the strongest at {s} dBm{} (score {:.0}).",
            l.channel,
            if n == 1 { "" } else { "s" },
            l.utilization_pct.map(|u| format!(", busiest {u:.0}% airtime")).unwrap_or_default(),
            l.score
        ),
    }
}

fn recommend_channels(s: &WifiSurvey, aps: &[PhysicalAp]) -> Vec<ChannelRecommendation> {
    let own: BTreeSet<&str> = aps.iter().filter(|a| a.connected).flat_map(|a| a.bssids.iter().map(String::as_str)).collect();
    let bands: BTreeSet<WifiBand> = s.entries.iter().map(|e| e.band).filter(|b| *b != WifiBand::Unknown).collect();
    let connected = connected_entry(s);
    let formula = "Score = sum over overlapping networks of 10^((signal dBm + 100) / 20) x overlap x (1 + airtime use %), so one strong neighbour outweighs many faint ones. Lower is better.".to_string();

    bands
        .into_iter()
        .map(|band| {
            let in_band: Vec<&BssEntry> = s.entries.iter().filter(|e| e.band == band).collect();
            let others: Vec<&BssEntry> = in_band.iter().copied().filter(|e| !own.contains(e.bssid.as_str())).collect();
            // Current channel: the connected BSS on this band, else another radio of the same physical AP.
            let current = connected
                .filter(|c| c.band == band)
                .map(|c| c.channel)
                .or_else(|| in_band.iter().find(|e| own.contains(e.bssid.as_str())).map(|e| e.channel));
            let mut reasons = vec![formula.clone()];
            if !own.is_empty() && in_band.len() != others.len() {
                reasons.push("Your own access point's radios are left out of the count.".into());
            }

            let candidates: BTreeSet<u32> = match band {
                WifiBand::Ghz2_4 => [1, 6, 11].into(),
                WifiBand::Ghz5 => {
                    in_band.iter().map(|e| e.channel).chain([36, 40, 44, 48, 149, 153, 157, 161, 165]).collect()
                }
                _ => in_band.iter().map(|e| e.channel).collect(),
            };
            let mut all = candidates.clone();
            all.extend(current);
            let per_channel: Vec<ChannelLoad> = all.iter().map(|&c| load_for(band, c, &others)).collect();

            if band == WifiBand::Ghz6 {
                reasons.push("6 GHz has many wide, clean channels and few neighbours; this band is reported only, with no recommendation.".into());
                return ChannelRecommendation { band, current_channel: current, recommended_channel: None, per_channel, reasons };
            }

            let best = per_channel
                .iter()
                .filter(|l| candidates.contains(&l.channel))
                .min_by(|a, b| a.score.total_cmp(&b.score).then(a.channel.cmp(&b.channel)));
            let Some(best) = best else {
                return ChannelRecommendation { band, current_channel: current, recommended_channel: None, per_channel, reasons };
            };
            if band == WifiBand::Ghz2_4 {
                reasons.push("Only channels 1, 6 and 11 are considered: they are the only 2.4 GHz channels that do not overlap each other.".into());
                if let Some(c) = current.filter(|c| ![1, 6, 11].contains(c)) {
                    reasons.push(format!("Your network is on channel {c}, which overlaps the networks on its neighbouring standard channels."));
                }
            }
            if band == WifiBand::Ghz5 {
                if per_channel.iter().any(|l| is_dfs(l.channel)) {
                    reasons.push("Channels 52-144 are DFS channels: the router must listen for radar before using them and must move away if radar appears, so they get a small penalty.".into());
                }
                if current.is_some_and(is_dfs) {
                    reasons.push("Your network is on a DFS channel; brief drop-outs can happen when the router has to change channel.".into());
                }
            }

            let cur_load = current.and_then(|c| per_channel.iter().find(|l| l.channel == c));
            let recommended = match cur_load {
                Some(cur) if cur.score <= best.score * (1.0 + KEEP_MARGIN) + 1e-9 => {
                    reasons.push(format!("Channel {} is already as good as any other (within 10% of the best), so no change is suggested.", cur.channel));
                    reasons.push(describe(cur));
                    None
                }
                Some(cur) => {
                    reasons.push(format!("Channel {} is less crowded than your current channel {}.", best.channel, cur.channel));
                    reasons.push(describe(cur));
                    reasons.push(describe(best));
                    Some(best.channel)
                }
                None => {
                    reasons.push(format!(
                        "This computer is not connected on this band; if your router uses it, channel {} is the least crowded.",
                        best.channel
                    ));
                    reasons.push(describe(best));
                    Some(best.channel)
                }
            };
            ChannelRecommendation { band, current_channel: current, recommended_channel: recommended, per_channel, reasons }
        })
        .collect()
}

// ---------------------------------------------------------------------------------------------
// Findings
// ---------------------------------------------------------------------------------------------

fn connected_entry(s: &WifiSurvey) -> Option<&BssEntry> {
    s.entries
        .iter()
        .find(|e| e.connected)
        .or_else(|| s.connected_bssid.as_deref().and_then(|b| s.entries.iter().find(|e| e.bssid.eq_ignore_ascii_case(b))))
}

fn lower(s: Severity) -> Severity {
    match s {
        Severity::High => Severity::Medium,
        Severity::Medium => Severity::Low,
        Severity::Low | Severity::Info => Severity::Info,
    }
}

fn looks_public(ssid: Option<&str>) -> bool {
    let l = ssid.unwrap_or_default().to_lowercase();
    ["guest", "free", "hotspot", "public"].iter().any(|k| l.contains(k))
}

fn name(e: &BssEntry) -> String {
    e.ssid.as_ref().map_or_else(|| "(hidden network)".to_string(), |s| format!("\"{s}\""))
}

fn security_name(m: SecurityMode) -> &'static str {
    match m {
        SecurityMode::Open => "open (no password)",
        SecurityMode::Owe => "Enhanced Open (OWE)",
        SecurityMode::Wep => "WEP",
        SecurityMode::Wpa => "WPA (first generation)",
        SecurityMode::Wpa2Personal => "WPA2-Personal",
        SecurityMode::Wpa2Enterprise => "WPA2-Enterprise",
        SecurityMode::Wpa3Transition => "WPA3/WPA2 mixed mode",
        SecurityMode::Wpa3Personal => "WPA3-Personal",
        SecurityMode::Wpa3Enterprise => "WPA3-Enterprise",
        SecurityMode::Unknown => "unrecognised security",
    }
}

const NOT_YOURS: &str = "This is not the network this computer is connected to, so it is probably not yours; severity is lowered one step.";

fn findings(s: &WifiSurvey, aps: &[PhysicalAp]) -> Vec<Finding> {
    let at = s.at;
    let conn = connected_entry(s);
    let conn_ssid = conn.and_then(|c| c.ssid.as_deref());
    let is_own = |e: &BssEntry| conn_ssid.is_some() && e.ssid.as_deref() == conn_ssid;
    let mut out = vec![];

    let weak = |key: &str, e: &BssEntry, sev: Severity, title: String, mut ev: Vec<String>, fix: &str, own: bool| {
        let (sev, fix) = if own {
            (sev, fix.to_string())
        } else {
            ev.push(NOT_YOURS.into());
            (lower(sev), format!("If this network is yours: {fix}"))
        };
        Finding::new(
            format!("weak-wifi:{key}:{}", e.bssid),
            FindingCategory::WeakWifi,
            sev,
            title,
            e.bssid.clone(),
            Epistemic::Observed,
            1.0,
            ev,
            fix,
            at,
        )
    };

    // Findings are about the owner's network only (plan M12): the connected SSID and every radio of the
    // connected physical AP. Neighbours' weak settings are shown in the survey table, not raised as findings.
    let own_bssids: BTreeSet<&str> = aps.iter().filter(|a| a.connected).flat_map(|a| a.bssids.iter().map(String::as_str)).collect();
    for e in &s.entries {
        let own = is_own(e) || own_bssids.contains(e.bssid.as_str());
        if !own {
            continue;
        }
        let n = name(e);
        let seen = format!("{n} ({}) on channel {}, {} dBm", e.bssid, e.channel, e.rssi_dbm);
        match e.security {
            SecurityMode::Wep => out.push(weak(
                "wep",
                e,
                Severity::High,
                format!("Wi-Fi network {n} uses broken WEP encryption"),
                vec![
                    format!("{seen} advertises privacy without WPA/RSN elements, which means WEP."),
                    "WEP keys can be recovered from captured traffic in minutes.".into(),
                ],
                "switch the access point to WPA2-Personal (AES) or WPA3; replace it if it cannot do either.",
                own,
            )),
            SecurityMode::Open => {
                let public = looks_public(e.ssid.as_deref());
                let mut ev = vec![format!("{seen} has no encryption: anyone nearby can read unencrypted traffic.")];
                if public {
                    ev.push("The name suggests a guest or public hotspot, where open access may be intended.".into());
                }
                out.push(weak(
                    "open",
                    e,
                    if public { Severity::Low } else { Severity::Medium },
                    format!("Wi-Fi network {n} is open (no password)"),
                    ev,
                    "turn on WPA2/WPA3 with a strong password, or Enhanced Open (OWE) for a guest network.",
                    own,
                ));
            }
            _ => {}
        }
        if !matches!(e.security, SecurityMode::Wep | SecurityMode::Open) && (e.security == SecurityMode::Wpa || e.ciphers.iter().any(|c| c == "tkip"))
        {
            out.push(weak(
                "tkip",
                e,
                Severity::Medium,
                format!("Wi-Fi network {n} still allows outdated WPA/TKIP"),
                vec![
                    format!("{seen} offers {} with ciphers [{}].", security_name(e.security), e.ciphers.join(", ")),
                    "TKIP is deprecated and weaker than AES (CCMP); allowing it can also limit speed.".into(),
                ],
                "set the access point to WPA2 (AES/CCMP only) or WPA3 and turn off WPA/TKIP compatibility.",
                own,
            ));
        }
        if own && e.wps {
            out.push(weak(
                "wps",
                e,
                Severity::Low,
                format!("Wi-Fi Protected Setup (WPS) is enabled on {n}"),
                vec![
                    format!("{seen} advertises a WPS element."),
                    "The WPS PIN method can be brute-forced on many routers to reveal the Wi-Fi password.".into(),
                ],
                "turn WPS off in the router's settings; join devices with the password instead.",
                true,
            ));
        }
        if own && e.security == SecurityMode::Wpa2Personal && !matches!(e.pmf, Some(PmfMode::Capable | PmfMode::Required)) {
            out.push(weak(
                "no-pmf",
                e,
                Severity::Info,
                format!("Your network {n} does not protect management frames"),
                vec![
                    format!("{seen} uses WPA2-Personal and does not advertise Protected Management Frames (802.11w)."),
                    "Without it, anyone nearby can forcibly disconnect devices.".into(),
                ],
                "enable PMF / 802.11w (\"optional\" or \"capable\" is fine), or switch to WPA3 or WPA2/WPA3 mixed mode.",
                true,
            ));
        }
    }

    if let (Some(c), Some(ssid)) = (conn, conn_ssid) {
        out.extend(evil_twins(s, aps, c, ssid));
    }
    out.sort_by(|a, b| b.severity.cmp(&a.severity).then_with(|| a.key.cmp(&b.key)));
    out
}

fn evil_twins(s: &WifiSurvey, aps: &[PhysicalAp], c: &BssEntry, ssid: &str) -> Vec<Finding> {
    let group: BTreeSet<&str> = aps
        .iter()
        .find(|a| a.bssids.contains(&c.bssid))
        .map(|a| a.bssids.iter().map(String::as_str).collect())
        .unwrap_or_else(|| [c.bssid.as_str()].into());
    let own_ouis: BTreeSet<&str> =
        s.entries.iter().filter(|e| group.contains(e.bssid.as_str())).flat_map(|e| e.vendor_ouis.iter().map(String::as_str)).collect();
    let oui_of = |b: &str| b.get(..8).unwrap_or(b).to_ascii_lowercase();

    s.entries
        .iter()
        .filter(|e| e.ssid.as_deref() == Some(ssid) && !group.contains(e.bssid.as_str()))
        .filter_map(|e| {
            let sec_diff = e.security != c.security;
            let theirs: BTreeSet<&str> = e.vendor_ouis.iter().map(String::as_str).collect();
            let disjoint = !(theirs.is_empty() && own_ouis.is_empty()) && theirs.is_disjoint(&own_ouis);
            let hw_diff = disjoint && oui_of(&e.bssid) != oui_of(&c.bssid);
            let (sev, conf) = match (sec_diff, hw_diff) {
                (true, true) => (Severity::High, 0.75),
                (true, false) => (Severity::Medium, 0.6),
                (false, true) => (Severity::Low, 0.4),
                (false, false) => return None,
            };
            let mut ev = vec![format!(
                "{} uses the same name \"{ssid}\" as your network but is not part of the access point you are connected to ({}).",
                e.bssid, c.bssid
            )];
            if sec_diff {
                ev.push(format!(
                    "It offers {} while your access point uses {}.",
                    security_name(e.security),
                    security_name(c.security)
                ));
            }
            if hw_diff {
                ev.push(format!(
                    "Its hardware maker prefix ({}) and vendor elements share nothing with your access point's ({}).",
                    oui_of(&e.bssid),
                    oui_of(&c.bssid)
                ));
            }
            ev.push(format!("Signal {} dBm on channel {}.", e.rssi_dbm, e.channel));
            ev.push("Alternative explanation: a second legitimate access point or mesh node from another vendor.".into());
            ev.push("Alternative explanation: a neighbour using the same network name.".into());
            Some(Finding::new(
                format!("evil-twin:{ssid}:{}", e.bssid),
                FindingCategory::EvilTwin,
                sev,
                format!("Possible look-alike of your Wi-Fi network \"{ssid}\""),
                e.bssid.clone(),
                Epistemic::Inferred,
                conf,
                ev,
                "Check whether you own an access point or mesh node with this address. If not, do not join it, keep \"connect automatically\" off for open networks with this name, and prefer WPA3 or PMF so devices are harder to lure away.",
                s.at,
            ))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{TimeZone, Utc};
    use nc_model::BssLoad;

    fn bss(bssid: &str, ssid: &str, ch: u32, rssi: i32) -> BssEntry {
        let band = if ch > 14 { WifiBand::Ghz5 } else { WifiBand::Ghz2_4 };
        BssEntry {
            bssid: bssid.into(),
            ssid: (!ssid.is_empty()).then(|| ssid.into()),
            rssi_dbm: rssi,
            link_quality: 50,
            channel: ch,
            band,
            center_freq_mhz: 0,
            channel_width_mhz: Some(20),
            phy: "802.11ax".into(),
            security: SecurityMode::Wpa2Personal,
            ciphers: vec!["ccmp".into()],
            akms: vec!["psk".into()],
            pmf: Some(PmfMode::Capable),
            wps: false,
            bss_load: None,
            vendor_ouis: vec!["00:10:18".into(), "00:50:f2".into()],
            beacon_interval_tu: 100,
            connected: false,
        }
    }

    fn survey(entries: Vec<BssEntry>) -> WifiSurvey {
        let connected_bssid = entries.iter().find(|e| e.connected).map(|e| e.bssid.clone());
        WifiSurvey { at: Utc.with_ymd_and_hms(2026, 12, 5, 0, 0, 0).unwrap(), interface: "Wi-Fi".into(), connected_bssid, entries, notes: vec![] }
    }

    fn conn(mut e: BssEntry) -> BssEntry {
        e.connected = true;
        e
    }

    fn keys(a: &WifiAnalysis) -> Vec<(String, Severity)> {
        a.findings.iter().map(|f| (f.key.clone(), f.severity)).collect()
    }

    #[test]
    fn tri_band_ap_is_one_group() {
        let mut a = conn(bss("24:a4:3c:00:00:10", "home", 6, -50));
        a.bss_load = Some(BssLoad { stations: 3, utilization_pct: 10.0 });
        let mut b = bss("24:a4:3c:00:00:11", "home", 36, -58);
        b.bss_load = Some(BssLoad { stations: 4, utilization_pct: 5.0 });
        let mut c = bss("24:a4:3c:00:00:12", "home", 37, -66);
        c.band = WifiBand::Ghz6;
        let other = bss("70:3a:cb:44:55:66", "neighbour", 1, -70);
        let r = analyze(&survey(vec![b, other, c, a]));
        assert_eq!(r.aps.len(), 2);
        let ap = &r.aps[0];
        assert!(ap.connected);
        assert_eq!(ap.id, "24:a4:3c:00:00:10");
        assert_eq!(ap.bssids.len(), 3);
        assert_eq!(ap.bands, vec![WifiBand::Ghz2_4, WifiBand::Ghz5, WifiBand::Ghz6]);
        assert_eq!(ap.stations, Some(7));
        assert_eq!(ap.rssi_dbm, -50);
        assert!(ap.confidence >= 0.8 && ap.confidence < 1.0);
        assert!(ap.evidence.iter().any(|e| e.contains("differ only in the last digit")));
        assert_eq!(r.aps[1].bssids, vec!["70:3a:cb:44:55:66"]);
        assert_eq!(r.algorithm, "wifi-analysis 0.1.0");
    }

    #[test]
    fn locally_administered_variant_and_near_addresses_group() {
        let a = bss("b4:a7:c6:11:22:3f", "x", 40, -60);
        let b = bss("b6:a7:c6:11:22:3f", "", 40, -61);
        let c = bss("b4:a7:c6:11:22:41", "x", 6, -55);
        let r = analyze(&survey(vec![a, b, c]));
        assert_eq!(r.aps.len(), 1, "{:?}", r.aps);
        assert_eq!(r.aps[0].id, "b4:a7:c6:11:22:3f");
    }

    #[test]
    fn different_vendors_or_distant_signals_not_grouped() {
        // Adjacent addresses but different vendor elements.
        let a = bss("24:a4:3c:00:00:10", "a", 6, -50);
        let mut b = bss("24:a4:3c:00:00:11", "b", 6, -52);
        b.vendor_ouis = vec!["00:0c:43".into()];
        // Different manufacturers entirely.
        let c = bss("70:3a:cb:00:00:10", "a", 6, -50);
        // Adjacent, same vendor elements, but 30 dB apart on the same band.
        let d = bss("24:a4:3c:00:00:12", "a", 6, -82);
        let r = analyze(&survey(vec![a, b, c, d]));
        assert_eq!(r.aps.len(), 4);
    }

    #[test]
    fn congested_2_4ghz_moves_to_quiet_channel() {
        let me = conn(bss("24:a4:3c:00:00:10", "home", 6, -45));
        let mut ents = vec![me];
        for (i, (ch, rssi)) in [(6, -55), (6, -60), (5, -58), (7, -65), (1, -70), (11, -88)].iter().enumerate() {
            let mut e = bss(&format!("70:3a:cb:{i:02x}:00:00"), &format!("n{i}"), *ch, *rssi);
            e.vendor_ouis = vec![];
            ents.push(e);
        }
        let r = analyze(&survey(ents));
        let rec = r.recommendations.iter().find(|r| r.band == WifiBand::Ghz2_4).unwrap();
        assert_eq!(rec.current_channel, Some(6));
        assert_eq!(rec.recommended_channel, Some(11));
        let ch6 = rec.per_channel.iter().find(|l| l.channel == 6).unwrap();
        // own AP excluded; ch 6 sees 6,6,5,7 and also 1? |1-6|=5 → no.
        assert_eq!(ch6.networks, 4);
        assert_eq!(ch6.strongest_dbm, Some(-55));
        assert!(rec.reasons.iter().any(|x| x.contains("10^(")));
        assert!(rec.reasons.iter().any(|x| x.contains("left out")));
        assert_eq!(rec.per_channel.iter().map(|l| l.channel).collect::<Vec<_>>(), vec![1, 6, 11]);
    }

    #[test]
    fn keeps_current_channel_when_already_best() {
        let me = conn(bss("24:a4:3c:00:00:10", "home", 11, -45));
        let mut n = bss("70:3a:cb:00:00:00", "n", 1, -50);
        n.vendor_ouis = vec![];
        let r = analyze(&survey(vec![me, n]));
        let rec = &r.recommendations[0];
        assert_eq!(rec.recommended_channel, None);
        assert!(rec.reasons.iter().any(|x| x.contains("within 10%")));
    }

    #[test]
    fn five_ghz_prefers_non_dfs_and_notes_dfs() {
        let me = conn(bss("24:a4:3c:00:00:10", "home", 36, -45));
        let mut n = bss("70:3a:cb:00:00:00", "n", 36, -50);
        n.channel_width_mhz = Some(80);
        n.vendor_ouis = vec![];
        let mut d = bss("70:3a:cb:00:00:20", "d", 100, -90);
        d.vendor_ouis = vec![];
        let r = analyze(&survey(vec![me, n, d]));
        let rec = r.recommendations.iter().find(|r| r.band == WifiBand::Ghz5).unwrap();
        // 36..48 all covered by the 80 MHz neighbour; 149 is clean and non-DFS.
        assert_eq!(rec.recommended_channel, Some(149));
        assert!(rec.per_channel.iter().find(|l| l.channel == 44).unwrap().networks == 1);
        assert!(rec.per_channel.iter().find(|l| l.channel == 100).unwrap().score > 1.0);
        assert!(rec.reasons.iter().any(|x| x.contains("DFS")));
    }

    #[test]
    fn six_ghz_report_only() {
        let mut e = bss("24:a4:3c:00:00:10", "home", 37, -60);
        e.band = WifiBand::Ghz6;
        let r = analyze(&survey(vec![e]));
        assert_eq!(r.recommendations[0].band, WifiBand::Ghz6);
        assert_eq!(r.recommendations[0].recommended_channel, None);
    }

    #[test]
    fn wep_own_high_and_foreign_not_a_finding() {
        let mut me = conn(bss("24:a4:3c:00:00:10", "home", 6, -45));
        me.security = SecurityMode::Wep;
        me.ciphers = vec![];
        me.pmf = None;
        let mut n = bss("70:3a:cb:00:00:00", "other", 1, -70);
        n.security = SecurityMode::Wep;
        n.ciphers = vec![];
        let r = analyze(&survey(vec![me, n]));
        let k = keys(&r);
        assert!(k.contains(&("weak-wifi:wep:24:a4:3c:00:00:10".into(), Severity::High)));
        // Neighbours' networks are shown in the survey table, never raised as findings (plan M12).
        assert!(!k.iter().any(|(k, _)| k.contains("70:3a:cb")));
        let f = r.findings.iter().find(|f| f.key.ends_with("24:a4:3c:00:00:10")).unwrap();
        assert_eq!(f.epistemic, Epistemic::Observed);
        assert_eq!(f.confidence, 1.0);
    }

    #[test]
    fn open_networks_guest_and_owe() {
        let me = conn(bss("24:a4:3c:00:00:10", "home", 6, -45));
        let open = |b: &str, s: &str| {
            let mut e = bss(b, s, 1, -70);
            e.security = SecurityMode::Open;
            e.ciphers = vec![];
            e.vendor_ouis = vec![];
            e
        };
        let a = open("70:3a:cb:00:00:01", "Cafe Free WiFi");
        let b = open("70:3a:cb:00:00:31", "neighbour");
        let mut c = bss("70:3a:cb:00:00:61", "enhanced", 1, -70);
        c.security = SecurityMode::Owe;
        let r = analyze(&survey(vec![me, a, b, c]));
        let k = keys(&r);
        // Foreign open networks (incl. OWE) are not findings.
        assert!(k.is_empty(), "{k:?}");

        // Own open network, guest-like name: Low; plain name: Medium.
        let g = conn(open("24:a4:3c:00:00:10", "Guest"));
        assert_eq!(keys(&analyze(&survey(vec![g]))), vec![("weak-wifi:open:24:a4:3c:00:00:10".into(), Severity::Low)]);
        let h = conn(open("24:a4:3c:00:00:10", "home"));
        assert_eq!(keys(&analyze(&survey(vec![h]))), vec![("weak-wifi:open:24:a4:3c:00:00:10".into(), Severity::Medium)]);
    }

    #[test]
    fn tkip_wps_and_pmf() {
        let mut me = conn(bss("24:a4:3c:00:00:10", "home", 6, -45));
        me.ciphers = vec!["tkip".into(), "ccmp".into()];
        me.wps = true;
        me.pmf = Some(PmfMode::Disabled);
        // Sibling radio of the same network, clean.
        let sib = bss("24:a4:3c:00:00:11", "home", 36, -50);
        // Foreign network with WPA1 and WPS: TKIP lowered, no WPS finding.
        let mut n = bss("70:3a:cb:00:00:00", "other", 1, -70);
        n.security = SecurityMode::Wpa;
        n.wps = true;
        n.pmf = None;
        n.vendor_ouis = vec![];
        let r = analyze(&survey(vec![me, sib, n]));
        let k = keys(&r);
        assert!(k.contains(&("weak-wifi:tkip:24:a4:3c:00:00:10".into(), Severity::Medium)));
        assert!(k.contains(&("weak-wifi:wps:24:a4:3c:00:00:10".into(), Severity::Low)));
        assert!(k.contains(&("weak-wifi:no-pmf:24:a4:3c:00:00:10".into(), Severity::Info)));
        assert!(!k.iter().any(|(k, _)| k.contains("70:3a:cb")));
        assert!(!k.iter().any(|(k, _)| k.contains("00:00:11")), "{k:?}");
        assert_eq!(r.findings.len(), 3);
        // Sorted by severity, highest first.
        assert_eq!(r.findings[0].severity, Severity::Medium);
    }

    #[test]
    fn no_findings_for_clean_scene() {
        let me = conn(bss("24:a4:3c:00:00:10", "home", 6, -45));
        let mut n = bss("70:3a:cb:00:00:00", "other", 1, -70);
        n.wps = true; // foreign WPS is not reported
        n.pmf = Some(PmfMode::Disabled); // foreign PMF is not reported
        assert!(analyze(&survey(vec![me, n])).findings.is_empty());
    }

    fn twin_scene(twin: BssEntry) -> WifiAnalysis {
        let me = conn(bss("24:a4:3c:00:00:10", "home", 6, -45));
        let sib = bss("24:a4:3c:00:00:11", "home", 36, -50);
        analyze(&survey(vec![me, sib, twin]))
    }

    #[test]
    fn evil_twin_security_mismatch_medium() {
        let mut t = bss("24:a4:3c:99:00:10", "home", 11, -60);
        t.security = SecurityMode::Wpa3Personal;
        let r = twin_scene(t);
        let f = r.findings.iter().find(|f| f.category == FindingCategory::EvilTwin).unwrap();
        assert_eq!(f.key, "evil-twin:home:24:a4:3c:99:00:10");
        assert_eq!(f.severity, Severity::Medium);
        assert_eq!(f.confidence, 0.6);
        assert_eq!(f.epistemic, Epistemic::Inferred);
        assert!(f.evidence.iter().any(|e| e.contains("mesh node from another vendor")));
        assert!(f.evidence.iter().any(|e| e.contains("neighbour using the same network name")));
    }

    #[test]
    fn evil_twin_hardware_mismatch_low() {
        let mut t = bss("70:3a:cb:00:00:10", "home", 11, -60);
        t.vendor_ouis = vec!["00:0c:43".into()];
        let r = twin_scene(t);
        let f = r.findings.iter().find(|f| f.category == FindingCategory::EvilTwin).unwrap();
        assert_eq!((f.severity, f.confidence), (Severity::Low, 0.4));
    }

    #[test]
    fn evil_twin_both_high() {
        let mut t = bss("70:3a:cb:00:00:10", "home", 11, -60);
        t.vendor_ouis = vec![];
        t.security = SecurityMode::Open;
        t.ciphers = vec![];
        let r = twin_scene(t);
        let f = r.findings.iter().find(|f| f.category == FindingCategory::EvilTwin).unwrap();
        assert_eq!((f.severity, f.confidence), (Severity::High, 0.75));
        // The open look-alike also gets an open-network finding (it shares the SSID, so not lowered).
        assert!(keys(&r).contains(&("weak-wifi:open:70:3a:cb:00:00:10".into(), Severity::Medium)));
    }

    #[test]
    fn matching_mesh_node_is_not_a_twin() {
        // Same vendor elements and security, unrelated address (another mesh node).
        let t = bss("24:a4:3c:55:66:77", "home", 1, -75);
        let r = twin_scene(t);
        assert!(r.findings.iter().all(|f| f.category != FindingCategory::EvilTwin));
        // Same vendor elements, different maker prefix: not disjoint, so still no twin.
        let t = bss("70:3a:cb:55:66:77", "home", 1, -75);
        assert!(twin_scene(t).findings.is_empty());
        // Different SSID is never a twin.
        let mut t = bss("70:3a:cb:55:66:77", "home2", 1, -75);
        t.security = SecurityMode::Wpa3Personal;
        t.vendor_ouis = vec![];
        assert!(twin_scene(t).findings.is_empty());
    }

    #[test]
    fn no_connection_means_no_own_findings_or_twins() {
        let mut a = bss("24:a4:3c:00:00:10", "home", 6, -45);
        a.wps = true;
        let mut b = bss("70:3a:cb:00:00:10", "home", 11, -60);
        b.security = SecurityMode::Wpa3Personal;
        b.vendor_ouis = vec![];
        let r = analyze(&survey(vec![a, b]));
        assert!(r.findings.is_empty());
        assert!(r.aps.iter().all(|a| !a.connected));
        assert!(r.recommendations.iter().all(|r| r.current_channel.is_none()));
    }

    #[test]
    fn mac_relations() {
        let m = |s: &str| parse_mac(s).unwrap();
        assert_eq!(mac_rel(&m("24:a4:3c:00:00:10"), &m("24:a4:3c:00:00:1f")), Some(MacRel::LastNibble));
        assert_eq!(mac_rel(&m("24:a4:3c:00:00:1f"), &m("24:a4:3c:00:00:21")), Some(MacRel::Near(2)));
        assert_eq!(mac_rel(&m("24:a4:3c:00:00:ff"), &m("24:a4:3c:00:01:01")), Some(MacRel::Near(2)));
        assert_eq!(mac_rel(&m("24:a4:3c:00:00:10"), &m("26:a4:3c:00:00:10")), Some(MacRel::FirstOctet));
        assert_eq!(mac_rel(&m("24:a4:3c:00:00:10"), &m("24:a4:3c:00:00:40")), None);
        assert_eq!(mac_rel(&m("24:a4:3c:00:00:10"), &m("28:a4:3c:00:00:10")), None);
        assert!(parse_mac("zz:00").is_none());
    }
}
