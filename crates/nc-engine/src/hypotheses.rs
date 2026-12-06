//! Topology hypothesis sets for a home / small office seen from one Wi-Fi client (plan §9, Phase 9b).
//!
//! A hypothesis = upstream shape × LAN shape, each a small graph with hidden nodes. Every hypothesis gets
//! a log-likelihood from explicit, independent evidence terms, a log-prior (base rate × Occam penalty per
//! hidden node), and a posterior normalised over the *whole* enumerated set (4 × 6 = 24). The set returned
//! holds the top k (≤ 6); `entropy_bits` is the entropy of the full posterior, so the shown posteriors may
//! sum to less than 1.
//!
//! Likelihood terms (all natural logs; a term that has no evidence is 0 for every hypothesis):
//! - **nat** — P(NAT assessment | upstream). The assessment's confidence c is a calibrated P(verdict right)
//!   (nat-tiers lab): the verdict's upstream(s) get c, the rest share 1 − c, 75 % of it to upstreams named in
//!   the assessment's alternatives.
//! - **aps** — P(number of the owner's physical APs | LAN): ≥ 2 APs seen: 0.85 with an extra AP / repeater,
//!   0.04 without (grouping errors). If ≥ 2: P(repeater signs | repeater) 0.6 vs 0.15 for a mesh / extra AP
//!   (different vendor or an "_EXT" SSID).
//! - **excess** — P(more devices seen than Wi-Fi stations | LAN): 0.55 with a wired segment, 0.5 routed sub-LAN,
//!   0.15 extra AP (a radio missing from the scan), 0.06 otherwise (stale BSS Load).
//! - **media** — Σ_devices ln(w·(1−p) + (1−w)·p), p = P(Wi-Fi) from the medium classifier (treated as a likelihood
//!   ratio under an even prior), w = share of wired devices the LAN implies (0.35 wired, 0.3 routed, 0.02 none).
//! - **ttl** — P(any reply-TTL decrement | LAN): 0.85 routed sub-LAN, 0.03 otherwise; extra routers answering on
//!   the LAN: 0.6 routed, 0.2 extra AP (APs in router mode), 0.03 otherwise.
//! - **observer** — P(this computer on Wi-Fi | LAN): 0.95 when the LAN has no wired segment, 0.7 when it has.
use std::collections::BTreeMap;

use nc_model::{
    AttachmentSummary, DeviceCount, HypothesisEdge, HypothesisNode, HypothesisSet, MediumEstimate, NatAssessment, NatVerdict, RadioAttachment,
    TopologyHypothesis, WifiBand, WifiSurvey,
};

pub const ALGORITHM: (&str, &str) = ("hypotheses-home", "0.1.0");

/// Occam penalty per hidden node (nats).
pub const OCCAM_PER_HIDDEN: f64 = 0.3;
/// Hypotheses returned by [`build`].
pub const TOP_K: usize = 6;

#[derive(Debug, Clone, Default)]
pub struct Evidence {
    pub nat: Option<NatAssessment>,
    pub gateway_ip: Option<String>,
    pub observer_wireless: bool,
    pub attachment: Option<AttachmentSummary>,
    pub media: Vec<MediumEstimate>,
    pub count: Option<DeviceCount>,
    pub devices_seen: u32,
    /// (ip, reply TTL) from probes of LAN devices: TTL decrements reveal routers inside the LAN.
    pub ttls: Vec<(String, u8)>,
    /// Distinct gateways/routers answering on the LAN (e.g. a second router's admin page), if known.
    pub extra_routers: Vec<String>,
}

// ---------------------------------------------------------------------------------------------
// Hypothesis families
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Upstream {
    /// The router is the only NAT; ISP hops are public.
    SingleNat,
    /// The router is the only NAT; the ISP numbers its routers from private space (looks like CGNAT in a traceroute).
    SingleNatPrivateIsp,
    /// A second NAT box at home (modem/router in router mode) in front of the router.
    DoubleNat,
    /// Carrier-grade NAT at the ISP.
    Cgnat,
}

impl Upstream {
    pub const ALL: [Upstream; 4] = [Upstream::SingleNat, Upstream::SingleNatPrivateIsp, Upstream::DoubleNat, Upstream::Cgnat];
    pub fn key(self) -> &'static str {
        match self {
            Upstream::SingleNat => "single_nat",
            Upstream::SingleNatPrivateIsp => "single_nat_private_isp",
            Upstream::DoubleNat => "double_nat",
            Upstream::Cgnat => "cgnat",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Upstream::SingleNat => "single NAT",
            Upstream::SingleNatPrivateIsp => "single NAT, ISP uses private addresses",
            Upstream::DoubleNat => "double NAT (second home router)",
            Upstream::Cgnat => "carrier-grade NAT",
        }
    }
    /// Base rate for homes (rough; Occam penalty is applied on top).
    pub fn prior(self) -> f64 {
        match self {
            Upstream::SingleNat => 0.40,
            Upstream::SingleNatPrivateIsp => 0.20,
            Upstream::DoubleNat => 0.15,
            Upstream::Cgnat => 0.25,
        }
    }
    pub fn hidden(self) -> u32 {
        match self {
            Upstream::DoubleNat | Upstream::Cgnat => 1,
            _ => 0,
        }
    }
    pub fn is_single(self) -> bool {
        matches!(self, Upstream::SingleNat | Upstream::SingleNatPrivateIsp)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Lan {
    /// One router with built-in Wi-Fi; every client on Wi-Fi.
    RouterAp,
    /// Router-AP + a wired segment (switch or the router's own LAN ports) with k wired devices.
    WiredSegment,
    /// Router + extra AP / mesh node(s) (same SSID), no wired clients.
    ExtraAp,
    /// Router + extra AP / mesh node(s) + wired clients.
    ExtraApWired,
    /// Router + a Wi-Fi repeater (wireless backhaul).
    Repeater,
    /// A second router inside the LAN with its own routed subnet (TTL decrement).
    RoutedSubLan,
}

impl Lan {
    pub const ALL: [Lan; 6] = [Lan::RouterAp, Lan::WiredSegment, Lan::ExtraAp, Lan::ExtraApWired, Lan::Repeater, Lan::RoutedSubLan];
    pub fn key(self) -> &'static str {
        match self {
            Lan::RouterAp => "router_ap",
            Lan::WiredSegment => "wired_segment",
            Lan::ExtraAp => "extra_ap",
            Lan::ExtraApWired => "extra_ap_wired",
            Lan::Repeater => "repeater",
            Lan::RoutedSubLan => "routed_sublan",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Lan::RouterAp => "one router-AP, all clients on Wi-Fi",
            Lan::WiredSegment => "router-AP + wired devices",
            Lan::ExtraAp => "router + extra access point / mesh node",
            Lan::ExtraApWired => "router + extra access point + wired devices",
            Lan::Repeater => "router + Wi-Fi repeater",
            Lan::RoutedSubLan => "router + second router with its own subnet",
        }
    }
    pub fn prior(self) -> f64 {
        match self {
            Lan::RouterAp => 0.30,
            Lan::WiredSegment => 0.30,
            Lan::ExtraAp => 0.12,
            Lan::ExtraApWired => 0.12,
            Lan::Repeater => 0.08,
            Lan::RoutedSubLan => 0.08,
        }
    }
    pub fn hidden(self) -> u32 {
        match self {
            Lan::RouterAp => 0,
            Lan::WiredSegment | Lan::ExtraAp | Lan::Repeater | Lan::RoutedSubLan => 1,
            Lan::ExtraApWired => 2,
        }
    }
    /// Wired client devices exist (a switch or router LAN ports in use).
    pub fn has_wired(self) -> bool {
        matches!(self, Lan::WiredSegment | Lan::ExtraApWired | Lan::RoutedSubLan)
    }
    /// More than one physical AP broadcasts the owner's network.
    pub fn has_extra_ap(self) -> bool {
        matches!(self, Lan::ExtraAp | Lan::ExtraApWired | Lan::Repeater)
    }
    /// Share of client devices expected to be wired.
    pub fn wired_share(self) -> f64 {
        match self {
            Lan::WiredSegment | Lan::ExtraApWired => 0.35,
            Lan::RoutedSubLan => 0.3,
            _ => 0.02,
        }
    }
}

pub fn hypothesis_id(u: Upstream, l: Lan) -> String {
    format!("{}+{}", u.key(), l.key())
}

/// Inverse of [`hypothesis_id`].
pub fn parse_id(id: &str) -> Option<(Upstream, Lan)> {
    let (a, b) = id.split_once('+')?;
    Some((Upstream::ALL.into_iter().find(|u| u.key() == a)?, Lan::ALL.into_iter().find(|l| l.key() == b)?))
}

// ---------------------------------------------------------------------------------------------
// AP attachment
// ---------------------------------------------------------------------------------------------

fn band_name(b: WifiBand) -> &'static str {
    match b {
        WifiBand::Ghz2_4 => "2.4 GHz",
        WifiBand::Ghz5 => "5 GHz",
        WifiBand::Ghz6 => "6 GHz",
        WifiBand::Unknown => "unknown",
    }
}

fn is_ext_ssid(owner: &str, other: &str) -> bool {
    let o = owner.to_lowercase();
    let x = other.to_lowercase();
    x != o && x.starts_with(&o) && ["ext", "rpt", "repeater", "extender"].iter().any(|s| x[o.len()..].contains(s))
}

/// The owner's radios: the connected BSSID's physical AP plus every other physical AP that broadcasts one of its
/// SSIDs (mesh nodes, extra APs) or an "<SSID>_EXT"-style repeater name. Physical APs come from the Wi-Fi survey
/// grouping (`wifi::analyze`: sibling BSSIDs that differ in the last digit / first byte or are numbered close
/// together, same vendor elements, similar signal). Neighbours' networks are never included.
pub fn attachment(survey: &WifiSurvey) -> AttachmentSummary {
    let aps = crate::wifi::analyze(survey).aps;
    let connected_bssid = survey.connected_bssid.as_deref().map(str::to_lowercase);
    let is_connected_ap = |ap: &nc_model::PhysicalAp| ap.connected || connected_bssid.as_ref().is_some_and(|c| ap.bssids.iter().any(|b| b == c));
    let owner_ssids: Vec<String> = aps.iter().filter(|a| is_connected_ap(a)).flat_map(|a| a.ssids.clone()).collect();
    let owned: Vec<&nc_model::PhysicalAp> =
        aps.iter().filter(|a| is_connected_ap(a) || a.ssids.iter().any(|s| owner_ssids.iter().any(|o| o == s || is_ext_ssid(o, s)))).collect();
    let mut radios = vec![];
    let mut stations_by_ap: BTreeMap<String, u32> = BTreeMap::new();
    for ap in &owned {
        for b in &ap.bssids {
            let Some(e) = survey.entries.iter().find(|e| &e.bssid == b) else { continue };
            let st = e.bss_load.as_ref().map(|l| l.stations);
            if let Some(s) = st {
                *stations_by_ap.entry(ap.id.clone()).or_insert(0) += u32::from(s);
            }
            radios.push(RadioAttachment {
                bssid: e.bssid.clone(),
                ssid: e.ssid.clone(),
                channel: e.channel,
                band: band_name(e.band).into(),
                physical_ap: ap.id.clone(),
                stations: st,
                connected: e.connected || connected_bssid.as_deref() == Some(e.bssid.as_str()),
                age_s: 0,
            });
        }
    }
    let physical_aps = owned.len() as u32;
    let single_ap = physical_aps <= 1;
    let total: u32 = stations_by_ap.values().sum();
    let note = if owned.is_empty() {
        "The connected access point is not in the scan: attachment unknown.".to_string()
    } else if single_ap {
        format!(
            "Location unknown (single AP): one physical access point broadcasts your network{}.",
            if stations_by_ap.is_empty() { String::new() } else { format!(" with {total} associated station(s)") }
        )
    } else {
        let per: Vec<String> =
            owned.iter().map(|a| format!("{} ({} station(s))", a.id, stations_by_ap.get(&a.id).map_or("?".into(), |s| s.to_string()))).collect();
        format!("{physical_aps} physical access points broadcast your network: {}.", per.join(", "))
    };
    AttachmentSummary { radios, physical_aps, stations_by_ap, single_ap, note }
}

/// Signs that an extra AP is a repeater: a different vendor than the connected AP or an "_EXT"-style SSID.
fn repeater_sign(att: &AttachmentSummary) -> bool {
    let connected_ap = att.radios.iter().find(|r| r.connected).map(|r| r.physical_ap.clone());
    let Some(main) = connected_ap.or_else(|| att.radios.first().map(|r| r.physical_ap.clone())) else { return false };
    let oui = |b: &str| b.get(3..8).map(str::to_string); // octets 2–3 (first octet varies with the LA bit)
    let main_oui: Vec<Option<String>> = att.radios.iter().filter(|r| r.physical_ap == main).map(|r| oui(&r.bssid)).collect();
    let main_ssids: Vec<String> = att.radios.iter().filter(|r| r.physical_ap == main).filter_map(|r| r.ssid.clone()).collect();
    att.radios
        .iter()
        .filter(|r| r.physical_ap != main)
        .any(|r| !main_oui.contains(&oui(&r.bssid)) || r.ssid.as_ref().is_some_and(|s| main_ssids.iter().any(|m| is_ext_ssid(m, s))))
}

// ---------------------------------------------------------------------------------------------
// Likelihood
// ---------------------------------------------------------------------------------------------

/// One evidence term: name, human description, log-likelihood per hypothesis (same order as the enumeration).
struct Term {
    desc: String,
    ll: Vec<f64>,
}

fn enumerate_pairs() -> Vec<(Upstream, Lan)> {
    Upstream::ALL.iter().flat_map(|u| Lan::ALL.iter().map(move |l| (*u, *l))).collect()
}

/// Observed accuracy of a stated NAT tier. The tiers are deliberately conservative: the nat-tiers 0.2.1 calibration
/// lab (6 scenarios × 4 jitter profiles × 200) measured 0.95 → 1.00, 0.85 → 0.99, 0.6 → 0.87. Capped below 1 so a
/// wrong verdict is never impossible; low tiers are used as stated.
pub fn nat_tier_accuracy(stated: f64) -> f64 {
    match stated {
        c if c >= 0.9 => 0.98,
        c if c >= 0.8 => 0.96,
        c if c >= 0.5 => 0.85,
        c => c.clamp(0.25, 0.5),
    }
}

/// P(NAT assessment | upstream), up to a constant.
pub fn nat_weights(nat: &NatAssessment) -> [f64; 4] {
    let c = nat_tier_accuracy(nat.confidence);
    let mut primary = [0.0; 4];
    let ev = nat.evidence.join(" ").to_lowercase();
    match nat.verdict {
        NatVerdict::SingleNat | NatVerdict::NoNat => {
            if ev.contains("private (rfc 1918)") {
                primary = [0.25, 0.75, 0.0, 0.0];
            } else {
                primary = [0.7, 0.3, 0.0, 0.0];
            }
        }
        NatVerdict::DoubleNat => primary[2] = 1.0,
        NatVerdict::Cgnat => primary[3] = 1.0,
        NatVerdict::Inconclusive => {}
    }
    let mut alt = [0.0f64; 4];
    for a in &nat.alternatives {
        let a = a.to_lowercase();
        if a.contains("double nat") || a.contains("second router") {
            alt[2] += 1.0;
        }
        if a.contains("carrier-grade") || a.contains("cgnat") {
            alt[3] += 1.0;
        }
        if a.contains("only nat") || a.contains("no extra nat") || a.contains("single nat") || a.contains("just use private") {
            if a.contains("private") {
                alt[1] += 1.0;
            } else {
                alt[0] += 0.5;
                alt[1] += 0.5;
            }
        }
        if a.contains("anonymous hops") || a.contains("does not answer") {
            alt[2] += 0.5;
            alt[3] += 0.5;
        }
    }
    let alt_sum: f64 = alt.iter().sum();
    let has_primary = primary.iter().sum::<f64>() > 0.0;
    let mut w = [0.0; 4];
    for i in 0..4 {
        let rest = if alt_sum > 0.0 {
            0.75 * alt[i] / alt_sum + 0.25 / 4.0
        } else if has_primary {
            let others = primary.iter().filter(|p| **p == 0.0).count().max(1) as f64;
            if primary[i] == 0.0 { 1.0 / others } else { 0.0 }
        } else {
            0.25
        };
        w[i] = if has_primary { c * primary[i] + (1.0 - c) * rest } else { rest };
    }
    w.map(|x| x.max(1e-4))
}

fn initial_ttl(t: u8) -> u8 {
    [32u8, 64, 128, 255].into_iter().find(|i| *i >= t).unwrap_or(255)
}

/// LAN devices whose reply TTL shows they sit behind a router (1–8 hops below a standard initial TTL).
pub fn ttl_decrements(ev: &Evidence) -> Vec<(String, u8)> {
    ev.ttls
        .iter()
        .filter(|(ip, _)| ev.gateway_ip.as_deref() != Some(ip.as_str()))
        .filter_map(|(ip, t)| {
            let hops = initial_ttl(*t) - *t;
            (1..=8).contains(&hops).then(|| (ip.clone(), hops))
        })
        .collect()
}

/// Total Wi-Fi stations on the owner's APs (incl. this computer), if any AP reports BSS Load.
pub fn stations(ev: &Evidence) -> Option<u32> {
    ev.attachment
        .as_ref()
        .filter(|a| !a.stations_by_ap.is_empty())
        .map(|a| a.stations_by_ap.values().sum())
        .or_else(|| ev.count.as_ref().and_then(|c| c.associated))
}

fn media_of(ev: &Evidence) -> Vec<(String, f64)> {
    ev.media.iter().filter(|m| ev.gateway_ip.as_deref() != Some(m.ip.as_str())).map(|m| (m.ip.clone(), m.p_wireless.clamp(0.03, 0.97))).collect()
}

fn terms(ev: &Evidence, pairs: &[(Upstream, Lan)]) -> Vec<Term> {
    let mut out = vec![];
    let per_l = |f: &dyn Fn(Lan) -> f64| pairs.iter().map(|(_, l)| f(*l).ln()).collect::<Vec<f64>>();
    if let Some(nat) = &ev.nat {
        let w = nat_weights(nat);
        let idx = |u: Upstream| Upstream::ALL.iter().position(|x| *x == u).unwrap_or(0);
        out.push(Term {
            desc: format!("NAT assessment: {:?} (confidence {:.2})", nat.verdict, nat.confidence),
            ll: pairs.iter().map(|(u, _)| w[idx(*u)].ln()).collect(),
        });
    }
    if let Some(att) = ev.attachment.as_ref().filter(|a| !a.radios.is_empty()) {
        let extra = att.physical_aps >= 2;
        out.push(Term {
            desc: if extra {
                format!("{} physical access points broadcast your network", att.physical_aps)
            } else {
                "only one physical access point broadcasts your network".into()
            },
            ll: per_l(&|l| match (extra, l.has_extra_ap()) {
                (true, true) => 0.85,
                (true, false) => 0.04,
                (false, true) => 0.15,
                (false, false) => 0.96,
            }),
        });
        if extra {
            let sign = repeater_sign(att);
            out.push(Term {
                desc: if sign {
                    "the extra access point has a different vendor or an extender-style name".into()
                } else {
                    "the extra access point matches the main one (same vendor, same name)".into()
                },
                ll: per_l(&|l| match (sign, l) {
                    (true, Lan::Repeater) => 0.6,
                    (false, Lan::Repeater) => 0.4,
                    (true, l) if l.has_extra_ap() => 0.15,
                    (false, l) if l.has_extra_ap() => 0.85,
                    _ => 1.0,
                }),
            });
        }
    }
    if let Some(a) = stations(ev) {
        let others = i64::from(a) - i64::from(ev.observer_wireless);
        let excess = i64::from(ev.devices_seen) > others;
        out.push(Term {
            desc: format!(
                "{} devices seen vs {} other Wi-Fi station(s) on your access points{}",
                ev.devices_seen,
                others.max(0),
                if excess { ": some devices are not on Wi-Fi" } else { "" }
            ),
            ll: per_l(&|l| {
                let p = if l.has_wired() {
                    if l == Lan::RoutedSubLan { 0.5 } else { 0.55 }
                } else if l.has_extra_ap() {
                    0.15
                } else {
                    0.06
                };
                if excess { p } else { 1.0 - p }
            }),
        });
    }
    let media = media_of(ev);
    if !media.is_empty() {
        let wired = media.iter().filter(|(_, p)| *p <= 0.2).count();
        let wireless = media.iter().filter(|(_, p)| *p >= 0.8).count();
        out.push(Term {
            desc: format!("medium estimates for {} device(s): {wired} look wired, {wireless} look wireless", media.len()),
            ll: per_l(&|l| {
                let w = l.wired_share();
                media.iter().map(|(_, p)| (w * (1.0 - p) + (1.0 - w) * p).ln()).sum::<f64>().exp()
            }),
        });
    }
    if !ev.ttls.is_empty() {
        let dec = ttl_decrements(ev);
        let any = !dec.is_empty();
        out.push(Term {
            desc: if any {
                format!(
                    "reply TTLs show {} device(s) behind a router inside the LAN ({})",
                    dec.len(),
                    dec.iter().take(3).map(|(ip, h)| format!("{ip}: {h} hop(s)")).collect::<Vec<_>>().join(", ")
                )
            } else {
                format!("no TTL decrement among {} LAN device(s)", ev.ttls.len())
            },
            ll: per_l(&|l| {
                let p = if l == Lan::RoutedSubLan { 0.85 } else { 0.03 };
                if any { p } else { 1.0 - p }
            }),
        });
    }
    if !ev.extra_routers.is_empty() {
        out.push(Term {
            desc: format!("other router(s) answering on the LAN: {}", ev.extra_routers.join(", ")),
            ll: per_l(&|l| match l {
                Lan::RoutedSubLan => 0.6,
                l if l.has_extra_ap() => 0.2,
                _ => 0.03,
            }),
        });
    }
    out.push(Term {
        desc: if ev.observer_wireless { "this computer is on Wi-Fi".into() } else { "this computer is wired".into() },
        ll: per_l(&|l| {
            let p = if l.has_wired() { 0.7 } else { 0.95 };
            if ev.observer_wireless { p } else { 1.0 - p }
        }),
    });
    out
}

// ---------------------------------------------------------------------------------------------
// Graphs
// ---------------------------------------------------------------------------------------------

fn node(key: &str, kind: &str, label: String, hidden: bool) -> HypothesisNode {
    HypothesisNode { key: key.into(), kind: kind.into(), label, hidden }
}

fn edge(src: &str, dst: &str, kind: &str) -> HypothesisEdge {
    HypothesisEdge { src: src.into(), dst: dst.into(), kind: kind.into() }
}

/// Estimated wired devices (for labels): Σ P(wired) over medium estimates, else the station excess, at least 1.
fn wired_k(ev: &Evidence) -> u32 {
    let media = media_of(ev);
    let from_media = media.iter().map(|(_, p)| 1.0 - p).sum::<f64>().round() as u32;
    let excess = stations(ev).map_or(0, |a| ev.devices_seen.saturating_sub(a.saturating_sub(u32::from(ev.observer_wireless))));
    from_media.max(excess).max(1)
}

fn graph(u: Upstream, l: Lan, ev: &Evidence) -> (Vec<HypothesisNode>, Vec<HypothesisEdge>) {
    let mut n = vec![node("internet", "internet", "Internet".into(), false)];
    let mut e = vec![];
    let gw = ev.gateway_ip.clone().unwrap_or_else(|| "gateway".into());
    match u {
        Upstream::Cgnat => {
            n.push(node("isp_nat", "isp_nat", "Carrier-grade NAT (ISP)".into(), true));
            e.push(edge("internet", "isp_nat", "upstream"));
            e.push(edge("isp_nat", "router", "upstream"));
        }
        Upstream::DoubleNat => {
            n.push(node("upstream_router", "router", "Second home router / modem in router mode".into(), true));
            e.push(edge("internet", "upstream_router", "upstream"));
            e.push(edge("upstream_router", "router", "upstream"));
        }
        Upstream::SingleNat | Upstream::SingleNatPrivateIsp => e.push(edge("internet", "router", "upstream")),
    }
    let router_label = if matches!(l, Lan::RouterAp | Lan::WiredSegment) { format!("Router + Wi-Fi ({gw})") } else { format!("Router ({gw})") };
    n.push(node("router", "router", router_label, false));
    let stations = stations(ev).unwrap_or(0).saturating_sub(u32::from(ev.observer_wireless));
    let wifi_n = if stations > 0 { stations } else { ev.devices_seen.saturating_sub(if l.has_wired() { wired_k(ev) } else { 0 }) };
    n.push(node("wifi_clients", "device", format!("≈ {wifi_n} Wi-Fi client(s)"), false));
    n.push(node("observer", "observer", "This computer".into(), false));
    let ap = match l {
        Lan::ExtraAp | Lan::ExtraApWired => {
            n.push(node("extra_ap", "access_point", "Extra access point / mesh node".into(), true));
            e.push(edge("router", "extra_ap", "unknown"));
            "router"
        }
        Lan::Repeater => {
            n.push(node("repeater", "access_point", "Wi-Fi repeater".into(), true));
            e.push(edge("router", "repeater", "wireless"));
            "router"
        }
        _ => "router",
    };
    e.push(edge(ap, "wifi_clients", "wireless"));
    match l {
        Lan::ExtraAp | Lan::ExtraApWired => e.push(edge("extra_ap", "wifi_clients", "wireless")),
        Lan::Repeater => e.push(edge("repeater", "wifi_clients", "wireless")),
        _ => {}
    }
    e.push(edge("router", "observer", if ev.observer_wireless { "wireless" } else { "wired" }));
    if matches!(l, Lan::WiredSegment | Lan::ExtraApWired) {
        n.push(node("switch", "switch", "Switch or the router's LAN ports".into(), true));
        n.push(node("wired_devices", "device", format!("≈ {} wired device(s)", wired_k(ev)), false));
        e.push(edge("router", "switch", "wired"));
        e.push(edge("switch", "wired_devices", "wired"));
    }
    if l == Lan::RoutedSubLan {
        let label = ev.extra_routers.first().map_or_else(|| "Second router (own subnet)".to_string(), |r| format!("Second router ({r})"));
        n.push(node("inner_router", "router", label, true));
        n.push(node("sublan_devices", "device", "Devices on the routed subnet".into(), false));
        e.push(edge("router", "inner_router", "wired"));
        e.push(edge("inner_router", "sublan_devices", "unknown"));
    }
    if let Some(u) = ev.count.as_ref().and_then(|c| c.unseen_estimate).filter(|u| *u > 0) {
        n.push(node("unseen", "unseen", format!("≈ {u} device(s) never seen"), true));
        e.push(edge("router", "unseen", "unknown"));
    }
    (n, e)
}

fn description(u: Upstream, l: Lan) -> String {
    let up = match u {
        Upstream::SingleNat => "Your router is the only NAT and connects straight to the ISP.",
        Upstream::SingleNatPrivateIsp => "Your router is the only NAT; the ISP's first routers use private addresses without translating.",
        Upstream::DoubleNat => "A second router or modem in router mode sits in front of your router (two NATs at home).",
        Upstream::Cgnat => "Your ISP shares public addresses through carrier-grade NAT, beyond your router.",
    };
    let lan = match l {
        Lan::RouterAp => "One router with built-in Wi-Fi; every device, this computer included, is on Wi-Fi.",
        Lan::WiredSegment => "The router's Wi-Fi plus wired devices on its LAN ports or a switch behind it.",
        Lan::ExtraAp => "An extra access point or mesh node broadcasts the same network; no wired clients.",
        Lan::ExtraApWired => "An extra access point or mesh node plus wired devices.",
        Lan::Repeater => "A Wi-Fi repeater relays the router's signal over the air.",
        Lan::RoutedSubLan => "A second router inside the LAN runs its own subnet (devices behind it are one hop further).",
    };
    format!("{up} {lan}")
}

// ---------------------------------------------------------------------------------------------
// Build
// ---------------------------------------------------------------------------------------------

pub fn entropy_bits(p: &[f64]) -> f64 {
    let s: f64 = p.iter().filter(|x| **x > 0.0).sum();
    if s <= 0.0 {
        return 0.0;
    }
    -p.iter().filter(|x| **x > 0.0).map(|x| x / s).map(|x| x * x.log2()).sum::<f64>()
}

/// Every enumerated hypothesis (24), ranked, with the full-set posterior.
pub fn build_all(ev: &Evidence) -> HypothesisSet {
    build_k(ev, usize::MAX)
}

/// Top-k hypotheses (k ≤ 6) + entropy of the full posterior + equivalence notes.
pub fn build(ev: &Evidence) -> HypothesisSet {
    build_k(ev, TOP_K)
}

fn build_k(ev: &Evidence, k: usize) -> HypothesisSet {
    let pairs = enumerate_pairs();
    let terms = terms(ev, &pairs);
    let ll: Vec<f64> = (0..pairs.len()).map(|i| terms.iter().map(|t| t.ll[i]).sum()).collect();
    let lp: Vec<f64> = pairs.iter().map(|(u, l)| u.prior().ln() + l.prior().ln() - OCCAM_PER_HIDDEN * f64::from(u.hidden() + l.hidden())).collect();
    let joint: Vec<f64> = ll.iter().zip(&lp).map(|(a, b)| a + b).collect();
    let mx = joint.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let z: f64 = joint.iter().map(|j| (j - mx).exp()).sum();
    let post: Vec<f64> = joint.iter().map(|j| (j - mx).exp() / z).collect();
    let mut order: Vec<usize> = (0..pairs.len()).collect();
    order.sort_by(|a, b| post[*b].total_cmp(&post[*a]).then(a.cmp(b)));
    let mut hyps = vec![];
    for (rank, &i) in order.iter().take(k).enumerate() {
        let (u, l) = pairs[i];
        let (nodes, edges) = graph(u, l, ev);
        let mut supporting = vec![];
        let mut contradicting = vec![];
        for t in &terms {
            let best = t.ll.iter().copied().fold(f64::NEG_INFINITY, f64::max);
            let worst = t.ll.iter().copied().fold(f64::INFINITY, f64::min);
            if best - worst < 0.3 {
                continue;
            }
            if t.ll[i] >= best - 0.2 {
                supporting.push(t.desc.clone());
            } else if t.ll[i] <= best - 1.0 {
                contradicting.push(t.desc.clone());
            }
        }
        hyps.push(TopologyHypothesis {
            id: hypothesis_id(u, l),
            rank: rank as u32 + 1,
            label: format!("{} · {}", capitalize(u.label()), l.label()),
            description: description(u, l),
            log_likelihood: round6(ll[i]),
            log_prior: round6(lp[i]),
            posterior: round6(post[i]),
            complexity: u.hidden() + l.hidden(),
            nodes,
            edges,
            supporting,
            contradicting,
        });
    }
    let equivalence_notes = equivalence_notes(ev, &pairs, &ll, &post, &order[..k.min(order.len())]);
    HypothesisSet {
        hypotheses: hyps,
        entropy_bits: round6(entropy_bits(&post)),
        equivalence_notes,
        algorithm: format!("{} {}", ALGORITHM.0, ALGORITHM.1),
    }
}

fn round6(x: f64) -> f64 {
    (x * 1e6).round() / 1e6
}

fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    c.next().map(|f| f.to_uppercase().collect::<String>() + c.as_str()).unwrap_or_default()
}

fn equivalence_notes(ev: &Evidence, pairs: &[(Upstream, Lan)], ll: &[f64], post: &[f64], shown: &[usize]) -> Vec<String> {
    let mut notes = vec![];
    let mass = |f: &dyn Fn(Upstream, Lan) -> bool| pairs.iter().zip(post).filter(|((u, l), _)| f(*u, *l)).map(|(_, p)| p).sum::<f64>();
    if mass(&|_, l| matches!(l, Lan::WiredSegment | Lan::ExtraApWired)) > 0.05 {
        notes.push(
            "An unmanaged switch vs devices plugged directly into the router's LAN ports cannot be distinguished from a Wi-Fi vantage point (switches do not answer and add no TTL hop).".into(),
        );
    }
    let upnp_seen = ev.nat.as_ref().is_some_and(|n| n.evidence.iter().any(|e| e.contains("router reports")));
    if !upnp_seen && mass(&|u, _| u == Upstream::Cgnat) > 0.05 && mass(&|u, _| u == Upstream::DoubleNat) > 0.05 {
        notes.push(
            "CGNAT vs double NAT where the ISP hops are private and UPnP is unavailable: both put a private address on your router's internet side; only the router's WAN address (UPnP or its admin page) or the box count at home settles it.".into(),
        );
    }
    if mass(&|u, _| u == Upstream::SingleNat) > 0.05 && mass(&|u, _| u == Upstream::SingleNatPrivateIsp) > 0.05 {
        notes.push("Single NAT with public vs private ISP addressing differ only beyond your router; the home network is the same.".into());
    }
    if mass(&|_, l| matches!(l, Lan::ExtraAp | Lan::ExtraApWired)) > 0.05 && mass(&|_, l| l == Lan::Repeater) > 0.05 {
        notes.push(
            "A mesh node / wired extra AP vs a repeater differ only in the backhaul (cable vs over the air); a scan alone cannot tell, joining each access point and timing the gateway can.".into(),
        );
    }
    if ev.count.as_ref().and_then(|c| c.unseen_estimate).is_some_and(|u| u > 0) {
        notes.push(
            "Where devices that never answer are attached (which AP, wired or not) is not identifiable; they appear as one 'unseen' node.".into(),
        );
    }
    // Shown hypotheses with identical likelihood: the evidence can't separate them, only the prior does.
    let mut same = 0;
    for (a_i, &a) in shown.iter().enumerate() {
        for &b in &shown[a_i + 1..] {
            if (ll[a] - ll[b]).abs() < 1e-9 && same < 3 {
                same += 1;
                notes.push(format!(
                    "'{}' and '{}' explain the evidence equally well; their order comes only from base rates and simplicity.",
                    hypothesis_id(pairs[a].0, pairs[a].1),
                    hypothesis_id(pairs[b].0, pairs[b].1)
                ));
            }
        }
    }
    notes
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use nc_model::{BssEntry, BssLoad, Epistemic, Medium, SecurityMode};

    fn bss(bssid: &str, ssid: &str, rssi: i32, band: WifiBand, stations: Option<u16>, connected: bool, ouis: &[&str]) -> BssEntry {
        BssEntry {
            bssid: bssid.into(),
            ssid: Some(ssid.into()),
            rssi_dbm: rssi,
            link_quality: 70,
            channel: if band == WifiBand::Ghz5 { 36 } else { 6 },
            band,
            center_freq_mhz: if band == WifiBand::Ghz5 { 5180 } else { 2437 },
            channel_width_mhz: None,
            phy: "ax".into(),
            security: SecurityMode::Wpa2Personal,
            ciphers: vec!["ccmp".into()],
            akms: vec!["psk".into()],
            pmf: None,
            wps: false,
            bss_load: stations.map(|s| BssLoad { stations: s, utilization_pct: 10.0 }),
            vendor_ouis: ouis.iter().map(|s| s.to_string()).collect(),
            beacon_interval_tu: 100,
            connected,
        }
    }

    fn survey(entries: Vec<BssEntry>) -> WifiSurvey {
        let connected_bssid = entries.iter().find(|e| e.connected).map(|e| e.bssid.clone());
        WifiSurvey { at: Utc::now(), interface: "wlan".into(), connected_bssid, entries, notes: vec![] }
    }

    fn med(ip: &str, p: f64) -> MediumEstimate {
        MediumEstimate {
            device_id: None,
            ip: ip.into(),
            p_wireless: p,
            medium: if p >= 0.8 {
                Medium::Wireless
            } else if p <= 0.2 {
                Medium::Wired
            } else {
                Medium::Unknown
            },
            epistemic: Epistemic::Inferred,
            features: BTreeMap::new(),
            evidence: vec![],
        }
    }

    fn nat(verdict: NatVerdict, c: f64, alts: &[&str]) -> NatAssessment {
        NatAssessment { verdict, confidence: c, evidence: vec![], alternatives: alts.iter().map(|s| s.to_string()).collect() }
    }

    #[test]
    fn single_ap_attachment_excludes_neighbours() {
        let s = survey(vec![
            bss("20:0c:86:00:00:10", "home", -45, WifiBand::Ghz2_4, Some(3), false, &["00:10:18"]),
            bss("20:0c:86:00:00:11", "home", -48, WifiBand::Ghz5, Some(4), true, &["00:10:18"]),
            bss("a4:2b:b0:11:22:33", "neighbour", -70, WifiBand::Ghz2_4, Some(9), false, &["00:50:f2"]),
        ]);
        let a = attachment(&s);
        assert_eq!(a.physical_aps, 1);
        assert!(a.single_ap);
        assert_eq!(a.radios.len(), 2);
        assert_eq!(a.stations_by_ap.values().sum::<u32>(), 7);
        assert!(a.note.starts_with("Location unknown (single AP)"));
        assert!(a.radios.iter().all(|r| r.ssid.as_deref() == Some("home")));
    }

    #[test]
    fn mesh_attachment_groups_two_aps() {
        let s = survey(vec![
            bss("20:0c:86:00:00:10", "home", -45, WifiBand::Ghz2_4, Some(3), false, &["00:10:18"]),
            bss("20:0c:86:00:00:11", "home", -48, WifiBand::Ghz5, Some(4), true, &["00:10:18"]),
            bss("20:0c:86:00:40:20", "home", -67, WifiBand::Ghz5, Some(2), false, &["00:10:18"]),
            bss("a4:2b:b0:11:22:33", "neighbour", -70, WifiBand::Ghz2_4, Some(9), false, &["00:50:f2"]),
        ]);
        let a = attachment(&s);
        assert_eq!(a.physical_aps, 2);
        assert!(!a.single_ap);
        assert_eq!(a.stations_by_ap.values().sum::<u32>(), 9);
        assert!(!repeater_sign(&a));
    }

    #[test]
    fn repeater_name_is_a_sign() {
        let s = survey(vec![
            bss("20:0c:86:00:00:11", "home", -48, WifiBand::Ghz5, Some(4), true, &["00:10:18"]),
            bss("60:a4:b7:55:00:01", "home_EXT", -60, WifiBand::Ghz2_4, Some(1), false, &["00:0c:43"]),
        ]);
        let a = attachment(&s);
        assert_eq!(a.physical_aps, 2);
        assert!(repeater_sign(&a));
    }

    #[test]
    fn ids_round_trip() {
        for (u, l) in enumerate_pairs() {
            assert_eq!(parse_id(&hypothesis_id(u, l)), Some((u, l)));
        }
        assert_eq!(parse_id("nope"), None);
    }

    #[test]
    fn posterior_is_normalised_and_ranked() {
        let ev = Evidence { observer_wireless: true, devices_seen: 5, ..Default::default() };
        let all = build_all(&ev);
        assert_eq!(all.hypotheses.len(), 24);
        let s: f64 = all.hypotheses.iter().map(|h| h.posterior).sum();
        assert!((s - 1.0).abs() < 1e-4);
        assert!(all.hypotheses.windows(2).all(|w| w[0].posterior >= w[1].posterior));
        let top = build(&ev);
        assert_eq!(top.hypotheses.len(), TOP_K);
        assert_eq!(top.entropy_bits, all.entropy_bits);
        // No evidence except the observer: everything differs only by priors → equal-likelihood notes.
        assert!(top.equivalence_notes.iter().any(|n| n.contains("equally well")));
    }

    #[test]
    fn wired_evidence_favours_wired_segment() {
        let ev = Evidence {
            nat: Some(nat(NatVerdict::SingleNat, 0.95, &[])),
            gateway_ip: Some("192.168.1.1".into()),
            observer_wireless: true,
            attachment: Some(attachment(&survey(vec![bss("20:0c:86:00:00:11", "home", -48, WifiBand::Ghz5, Some(4), true, &["00:10:18"])]))),
            media: vec![med("192.168.1.20", 0.05), med("192.168.1.21", 0.1), med("192.168.1.22", 0.9)],
            devices_seen: 6,
            ..Default::default()
        };
        let set = build(&ev);
        let top = &set.hypotheses[0];
        assert_eq!(
            parse_id(&top.id).map(|x| x.1),
            Some(Lan::WiredSegment),
            "{:?}",
            set.hypotheses.iter().map(|h| (&h.id, h.posterior)).collect::<Vec<_>>()
        );
        assert!(parse_id(&top.id).unwrap().0.is_single());
        assert!(top.nodes.iter().any(|n| n.kind == "switch" && n.hidden));
        assert!(top.supporting.iter().any(|s| s.contains("medium estimates")));
        assert!(set.equivalence_notes.iter().any(|n| n.contains("unmanaged switch")));
        let router_ap = set.hypotheses.iter().find(|h| h.id.ends_with("+router_ap"));
        if let Some(h) = router_ap {
            assert!(!h.contradicting.is_empty());
        }
    }

    #[test]
    fn cgnat_vs_double_nat_note() {
        let ev = Evidence {
            nat: Some(nat(
                NatVerdict::Cgnat,
                0.3,
                &["Double NAT: a second router/modem at home.", "ISP routers numbered with private addresses but no extra NAT."],
            )),
            observer_wireless: true,
            ..Default::default()
        };
        let set = build(&ev);
        assert_eq!(parse_id(&set.hypotheses[0].id).map(|x| x.0), Some(Upstream::Cgnat));
        assert!(set.hypotheses[0].nodes.iter().any(|n| n.kind == "isp_nat" && n.hidden));
        assert!(set.equivalence_notes.iter().any(|n| n.starts_with("CGNAT vs double NAT")));
    }

    #[test]
    fn nat_weights_hand_computed() {
        // Cgnat at stated 0.6 (observed 0.85) with one double-NAT alternative:
        // cgnat = 0.85 + 0.15·0.0625; double = 0.15·(0.75 + 0.0625); single = 0.15·0.0625.
        let w = nat_weights(&nat(NatVerdict::Cgnat, 0.6, &["Double NAT at home"]));
        assert!((w[3] - (0.85 + 0.15 * 0.0625)).abs() < 1e-12);
        assert!((w[2] - 0.15 * 0.8125).abs() < 1e-12);
        assert!((w[0] - 0.15 * 0.0625).abs() < 1e-12);
    }

    #[test]
    fn ttl_decrement_favours_routed_sublan() {
        let ev = Evidence {
            gateway_ip: Some("192.168.1.1".into()),
            observer_wireless: true,
            ttls: vec![("192.168.1.1".into(), 64), ("192.168.1.30".into(), 128), ("192.168.2.10".into(), 63), ("192.168.2.11".into(), 127)],
            extra_routers: vec!["192.168.1.2".into()],
            devices_seen: 4,
            ..Default::default()
        };
        assert_eq!(ttl_decrements(&ev).len(), 2);
        let set = build(&ev);
        assert_eq!(parse_id(&set.hypotheses[0].id).map(|x| x.1), Some(Lan::RoutedSubLan));
        assert!(set.hypotheses[0].nodes.iter().any(|n| n.key == "inner_router" && n.hidden));
    }

    #[test]
    fn two_aps_favour_extra_ap() {
        let s = survey(vec![
            bss("20:0c:86:00:00:11", "home", -48, WifiBand::Ghz5, Some(4), true, &["00:10:18"]),
            bss("20:0c:86:00:40:20", "home", -67, WifiBand::Ghz5, Some(2), false, &["00:10:18"]),
        ]);
        let ev = Evidence { observer_wireless: true, attachment: Some(attachment(&s)), devices_seen: 4, ..Default::default() };
        let set = build(&ev);
        assert_eq!(parse_id(&set.hypotheses[0].id).map(|x| x.1), Some(Lan::ExtraAp));
        assert!(set.equivalence_notes.iter().any(|n| n.contains("repeater")));
    }
}
