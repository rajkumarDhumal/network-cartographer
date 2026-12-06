//! Platform-independent 802.11 information-element parsing for the Wi-Fi survey (Phase 6, agent A).
//!
//! Pure functions over the raw IE blob of a beacon / probe response. Never panics: every read is
//! bounds-checked and truncated elements are parsed as far as they go.
use nc_model::{BssLoad, PmfMode, SecurityMode, WifiBand};

/// What the IEs of one BSS say about it.
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedIes {
    /// None when absent or hidden (zero length or all NUL).
    pub ssid: Option<String>,
    pub security: SecurityMode,
    /// Pairwise ciphers from RSN and WPA1, deduplicated, in order of appearance.
    pub ciphers: Vec<String>,
    /// AKM suites from RSN and WPA1, deduplicated, in order of appearance.
    pub akms: Vec<String>,
    /// From the RSN capabilities field; None without an RSN IE (or when it is truncated before it).
    pub pmf: Option<PmfMode>,
    pub wps: bool,
    pub bss_load: Option<BssLoad>,
    /// Vendor-specific IE OUIs, lowercase "aa:bb:cc", deduplicated, sorted.
    pub vendor_ouis: Vec<String>,
    /// Widest width announced by HT / VHT / HE operation elements.
    pub channel_width_mhz: Option<u16>,
}

const IE_SSID: u8 = 0;
const IE_BSS_LOAD: u8 = 11;
const IE_RSN: u8 = 48;
const IE_HT_OP: u8 = 61;
const IE_VHT_OP: u8 = 192;
const IE_VENDOR: u8 = 221;
const IE_EXT: u8 = 255;
const EXT_HE_OP: u8 = 36;

const OUI_IEEE: [u8; 3] = [0x00, 0x0f, 0xac];
const OUI_MSFT: [u8; 3] = [0x00, 0x50, 0xf2];

/// Iterate (id, body) over well-formed elements; stops at the first truncated one.
fn elements(ies: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    let mut rest = ies;
    std::iter::from_fn(move || {
        let (&id, after) = rest.split_first()?;
        let (&len, after) = after.split_first()?;
        let len = len as usize;
        if after.len() < len {
            rest = &[];
            return None;
        }
        let (body, tail) = after.split_at(len);
        rest = tail;
        Some((id, body))
    })
}

/// Little cursor that returns None instead of panicking.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            self.0 = &[];
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
    fn u16le(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_le_bytes([b[0], b[1]]))
    }
    /// A 4-byte cipher/AKM suite selector: (OUI, type).
    fn suite(&mut self) -> Option<([u8; 3], u8)> {
        self.take(4).map(|b| ([b[0], b[1], b[2]], b[3]))
    }
}

fn rsn_cipher(oui: [u8; 3], t: u8) -> String {
    if oui != OUI_IEEE {
        return "vendor".into();
    }
    match t {
        1 => "wep40".into(),
        2 => "tkip".into(),
        4 => "ccmp".into(),
        5 => "wep104".into(),
        8 => "gcmp".into(),
        9 => "gcmp-256".into(),
        10 => "ccmp-256".into(),
        other => format!("unknown-{other}"),
    }
}

fn rsn_akm(oui: [u8; 3], t: u8) -> String {
    if oui != OUI_IEEE {
        return "vendor".into();
    }
    match t {
        1 => "8021x".into(),
        2 => "psk".into(),
        3 => "ft-8021x".into(),
        4 => "ft-psk".into(),
        5 => "8021x-sha256".into(),
        6 => "psk-sha256".into(),
        8 => "sae".into(),
        9 => "ft-sae".into(),
        11..=13 => "8021x-suite-b".into(),
        18 => "owe".into(),
        24 => "sae-ext".into(),
        25 => "ft-sae-ext".into(),
        other => format!("unknown-{other}"),
    }
}

fn wpa1_cipher(oui: [u8; 3], t: u8) -> String {
    if oui != OUI_MSFT {
        return "vendor".into();
    }
    match t {
        1 => "wep40".into(),
        2 => "tkip".into(),
        4 => "ccmp".into(),
        5 => "wep104".into(),
        other => format!("unknown-{other}"),
    }
}

fn wpa1_akm(oui: [u8; 3], t: u8) -> String {
    if oui != OUI_MSFT {
        return "vendor".into();
    }
    match t {
        1 => "8021x".into(),
        2 => "psk".into(),
        other => format!("unknown-{other}"),
    }
}

fn push_unique(v: &mut Vec<String>, s: String) {
    if !v.contains(&s) {
        v.push(s);
    }
}

#[derive(Default)]
struct Suites {
    ciphers: Vec<String>,
    akms: Vec<String>,
    caps: Option<u16>,
}

/// RSN body and the WPA1 body (after OUI + type) share the same layout:
/// version, group cipher, pairwise count + list, AKM count + list, [capabilities].
fn parse_suites(body: &[u8], cipher: fn([u8; 3], u8) -> String, akm: fn([u8; 3], u8) -> String) -> Suites {
    fn walk(r: &mut Reader<'_>, out: &mut Suites, cipher: fn([u8; 3], u8) -> String, akm: fn([u8; 3], u8) -> String) -> Option<()> {
        r.u16le()?; // version
        r.suite()?; // group cipher
        let n = r.u16le()?;
        for _ in 0..n {
            let (o, t) = r.suite()?;
            push_unique(&mut out.ciphers, cipher(o, t));
        }
        let n = r.u16le()?;
        for _ in 0..n {
            let (o, t) = r.suite()?;
            push_unique(&mut out.akms, akm(o, t));
        }
        out.caps = Some(r.u16le()?);
        Some(())
    }
    let mut out = Suites::default();
    // A short read just ends the walk; whatever was parsed so far is kept.
    let _ = walk(&mut Reader(body), &mut out, cipher, akm);
    out
}

fn ht_width(body: &[u8]) -> Option<u16> {
    // [primary channel][HT info subset 1: bits 0-1 secondary channel offset, bit 2 STA channel width]...
    let b = *body.get(1)?;
    Some(if b & 0x03 != 0 { 40 } else { 20 })
}

/// VHT operation information: [channel width][CCFS0][CCFS1].
fn vht_width(body: &[u8]) -> Option<u16> {
    let w = *body.first()?;
    let s0 = *body.get(1).unwrap_or(&0);
    let s1 = *body.get(2).unwrap_or(&0);
    match w {
        // 0 = 20/40 MHz, decided by the HT operation element.
        0 => None,
        // 1 = 80 MHz, or 160 / 80+80 signalled through a non-zero CCFS1 (802.11-2016 encoding).
        1 if s1 != 0 && s0.abs_diff(s1) >= 8 => Some(160),
        1 => Some(80),
        2 | 3 => Some(160),
        _ => None,
    }
}

/// HE operation (element 255, ext id 36). Body here starts after the ext id.
fn he_width(body: &[u8]) -> Option<u16> {
    let mut r = Reader(body);
    let p = r.take(3)?;
    let params = u32::from(p[0]) | (u32::from(p[1]) << 8) | (u32::from(p[2]) << 16);
    r.take(1)?; // BSS colour
    r.take(2)?; // basic HE-MCS and NSS set
    let mut width = None;
    if params & (1 << 14) != 0 {
        let v = r.take(3)?;
        width = vht_width(v);
    }
    if params & (1 << 15) != 0 {
        r.take(1)?; // max co-hosted BSSID indicator
    }
    if params & (1 << 17) != 0 {
        // 6 GHz operation information: primary channel, control, CCFS0, CCFS1, min rate.
        let six = r.take(5)?;
        width = Some(match six[1] & 0x03 {
            0 => 20,
            1 => 40,
            2 => 80,
            _ => 160,
        });
    }
    width
}

/// Parse the IE blob of one BSS. `privacy_bit` is capability-information bit 4.
pub fn parse_ies(ies: &[u8], privacy_bit: bool) -> ParsedIes {
    let mut ssid = None;
    let mut rsn: Option<Suites> = None;
    let mut wpa1: Option<Suites> = None;
    let mut wps = false;
    let mut bss_load = None;
    let mut ouis: Vec<String> = vec![];
    let mut width: Option<u16> = None;
    let widen = |w: &mut Option<u16>, n: Option<u16>| {
        if let Some(n) = n {
            *w = Some(w.map_or(n, |o| o.max(n)));
        }
    };

    for (id, body) in elements(ies) {
        match id {
            IE_SSID => {
                if ssid.is_none() && !body.is_empty() && body.iter().any(|&b| b != 0) {
                    ssid = Some(String::from_utf8_lossy(body).into_owned());
                }
            }
            IE_BSS_LOAD if body.len() >= 5 && bss_load.is_none() => {
                bss_load = Some(BssLoad {
                    stations: u16::from_le_bytes([body[0], body[1]]),
                    utilization_pct: (f32::from(body[2]) / 255.0 * 1000.0).round() / 10.0,
                });
            }
            IE_RSN if rsn.is_none() => rsn = Some(parse_suites(body, rsn_cipher, rsn_akm)),
            IE_HT_OP => widen(&mut width, ht_width(body)),
            IE_VHT_OP => widen(&mut width, vht_width(body)),
            IE_EXT => {
                if let Some((&EXT_HE_OP, rest)) = body.split_first() {
                    widen(&mut width, he_width(rest));
                }
            }
            IE_VENDOR if body.len() >= 3 => {
                let oui = [body[0], body[1], body[2]];
                push_unique(&mut ouis, crate::mac_str(&oui));
                if oui == OUI_MSFT {
                    match body.get(3) {
                        Some(1) if wpa1.is_none() => wpa1 = Some(parse_suites(&body[4..], wpa1_cipher, wpa1_akm)),
                        Some(4) => wps = true,
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    ouis.sort();

    let mut ciphers = vec![];
    let mut akms = vec![];
    for s in [&rsn, &wpa1].into_iter().flatten() {
        for c in &s.ciphers {
            push_unique(&mut ciphers, c.clone());
        }
        for a in &s.akms {
            push_unique(&mut akms, a.clone());
        }
    }
    let pmf = rsn.as_ref().and_then(|s| s.caps).map(|c| {
        if c & (1 << 6) != 0 {
            PmfMode::Required
        } else if c & (1 << 7) != 0 {
            PmfMode::Capable
        } else {
            PmfMode::Disabled
        }
    });
    let security = match (&rsn, &wpa1) {
        (Some(r), _) => rsn_security(&r.akms, &r.ciphers, pmf),
        (None, Some(_)) => SecurityMode::Wpa,
        (None, None) if privacy_bit => SecurityMode::Wep,
        (None, None) => SecurityMode::Open,
    };

    ParsedIes { ssid, security, ciphers, akms, pmf, wps, bss_load, vendor_ouis: ouis, channel_width_mhz: width }
}

fn rsn_security(akms: &[String], ciphers: &[String], pmf: Option<PmfMode>) -> SecurityMode {
    let has = |names: &[&str]| akms.iter().any(|a| names.contains(&a.as_str()));
    let sae = has(&["sae", "ft-sae", "sae-ext", "ft-sae-ext"]);
    let psk = has(&["psk", "ft-psk", "psk-sha256"]);
    let dot1x = has(&["8021x", "ft-8021x", "8021x-sha256"]);
    if has(&["owe"]) {
        SecurityMode::Owe
    } else if sae && psk {
        SecurityMode::Wpa3Transition
    } else if sae {
        SecurityMode::Wpa3Personal
    } else if has(&["8021x-suite-b"]) || (dot1x && pmf == Some(PmfMode::Required) && ciphers.iter().any(|c| c == "gcmp-256")) {
        SecurityMode::Wpa3Enterprise
    } else if dot1x {
        SecurityMode::Wpa2Enterprise
    } else if psk {
        SecurityMode::Wpa2Personal
    } else {
        SecurityMode::Unknown
    }
}

const IE_TIM: u8 = 5;
/// Highest valid association ID (802.11-2020 9.4.1.8).
const MAX_AID: u16 = 2007;

/// Traffic Indication Map (element 5) of a beacon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tim {
    pub dtim_count: u8,
    pub dtim_period: u8,
    /// Bitmap control bit 0: group-addressed traffic buffered.
    pub multicast: bool,
    /// AIDs whose bit is set in the partial virtual bitmap, ascending (AID 0 excluded, capped at 2007).
    pub aids: Vec<u16>,
}

/// Find and decode the first TIM element in an IE blob. None when absent (e.g. the blob came from a
/// probe response) or shorter than the 4-octet minimum. The blob is untrusted: never panics.
pub fn parse_tim(ies: &[u8]) -> Option<Tim> {
    let (_, body) = elements(ies).find(|(id, _)| *id == IE_TIM)?;
    let [dtim_count, dtim_period, ctl, pvb @ ..] = body else {
        return None;
    };
    if pvb.is_empty() {
        return None;
    }
    // Bits 1-7 = bitmap offset; N1 = offset × 2 octets = ctl with bit 0 cleared.
    let n1 = u16::from(ctl & 0xfe);
    let mut aids = vec![];
    for (i, &octet) in (0u16..).zip(pvb) {
        for k in 0..8u16 {
            if octet & (1 << k) != 0 {
                let aid = 8 * (n1 + i) + k;
                if aid != 0 && aid <= MAX_AID {
                    aids.push(aid);
                }
            }
        }
    }
    Some(Tim { dtim_count: *dtim_count, dtim_period: *dtim_period, multicast: ctl & 1 != 0, aids })
}

/// Channel number and band for a centre frequency in MHz. Unknown frequencies give (0, Unknown).
pub fn channel_from_freq_mhz(f: u32) -> (u32, WifiBand) {
    match f {
        2484 => (14, WifiBand::Ghz2_4),
        2412..=2472 if (f - 2407).is_multiple_of(5) => ((f - 2407) / 5, WifiBand::Ghz2_4),
        5935 => (2, WifiBand::Ghz6),
        5955..=7115 if (f - 5950).is_multiple_of(5) => ((f - 5950) / 5, WifiBand::Ghz6),
        5000..=5925 if f.is_multiple_of(5) => ((f - 5000) / 5, WifiBand::Ghz5),
        _ => (0, WifiBand::Unknown),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ie(id: u8, body: &[u8]) -> Vec<u8> {
        let mut v = vec![id, body.len() as u8];
        v.extend_from_slice(body);
        v
    }

    /// RSN body with the given pairwise cipher types, AKM types and capabilities.
    fn rsn(pairwise: &[u8], akms: &[u8], caps: u16) -> Vec<u8> {
        let mut b = vec![1, 0, 0x00, 0x0f, 0xac, 4];
        b.extend_from_slice(&(pairwise.len() as u16).to_le_bytes());
        for &p in pairwise {
            b.extend_from_slice(&[0x00, 0x0f, 0xac, p]);
        }
        b.extend_from_slice(&(akms.len() as u16).to_le_bytes());
        for &a in akms {
            b.extend_from_slice(&[0x00, 0x0f, 0xac, a]);
        }
        b.extend_from_slice(&caps.to_le_bytes());
        ie(48, &b)
    }

    fn wpa1(pairwise: &[u8], akms: &[u8]) -> Vec<u8> {
        let mut b = vec![0x00, 0x50, 0xf2, 1, 1, 0, 0x00, 0x50, 0xf2, 2];
        b.extend_from_slice(&(pairwise.len() as u16).to_le_bytes());
        for &p in pairwise {
            b.extend_from_slice(&[0x00, 0x50, 0xf2, p]);
        }
        b.extend_from_slice(&(akms.len() as u16).to_le_bytes());
        for &a in akms {
            b.extend_from_slice(&[0x00, 0x50, 0xf2, a]);
        }
        ie(221, &b)
    }

    fn cat(parts: &[Vec<u8>]) -> Vec<u8> {
        parts.concat()
    }

    #[test]
    fn ssid_visible_hidden_and_nul() {
        assert_eq!(parse_ies(&ie(0, b"home"), false).ssid.as_deref(), Some("home"));
        assert_eq!(parse_ies(&ie(0, b""), false).ssid, None);
        assert_eq!(parse_ies(&ie(0, &[0, 0, 0, 0]), false).ssid, None);
        assert_eq!(parse_ies(&[], false).ssid, None);
    }

    #[test]
    fn open_and_wep() {
        assert_eq!(parse_ies(&ie(0, b"x"), false).security, SecurityMode::Open);
        assert_eq!(parse_ies(&ie(0, b"x"), true).security, SecurityMode::Wep);
        assert_eq!(parse_ies(&[], false).pmf, None);
    }

    #[test]
    fn wpa2_personal_ccmp_pmf_capable() {
        let p = parse_ies(&rsn(&[4], &[2], 0x0080), true);
        assert_eq!(p.security, SecurityMode::Wpa2Personal);
        assert_eq!(p.ciphers, vec!["ccmp"]);
        assert_eq!(p.akms, vec!["psk"]);
        assert_eq!(p.pmf, Some(PmfMode::Capable));
    }

    #[test]
    fn pmf_required_and_disabled() {
        assert_eq!(parse_ies(&rsn(&[4], &[2], 0x00c0), true).pmf, Some(PmfMode::Required));
        assert_eq!(parse_ies(&rsn(&[4], &[2], 0), true).pmf, Some(PmfMode::Disabled));
    }

    #[test]
    fn wpa3_variants() {
        assert_eq!(parse_ies(&rsn(&[4], &[8], 0xc0), true).security, SecurityMode::Wpa3Personal);
        assert_eq!(parse_ies(&rsn(&[4], &[2, 8], 0x80), true).security, SecurityMode::Wpa3Transition);
        assert_eq!(parse_ies(&rsn(&[4], &[18], 0xc0), true).security, SecurityMode::Owe);
        assert_eq!(parse_ies(&rsn(&[9], &[12], 0xc0), true).security, SecurityMode::Wpa3Enterprise);
        assert_eq!(parse_ies(&rsn(&[9], &[1], 0xc0), true).security, SecurityMode::Wpa3Enterprise);
        assert_eq!(parse_ies(&rsn(&[4], &[1], 0x80), true).security, SecurityMode::Wpa2Enterprise);
        assert_eq!(parse_ies(&rsn(&[4], &[5], 0x80), true).security, SecurityMode::Wpa2Enterprise);
        assert_eq!(parse_ies(&rsn(&[4], &[6], 0x80), true).security, SecurityMode::Wpa2Personal);
    }

    #[test]
    fn cipher_and_akm_names() {
        let p = parse_ies(&rsn(&[2, 4, 8, 9, 10], &[1, 2, 5, 6, 8, 12, 13, 18], 0), true);
        assert_eq!(p.ciphers, vec!["tkip", "ccmp", "gcmp", "gcmp-256", "ccmp-256"]);
        assert_eq!(p.akms, vec!["8021x", "psk", "8021x-sha256", "psk-sha256", "sae", "8021x-suite-b", "owe"]);
    }

    #[test]
    fn wpa1_only_and_mixed() {
        let p = parse_ies(&wpa1(&[2], &[2]), true);
        assert_eq!(p.security, SecurityMode::Wpa);
        assert_eq!(p.ciphers, vec!["tkip"]);
        assert_eq!(p.akms, vec!["psk"]);
        assert_eq!(p.pmf, None);
        assert_eq!(p.vendor_ouis, vec!["00:50:f2"]);

        let p = parse_ies(&cat(&[rsn(&[4, 2], &[2], 0), wpa1(&[2], &[2])]), true);
        assert_eq!(p.security, SecurityMode::Wpa2Personal);
        assert_eq!(p.ciphers, vec!["ccmp", "tkip"]);
    }

    #[test]
    fn wps_and_vendor_ouis_sorted_dedup() {
        let ies = cat(&[
            ie(221, &[0x00, 0x50, 0xf2, 4, 0x10, 0x4a]),
            ie(221, &[0x00, 0x10, 0x18, 2, 0]),
            ie(221, &[0x00, 0x10, 0x18, 1]),
            ie(221, &[0x50, 0x6f, 0x9a, 0x1c]),
        ]);
        let p = parse_ies(&ies, false);
        assert!(p.wps);
        assert_eq!(p.vendor_ouis, vec!["00:10:18", "00:50:f2", "50:6f:9a"]);
        // vendor IE shorter than an OUI is ignored
        assert!(parse_ies(&ie(221, &[0x00, 0x10]), false).vendor_ouis.is_empty());
    }

    #[test]
    fn bss_load() {
        let p = parse_ies(&cat(&[ie(0, b"abc"), ie(11, &[6, 0, 15, 0, 0])]), false);
        let l = p.bss_load.unwrap();
        assert_eq!(l.stations, 6);
        assert!((l.utilization_pct - 5.9).abs() < 0.01);
        assert!(parse_ies(&ie(11, &[6, 0]), false).bss_load.is_none());
    }

    #[test]
    fn channel_widths() {
        let ht20 = ie(61, &[6, 0, 0, 0, 0, 0]);
        let ht40 = ie(61, &[36, 0x05, 0, 0, 0, 0]);
        assert_eq!(parse_ies(&ht20, false).channel_width_mhz, Some(20));
        assert_eq!(parse_ies(&ht40, false).channel_width_mhz, Some(40));
        let vht80 = ie(192, &[1, 42, 0, 0, 0]);
        let vht160 = ie(192, &[2, 50, 0, 0, 0]);
        let vht160_new = ie(192, &[1, 42, 50, 0, 0]);
        let vht_ht = ie(192, &[0, 0, 0, 0, 0]);
        assert_eq!(parse_ies(&cat(&[ht40.clone(), vht80]), false).channel_width_mhz, Some(80));
        assert_eq!(parse_ies(&vht160, false).channel_width_mhz, Some(160));
        assert_eq!(parse_ies(&vht160_new, false).channel_width_mhz, Some(160));
        assert_eq!(parse_ies(&cat(&[ht40, vht_ht]), false).channel_width_mhz, Some(40));
        assert_eq!(parse_ies(&[], false).channel_width_mhz, None);
    }

    #[test]
    fn he_six_ghz_operation() {
        // params: bit 17 set (6 GHz info present) → third byte 0x02.
        let body = [36, 0, 0, 0x02, 0x01, 0xfc, 0xff, 37, 0x03, 39, 47, 0];
        assert_eq!(parse_ies(&ie(255, &body), false).channel_width_mhz, Some(160));
        let body = [36, 0, 0, 0x02, 0x01, 0xfc, 0xff, 37, 0x02, 39, 0, 0];
        assert_eq!(parse_ies(&ie(255, &body), false).channel_width_mhz, Some(80));
        // VHT info inside HE operation (bit 14).
        let body = [36, 0, 0x40, 0x00, 0x01, 0xfc, 0xff, 1, 42, 0];
        assert_eq!(parse_ies(&ie(255, &body), false).channel_width_mhz, Some(80));
        // truncated HE op: no width, no panic
        assert_eq!(parse_ies(&ie(255, &[36, 0, 0, 0x02]), false).channel_width_mhz, None);
    }

    #[test]
    fn truncated_rsn_keeps_what_was_read() {
        let full = rsn(&[4], &[2], 0x80);
        // Drop the capabilities: AKM still parsed, PMF unknown.
        let mut cut = full[..full.len() - 2].to_vec();
        cut[1] -= 2;
        let p = parse_ies(&cut, true);
        assert_eq!(p.security, SecurityMode::Wpa2Personal);
        assert_eq!(p.pmf, None);
        // An element whose length runs past the end stops the walk.
        let p = parse_ies(&[0, 2, b'a', b'b', 48, 30, 1, 0], true);
        assert_eq!(p.ssid.as_deref(), Some("ab"));
    }

    #[test]
    fn truncation_and_mutation_never_panic() {
        let blob = cat(&[
            ie(0, b"network"),
            ie(11, &[3, 0, 100, 0, 0]),
            rsn(&[2, 4], &[2, 8], 0xc0),
            wpa1(&[2, 4], &[1, 2]),
            ie(221, &[0x00, 0x50, 0xf2, 4, 0x10]),
            ie(61, &[36, 1, 0, 0, 0]),
            ie(192, &[1, 42, 50, 0, 0]),
            ie(255, &[36, 0, 0x40, 0x02, 0x01, 0xfc, 0xff, 1, 42, 0, 37, 3, 39, 47, 0]),
        ]);
        for n in 0..=blob.len() {
            let _ = parse_ies(&blob[..n], n % 2 == 0);
        }
        // Deterministic xorshift mutations: flip bytes, including length fields.
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        for _ in 0..5000 {
            let mut m = blob.clone();
            for _ in 0..4 {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                let i = (x as usize) % m.len();
                m[i] = (x >> 32) as u8;
            }
            let cut = (x >> 40) as usize % (m.len() + 1);
            let _ = parse_ies(&m[..cut], true);
            let _ = parse_ies(&m, false);
        }
        // Pure garbage.
        for len in 0..64usize {
            let g: Vec<u8> = (0..len).map(|i| (i * 37 + len) as u8).collect();
            let _ = parse_ies(&g, true);
        }
    }

    #[test]
    fn tim_aids_offset_zero() {
        // AIDs {1,2,4,5}: bits 1,2,4,5 of octet 0 = 0b0011_0110; bit 0 (AID 0) set too and must be ignored.
        let ies = cat(&[ie(0, b"x"), ie(1, &[0x82]), ie(5, &[0, 3, 0x01, 0b0011_0111])]);
        let t = parse_tim(&ies).unwrap();
        assert_eq!(t.dtim_count, 0);
        assert_eq!(t.dtim_period, 3);
        assert!(t.multicast);
        assert_eq!(t.aids, vec![1, 2, 4, 5]);
        // An all-zero bitmap: TIM present, no AIDs.
        let t = parse_tim(&ie(5, &[1, 1, 0, 0])).unwrap();
        assert!(!t.multicast);
        assert!(t.aids.is_empty());
    }

    #[test]
    fn tim_aids_with_offset() {
        // AID 130 = 8 × 16 + 2. Offset 8 → N1 = 16 → PVB octet 0 bit 2. Bitmap control = 8 << 1.
        let t = parse_tim(&ie(5, &[2, 3, 16, 0b0000_0100])).unwrap();
        assert_eq!(t.aids, vec![130]);
        assert!(!t.multicast);
        // Offset 8 with multicast bit, two octets: AIDs 128 and 8·17+7 = 143.
        let t = parse_tim(&ie(5, &[0, 1, 17, 0x01, 0x80])).unwrap();
        assert!(t.multicast);
        assert_eq!(t.aids, vec![128, 143]);
        // Huge offset: AIDs above 2007 are dropped.
        let t = parse_tim(&ie(5, &[0, 1, 0xfe, 0xff, 0xff])).unwrap();
        assert!(t.aids.iter().all(|&a| a <= 2007));
        assert!(t.aids.is_empty());
        // Offset 250 → N1 = 250 → AIDs 2000..=2007 from octet 0.
        let t = parse_tim(&ie(5, &[0, 1, 250, 0xff])).unwrap();
        assert_eq!(t.aids, (2000..=2007).collect::<Vec<u16>>());
    }

    #[test]
    fn tim_absent_truncated_garbage() {
        assert_eq!(parse_tim(&[]), None);
        assert_eq!(parse_tim(&ie(0, b"probe-response-no-tim")), None);
        // Too short (needs count, period, control and ≥1 PVB octet).
        assert_eq!(parse_tim(&ie(5, &[0, 1, 0])), None);
        assert_eq!(parse_tim(&ie(5, &[])), None);
        // Length runs past the end.
        assert_eq!(parse_tim(&[5, 10, 0, 1, 0, 0xff]), None);
        let full = cat(&[ie(0, b"net"), ie(5, &[0, 1, 0, 0xff, 0xff, 0xff]), ie(11, &[3, 0, 9, 0, 0])]);
        for n in 0..=full.len() {
            let _ = parse_tim(&full[..n]);
        }
        let mut x: u64 = 0x1234_5678_9abc_def1;
        for _ in 0..5000 {
            let mut m = full.clone();
            for _ in 0..3 {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                let i = (x as usize) % m.len();
                m[i] = (x >> 32) as u8;
            }
            if let Some(t) = parse_tim(&m) {
                assert!(t.aids.iter().all(|&a| (1..=2007).contains(&a)));
            }
        }
        // Maximal element: 255-byte body with every bit set.
        let mut body = vec![0, 1, 0xff];
        body.extend(std::iter::repeat_n(0xff, 252));
        let t = parse_tim(&ie(5, &body)).unwrap();
        assert!(t.aids.iter().all(|&a| (1..=2007).contains(&a)));
        for len in 0..64usize {
            let g: Vec<u8> = (0..len).map(|i| (i * 53 + len) as u8).collect();
            let _ = parse_tim(&g);
        }
    }

    #[test]
    fn frequencies() {
        assert_eq!(channel_from_freq_mhz(2412), (1, WifiBand::Ghz2_4));
        assert_eq!(channel_from_freq_mhz(2437), (6, WifiBand::Ghz2_4));
        assert_eq!(channel_from_freq_mhz(2472), (13, WifiBand::Ghz2_4));
        assert_eq!(channel_from_freq_mhz(2484), (14, WifiBand::Ghz2_4));
        assert_eq!(channel_from_freq_mhz(5180), (36, WifiBand::Ghz5));
        assert_eq!(channel_from_freq_mhz(5825), (165, WifiBand::Ghz5));
        assert_eq!(channel_from_freq_mhz(5935), (2, WifiBand::Ghz6));
        assert_eq!(channel_from_freq_mhz(5955), (1, WifiBand::Ghz6));
        assert_eq!(channel_from_freq_mhz(6115), (33, WifiBand::Ghz6));
        assert_eq!(channel_from_freq_mhz(7115), (233, WifiBand::Ghz6));
        assert_eq!(channel_from_freq_mhz(0), (0, WifiBand::Unknown));
        assert_eq!(channel_from_freq_mhz(2413), (0, WifiBand::Unknown));
    }
}
