//! Wired vs wireless from an interleaved RTT profile (plan Phase 9b).
//!
//! Physics. This computer is itself on Wi-Fi, so every echo it sends crosses its own wireless hop twice. The
//! profile interleaves echoes to the gateway and to the device under the same radio conditions, so differencing
//! the two legs removes most of this computer's own hop:
//!
//! - **Wired device** behind the router: the device leg adds only switching + the device's IP stack, so the
//!   minimum excess (device min − gateway min) is ~0.05–0.6 ms (slow embedded stacks up to ~2 ms), the spread
//!   matches the gateway's, and there are no extra spikes. The excess can even be negative: the router answers
//!   echoes from its (slow) CPU while forwarding runs on the fast path.
//! - **Wi-Fi device**: a second wireless hop (AP → device and back) adds ~1–4 ms of minimum excess and its own
//!   contention jitter (higher IQR), power-save stations add spikes of up to one or more beacon intervals
//!   (~102 ms × listen interval / DTIM) when the echo finds them asleep (most visibly on the first echo: a
//!   wake-up delay), and the extra hop loses more packets.
//!
//! Features are combined as a tempered naive-Bayes sum of log-likelihood ratios (wireless vs wired) on top of
//! a class prior (MAC randomization, device class, vendor). The output is **Inferred**; the features are
//! Observed and listed as evidence. Commits only at p ≥ 0.8 (Wireless) or p ≤ 0.2 (Wired).
use std::collections::BTreeMap;

use nc_model::{Epistemic, Medium, MediumEstimate, RttProfile};

pub const ALGORITHM: (&str, &str) = ("medium-rtt", "0.1.0");

/// Below this many answered device echoes (or gateway echoes) the profile is not classified.
pub const MIN_ANSWERED: usize = 5;
/// An echo is a spike when it is this far above the leg's own minimum.
pub const SPIKE_MS: f64 = 20.0;
const COMMIT_HIGH: f64 = 0.8;
const COMMIT_LOW: f64 = 0.2;
/// Temperature on the summed log-likelihood ratio (naive Bayes over correlated features tends to be
/// over-confident). The per-feature ratios are already clamped and noise-scaled; lab calibration (medium-home,
/// medium-busy: 0.75 was under-confident with a flat prior) settled on 1.0.
const TEMPER: f64 = 1.0;

/// Prior P(wireless) before looking at the RTT profile.
#[derive(Debug, Clone, PartialEq)]
pub struct MediumPrior {
    pub p_wireless: f64,
    pub reason: String,
}

fn sorted(v: &[Option<f64>]) -> Vec<f64> {
    let mut s: Vec<f64> = v.iter().flatten().copied().filter(|x| x.is_finite() && *x >= 0.0).collect();
    s.sort_by(f64::total_cmp);
    s
}

/// Linear-interpolated quantile of a sorted, non-empty slice.
fn quantile(s: &[f64], q: f64) -> f64 {
    if s.is_empty() {
        return f64::NAN;
    }
    let pos = q.clamp(0.0, 1.0) * (s.len() - 1) as f64;
    let (lo, hi) = (pos.floor() as usize, pos.ceil() as usize);
    s[lo] + (s[hi] - s[lo]) * (pos - lo as f64)
}

fn iqr(s: &[f64]) -> f64 {
    quantile(s, 0.75) - quantile(s, 0.25)
}

fn spike_rate(s: &[f64]) -> f64 {
    if s.is_empty() {
        return f64::NAN;
    }
    s.iter().filter(|x| **x > s[0] + SPIKE_MS).count() as f64 / s.len() as f64
}

/// Named features of a profile. Always present: `n`, `answered`, `gateway_answered`, `loss_rate`,
/// `gateway_loss_rate`. Present when both legs have answers: `excess_min_ms`, `excess_median_ms`,
/// `excess_iqr_ms`, `device_iqr_ms`, `gateway_iqr_ms`, `gateway_low_spread_ms`, `spike_rate`,
/// `gateway_spike_rate`; `first_echo_excess_ms` when the first echo of both legs was answered.
pub fn features(p: &RttProfile) -> BTreeMap<String, f64> {
    let mut f = BTreeMap::new();
    let d = sorted(&p.device_rtt_ms);
    let g = sorted(&p.gateway_rtt_ms);
    let n = p.device_rtt_ms.len();
    let ng = p.gateway_rtt_ms.len();
    f.insert("n".into(), n as f64);
    f.insert("answered".into(), d.len() as f64);
    f.insert("gateway_answered".into(), g.len() as f64);
    f.insert("loss_rate".into(), if n == 0 { 1.0 } else { 1.0 - d.len() as f64 / n as f64 });
    f.insert("gateway_loss_rate".into(), if ng == 0 { 1.0 } else { 1.0 - g.len() as f64 / ng as f64 });
    if d.is_empty() || g.is_empty() {
        return f;
    }
    f.insert("excess_min_ms".into(), d[0] - g[0]);
    f.insert("excess_median_ms".into(), quantile(&d, 0.5) - quantile(&g, 0.5));
    f.insert("device_iqr_ms".into(), iqr(&d));
    f.insert("gateway_iqr_ms".into(), iqr(&g));
    f.insert("excess_iqr_ms".into(), iqr(&d) - iqr(&g));
    // How far above its minimum the gateway leg's lower quartile sits: the noise floor of the min estimates.
    f.insert("gateway_low_spread_ms".into(), quantile(&g, 0.25) - g[0]);
    f.insert("spike_rate".into(), spike_rate(&d));
    f.insert("gateway_spike_rate".into(), spike_rate(&g));
    if let (Some(Some(d0)), Some(Some(g0))) = (p.device_rtt_ms.first(), p.gateway_rtt_ms.first()) {
        // Wake-up delay of the first echo beyond the device leg's median, minus any first-echo delay on the
        // gateway leg (this computer's own radio waking up).
        let first = (d0 - quantile(&d, 0.5)) - (g0 - quantile(&g, 0.5)).max(0.0);
        f.insert("first_echo_excess_ms".into(), first);
    }
    f
}

/// Class prior. Randomized (locally administered) MACs are almost only used by phones, tablets and laptops on
/// Wi-Fi; device classes and a few vendors shift the prior; otherwise a home default (most home devices are
/// wireless).
pub fn prior(mac_randomized: bool, device_class: Option<&str>, vendor: Option<&str>) -> MediumPrior {
    let class = device_class.map(str::to_ascii_lowercase);
    let by_class: Option<(f64, &str)> = match class.as_deref() {
        Some("phone" | "tablet" | "wearable") => Some((0.97, "phones, tablets and wearables have no Ethernet port")),
        Some("laptop") => Some((0.85, "laptops are usually on Wi-Fi")),
        Some("camera" | "speaker" | "smart_speaker" | "iot" | "thermostat" | "plug" | "light") => {
            Some((0.85, "small IoT devices are usually on Wi-Fi"))
        }
        Some("tv" | "streamer" | "media_player") => Some((0.55, "TVs and streamers are often wired and often on Wi-Fi")),
        Some("console" | "game_console") => Some((0.5, "game consoles are often wired")),
        Some("printer") => Some((0.5, "printers are wired or on Wi-Fi about equally often")),
        Some("desktop" | "workstation") => Some((0.3, "desktops are usually wired")),
        Some("nas" | "server") => Some((0.08, "NAS boxes and servers are almost always wired")),
        Some("router" | "switch" | "access_point" | "gateway") => Some((0.1, "network equipment is usually wired")),
        _ => None,
    };
    if let Some((p, why)) = by_class {
        let p = if mac_randomized { p.max(0.95) } else { p };
        let extra = if mac_randomized { "; randomized MAC (private Wi-Fi address)" } else { "" };
        return MediumPrior { p_wireless: p, reason: format!("Class prior {p:.2}: {why}{extra}.") };
    }
    if mac_randomized {
        return MediumPrior {
            p_wireless: 0.95,
            reason: "Prior 0.95: the MAC address is randomized (a private Wi-Fi address, used by phones, tablets and laptops on Wi-Fi).".into(),
        };
    }
    let v = vendor.map(str::to_ascii_lowercase).unwrap_or_default();
    let by_vendor = [
        ("espressif", 0.95, "Espressif modules are Wi-Fi chips"),
        ("tuya", 0.9, "Tuya devices are Wi-Fi IoT"),
        ("synology", 0.1, "Synology makes NAS boxes"),
        ("qnap", 0.1, "QNAP makes NAS boxes"),
    ];
    if let Some((_, p, why)) = by_vendor.iter().find(|(k, _, _)| v.contains(k)) {
        return MediumPrior { p_wireless: *p, reason: format!("Vendor prior {p:.2}: {why}.") };
    }
    MediumPrior { p_wireless: 0.7, reason: "Home default prior 0.70: most home devices are on Wi-Fi.".into() }
}

fn logit(p: f64) -> f64 {
    let p = p.clamp(1e-6, 1.0 - 1e-6);
    (p / (1.0 - p)).ln()
}

fn sigmoid(x: f64) -> f64 {
    1.0 / (1.0 + (-x).exp())
}

fn get(f: &BTreeMap<String, f64>, k: &str) -> Option<f64> {
    f.get(k).copied().filter(|x| x.is_finite())
}

/// Per-feature log-likelihood ratios ln P(x | wireless) / P(x | wired), with an evidence line each.
fn llrs(f: &BTreeMap<String, f64>) -> Vec<(f64, String)> {
    let mut out = vec![];
    let low_spread = get(f, "gateway_low_spread_ms").unwrap_or(0.0).max(0.0);
    let g_iqr = get(f, "gateway_iqr_ms").unwrap_or(0.0).max(0.0);
    if let Some(x) = get(f, "excess_min_ms") {
        // Wired ≲ 0.6 ms, Wi-Fi ≳ 1 ms; the minima get noisier when this computer's own link is jittery.
        let scale = 0.35 + low_spread;
        let l = (1.6 * (x - 0.8) / scale).clamp(-3.5, 3.0);
        let what = if l > 0.5 {
            "consistent with a second wireless hop"
        } else if l < -0.5 {
            "consistent with a wired device behind the router"
        } else {
            "in between"
        };
        out.push((l, format!("Fastest device echo is {x:.2} ms slower than the fastest gateway echo ({what}).")));
    }
    if let (Some(di), Some(gi)) = (get(f, "device_iqr_ms"), get(f, "gateway_iqr_ms")) {
        // The log IQR ratio of two ~20-sample legs is noisy when this computer's own link is jittery: flatten.
        let r = ((di + 0.3) / (gi + 0.3)).ln();
        let slope = 2.5 / (1.0 + gi / 4.0);
        let l = (slope * (r - 0.3)).clamp(-1.5, 2.5);
        let what = if l > 0.3 { "extra jitter beyond this computer's own Wi-Fi link" } else { "no more jitter than this computer's own link" };
        out.push((l, format!("Spread (IQR) {di:.2} ms on the device vs {gi:.2} ms on the gateway ({what}).")));
    }
    if let (Some(s), Some(gs)) = (get(f, "spike_rate"), get(f, "gateway_spike_rate")) {
        // Spikes on this computer's own link hit both legs: only an excess beyond ~2 binomial SDs counts.
        let n = get(f, "answered").unwrap_or(1.0).max(1.0);
        let sd = (2.0 * gs * (1.0 - gs) / n).sqrt();
        let ds = s - gs;
        let l = (10.0 * (ds - 0.05 - 2.0 * sd)).clamp(-0.5, 3.0);
        if l > 0.0 {
            out.push((
                l,
                format!("{:.0}% of device echoes were ≥ 20 ms slow vs {:.0}% to the gateway (power-save sleep: Wi-Fi).", s * 100.0, gs * 100.0),
            ));
        } else {
            out.push((l, format!("No extra delay spikes on the device ({:.0}% vs {:.0}% to the gateway).", s * 100.0, gs * 100.0)));
        }
    }
    if let Some(fe) = get(f, "first_echo_excess_ms")
        && fe > (3.0 * g_iqr).max(25.0)
    {
        out.push((1.5, format!("The first echo was {fe:.0} ms slower than usual (wake-up from Wi-Fi power save).")));
    }
    if let (Some(lr), Some(glr)) = (get(f, "loss_rate"), get(f, "gateway_loss_rate")) {
        let dl = lr - glr;
        let l = (6.0 * (dl - 0.03)).clamp(-0.3, 1.0);
        if dl > 0.05 {
            out.push((l, format!("{:.0}% of device echoes were lost vs {:.0}% to the gateway (lossy last hop).", lr * 100.0, glr * 100.0)));
        } else {
            out.push((l, String::new()));
        }
    }
    out
}

/// Classify one profile. Never commits on fewer than [`MIN_ANSWERED`] answered echoes on either leg.
pub fn classify(p: &RttProfile, prior: &MediumPrior) -> MediumEstimate {
    let f = features(p);
    let answered = get(&f, "answered").unwrap_or(0.0) as usize;
    let g_answered = get(&f, "gateway_answered").unwrap_or(0.0) as usize;
    let n = p.device_rtt_ms.len();
    let prior_p = prior.p_wireless.clamp(0.001, 0.999);
    let mut evidence = vec![prior.reason.clone()];
    let base = |p_w: f64, features, evidence| MediumEstimate {
        device_id: p.device_id.clone(),
        ip: p.ip.clone(),
        p_wireless: p_w,
        medium: Medium::Unknown,
        epistemic: Epistemic::Inferred,
        features,
        evidence,
    };
    if answered < MIN_ANSWERED {
        evidence.push(format!(
            "Only {answered} of {n} echoes to the device were answered: too few to tell wired from Wi-Fi (it may block ping or be asleep)."
        ));
        return base(prior_p, f, evidence);
    }
    if g_answered < MIN_ANSWERED {
        evidence.push(format!("Only {g_answered} echoes to the gateway were answered: no reference to cancel this computer's own Wi-Fi delay."));
        return base(prior_p, f, evidence);
    }
    let parts = llrs(&f);
    let total: f64 = parts.iter().map(|(l, _)| l).sum::<f64>() * TEMPER;
    let p_w = sigmoid(logit(prior_p) + total);
    evidence.extend(parts.into_iter().filter(|(_, s)| !s.is_empty()).map(|(_, s)| s));
    evidence.push(format!(
        "Measurement evidence alone favours {} (likelihood ratio {:.1}:1); combined with the prior P(Wi-Fi) = {p_w:.2}.",
        if total >= 0.0 { "Wi-Fi" } else { "wired" },
        total.abs().exp()
    ));
    let medium = if p_w >= COMMIT_HIGH {
        Medium::Wireless
    } else if p_w <= COMMIT_LOW {
        Medium::Wired
    } else {
        evidence.push("Not confident enough to commit: shown as unknown.".into());
        Medium::Unknown
    };
    MediumEstimate { medium, ..base(p_w, f, evidence) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{DateTime, Utc};

    fn profile(dev: &[Option<f64>], gw: &[Option<f64>]) -> RttProfile {
        RttProfile {
            at: DateTime::<Utc>::from_timestamp(0, 0).unwrap(),
            ip: "192.168.1.20".into(),
            device_id: Some("d1".into()),
            spacing_ms: 50,
            device_rtt_ms: dev.to_vec(),
            gateway_rtt_ms: gw.to_vec(),
        }
    }

    /// Deterministic pseudo-jitter in [0, 1).
    fn wobble(i: usize, k: u64) -> f64 {
        let x = (i as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ k.wrapping_mul(0xBF58_476D_1CE4_E5B9);
        (x >> 11) as f64 / (1u64 << 53) as f64
    }

    fn gateway(n: usize) -> Vec<Option<f64>> {
        (0..n).map(|i| Some(2.0 + 1.5 * wobble(i, 1))).collect()
    }

    #[test]
    fn wired_device_is_wired() {
        let gw = gateway(20);
        let dev: Vec<Option<f64>> = (0..20).map(|i| Some(2.2 + 1.5 * wobble(i, 2))).collect();
        let e = classify(&profile(&dev, &gw), &prior(false, Some("desktop"), None));
        assert_eq!(e.medium, Medium::Wired, "{e:?}");
        assert!(e.p_wireless <= 0.2);
        assert_eq!(e.epistemic, Epistemic::Inferred);
        assert!(e.features.contains_key("excess_min_ms"));
    }

    #[test]
    fn wifi_device_with_power_save_is_wireless_even_with_flat_prior() {
        let gw = gateway(20);
        let dev: Vec<Option<f64>> = (0..20)
            .map(|i| {
                if i == 7 || i == 13 {
                    return None;
                }
                let sleep = if i == 0 || wobble(i, 3) < 0.3 { 40.0 + 60.0 * wobble(i, 4) } else { 0.0 };
                Some(4.5 + 4.0 * wobble(i, 5) + sleep)
            })
            .collect();
        let flat = MediumPrior { p_wireless: 0.5, reason: "flat".into() };
        let e = classify(&profile(&dev, &gw), &flat);
        assert_eq!(e.medium, Medium::Wireless, "{e:?}");
        assert!(e.evidence.iter().any(|s| s.contains("power save")));
    }

    #[test]
    fn few_answers_is_unknown_with_prior() {
        let gw = gateway(20);
        let mut dev = vec![None; 20];
        dev[3] = Some(3.0);
        dev[9] = Some(3.1);
        let pr = prior(true, None, None);
        let e = classify(&profile(&dev, &gw), &pr);
        assert_eq!(e.medium, Medium::Unknown);
        assert_eq!(e.p_wireless, pr.p_wireless);
        assert!(e.evidence.iter().any(|s| s.contains("too few")));
        // No gateway reference either.
        let e = classify(&profile(&gateway(20), &[None; 20]), &pr);
        assert_eq!(e.medium, Medium::Unknown);
    }

    #[test]
    fn features_are_differenced() {
        let gw = vec![Some(1.0), Some(2.0), Some(3.0), Some(4.0), Some(5.0)];
        let dev = vec![Some(31.0), Some(2.5), None, Some(4.5), Some(5.5)];
        let f = features(&profile(&dev, &gw));
        assert!((f["excess_min_ms"] - 1.5).abs() < 1e-9);
        assert!((f["loss_rate"] - 0.2).abs() < 1e-9);
        assert!((f["spike_rate"] - 0.25).abs() < 1e-9);
        assert_eq!(f["gateway_spike_rate"], 0.0);
        // first: 31 − median(2.5, 4.5, 5.5, 31) = 31 − 5 = 26; gateway first echo is below its median → no correction.
        assert!((f["first_echo_excess_ms"] - 26.0).abs() < 1e-9);
    }

    #[test]
    fn priors() {
        assert!(prior(true, None, None).p_wireless >= 0.95);
        assert!(prior(false, Some("phone"), None).p_wireless >= 0.97);
        assert!(prior(false, Some("nas"), None).p_wireless < 0.2);
        assert!(prior(false, Some("desktop"), None).p_wireless < 0.5);
        assert!((prior(false, None, None).p_wireless - 0.7).abs() < 1e-9);
        assert!(prior(false, None, Some("Espressif Inc.")).p_wireless > 0.9);
    }
}
