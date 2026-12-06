//! Expected-information-gain (EIG) recommendations over a topology hypothesis set (plan §9 R7, Phase 9b).
//!
//! Each candidate measurement has discrete outcomes with P(outcome | hypothesis) derived from the hypothesis
//! structure (upstream × LAN, see [`crate::hypotheses`]). EIG = H(posterior) − Σ_o P(o)·H(posterior | o), in bits.
//! Measurements are ranked by gain per cost; cost = (1 + probes/20 + seconds/30) × intrusiveness multiplier
//! (Passive 0.5, Light 1, Active 3, Manual 10).
//!
//! Outcome models assume repeated measurements are conditionally independent given the hypothesis; real repeats
//! are correlated (a second scan from the same spot mostly repeats the first), so gains of repeats are optimistic.
use nc_model::{HypothesisSet, Intrusiveness, Recommendation};

use crate::hypotheses::{self, Evidence, Lan, Upstream};

pub const ALGORITHM: (&str, &str) = ("eig-greedy", "0.1.0");

#[derive(Debug, Clone)]
pub struct MeasOutcome {
    pub label: String,
    /// P(outcome | hypothesis i), set order.
    pub likelihood: Vec<f64>,
}

#[derive(Debug, Clone)]
pub struct Measurement {
    pub key: String,
    pub title: String,
    pub description: String,
    pub intrusiveness: Intrusiveness,
    pub probes: u32,
    pub seconds: f64,
    pub requires: Option<String>,
    pub outcomes: Vec<MeasOutcome>,
}

impl Measurement {
    /// Cost in arbitrary units (see the module docs).
    pub fn cost(&self) -> f64 {
        let mult = match self.intrusiveness {
            Intrusiveness::Passive => 0.5,
            Intrusiveness::Light => 1.0,
            Intrusiveness::Active => 3.0,
            Intrusiveness::Manual => 10.0,
        };
        (1.0 + f64::from(self.probes) / 20.0 + self.seconds / 30.0) * mult
    }

    /// Needs the owner (manual): asking twice gives the same answer, so it is done once.
    pub fn one_shot(&self) -> bool {
        self.max_repeats() == 1
    }

    /// How often repeating the measurement still adds evidence. Deterministic answers (the router's UPnP reply,
    /// reply TTLs, an owner's look, the AP set from the same spot) repeat themselves; noisy ones (RTT profiles,
    /// STUN mapping, traceroute) average down but are correlated, so they are capped at 3, a rescan at 2.
    pub fn max_repeats(&self) -> u32 {
        let kind = self.key.split(':').next().unwrap_or("");
        match kind {
            _ if self.intrusiveness == Intrusiveness::Manual => 1,
            "upnp_query" | "ttl_probe" | "bssid_hop" => 1,
            "wifi_scan" => 2,
            _ => 3,
        }
    }
}

/// Shannon entropy in bits of a (not necessarily normalised) distribution.
pub fn entropy_bits(p: &[f64]) -> f64 {
    hypotheses::entropy_bits(p)
}

fn normalise(p: &[f64]) -> Vec<f64> {
    let s: f64 = p.iter().map(|x| x.max(0.0)).sum();
    if s <= 0.0 { vec![1.0 / p.len().max(1) as f64; p.len()] } else { p.iter().map(|x| x.max(0.0) / s).collect() }
}

/// Posterior after observing `outcome` of `m` (Bayes); returns None if the outcome has probability 0.
pub fn update(posterior: &[f64], m: &Measurement, outcome: usize) -> Option<Vec<f64>> {
    let p = normalise(posterior);
    let o = m.outcomes.get(outcome)?;
    let joint: Vec<f64> = p.iter().zip(&o.likelihood).map(|(a, b)| a * b).collect();
    let z: f64 = joint.iter().sum();
    (z > 0.0).then(|| joint.iter().map(|x| x / z).collect())
}

/// H(prior) − Σ_o P(o) H(post | o), bits.
pub fn expected_gain(posterior: &[f64], m: &Measurement) -> f64 {
    let p = normalise(posterior);
    let h0 = entropy_bits(&p);
    let mut h = 0.0;
    for o in &m.outcomes {
        let joint: Vec<f64> = p.iter().zip(&o.likelihood).map(|(a, b)| a * b).collect();
        let po: f64 = joint.iter().sum();
        if po > 0.0 {
            h += po * entropy_bits(&joint);
        }
    }
    (h0 - h).max(0.0)
}

/// Outcome table from per-hypothesis outcome distributions (rows: hypotheses; columns: outcomes).
fn outcomes(labels: &[&str], rows: &[Vec<f64>]) -> Vec<MeasOutcome> {
    labels
        .iter()
        .enumerate()
        .map(|(j, l)| MeasOutcome { label: (*l).to_string(), likelihood: rows.iter().map(|r| r.get(j).copied().unwrap_or(0.0)).collect() })
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn meas(
    key: &str,
    title: &str,
    description: &str,
    intrusiveness: Intrusiveness,
    probes: u32,
    seconds: f64,
    requires: Option<&str>,
    outs: Vec<MeasOutcome>,
) -> Measurement {
    Measurement {
        key: key.into(),
        title: title.into(),
        description: description.into(),
        intrusiveness,
        probes,
        seconds,
        requires: requires.map(str::to_string),
        outcomes: outs,
    }
}

/// Realistic measurement options for the set, with outcome likelihoods per hypothesis. Hypotheses whose id is not
/// an upstream+LAN pair get uniform (uninformative) outcome rows.
pub fn catalogue(ev: &Evidence, set: &HypothesisSet) -> Vec<Measurement> {
    let structure: Vec<Option<(Upstream, Lan)>> = set.hypotheses.iter().map(|h| hypotheses::parse_id(&h.id)).collect();
    let rows = |n: usize, f: &dyn Fn(Upstream, Lan) -> Vec<f64>| -> Vec<Vec<f64>> {
        structure.iter().map(|s| s.map_or_else(|| vec![1.0 / n as f64; n], |(u, l)| f(u, l))).collect()
    };
    let consent = Some("internet diagnostics consent");
    let mut out = vec![];

    // RTT profiles of devices whose medium is still undecided (most uncertain first).
    let mut undecided: Vec<(String, f64)> = ev
        .media
        .iter()
        .filter(|m| ev.gateway_ip.as_deref() != Some(m.ip.as_str()) && m.p_wireless > 0.2 && m.p_wireless < 0.8)
        .map(|m| (m.ip.clone(), m.p_wireless.clamp(0.03, 0.97)))
        .collect();
    undecided.sort_by(|a, b| (a.1 - 0.5).abs().total_cmp(&(b.1 - 0.5).abs()).then(a.0.cmp(&b.0)));
    for (ip, p) in undecided.into_iter().take(3) {
        out.push(meas(
            &format!("rtt_profile:{ip}"),
            &format!("Time {ip} against the gateway"),
            "40 interleaved echoes to the device and the gateway: a wired device adds no Wi-Fi airtime of its own.",
            Intrusiveness::Light,
            40,
            20.0,
            None,
            outcomes(
                &["wired", "wireless"],
                &rows(2, &|_, l| {
                    let w = l.wired_share();
                    let q = w * (1.0 - p) / (w * (1.0 - p) + (1.0 - w) * p);
                    let pw = q * 0.85 + (1.0 - q) * 0.1;
                    vec![pw, 1.0 - pw]
                }),
            ),
        ));
    }
    out.push(meas(
        "wifi_scan",
        "Scan Wi-Fi again",
        "A fresh scan of nearby access points (no packets to devices): finds extra access points / mesh nodes broadcasting your network.",
        Intrusiveness::Passive,
        0,
        5.0,
        None,
        outcomes(
            &["single_ap", "extra_same_vendor", "extra_other_vendor"],
            &rows(3, &|_, l| match l {
                Lan::Repeater => vec![0.25, 0.3, 0.45],
                l if l.has_extra_ap() => vec![0.25, 0.6, 0.15],
                _ => vec![0.95, 0.03, 0.02],
            }),
        ),
    ));
    // The NAT assessment already asked the router (answer or "UPnP IGD unavailable"): asking again repeats it.
    let upnp_done = ev.nat.as_ref().is_some_and(|n| n.evidence.iter().any(|e| e.contains("router reports") || e.contains("UPnP")));
    if !upnp_done {
        out.push(meas(
            "upnp_query",
            "Ask the router for its internet address (UPnP)",
            "One UPnP IGD request to your router: a public WAN address means a single NAT, a private one an upstream NAT, 100.64/10 carrier-grade NAT.",
            Intrusiveness::Light,
            4,
            3.0,
            None,
            outcomes(
                &["unavailable", "public_wan", "private_wan", "shared_100_64_wan"],
                &rows(4, &|u, _| {
                    let a = 0.35;
                    let (pb, pr, sh) = match u {
                        Upstream::SingleNat | Upstream::SingleNatPrivateIsp => (0.97, 0.02, 0.01),
                        Upstream::DoubleNat => (0.03, 0.95, 0.02),
                        Upstream::Cgnat => (0.02, 0.5, 0.48),
                    };
                    vec![1.0 - a, a * pb, a * pr, a * sh]
                }),
            ),
        ));
    }
    out.push(meas(
        "stun_mapping",
        "Repeat the STUN mapping and port-block test",
        "Fresh UDP sockets to two STUN servers: carrier-grade NAT tends to give endpoint-dependent mappings and ports from a narrow block.",
        Intrusiveness::Light,
        40,
        10.0,
        consent,
        outcomes(
            &["carrier_like", "home_like", "inconclusive"],
            &rows(3, &|u, _| match u {
                Upstream::Cgnat => vec![0.55, 0.15, 0.3],
                Upstream::DoubleNat => vec![0.1, 0.6, 0.3],
                _ => vec![0.08, 0.62, 0.3],
            }),
        ),
    ));
    out.push(meas(
        "traceroute",
        "Repeat the traceroute",
        "ICMP traceroute towards the internet: where private hops appear and how far they are.",
        Intrusiveness::Light,
        60,
        30.0,
        consent,
        outcomes(
            &["private_hops_far", "private_hop_near", "public_first_hop", "hidden"],
            &rows(4, &|u, _| match u {
                Upstream::SingleNat => vec![0.05, 0.05, 0.75, 0.15],
                Upstream::SingleNatPrivateIsp => vec![0.7, 0.1, 0.05, 0.15],
                Upstream::DoubleNat => vec![0.15, 0.65, 0.05, 0.15],
                Upstream::Cgnat => vec![0.65, 0.15, 0.05, 0.15],
            }),
        ),
    ));
    let n_ttl = ev.devices_seen.max(4);
    out.push(meas(
        "ttl_probe",
        "Read reply TTLs of your devices",
        "One echo per known device: a reply TTL one below the usual start value means a router sits in between.",
        Intrusiveness::Light,
        n_ttl,
        5.0,
        None,
        outcomes(
            &["decrement", "none"],
            &rows(2, &|_, l| {
                let p = if l == Lan::RoutedSubLan { 0.8 } else { 0.03 };
                vec![p, 1.0 - p]
            }),
        ),
    ));
    out.push(meas(
        "owner:router_ui",
        "Look at the router's attached-devices list",
        "Open your router's admin page: it lists wired and Wi-Fi clients and any mesh nodes or second routers.",
        Intrusiveness::Manual,
        0,
        120.0,
        Some("owner"),
        outcomes(
            &["wired_and_nodes", "wired_only", "nodes_only", "wifi_only"],
            &rows(4, &|_, l| {
                let w = if l.has_wired() { 0.9 } else { 0.05 };
                let a = if l.has_extra_ap() { 0.8 } else { 0.03 };
                vec![w * a, w * (1.0 - a), (1.0 - w) * a, (1.0 - w) * (1.0 - a)]
            }),
        ),
    ));
    out.push(meas(
        "owner:cable_check",
        "Check the cables at the router",
        "Look at the router: are LAN ports in use (to devices, a switch or an access point), and is there a second box (modem/router) in front of it?",
        Intrusiveness::Manual,
        0,
        300.0,
        Some("owner"),
        outcomes(
            &["lan_cables_two_boxes", "lan_cables_one_box", "no_lan_cables_two_boxes", "no_lan_cables_one_box"],
            &rows(4, &|u, l| {
                let c = if l.has_wired() || matches!(l, Lan::ExtraAp) { 0.92 } else { 0.05 };
                // A modem in bridge mode also looks like a second box: weak for double NAT.
                let b = if u == Upstream::DoubleNat { 0.85 } else { 0.3 };
                vec![c * b, c * (1.0 - b), (1.0 - c) * b, (1.0 - c) * (1.0 - b)]
            }),
        ),
    ));
    out.push(meas(
        "bssid_hop",
        "Join each access point briefly and time the gateway",
        "This computer re-associates to each of your access points for a few seconds (Wi-Fi drops briefly) and compares gateway round-trips: a repeater adds an over-the-air hop.",
        Intrusiveness::Active,
        30,
        20.0,
        Some("owner consent"),
        outcomes(
            &["wireless_backhaul", "wired_backhaul", "single_ap"],
            &rows(3, &|_, l| match l {
                Lan::Repeater => vec![0.8, 0.1, 0.1],
                l if l.has_extra_ap() => vec![0.2, 0.7, 0.1],
                _ => vec![0.03, 0.02, 0.95],
            }),
        ),
    ));
    out
}

/// Rank measurements by expected gain per cost; drop those with (almost) no gain.
pub fn recommend(set: &HypothesisSet, catalogue: &[Measurement], max: usize) -> Vec<Recommendation> {
    let post: Vec<f64> = set.hypotheses.iter().map(|h| h.posterior).collect();
    let p = normalise(&post);
    let mut recs: Vec<Recommendation> = catalogue
        .iter()
        .filter(|m| m.outcomes.iter().all(|o| o.likelihood.len() == p.len()))
        .map(|m| {
            let g = expected_gain(&p, m);
            // Hypotheses whose probability moves most in expectation.
            let mut shift: Vec<(usize, f64)> = (0..p.len())
                .map(|i| {
                    let s: f64 = m
                        .outcomes
                        .iter()
                        .map(|o| {
                            let po: f64 = p.iter().zip(&o.likelihood).map(|(a, b)| a * b).sum();
                            if po > 0.0 { po * (p[i] * o.likelihood[i] / po - p[i]).abs() } else { 0.0 }
                        })
                        .sum();
                    (i, s)
                })
                .collect();
            shift.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
            Recommendation {
                key: m.key.clone(),
                title: m.title.clone(),
                description: m.description.clone(),
                intrusiveness: m.intrusiveness,
                probes: m.probes,
                seconds: m.seconds,
                expected_gain_bits: (g * 1e6).round() / 1e6,
                gain_per_cost: (g / m.cost() * 1e6).round() / 1e6,
                discriminates: shift.iter().take(3).filter(|(_, s)| *s > 1e-3).map(|(i, _)| set.hypotheses[*i].id.clone()).collect(),
                requires: m.requires.clone(),
            }
        })
        .filter(|r| r.expected_gain_bits > 1e-3)
        .collect();
    recs.sort_by(|a, b| b.gain_per_cost.total_cmp(&a.gain_per_cost).then(a.key.cmp(&b.key)));
    recs.truncate(max);
    recs
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(outs: Vec<Vec<f64>>, intr: Intrusiveness) -> Measurement {
        Measurement {
            key: "t".into(),
            title: "t".into(),
            description: String::new(),
            intrusiveness: intr,
            probes: 0,
            seconds: 0.0,
            requires: None,
            outcomes: outs.into_iter().enumerate().map(|(i, l)| MeasOutcome { label: i.to_string(), likelihood: l }).collect(),
        }
    }

    #[test]
    fn entropy_hand_computed() {
        assert!((entropy_bits(&[0.5, 0.5]) - 1.0).abs() < 1e-12);
        assert!((entropy_bits(&[0.25; 4]) - 2.0).abs() < 1e-12);
        assert_eq!(entropy_bits(&[1.0, 0.0]), 0.0);
    }

    #[test]
    fn perfect_test_gains_full_entropy() {
        // Two equally likely hypotheses, a test that tells them apart exactly: gain = 1 bit.
        let t = m(vec![vec![1.0, 0.0], vec![0.0, 1.0]], Intrusiveness::Light);
        assert!((expected_gain(&[0.5, 0.5], &t) - 1.0).abs() < 1e-12);
        // Uninformative test: gain 0.
        let u = m(vec![vec![0.5, 0.5], vec![0.5, 0.5]], Intrusiveness::Light);
        assert!(expected_gain(&[0.5, 0.5], &u).abs() < 1e-12);
    }

    #[test]
    fn noisy_test_hand_computed() {
        // Binary symmetric test with 10 % error on a 50/50 prior: gain = 1 − H2(0.1) = 1 − 0.468996 = 0.531004 bits.
        let t = m(vec![vec![0.9, 0.1], vec![0.1, 0.9]], Intrusiveness::Light);
        assert!((expected_gain(&[0.5, 0.5], &t) - 0.531_004).abs() < 1e-6);
        // Prior 0.8/0.2, perfect test: gain = H(0.8, 0.2) = 0.721928.
        let p = m(vec![vec![1.0, 0.0], vec![0.0, 1.0]], Intrusiveness::Light);
        assert!((expected_gain(&[0.8, 0.2], &p) - 0.721_928).abs() < 1e-6);
        // Three hypotheses, test separates {0} from {1,2}: gain = H(1/3,1/3,1/3) − 2/3·1 = log2 3 − 2/3.
        let s = m(vec![vec![1.0, 0.0, 0.0], vec![0.0, 1.0, 1.0]], Intrusiveness::Light);
        assert!((expected_gain(&[1.0 / 3.0; 3], &s) - (3f64.log2() - 2.0 / 3.0)).abs() < 1e-12);
    }

    #[test]
    fn update_is_bayes() {
        let t = m(vec![vec![0.9, 0.1], vec![0.1, 0.9]], Intrusiveness::Light);
        let post = update(&[0.5, 0.5], &t, 0).unwrap();
        assert!((post[0] - 0.9).abs() < 1e-12);
    }

    #[test]
    fn manual_costs_more_and_ranking_uses_cost() {
        let mut light = m(vec![vec![0.9, 0.1], vec![0.1, 0.9]], Intrusiveness::Light);
        light.key = "light".into();
        let mut manual = m(vec![vec![1.0, 0.0], vec![0.0, 1.0]], Intrusiveness::Manual);
        manual.key = "manual".into();
        assert!(manual.cost() > 5.0 * light.cost());
        let set = HypothesisSet {
            hypotheses: ["a", "b"]
                .iter()
                .map(|id| nc_model::TopologyHypothesis {
                    id: (*id).into(),
                    rank: 1,
                    label: String::new(),
                    description: String::new(),
                    log_likelihood: 0.0,
                    log_prior: 0.0,
                    posterior: 0.5,
                    complexity: 0,
                    nodes: vec![],
                    edges: vec![],
                    supporting: vec![],
                    contradicting: vec![],
                })
                .collect(),
            entropy_bits: 1.0,
            equivalence_notes: vec![],
            algorithm: String::new(),
        };
        let r = recommend(&set, &[manual, light], 5);
        assert_eq!(r[0].key, "light");
        assert!(r[1].expected_gain_bits > r[0].expected_gain_bits);
        assert_eq!(r[0].discriminates.len(), 2);
    }

    #[test]
    fn catalogue_on_real_set() {
        let ev = Evidence {
            nat: Some(nc_model::NatAssessment {
                verdict: nc_model::NatVerdict::Cgnat,
                confidence: 0.3,
                evidence: vec![],
                alternatives: vec!["Double NAT: a second router/modem at home.".into()],
            }),
            observer_wireless: true,
            devices_seen: 5,
            media: vec![nc_model::MediumEstimate {
                device_id: None,
                ip: "192.168.1.9".into(),
                p_wireless: 0.5,
                medium: nc_model::Medium::Unknown,
                epistemic: nc_model::Epistemic::Inferred,
                features: Default::default(),
                evidence: vec![],
            }],
            ..Default::default()
        };
        let set = hypotheses::build(&ev);
        let cat = catalogue(&ev, &set);
        assert!(cat.iter().any(|m| m.key == "rtt_profile:192.168.1.9"));
        assert!(cat.iter().any(|m| m.key == "bssid_hop" && m.requires.as_deref() == Some("owner consent")));
        for m in &cat {
            for i in 0..set.hypotheses.len() {
                let s: f64 = m.outcomes.iter().map(|o| o.likelihood[i]).sum();
                assert!((s - 1.0).abs() < 1e-9, "{} row {i} sums to {s}", m.key);
            }
        }
        let recs = recommend(&set, &cat, 4);
        assert!(!recs.is_empty() && recs.len() <= 4);
        assert!(recs.windows(2).all(|w| w[0].gain_per_cost >= w[1].gain_per_cost));
        // The upstream is the main uncertainty: UPnP is cheap and decisive.
        assert!(recs.iter().any(|r| r.key == "upnp_query"));
    }
}
