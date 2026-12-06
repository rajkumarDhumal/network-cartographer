//! Wired-vs-wireless experiment (Phase 9b): simulated interleaved RTT profiles → `nc_engine::medium` → metrics.
//!
//! One replicate = one home: a router (whose own ICMP answers come from its slow CPU) and `devices` LAN devices,
//! each wired or on Wi-Fi. This computer is on Wi-Fi, so every echo crosses its own wireless hop with the
//! jitter profile's delay (log-normal, as in `nat_lab`) and loss. Per device the profile is `echoes` pairs of
//! (gateway, device) echoes, `spacing_ms` apart, simulated on a millisecond timeline so that power-save
//! stations fall asleep after their idle timeout and wake only at the next beacon (listen interval × 102.4 ms).
//!
//! Device kinds (truth medium in brackets):
//! - `wired_fast` [wired]: switching + stack 0.05–0.35 ms.
//! - `wired_slow_stack` [wired]: embedded stacks (printers, hubs) 0.5–2 ms with some jitter.
//! - `wired_mesh_backhaul` [wired]: Ethernet into a mesh satellite whose backhaul is wireless: a second
//!   wireless hop without power save. Truth is "wired" (the device's own link), the RTT says otherwise.
//! - `wifi_awake` [wireless]: second wireless hop 0.8–3.5 ms + contention jitter, no power save.
//! - `wifi_sleeper` [wireless]: as above with 802.11 power save (idle timeout 20–200 ms, listen interval 1–3).
//! - `icmp_blocked` [either]: answers no echo (firewall); expected Unknown.
//!
//! Parameters (all optional): generator `devices`, `wireless_share`, `sleeper_scale`, `slow_stack_share`,
//! `mesh_backhaul_share`, `icmp_blocked_p`, `echoes`, `spacing_ms`; visibility `jitter_profiles`,
//! `router_icmp_ms` ([lo, hi]), `class_known_p`.
use std::collections::BTreeMap;

use nc_engine::medium::{self as me, MediumPrior};
use nc_model::{ExperimentManifest, Medium, MetricValue, ResultTable, RttProfile};

use crate::experiments::{Outcome, Progress};
use crate::metrics::{calibration, intervals};
use crate::nat_lab::{JITTER_PROFILES, JitterProfile, jitter_profile};
use crate::rng::Rng;

const SALT_HOME: u64 = 0x3ED1_0000;
const SALT_ECHO: u64 = 0xEC40_0000;
const BEACON_MS: f64 = 102.4;
const TIMEOUT_MS: f64 = 1_000.0;

#[derive(Debug, Clone, PartialEq)]
pub struct Config {
    pub devices: u32,
    pub wireless_share: f64,
    pub sleeper_scale: f64,
    pub slow_stack_share: f64,
    pub mesh_backhaul_share: f64,
    pub icmp_blocked_p: f64,
    pub echoes: u32,
    pub spacing_ms: u32,
    pub profiles: Vec<JitterProfile>,
    pub router_icmp_ms: (f64, f64),
    pub class_known_p: f64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            devices: 12,
            wireless_share: 0.6,
            sleeper_scale: 1.0,
            slow_stack_share: 0.15,
            mesh_backhaul_share: 0.0,
            icmp_blocked_p: 0.03,
            echoes: 20,
            spacing_ms: 50,
            profiles: JITTER_PROFILES.iter().copied().filter(|p| p.name != "wired").collect(),
            router_icmp_ms: (0.05, 0.8),
            class_known_p: 0.7,
        }
    }
}

fn num(v: &serde_json::Value, key: &str, default: f64) -> f64 {
    v.get(key).and_then(serde_json::Value::as_f64).filter(|x| x.is_finite()).unwrap_or(default)
}

fn prob(v: &serde_json::Value, key: &str, default: f64) -> f64 {
    num(v, key, default).clamp(0.0, 1.0)
}

/// (config, notes about ignored values).
pub fn config(m: &ExperimentManifest) -> (Config, Vec<String>) {
    let d = Config::default();
    let (g, v) = (&m.generator, &m.visibility);
    let mut notes = vec![];
    let mut profiles = vec![];
    if let Some(a) = v.get("jitter_profiles").and_then(|x| x.as_array()) {
        for n in a.iter().filter_map(|x| x.as_str()) {
            match jitter_profile(n) {
                Some(p) => profiles.push(p),
                None => notes.push(format!("Unknown jitter profile '{n}' ignored.")),
            }
        }
    }
    if profiles.is_empty() {
        profiles = d.profiles.clone();
    }
    let router = v
        .get("router_icmp_ms")
        .and_then(|x| x.as_array())
        .and_then(|a| Some((a.first()?.as_f64()?, a.get(1)?.as_f64()?)))
        .filter(|(a, b)| a.is_finite() && b.is_finite() && *a >= 0.0 && a <= b && *b <= 50.0)
        .unwrap_or(d.router_icmp_ms);
    let cfg = Config {
        devices: num(g, "devices", f64::from(d.devices)).clamp(1.0, 500.0) as u32,
        wireless_share: prob(g, "wireless_share", d.wireless_share),
        sleeper_scale: num(g, "sleeper_scale", d.sleeper_scale).clamp(0.0, 3.0),
        slow_stack_share: prob(g, "slow_stack_share", d.slow_stack_share),
        mesh_backhaul_share: prob(g, "mesh_backhaul_share", d.mesh_backhaul_share),
        icmp_blocked_p: prob(g, "icmp_blocked_p", d.icmp_blocked_p),
        echoes: num(g, "echoes", f64::from(d.echoes)).clamp(1.0, 200.0) as u32,
        spacing_ms: num(g, "spacing_ms", f64::from(d.spacing_ms)).clamp(0.0, 2_000.0) as u32,
        profiles,
        router_icmp_ms: router,
        class_known_p: prob(v, "class_known_p", d.class_known_p),
    };
    (cfg, notes)
}

// ---------------------------------------------------------------------------------------------
// Truth.
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    WiredFast,
    WiredSlow,
    WiredMesh,
    WifiAwake,
    WifiSleeper,
    Blocked,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::WiredFast => "wired_fast",
            Kind::WiredSlow => "wired_slow_stack",
            Kind::WiredMesh => "wired_mesh_backhaul",
            Kind::WifiAwake => "wifi_awake",
            Kind::WifiSleeper => "wifi_sleeper",
            Kind::Blocked => "icmp_blocked",
        }
    }
}

#[derive(Debug, Clone)]
struct Device {
    wireless: bool,
    kind: Kind,
    class: &'static str,
    class_known: bool,
    randomized: bool,
    /// Fixed extra delay of the device leg beyond the router (ms).
    base_ms: f64,
    idle_ms: f64,
    listen: f64,
    awake_at_start: bool,
}

struct Home {
    devices: Vec<Device>,
    /// This computer's own Wi-Fi hop, minimum RTT.
    own_hop_ms: f64,
    /// The router's CPU answering echoes addressed to itself.
    router_cpu_ms: f64,
}

const WIFI_CLASSES: [(&str, f64); 8] =
    [("phone", 0.35), ("laptop", 0.18), ("tablet", 0.1), ("tv", 0.08), ("iot", 0.17), ("console", 0.04), ("printer", 0.05), ("speaker", 0.03)];
const WIRED_CLASSES: [(&str, f64); 8] =
    [("desktop", 0.25), ("nas", 0.12), ("tv", 0.15), ("console", 0.1), ("printer", 0.1), ("iot", 0.13), ("laptop", 0.08), ("streamer", 0.07)];

fn uniform(rng: &mut Rng, lo: f64, hi: f64) -> f64 {
    lo + (hi - lo) * rng.f64()
}

fn home(cfg: &Config, rng: &Rng) -> Home {
    let mut r = rng.fork(SALT_HOME);
    let own_hop_ms = uniform(&mut r, 0.8, 2.0);
    let router_cpu_ms = uniform(&mut r, cfg.router_icmp_ms.0, cfg.router_icmp_ms.1);
    let mut devices = vec![];
    for i in 0..cfg.devices {
        let mut r = rng.fork(SALT_HOME + 1 + u64::from(i));
        let wireless = r.bool(cfg.wireless_share);
        let class = if wireless { *r.weighted(&WIFI_CLASSES) } else { *r.weighted(&WIRED_CLASSES) };
        let randomized = wireless
            && r.bool(match class {
                "phone" => 0.8,
                "tablet" => 0.7,
                "laptop" => 0.4,
                _ => 0.0,
            });
        let kind = if wireless {
            let sleep_p = match class {
                "phone" => 0.85,
                "tablet" => 0.8,
                "iot" => 0.7,
                "printer" => 0.6,
                "speaker" => 0.5,
                "laptop" => 0.4,
                _ => 0.1,
            } * cfg.sleeper_scale;
            if r.bool(sleep_p.min(1.0)) { Kind::WifiSleeper } else { Kind::WifiAwake }
        } else if r.bool(cfg.mesh_backhaul_share) {
            Kind::WiredMesh
        } else if r.bool(cfg.slow_stack_share) {
            Kind::WiredSlow
        } else {
            Kind::WiredFast
        };
        let base_ms = match kind {
            Kind::WiredFast => uniform(&mut r, 0.05, 0.35),
            Kind::WiredSlow => uniform(&mut r, 0.5, 2.0),
            Kind::WiredMesh => uniform(&mut r, 1.0, 3.0),
            _ => uniform(&mut r, 0.8, 3.5),
        };
        let blocked = r.bool(cfg.icmp_blocked_p);
        devices.push(Device {
            wireless,
            kind: if blocked { Kind::Blocked } else { kind },
            class,
            class_known: r.bool(cfg.class_known_p),
            randomized,
            base_ms,
            idle_ms: uniform(&mut r, 20.0, 200.0),
            listen: if class == "iot" { *r.pick(&[1.0, 3.0, 3.0]) } else { *r.pick(&[1.0, 1.0, 2.0]) },
            awake_at_start: r.bool(0.25),
        });
    }
    Home { devices, own_hop_ms, router_cpu_ms }
}

/// Second-hop (AP ↔ device) contention jitter and extra loss under the same channel conditions.
fn second_hop(p: &JitterProfile) -> (f64, f64, f64) {
    match p.name {
        "wired" => (0.3, 1.5, 0.003),
        "wifi_quiet" => (0.6, 3.0, 0.005),
        "wifi_busy" => (2.0, 12.0, 0.02),
        _ => (5.0, 30.0, 0.05),
    }
}

fn own_loss(p: &JitterProfile) -> f64 {
    match p.name {
        "wired" => 0.0,
        "wifi_quiet" => 0.003,
        "wifi_busy" => 0.01,
        _ => 0.04,
    }
}

fn profile(h: &Home, d: &Device, cfg: &Config, jp: &JitterProfile, rng: &mut Rng, start: chrono::DateTime<chrono::Utc>) -> RttProfile {
    let (hop_med, hop_p95, hop_loss) = second_hop(jp);
    let mut dev = vec![];
    let mut gw = vec![];
    let mut t = 0.0f64;
    let mut last_rx = if d.awake_at_start { 0.0 } else { f64::NEG_INFINITY };
    for _ in 0..cfg.echoes {
        // Gateway echo: own hop + router CPU.
        let g = h.own_hop_ms + rng.lognormal_median_p95(jp.median_ms, jp.p95_ms) + h.router_cpu_ms + rng.lognormal_median_p95(0.05, 0.6);
        if rng.bool(own_loss(jp)) {
            gw.push(None);
            t += TIMEOUT_MS;
        } else {
            gw.push(Some(g));
            t += g;
        }
        // Device echo: own hop + forwarding + the device's leg.
        let own = h.own_hop_ms + rng.lognormal_median_p95(jp.median_ms, jp.p95_ms) + 0.05;
        let (leg, extra_loss) = match d.kind {
            Kind::Blocked => (f64::INFINITY, 1.0),
            Kind::WiredFast => (d.base_ms + rng.lognormal_median_p95(0.02, 0.15), 0.001),
            Kind::WiredSlow => (d.base_ms + rng.lognormal_median_p95(0.1, 0.8), 0.002),
            Kind::WiredMesh => (d.base_ms + rng.lognormal_median_p95(hop_med * 0.5, hop_p95 * 0.5), hop_loss * 0.5),
            Kind::WifiAwake | Kind::WifiSleeper => {
                let mut leg = d.base_ms + rng.lognormal_median_p95(hop_med, hop_p95);
                if d.kind == Kind::WifiSleeper && t - last_rx > d.idle_ms {
                    // Asleep: the AP buffers the frame until the station wakes for a beacon with its TIM bit.
                    leg += rng.f64() * BEACON_MS * d.listen + 1.0;
                }
                (leg, hop_loss)
            }
        };
        let total = own + leg;
        let lost = rng.bool(own_loss(jp)) || rng.bool(extra_loss) || total > TIMEOUT_MS;
        if lost {
            dev.push(None);
            t += TIMEOUT_MS;
        } else {
            dev.push(Some(total));
            t += total;
            last_rx = t;
        }
        t += f64::from(cfg.spacing_ms);
    }
    RttProfile { at: start, ip: "192.168.1.50".into(), device_id: None, spacing_ms: cfg.spacing_ms, device_rtt_ms: dev, gateway_rtt_ms: gw }
}

// ---------------------------------------------------------------------------------------------
// Scoring.
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Default, Clone)]
struct Tally {
    n: u64,
    correct: u64,
    committed: u64,
    committed_ok: u64,
    /// [truth wired, truth wireless] × [Wired, Wireless, Unknown]
    confusion: [[u64; 3]; 2],
    conf: Vec<f64>,
    ok: Vec<bool>,
    p_sum: f64,
}

impl Tally {
    fn add(&mut self, wireless: bool, p: f64, medium: Medium) {
        self.n += 1;
        let pred_w = p >= 0.5;
        self.correct += u64::from(pred_w == wireless);
        self.conf.push(p.max(1.0 - p));
        self.ok.push(pred_w == wireless);
        self.p_sum += p;
        let col = match medium {
            Medium::Wired => 0,
            Medium::Wireless => 1,
            Medium::Unknown => 2,
        };
        self.confusion[usize::from(wireless)][col] += 1;
        if medium != Medium::Unknown {
            self.committed += 1;
            self.committed_ok += u64::from((medium == Medium::Wireless) == wireless);
        }
    }
    fn coverage(&self) -> f64 {
        self.committed as f64 / self.n.max(1) as f64
    }
    fn committed_acc(&self) -> f64 {
        if self.committed == 0 { f64::NAN } else { self.committed_ok as f64 / self.committed as f64 }
    }
    fn acc(&self) -> f64 {
        self.correct as f64 / self.n.max(1) as f64
    }
    fn ece(&self) -> f64 {
        calibration::ece(&self.conf, &self.ok, 10)
    }
}

fn r6(x: f64) -> f64 {
    (x * 1e6).round() / 1e6
}

fn metric(name: &str, value: f64, n: u64, ci: Option<(f64, f64)>, params: &[(&str, &str)]) -> MetricValue {
    MetricValue {
        name: name.into(),
        value: r6(value),
        ci_low: ci.map(|c| r6(c.0)),
        ci_high: ci.map(|c| r6(c.1)),
        n,
        params: params.iter().map(|(k, v)| ((*k).to_string(), (*v).to_string())).collect(),
    }
}

fn f3(x: f64) -> String {
    if x.is_nan() { "–".into() } else { format!("{x:.3}") }
}

fn median(v: &mut [f64]) -> f64 {
    if v.is_empty() {
        return f64::NAN;
    }
    v.sort_by(f64::total_cmp);
    v[v.len() / 2]
}

fn push_metrics(out: &mut Vec<MetricValue>, t: &Tally, params: &[(&str, &str)]) {
    let ci = (t.committed > 0).then(|| intervals::wilson(t.committed_ok, t.committed, 1.96));
    out.push(metric("accuracy", t.acc(), t.n, Some(intervals::wilson(t.correct, t.n, 1.96)), params));
    out.push(metric("committed_accuracy", t.committed_acc(), t.committed, ci, params));
    out.push(metric("coverage", t.coverage(), t.n, None, params));
    if !t.conf.is_empty() {
        out.push(metric("ece", t.ece(), t.n, None, params));
    }
}

/// Run the medium experiment.
pub fn run(m: &ExperimentManifest, progress: Progress<'_>) -> Result<Outcome, String> {
    let (cfg, mut notes) = config(m);
    let root = Rng::new(m.seed);
    let reps = m.replicates.max(1);
    let variants = ["class prior", "flat prior 0.5"];
    // [profile][variant]
    let mut tallies = vec![vec![Tally::default(); variants.len()]; cfg.profiles.len()];
    let mut overall = Tally::default();
    // kind → tally (class prior, all profiles)
    let mut by_kind: BTreeMap<Kind, Tally> = BTreeMap::new();
    // (profile, kind) → feature samples
    let mut feats: BTreeMap<(usize, Kind), [Vec<f64>; 4]> = BTreeMap::new();
    let total = u64::from(reps) * cfg.profiles.len() as u64;
    for r in 0..reps {
        let rr = root.fork(u64::from(r));
        let h = home(&cfg, &rr);
        for (pi, jp) in cfg.profiles.iter().enumerate() {
            progress("medium", u64::from(r) * cfg.profiles.len() as u64 + pi as u64, total);
            // The echo stream depends on (replicate, profile name, device) only.
            let salt = JITTER_PROFILES.iter().position(|p| p.name == jp.name).unwrap_or(0) as u64;
            for (di, d) in h.devices.iter().enumerate() {
                let mut er = rr.fork(SALT_ECHO + salt * 10_000 + di as u64);
                let p = profile(&h, d, &cfg, jp, &mut er, m.start);
                let class = d.class_known.then_some(d.class);
                let priors = [me::prior(d.randomized, class, None), MediumPrior { p_wireless: 0.5, reason: "Flat prior 0.50.".into() }];
                for (vi, pr) in priors.iter().enumerate() {
                    let e = me::classify(&p, pr);
                    tallies[pi][vi].add(d.wireless, e.p_wireless, e.medium);
                    if vi == 0 {
                        overall.add(d.wireless, e.p_wireless, e.medium);
                        by_kind.entry(d.kind).or_default().add(d.wireless, e.p_wireless, e.medium);
                        let fv = feats.entry((pi, d.kind)).or_default();
                        let g = |k: &str| e.features.get(k).copied().unwrap_or(f64::NAN);
                        for (slot, v) in
                            [g("excess_min_ms"), g("device_iqr_ms") - g("gateway_iqr_ms"), g("spike_rate") - g("gateway_spike_rate"), g("loss_rate")]
                                .into_iter()
                                .enumerate()
                        {
                            if v.is_finite() {
                                fv[slot].push(v);
                            }
                        }
                    }
                }
            }
        }
    }
    progress("medium", total, total);

    let mut metrics = vec![];
    push_metrics(&mut metrics, &overall, &[]);
    for (pi, jp) in cfg.profiles.iter().enumerate() {
        for (vi, v) in variants.iter().enumerate() {
            push_metrics(&mut metrics, &tallies[pi][vi], &[("jitter", jp.name), ("prior", v)]);
        }
    }
    let calibration_bins = calibration::reliability(&overall.conf, &overall.ok, 10);

    let mut tables = vec![];
    let mut rows = vec![];
    for (pi, jp) in cfg.profiles.iter().enumerate() {
        for (vi, v) in variants.iter().enumerate() {
            let t = &tallies[pi][vi];
            let ci = intervals::wilson(t.committed_ok, t.committed, 1.96);
            rows.push(vec![
                jp.name.to_string(),
                (*v).to_string(),
                t.n.to_string(),
                f3(t.coverage()),
                f3(t.committed_acc()),
                format!("{:.3}–{:.3}", ci.0, ci.1),
                f3(t.acc()),
                f3(t.ece()),
                t.confusion[0][1].to_string(),
                t.confusion[1][0].to_string(),
            ]);
        }
    }
    tables.push(ResultTable {
        title: "By jitter profile × prior (committed = Wired at p ≤ 0.2 or Wireless at p ≥ 0.8)".into(),
        columns: [
            "jitter",
            "prior",
            "devices",
            "coverage",
            "committed accuracy",
            "Wilson 95%",
            "accuracy (p ≥ 0.5)",
            "ECE",
            "wired → Wireless",
            "wireless → Wired",
        ]
        .map(String::from)
        .to_vec(),
        rows,
    });
    tables.push(ResultTable {
        title: "Confusion by jitter profile (class prior): truth → committed verdict".into(),
        columns: ["jitter", "truth", "Wired", "Wireless", "Unknown"].map(String::from).to_vec(),
        rows: cfg
            .profiles
            .iter()
            .enumerate()
            .flat_map(|(pi, jp)| {
                let c = tallies[pi][0].confusion;
                [("wired", c[0]), ("wireless", c[1])]
                    .map(|(t, r)| vec![jp.name.to_string(), t.to_string(), r[0].to_string(), r[1].to_string(), r[2].to_string()])
            })
            .collect(),
    });
    tables.push(ResultTable {
        title: "By device kind (class prior, all jitter profiles)".into(),
        columns: ["kind", "devices", "coverage", "committed accuracy", "accuracy", "mean P(Wi-Fi)"].map(String::from).to_vec(),
        rows: by_kind
            .iter()
            .map(|(k, t)| {
                vec![k.name().to_string(), t.n.to_string(), f3(t.coverage()), f3(t.committed_acc()), f3(t.acc()), f3(t.p_sum / t.n.max(1) as f64)]
            })
            .collect(),
    });
    tables.push(ResultTable {
        title: "Feature medians by jitter profile × kind".into(),
        columns: ["jitter", "kind", "excess_min_ms", "IQR device − gateway (ms)", "spike rate excess", "loss rate"].map(String::from).to_vec(),
        rows: feats
            .iter_mut()
            .map(|((pi, k), v)| {
                vec![
                    cfg.profiles[*pi].name.to_string(),
                    k.name().to_string(),
                    f3(median(&mut v[0])),
                    f3(median(&mut v[1])),
                    f3(median(&mut v[2])),
                    f3(median(&mut v[3])),
                ]
            })
            .collect(),
    });

    notes.insert(
        0,
        format!(
            "{reps} simulated home(s) × {} devices × {} jitter profile(s); {} interleaved echo pairs per device, {} ms apart; router ICMP answer delay {:.2}–{:.2} ms.",
            cfg.devices,
            cfg.profiles.len(),
            cfg.echoes,
            cfg.spacing_ms,
            cfg.router_icmp_ms.0,
            cfg.router_icmp_ms.1
        ),
    );
    notes.push("Truth is the device's own link. A wired device behind a mesh satellite with wireless backhaul is truth 'wired' but its RTT carries a wireless hop.".into());
    notes.push("Accuracy counts every device by p ≥ 0.5 (including Unknown verdicts and ICMP-blocked devices); committed accuracy only Wired/Wireless verdicts. ECE uses confidence max(p, 1 − p).".into());
    notes.push("'Flat prior 0.5' shows what the RTT evidence alone achieves; 'class prior' adds MAC randomization and the device class (known for a share of devices).".into());
    let mut algorithms = BTreeMap::new();
    algorithms.insert(me::ALGORITHM.0.to_string(), me::ALGORITHM.1.to_string());
    Ok(Outcome { metrics, calibration: calibration_bins, tables, notes, algorithms })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::experiments::{output_hash, presets};

    fn preset(name: &str) -> ExperimentManifest {
        presets().into_iter().find(|p| p.name.starts_with(name)).unwrap()
    }

    fn value(o: &Outcome, name: &str) -> f64 {
        o.metrics.iter().find(|m| m.name == name && m.params.is_empty()).map(|m| m.value).unwrap()
    }

    #[test]
    fn config_parsing() {
        let mut m = preset("medium-home");
        m.visibility = serde_json::json!({ "jitter_profiles": ["wifi_bad", "nope"], "router_icmp_ms": [3.0, 1.0] });
        let (c, notes) = config(&m);
        assert_eq!(c.profiles.len(), 1);
        assert_eq!(c.router_icmp_ms, Config::default().router_icmp_ms);
        assert!(notes[0].contains("nope"));
    }

    #[test]
    fn simulated_profiles_have_the_right_shape() {
        let cfg = Config { devices: 40, icmp_blocked_p: 0.0, ..Config::default() };
        let h = home(&cfg, &Rng::new(3));
        let jp = jitter_profile("wifi_quiet").unwrap();
        let start = preset("medium-home").start;
        let mut wired_min = vec![];
        let mut wifi_min = vec![];
        for (i, d) in h.devices.iter().enumerate() {
            let p = profile(&h, d, &cfg, &jp, &mut Rng::new(i as u64), start);
            assert_eq!((p.device_rtt_ms.len(), p.gateway_rtt_ms.len()), (20, 20));
            let f = me::features(&p);
            if let Some(x) = f.get("excess_min_ms") {
                match d.kind {
                    Kind::WiredFast => wired_min.push(*x),
                    Kind::WifiAwake | Kind::WifiSleeper => wifi_min.push(*x),
                    _ => {}
                }
            }
        }
        assert!(!wired_min.is_empty() && !wifi_min.is_empty());
        let mean = |v: &[f64]| v.iter().sum::<f64>() / v.len() as f64;
        assert!(mean(&wifi_min) > mean(&wired_min) + 0.5, "{wired_min:?} {wifi_min:?}");
    }

    #[test]
    fn home_preset_is_reproducible_and_meets_targets() {
        let mut m = preset("medium-home");
        m.replicates = 10;
        let o = run(&m, &mut |_, _, _| {}).unwrap();
        assert_eq!(output_hash(&o), output_hash(&run(&m, &mut |_, _, _| {}).unwrap()));
        assert!(value(&o, "committed_accuracy") >= 0.9, "{}", value(&o, "committed_accuracy"));
        assert!(value(&o, "coverage") >= 0.6);
        assert!(!o.calibration.is_empty());
        m.seed = 7;
        assert_ne!(output_hash(&o), output_hash(&run(&m, &mut |_, _, _| {}).unwrap()));
    }
}
