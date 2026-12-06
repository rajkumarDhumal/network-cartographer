//! Topology-inference experiment (Phase 9b, plan §9 R7): simulated home topologies → simulated evidence →
//! `nc_engine::hypotheses` → scored against the truth; then EIG-greedy vs round-robin measurement order.
//!
//! One replicate = one home drawn as upstream × LAN (the same families the engine enumerates):
//! - upstream: single NAT (public ISP hops), single NAT with private ISP hops, home double NAT, CGNAT — the NAT
//!   assessment comes from the real `nat::assess` on nat_lab's simulated traceroute/UPnP/STUN inputs;
//! - LAN: one router-AP; + wired segment (k wired devices); + extra AP / mesh node; + extra AP and wired; + repeater;
//!   routed sub-LAN behind a second router.
//!
//! Evidence simulated per home: a Wi-Fi scan (owner's radios + neighbours, BSS Load per radio, missed far APs) run
//! through the real `hypotheses::attachment`; devices seen by sweeps; medium estimates with errors and vague cases;
//! reply TTLs (devices behind the inner router are one hop down; rare spurious decrements); other routers answering;
//! the device count.
//!
//! EIG (R7): from the initial posterior over all 24 hypotheses, measurements from `eig::catalogue` are applied one by
//! one, outcomes sampled from the TRUE hypothesis' likelihoods, Bayes update; stop when entropy < `eig_entropy` bits
//! or P(truth) ≥ `eig_truth_p`. Greedy picks max expected gain per cost; round-robin cycles the catalogue. Manual
//! (owner) checks are done at most once.
//!
//! Parameters (all optional):
//! - generator: `mix` ("prior" | "uniform"), `wifi_devices` [lo, hi], `wired_devices` [lo, hi]
//! - visibility: `media_coverage`, `media_error`, `media_vague`, `scan_miss_p`, `bss_load_missing_p`, `ttl_p`,
//!   `spurious_ttl_p`, `upnp_p`, `seen_p_wifi`, `seen_p_wired`, `jitter` [profiles], `eig_max_steps`,
//!   `eig_entropy`, `eig_truth_p`
use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use nc_engine::eig::{self, Measurement};
use nc_engine::hypotheses::{self as hy, Evidence, Lan, Upstream};
use nc_model::{
    BssEntry, BssLoad, Epistemic, ExperimentManifest, Medium, MediumEstimate, MetricValue, ResultTable, SecurityMode, WifiBand, WifiSurvey,
};

use crate::experiments::{Outcome, Progress};
use crate::metrics::{calibration, intervals};
use crate::nat_lab::{self, NatScenario};
use crate::rng::Rng;

#[derive(Debug, Clone)]
pub struct Config {
    pub uniform_mix: bool,
    pub wifi_devices: (u32, u32),
    pub wired_devices: (u32, u32),
    pub media_coverage: f64,
    pub media_error: f64,
    pub media_vague: f64,
    pub scan_miss_p: f64,
    pub bss_load_missing_p: f64,
    pub ttl_p: f64,
    pub spurious_ttl_p: f64,
    pub upnp_p: f64,
    pub seen_p_wifi: f64,
    pub seen_p_wired: f64,
    pub jitter: Vec<String>,
    pub eig_max_steps: u32,
    pub eig_entropy: f64,
    pub eig_truth_p: f64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            uniform_mix: false,
            wifi_devices: (3, 15),
            wired_devices: (1, 5),
            media_coverage: 0.7,
            media_error: 0.08,
            media_vague: 0.15,
            scan_miss_p: 0.15,
            bss_load_missing_p: 0.1,
            ttl_p: 0.8,
            spurious_ttl_p: 0.03,
            upnp_p: 0.3,
            seen_p_wifi: 0.75,
            seen_p_wired: 0.95,
            jitter: vec!["wifi_quiet".into(), "wifi_busy".into()],
            eig_max_steps: 40,
            eig_entropy: 0.5,
            eig_truth_p: 0.9,
        }
    }
}

fn num(v: &serde_json::Value, k: &str, d: f64) -> f64 {
    v.get(k).and_then(serde_json::Value::as_f64).unwrap_or(d)
}

fn pair(v: &serde_json::Value, k: &str, d: (u32, u32)) -> (u32, u32) {
    match v.get(k).and_then(|x| x.as_array()) {
        Some(a) if a.len() == 2 => {
            let lo = a[0].as_u64().unwrap_or(u64::from(d.0)).min(200) as u32;
            let hi = a[1].as_u64().unwrap_or(u64::from(d.1)).min(200) as u32;
            (lo.min(hi), hi.max(lo))
        }
        _ => d,
    }
}

pub fn config(m: &ExperimentManifest) -> Config {
    let d = Config::default();
    let (g, v) = (&m.generator, &m.visibility);
    let p = |v: &serde_json::Value, k: &str, d: f64| num(v, k, d).clamp(0.0, 1.0);
    Config {
        uniform_mix: g.get("mix").and_then(|x| x.as_str()) == Some("uniform"),
        wifi_devices: pair(g, "wifi_devices", d.wifi_devices),
        wired_devices: pair(g, "wired_devices", d.wired_devices),
        media_coverage: p(v, "media_coverage", d.media_coverage),
        media_error: p(v, "media_error", d.media_error),
        media_vague: p(v, "media_vague", d.media_vague),
        scan_miss_p: p(v, "scan_miss_p", d.scan_miss_p),
        bss_load_missing_p: p(v, "bss_load_missing_p", d.bss_load_missing_p),
        ttl_p: p(v, "ttl_p", d.ttl_p),
        spurious_ttl_p: p(v, "spurious_ttl_p", d.spurious_ttl_p),
        upnp_p: p(v, "upnp_p", d.upnp_p),
        seen_p_wifi: p(v, "seen_p_wifi", d.seen_p_wifi),
        seen_p_wired: p(v, "seen_p_wired", d.seen_p_wired),
        jitter: v
            .get("jitter")
            .and_then(|x| x.as_array())
            .map(|a| a.iter().filter_map(|s| s.as_str().map(str::to_string)).filter(|s| nat_lab::jitter_profile(s).is_some()).collect::<Vec<_>>())
            .filter(|x| !x.is_empty())
            .unwrap_or(d.jitter),
        eig_max_steps: num(v, "eig_max_steps", f64::from(d.eig_max_steps)).clamp(1.0, 500.0) as u32,
        eig_entropy: num(v, "eig_entropy", d.eig_entropy).clamp(0.0, 5.0),
        eig_truth_p: p(v, "eig_truth_p", d.eig_truth_p),
    }
}

// ---------------------------------------------------------------------------------------------
// Simulated home
// ---------------------------------------------------------------------------------------------

/// A simulated home with its observable evidence.
pub struct Home {
    pub upstream: Upstream,
    pub lan: Lan,
    pub evidence: Evidence,
}

fn draw_truth(cfg: &Config, rng: &mut Rng) -> (Upstream, Lan) {
    if cfg.uniform_mix {
        (*rng.pick(&Upstream::ALL), *rng.pick(&Lan::ALL))
    } else {
        let us: Vec<(Upstream, f64)> = Upstream::ALL.iter().map(|u| (*u, u.prior())).collect();
        let ls: Vec<(Lan, f64)> = Lan::ALL.iter().map(|l| (*l, l.prior())).collect();
        (*rng.weighted(&us), *rng.weighted(&ls))
    }
}

fn mac(rng: &mut Rng, oui: &str) -> [u8; 6] {
    let o: Vec<u8> = oui.split(':').filter_map(|x| u8::from_str_radix(x, 16).ok()).collect();
    let b = rng.next_u64().to_le_bytes();
    // Last nibble free for sibling radios.
    [o[0], o[1], o[2], b[0], b[1], b[2] & 0xF0]
}

fn mac_str(m: [u8; 6]) -> String {
    m.iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(":")
}

#[allow(clippy::too_many_arguments)]
fn entry(bssid: [u8; 6], ssid: &str, rssi: i32, band: WifiBand, stations: Option<u16>, connected: bool, ouis: &[&str]) -> BssEntry {
    BssEntry {
        bssid: mac_str(bssid),
        ssid: Some(ssid.into()),
        rssi_dbm: rssi,
        link_quality: (rssi + 100).clamp(0, 100) as u32,
        channel: if band == WifiBand::Ghz5 { 44 } else { 6 },
        band,
        center_freq_mhz: if band == WifiBand::Ghz5 { 5220 } else { 2437 },
        channel_width_mhz: Some(if band == WifiBand::Ghz5 { 80 } else { 20 }),
        phy: "he".into(),
        security: SecurityMode::Wpa2Personal,
        ciphers: vec!["ccmp".into()],
        akms: vec!["psk".into()],
        pmf: None,
        wps: false,
        bss_load: stations.map(|s| BssLoad { stations: s, utilization_pct: 12.0 }),
        vendor_ouis: ouis.iter().map(|s| (*s).to_string()).collect(),
        beacon_interval_tu: 100,
        connected,
    }
}

/// Split `n` stations over `k` radios at random.
fn split(n: u32, k: usize, rng: &mut Rng) -> Vec<u32> {
    let mut v = vec![0u32; k.max(1)];
    for _ in 0..n {
        let i = rng.range(0, v.len() as u64 - 1) as usize;
        v[i] += 1;
    }
    v
}

fn medium_estimate(ip: String, wired: bool, cfg: &Config, rng: &mut Rng) -> MediumEstimate {
    let x = rng.f64();
    let p_right = if x < cfg.media_error {
        0.03 + 0.22 * rng.f64()
    } else if x < cfg.media_error + cfg.media_vague {
        0.3 + 0.4 * rng.f64()
    } else {
        0.75 + 0.23 * rng.f64()
    };
    let p = if wired { 1.0 - p_right } else { p_right };
    MediumEstimate {
        device_id: None,
        ip,
        p_wireless: p,
        medium: if p >= 0.8 {
            Medium::Wireless
        } else if p <= 0.2 {
            Medium::Wired
        } else {
            Medium::Unknown
        },
        epistemic: Epistemic::Simulated,
        features: BTreeMap::new(),
        evidence: vec![],
    }
}

fn nat_scenario(u: Upstream, rng: &mut Rng) -> NatScenario {
    match u {
        Upstream::SingleNat => NatScenario::SingleNatPublicIsp,
        Upstream::SingleNatPrivateIsp => NatScenario::SingleNat,
        Upstream::DoubleNat => NatScenario::HomeDoubleNat,
        Upstream::Cgnat => *rng.pick(&[NatScenario::CgnatRfc1918, NatScenario::Cgnat100_64, NatScenario::CgnatBenchmark198_18]),
    }
}

pub fn simulate_home(cfg: &Config, at: DateTime<Utc>, rng: &mut Rng) -> Home {
    let (upstream, lan) = draw_truth(cfg, rng);
    // Upstream: real NAT rule on nat_lab inputs.
    let truth_up = nat_lab::scenario_upstream_with(nat_scenario(upstream, rng), cfg.upnp_p, rng);
    let jitter = nat_lab::jitter_profile(rng.pick(&cfg.jitter)).unwrap_or(nat_lab::JITTER_PROFILES[1]);
    let inputs = nat_lab::simulate_inputs(&truth_up, jitter, at, rng);
    let nat = nat_lab::assess_simulated(&inputs);
    let gateway_ip = inputs.gateway_ip.to_string();

    // Devices.
    let n_wifi = rng.range(u64::from(cfg.wifi_devices.0), u64::from(cfg.wifi_devices.1)) as u32;
    let n_wired = if matches!(lan, Lan::WiredSegment | Lan::ExtraApWired) {
        rng.range(u64::from(cfg.wired_devices.0), u64::from(cfg.wired_devices.1)) as u32
    } else {
        0
    };
    let observer_wireless = !(lan.has_wired() && rng.bool(0.15));
    // (ip, wired, seen p, ttl hops below the initial TTL)
    let mut devices: Vec<(String, bool, f64, u8)> = vec![];
    for i in 0..n_wifi {
        devices.push((format!("192.168.1.{}", 10 + i), false, cfg.seen_p_wifi, 0));
    }
    for i in 0..n_wired {
        devices.push((format!("192.168.1.{}", 100 + i), true, cfg.seen_p_wired, 0));
    }
    let mut extra_routers = vec![];
    if lan == Lan::RoutedSubLan {
        devices.push(("192.168.1.2".into(), true, cfg.seen_p_wired, 0));
        for i in 0..rng.range(1, 4) {
            // Behind the inner router: reachable by IP, found only now and then (mDNS/SSDP relays, owner hints).
            devices.push((format!("192.168.2.{}", 10 + i), true, 0.4, 1));
        }
        if rng.bool(0.5) {
            extra_routers.push("192.168.1.2".into());
        }
    } else if lan.has_extra_ap() && rng.bool(0.1) {
        extra_routers.push("192.168.1.3".into());
    }
    let seen: Vec<&(String, bool, f64, u8)> = devices.iter().filter(|d| rng.bool(d.2)).collect();
    let devices_seen = seen.len() as u32;
    let mut media: Vec<MediumEstimate> = vec![];
    for d in &seen {
        if rng.bool(cfg.media_coverage) {
            media.push(medium_estimate(d.0.clone(), d.1, cfg, rng));
        }
    }
    let mut ttls = vec![];
    if rng.bool(cfg.ttl_p) {
        ttls.push((gateway_ip.clone(), 64u8));
        let spurious = if lan != Lan::RoutedSubLan && rng.bool(cfg.spurious_ttl_p) && !seen.is_empty() {
            Some(rng.range(0, seen.len() as u64 - 1) as usize)
        } else {
            None
        };
        for (i, d) in seen.iter().enumerate() {
            let init = if rng.bool(0.5) { 64u8 } else { 128 };
            let hops = d.3 + u8::from(spurious == Some(i));
            ttls.push((d.0.clone(), init - hops));
        }
    }

    // Wi-Fi scan: owner's radios + neighbours. Stations: Wi-Fi devices + this computer when on Wi-Fi.
    let mut entries = vec![];
    let ssid = "home-net";
    let stations_total = n_wifi + u32::from(observer_wireless);
    let has_extra = lan.has_extra_ap();
    let on_extra = if has_extra { (0..stations_total).filter(|_| rng.bool(0.35)).count() as u32 } else { 0 };
    let on_main = stations_total - on_extra;
    let main = mac(rng, "20:0c:86");
    let main_load = !rng.bool(cfg.bss_load_missing_p);
    let main_split = split(on_main, 2, rng);
    let rssi = -40 - rng.range(0, 15) as i32;
    let observer_on_extra = has_extra && observer_wireless && on_extra > 0 && rng.bool(0.3);
    for (k, band) in [WifiBand::Ghz2_4, WifiBand::Ghz5].into_iter().enumerate() {
        let mut b = main;
        b[5] |= k as u8;
        let connected = observer_wireless && !observer_on_extra && band == WifiBand::Ghz5;
        entries.push(entry(b, ssid, rssi - k as i32 * 2, band, main_load.then_some(main_split[k] as u16), connected, &["00:10:18"]));
    }
    if has_extra && !(rng.bool(cfg.scan_miss_p) && !observer_on_extra) {
        let load = !rng.bool(cfg.bss_load_missing_p);
        let rssi = -60 - rng.range(0, 15) as i32;
        if lan == Lan::Repeater {
            let b = mac(rng, "60:a4:b7");
            let name = if rng.bool(0.5) { format!("{ssid}_EXT") } else { ssid.to_string() };
            entries.push(entry(b, &name, rssi, WifiBand::Ghz2_4, load.then_some(on_extra as u16), observer_on_extra, &["00:0c:43"]));
        } else {
            let b = mac(rng, "20:0c:86");
            let sp = split(on_extra, 2, rng);
            for (k, band) in [WifiBand::Ghz2_4, WifiBand::Ghz5].into_iter().enumerate() {
                let mut x = b;
                x[5] |= k as u8;
                entries.push(entry(
                    x,
                    ssid,
                    rssi - k as i32 * 2,
                    band,
                    load.then_some(sp[k] as u16),
                    observer_on_extra && band == WifiBand::Ghz5,
                    &["00:10:18"],
                ));
            }
        }
    }
    for i in 0..rng.range(3, 8) {
        let oui = *rng.pick(&["a4:2b:b0", "c8:3a:35", "f4:f2:6d", "00:1d:7e"]);
        let b = mac(rng, oui);
        let r = -65 - rng.range(0, 25) as i32;
        let band = if rng.bool(0.5) { WifiBand::Ghz2_4 } else { WifiBand::Ghz5 };
        let load = rng.bool(0.6).then(|| rng.range(0, 12) as u16);
        entries.push(entry(b, &format!("neighbour-{i}"), r, band, load, false, &["00:50:f2"]));
    }
    let connected_bssid = entries.iter().find(|e| e.connected).map(|e| e.bssid.clone());
    let survey = WifiSurvey { at, interface: "wlan-sim".into(), connected_bssid, entries, notes: vec![] };
    let attachment = observer_wireless.then(|| hy::attachment(&survey));
    let associated = attachment.as_ref().filter(|a| !a.stations_by_ap.is_empty()).map(|a| a.stations_by_ap.values().sum());
    let count = Some(nc_engine::presence::device_count(at, associated, devices_seen, 0, &[]));
    Home {
        upstream,
        lan,
        evidence: Evidence {
            nat: Some(nat),
            gateway_ip: Some(gateway_ip),
            observer_wireless,
            attachment,
            media,
            count,
            devices_seen,
            ttls,
            extra_routers,
        },
    }
}

// ---------------------------------------------------------------------------------------------
// Sequential measurement (R7)
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Default, Clone, Copy)]
pub struct Run {
    pub reached: bool,
    pub steps: u32,
    pub probes: u32,
    pub cost: f64,
}

fn sample(m: &Measurement, truth: usize, rng: &mut Rng) -> usize {
    let w: Vec<(usize, f64)> = m.outcomes.iter().enumerate().map(|(i, o)| (i, o.likelihood[truth].max(0.0))).collect();
    if w.iter().all(|x| x.1 <= 0.0) {
        return 0;
    }
    *rng.weighted(&w)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Policy {
    /// Max expected gain per cost (`Measurement::cost`): what the server recommends.
    GreedyCost,
    /// Max expected gain per probe sent (probes + 1, so probe-free checks are not free).
    GreedyProbes,
    /// Cycle through the catalogue in its order.
    RoundRobin,
}

/// Apply measurements until the stop rule holds.
pub fn sequential(prior: &[f64], cat: &[Measurement], truth: usize, policy: Policy, cfg: &Config, rng: &mut Rng) -> Run {
    let mut post = prior.to_vec();
    let mut used = vec![0u32; cat.len()];
    let mut next = 0usize;
    let mut run = Run::default();
    loop {
        if eig::entropy_bits(&post) < cfg.eig_entropy || post[truth] >= cfg.eig_truth_p {
            run.reached = true;
            return run;
        }
        if run.steps >= cfg.eig_max_steps {
            return run;
        }
        let avail: Vec<usize> = (0..cat.len()).filter(|i| used[*i] < cat[*i].max_repeats()).collect();
        if avail.is_empty() {
            return run;
        }
        let pick = if policy != Policy::RoundRobin {
            let cost = |m: &Measurement| if policy == Policy::GreedyCost { m.cost() } else { f64::from(m.probes) + 1.0 };
            let best = avail
                .iter()
                .map(|i| (*i, eig::expected_gain(&post, &cat[*i]) / cost(&cat[*i])))
                .max_by(|a, b| a.1.total_cmp(&b.1).then(b.0.cmp(&a.0)));
            match best {
                Some((i, g)) if g > 1e-9 => i,
                _ => return run,
            }
        } else {
            let i = (0..cat.len()).map(|k| (next + k) % cat.len()).find(|i| avail.contains(i)).unwrap_or(avail[0]);
            next = i + 1;
            i
        };
        used[pick] += 1;
        let o = sample(&cat[pick], truth, rng);
        if let Some(p) = eig::update(&post, &cat[pick], o) {
            post = p;
        }
        run.steps += 1;
        run.probes += cat[pick].probes;
        run.cost += cat[pick].cost();
    }
}

// ---------------------------------------------------------------------------------------------
// Experiment
// ---------------------------------------------------------------------------------------------

fn r6(x: f64) -> f64 {
    (x * 1e6).round() / 1e6
}

fn metric(name: &str, value: f64, n: u64, ci: Option<(f64, f64)>) -> MetricValue {
    MetricValue { name: name.into(), value: r6(value), ci_low: ci.map(|c| r6(c.0)), ci_high: ci.map(|c| r6(c.1)), n, params: BTreeMap::new() }
}

fn with_param(mut m: MetricValue, k: &str, v: &str) -> MetricValue {
    m.params.insert(k.into(), v.into());
    m
}

fn rate(k: u64, n: u64) -> (f64, Option<(f64, f64)>) {
    if n == 0 { (f64::NAN, None) } else { (k as f64 / n as f64, Some(intervals::wilson(k, n, 1.96))) }
}

#[derive(Default, Clone)]
struct FamilyTally {
    n: u64,
    top1: u64,
    top3: u64,
    p_truth: f64,
}

const SALT_HOME: u64 = 0x1F0_0000;
const SALT_GREEDY: u64 = 0xE16_0000;
const SALT_RR: u64 = 0x22_0000;
const SALT_GREEDY_P: u64 = 0xE17_0000;

pub fn run(m: &ExperimentManifest, progress: Progress<'_>) -> Result<Outcome, String> {
    let cfg = config(m);
    let root = Rng::new(m.seed);
    let reps = m.replicates.max(1);
    let (mut top1, mut top3, mut up_ok, mut lan_ok) = (0u64, 0u64, 0u64, 0u64);
    let mut log_score = 0.0;
    let mut entropy = 0.0;
    let (mut conf_top, mut correct_top) = (vec![], vec![]);
    let (mut conf_up, mut correct_up, mut conf_lan, mut correct_lan) = (vec![], vec![], vec![], vec![]);
    let (mut conf_all, mut correct_all) = (vec![], vec![]);
    let mut by_lan: BTreeMap<&'static str, FamilyTally> = BTreeMap::new();
    let mut by_up: BTreeMap<&'static str, FamilyTally> = BTreeMap::new();
    let (mut greedy, mut greedy_p, mut rr) = (vec![], vec![], vec![]);
    let mut first_pick: BTreeMap<String, u64> = BTreeMap::new();
    let mut set_sizes = 0usize;
    for r in 0..reps {
        progress("inference", u64::from(r), u64::from(reps));
        let rr_root = root.fork(u64::from(r));
        let home = simulate_home(&cfg, m.start, &mut rr_root.fork(SALT_HOME));
        let set = hy::build_all(&home.evidence);
        set_sizes += set.hypotheses.len();
        let truth_id = hy::hypothesis_id(home.upstream, home.lan);
        let t = set.hypotheses.iter().position(|h| h.id == truth_id).ok_or("truth hypothesis not enumerated")?;
        let post: Vec<f64> = set.hypotheses.iter().map(|h| h.posterior).collect();
        let pt = post[t];
        top1 += u64::from(t == 0);
        top3 += u64::from(t < 3);
        let best = hy::parse_id(&set.hypotheses[0].id).ok_or("bad id")?;
        up_ok += u64::from(best.0 == home.upstream);
        lan_ok += u64::from(best.1 == home.lan);
        log_score += pt.max(1e-12).ln();
        entropy += set.entropy_bits;
        conf_top.push(post[0]);
        // Marginal calibration: most probable upstream / LAN shape vs truth.
        for (which, conf, correct) in [(0usize, &mut conf_up, &mut correct_up), (1, &mut conf_lan, &mut correct_lan)] {
            let mut m: BTreeMap<&str, f64> = BTreeMap::new();
            for (h, p) in set.hypotheses.iter().zip(&post) {
                if let Some((u, l)) = hy::parse_id(&h.id) {
                    *m.entry(if which == 0 { u.key() } else { l.key() }).or_insert(0.0) += p;
                }
            }
            if let Some((k, p)) = m.iter().max_by(|a, b| a.1.total_cmp(b.1)) {
                conf.push(*p);
                correct.push(*k == if which == 0 { home.upstream.key() } else { home.lan.key() });
            }
        }
        correct_top.push(t == 0);
        for (i, p) in post.iter().enumerate() {
            conf_all.push(*p);
            correct_all.push(i == t);
        }
        for (key, tally) in [(home.lan.key(), &mut by_lan), (home.upstream.key(), &mut by_up)] {
            let f = tally.entry(key).or_default();
            f.n += 1;
            f.top1 += u64::from(t == 0);
            f.top3 += u64::from(t < 3);
            f.p_truth += pt;
        }
        // R7: greedy EIG/cost vs round-robin on the same initial posterior and catalogue.
        let cat = eig::catalogue(&home.evidence, &set);
        if let Some(first) = eig::recommend(&set, &cat, 1).first() {
            *first_pick.entry(first.key.split(':').next().unwrap_or("").to_string()).or_insert(0) += 1;
        }
        greedy.push(sequential(&post, &cat, t, Policy::GreedyCost, &cfg, &mut rr_root.fork(SALT_GREEDY)));
        rr.push(sequential(&post, &cat, t, Policy::RoundRobin, &cfg, &mut rr_root.fork(SALT_RR)));
        greedy_p.push(sequential(&post, &cat, t, Policy::GreedyProbes, &cfg, &mut rr_root.fork(SALT_GREEDY_P)));
    }
    progress("inference", u64::from(reps), u64::from(reps));
    let n = u64::from(reps);
    let k = n as f64;
    let mut metrics = vec![];
    for (name, num) in [("top1_accuracy", top1), ("top3_coverage", top3), ("upstream_top1_accuracy", up_ok), ("lan_top1_accuracy", lan_ok)] {
        let (v, ci) = rate(num, n);
        metrics.push(metric(name, v, n, ci));
    }
    metrics.push(metric("mean_log_score_truth", log_score / k, n, None));
    metrics.push(metric("mean_entropy_bits", entropy / k, n, None));
    metrics.push(metric("ece_top1", calibration::ece(&conf_top, &correct_top, 10), n, None));
    metrics.push(metric("ece_all_hypotheses", calibration::ece(&conf_all, &correct_all, 10), conf_all.len() as u64, None));
    metrics.push(metric("ece_upstream_marginal", calibration::ece(&conf_up, &correct_up, 10), n, None));
    metrics.push(metric("mean_upstream_marginal_top", conf_up.iter().sum::<f64>() / k, n, None));
    metrics.push(metric("ece_lan_marginal", calibration::ece(&conf_lan, &correct_lan, 10), n, None));
    metrics.push(metric("mean_lan_marginal_top", conf_lan.iter().sum::<f64>() / k, n, None));
    let mean_top1_conf = conf_top.iter().sum::<f64>() / k;
    metrics.push(metric("mean_top1_posterior", mean_top1_conf, n, None));

    let agg = |v: &[Run]| -> (u64, f64, f64, f64) {
        let reached = v.iter().filter(|x| x.reached).count() as u64;
        let len = v.len().max(1) as f64;
        (
            reached,
            v.iter().map(|x| x.cost).sum::<f64>() / len,
            v.iter().map(|x| f64::from(x.probes)).sum::<f64>() / len,
            v.iter().map(|x| f64::from(x.steps)).sum::<f64>() / len,
        )
    };
    let (r_reached, r_cost, r_probes, r_steps) = agg(&rr);
    let mut order_rows = vec![];
    for (label, key, runs) in [("EIG greedy (gain/cost)", "cost_policy", &greedy), ("EIG greedy (gain/probe)", "probe_policy", &greedy_p)] {
        let (reached, cost, probes, steps) = agg(runs);
        // Paired comparison over homes where both this policy and round-robin reached the target.
        let both: Vec<(Run, Run)> = runs.iter().zip(&rr).filter(|(a, b)| a.reached && b.reached).map(|(a, b)| (*a, *b)).collect();
        let sum = |f: &dyn Fn(&(Run, Run)) -> f64| both.iter().map(f).sum::<f64>();
        let red = [
            1.0 - sum(&|x| x.0.cost) / sum(&|x| x.1.cost).max(1e-9),
            1.0 - sum(&|x| f64::from(x.0.probes)) / sum(&|x| f64::from(x.1.probes)).max(1e-9),
            1.0 - sum(&|x| f64::from(x.0.steps)) / sum(&|x| f64::from(x.1.steps)).max(1e-9),
        ];
        let (v, ci) = rate(reached, n);
        metrics.push(with_param(metric("eig_reached", v, n, ci), "policy", key));
        for (name, unit, r) in [
            ("eig_cost_reduction_vs_round_robin", "cost", red[0]),
            ("eig_probe_reduction_vs_round_robin", "probes", red[1]),
            ("eig_step_reduction_vs_round_robin", "measurements", red[2]),
        ] {
            metrics.push(with_param(with_param(metric(name, r, both.len() as u64, None), "unit", unit), "policy", key));
        }
        order_rows.push(vec![label.to_string(), format!("{reached}/{n}"), format!("{cost:.2}"), format!("{probes:.1}"), format!("{steps:.2}")]);
        order_rows.push(vec![
            format!("  reduction vs round-robin (paired, {} homes)", both.len()),
            String::new(),
            format!("{:.1} %", 100.0 * red[0]),
            format!("{:.1} %", 100.0 * red[1]),
            format!("{:.1} %", 100.0 * red[2]),
        ]);
    }
    let (v, ci) = rate(r_reached, n);
    metrics.push(with_param(metric("round_robin_reached", v, n, ci), "policy", "round_robin"));
    order_rows
        .insert(0, vec!["round-robin".into(), format!("{r_reached}/{n}"), format!("{r_cost:.2}"), format!("{r_probes:.1}"), format!("{r_steps:.2}")]);
    let mut tables = vec![];
    let fam_rows = |t: &BTreeMap<&'static str, FamilyTally>| {
        t.iter()
            .map(|(k, f)| {
                let d = f.n.max(1) as f64;
                vec![
                    (*k).to_string(),
                    f.n.to_string(),
                    format!("{:.3}", f.top1 as f64 / d),
                    format!("{:.3}", f.top3 as f64 / d),
                    format!("{:.3}", f.p_truth / d),
                ]
            })
            .collect::<Vec<_>>()
    };
    let cols = ["truth", "homes", "top-1", "top-3", "mean P(truth)"].map(String::from).to_vec();
    tables.push(ResultTable { title: "By true LAN shape".into(), columns: cols.clone(), rows: fam_rows(&by_lan) });
    tables.push(ResultTable { title: "By true upstream".into(), columns: cols, rows: fam_rows(&by_up) });
    tables.push(ResultTable {
        title: format!(
            "Measurement order to reach entropy < {} bits or P(truth) ≥ {} (max {} steps)",
            cfg.eig_entropy, cfg.eig_truth_p, cfg.eig_max_steps
        ),
        columns: ["strategy", "reached", "mean cost", "mean probes", "mean measurements"].map(String::from).to_vec(),
        rows: order_rows,
    });
    tables.push(ResultTable {
        title: "First recommendation (EIG per cost)".into(),
        columns: ["measurement", "homes"].map(String::from).to_vec(),
        rows: first_pick.iter().map(|(k, v)| vec![k.clone(), v.to_string()]).collect(),
    });
    tables.push(ResultTable {
        title: "Calibration of the top-1 posterior (10 bins)".into(),
        columns: ["bin", "homes", "mean posterior", "accuracy"].map(String::from).to_vec(),
        rows: calibration::reliability(&conf_top, &correct_top, 10)
            .iter()
            .filter(|b| b.count > 0)
            .map(|b| {
                vec![format!("{:.1}–{:.1}", b.lower, b.upper), b.count.to_string(), format!("{:.3}", b.mean_confidence), format!("{:.3}", b.accuracy)]
            })
            .collect(),
    });
    let notes = vec![
        format!(
            "{reps} simulated homes ({} mix), {}–{} Wi-Fi devices, {}–{} wired devices when the LAN has a wired segment; {} hypotheses scored per home.",
            if cfg.uniform_mix { "uniform" } else { "prior-weighted" },
            cfg.wifi_devices.0,
            cfg.wifi_devices.1,
            cfg.wired_devices.0,
            cfg.wired_devices.1,
            set_sizes / reps.max(1) as usize
        ),
        "Top-1/top-3 and P(truth) are over the full enumerated set (4 upstream × 6 LAN shapes); the server shows the top 6.".into(),
        "EIG outcomes are sampled from the true hypothesis' likelihood rows in the engine's own catalogue: this measures the selection policy under the model, not the outcome models' realism.".into(),
        "Cost = (1 + probes/20 + seconds/30) × (Passive 0.5, Light 1, Active 3, Manual 10); repeats are capped per measurement (`Measurement::max_repeats`: owner checks, UPnP, TTLs, BSSID hop once; rescan twice; RTT/STUN/traceroute 3×). Reductions are paired over homes where both strategies reached the target.".into(),
    ];
    let mut algorithms = BTreeMap::new();
    for (a, v) in [hy::ALGORITHM, eig::ALGORITHM, nc_engine::nat::ALGORITHM, nc_engine::wifi::ALGORITHM, nc_engine::presence::ALGORITHM] {
        algorithms.insert(a.to_string(), v.to_string());
    }
    let calib = calibration::reliability(&conf_all, &correct_all, 10);
    Ok(Outcome { metrics, calibration: calib, tables, notes, algorithms })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(reps: u32, seed: u64) -> ExperimentManifest {
        let mut m = crate::experiments::presets().into_iter().find(|p| p.name.starts_with("inference-home")).expect("preset");
        m.replicates = reps;
        m.seed = seed;
        m
    }

    #[test]
    fn reproducible_and_seed_sensitive() {
        let a = run(&manifest(20, 1), &mut |_, _, _| {}).unwrap();
        let b = run(&manifest(20, 1), &mut |_, _, _| {}).unwrap();
        let c = run(&manifest(20, 2), &mut |_, _, _| {}).unwrap();
        let h = |o: &Outcome| crate::experiments::output_hash(o);
        assert_eq!(h(&a), h(&b));
        assert_ne!(h(&a), h(&c));
    }

    #[test]
    fn simulated_home_evidence_is_consistent() {
        let cfg = Config::default();
        let mut rng = Rng::new(5);
        for _ in 0..50 {
            let h = simulate_home(&cfg, chrono::Utc::now(), &mut rng);
            if let Some(a) = &h.evidence.attachment {
                assert!(a.physical_aps >= 1);
                assert!(a.physical_aps <= 2, "neighbours leaked into attachment: {}", a.note);
                if !h.lan.has_extra_ap() {
                    assert_eq!(a.physical_aps, 1);
                }
            }
            assert!(h.evidence.nat.is_some());
        }
    }

    #[test]
    fn greedy_stops_on_certain_prior() {
        let cfg = Config::default();
        let run = sequential(&[1.0, 0.0], &[], 0, Policy::GreedyCost, &cfg, &mut Rng::new(1));
        assert!(run.reached);
        assert_eq!(run.steps, 0);
    }
}
