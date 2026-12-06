//! Identity-linking experiment (Phase 9b): simulated households over several days in which devices with
//! randomized MACs rotate their address → device records → `nc_engine::identity` (EM + Fellegi–Sunter) → scores.
//!
//! One replicate = one household observed for `days` days from the manifest start. Residents own a phone
//! (iPhone-like or Android-like), maybe a laptop (Mac-like or Windows-like) and a tablet; IoT devices keep a
//! global MAC; guests visit with their own phones. Each randomizing device follows one rotation scheme:
//! - `per_ssid`: one stable private address on this network (one record: nothing to link),
//! - `per_connect`: a new address on every association (incl. quick reconnects),
//! - `daily`: a new address at the first association ≥ 24 h after the last rotation.
//!
//! Every distinct MAC becomes one device record with the fields the observer would have: hostname / DHCP
//! option 55 / option 60 only when a DHCP exchange was seen (and the OS sends them: many Android phones send no
//! hostname), mDNS names and services mostly for Apple-like devices, open ports rarely (iPhone 62078, Windows
//! SMB), reply TTL, the fingerprint class (sometimes wrong or missing) and an OUI vendor only for global MACs.
//! first_seen/last_seen lag the true association by a few minutes. Truth = the physical device.
//!
//! Parameters (all optional): generator `days`, `residents`, `iot`, `guests_per_day`, `android_share`,
//! `laptop_p`, `tablet_p`, `laptop_randomized_p`, `per_ssid`, `per_connect`, `daily` (scheme weights),
//! `generic_hostname_p`, `shared_model_p`; visibility `dhcp_seen_p`, `mdns_p`, `port_scan_p`, `ttl_p`,
//! `class_p`, `class_err_p`, `em_iterations`.
use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration, Timelike, Utc};
use nc_engine::identity::{self as id, FsModel, Record};
use nc_model::{ExperimentManifest, LinkDecision, MetricValue, ResultTable};

use crate::experiments::{Outcome, Progress};
use crate::metrics::{calibration, clustering, intervals};
use crate::rng::Rng;

const SALT_HOUSE: u64 = 0x1DE7_0000;
const SALT_OBS: u64 = 0x0B5E_0000;
const NAMES: [&str; 12] = ["Alice", "Bob", "Carol", "Dan", "Erin", "Frank", "Grace", "Heidi", "Ivan", "Judy", "Mallory", "Niaj"];
const ANDROID_MODELS: [&str; 4] = ["Galaxy-S23", "Galaxy-A54", "Pixel-8", "Redmi-Note-12"];

#[derive(Debug, Clone, PartialEq)]
pub struct Config {
    pub days: u32,
    pub residents: u32,
    pub iot: u32,
    pub guests_per_day: f64,
    pub android_share: f64,
    pub laptop_p: f64,
    pub tablet_p: f64,
    pub laptop_randomized_p: f64,
    /// Scheme weights for randomizing devices: (per_ssid, per_connect, daily).
    pub schemes: (f64, f64, f64),
    pub generic_hostname_p: f64,
    pub shared_model_p: f64,
    pub dhcp_seen_p: f64,
    pub mdns_p: f64,
    pub port_scan_p: f64,
    pub ttl_p: f64,
    pub class_p: f64,
    pub class_err_p: f64,
    pub em_iterations: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            days: 5,
            residents: 3,
            iot: 4,
            guests_per_day: 0.7,
            android_share: 0.45,
            laptop_p: 0.6,
            tablet_p: 0.3,
            laptop_randomized_p: 0.5,
            schemes: (0.3, 0.35, 0.35),
            generic_hostname_p: 0.15,
            shared_model_p: 0.3,
            dhcp_seen_p: 0.85,
            mdns_p: 0.6,
            port_scan_p: 0.5,
            ttl_p: 0.7,
            class_p: 0.6,
            class_err_p: 0.1,
            em_iterations: 50,
        }
    }
}

fn num(v: &serde_json::Value, key: &str, default: f64) -> f64 {
    v.get(key).and_then(serde_json::Value::as_f64).filter(|x| x.is_finite()).unwrap_or(default)
}

fn prob(v: &serde_json::Value, key: &str, default: f64) -> f64 {
    num(v, key, default).clamp(0.0, 1.0)
}

pub fn config(m: &ExperimentManifest) -> Config {
    let d = Config::default();
    let (g, v) = (&m.generator, &m.visibility);
    let mut schemes = (num(g, "per_ssid", d.schemes.0).max(0.0), num(g, "per_connect", d.schemes.1).max(0.0), num(g, "daily", d.schemes.2).max(0.0));
    if schemes.0 + schemes.1 + schemes.2 <= 0.0 {
        schemes = d.schemes;
    }
    Config {
        days: num(g, "days", f64::from(d.days)).clamp(1.0, 30.0) as u32,
        residents: num(g, "residents", f64::from(d.residents)).clamp(1.0, NAMES.len() as f64) as u32,
        iot: num(g, "iot", f64::from(d.iot)).clamp(0.0, 50.0) as u32,
        guests_per_day: num(g, "guests_per_day", d.guests_per_day).clamp(0.0, 10.0),
        android_share: prob(g, "android_share", d.android_share),
        laptop_p: prob(g, "laptop_p", d.laptop_p),
        tablet_p: prob(g, "tablet_p", d.tablet_p),
        laptop_randomized_p: prob(g, "laptop_randomized_p", d.laptop_randomized_p),
        schemes,
        generic_hostname_p: prob(g, "generic_hostname_p", d.generic_hostname_p),
        shared_model_p: prob(g, "shared_model_p", d.shared_model_p),
        dhcp_seen_p: prob(v, "dhcp_seen_p", d.dhcp_seen_p),
        mdns_p: prob(v, "mdns_p", d.mdns_p),
        port_scan_p: prob(v, "port_scan_p", d.port_scan_p),
        ttl_p: prob(v, "ttl_p", d.ttl_p),
        class_p: prob(v, "class_p", d.class_p),
        class_err_p: prob(v, "class_err_p", d.class_err_p),
        em_iterations: num(v, "em_iterations", d.em_iterations as f64).clamp(0.0, 500.0) as usize,
    }
}

// ---------------------------------------------------------------------------------------------
// Household truth.
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Os {
    Ios,
    Android,
    Mac,
    Windows,
    Iot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Scheme {
    Global,
    PerSsid,
    PerConnect,
    Daily,
}

impl Scheme {
    fn name(self) -> &'static str {
        match self {
            Scheme::Global => "global MAC",
            Scheme::PerSsid => "per_ssid",
            Scheme::PerConnect => "per_connect",
            Scheme::Daily => "daily",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Phone,
    Laptop,
    Tablet,
    Iot,
}

#[derive(Debug, Clone)]
struct Device {
    os: Os,
    scheme: Scheme,
    hostname: Option<String>,
    class: &'static str,
    /// Associations (minutes since midnight of day 0), sorted, non-overlapping.
    sessions: Vec<(i64, i64)>,
}

fn uniform(r: &mut Rng, lo: f64, hi: f64) -> f64 {
    lo + (hi - lo) * r.f64()
}

fn hm(r: &mut Rng, lo_h: f64, hi_h: f64) -> i64 {
    (uniform(r, lo_h, hi_h) * 60.0) as i64
}

/// Split a session by quick reconnects (gap 0.1–1 min) at `per_hour`.
fn with_reconnects(s: i64, e: i64, per_hour: f64, r: &mut Rng) -> Vec<(i64, i64)> {
    let mut out = vec![];
    let mut cur = s;
    let mut t = s;
    while t < e {
        t += 1;
        if t < e - 2 && r.bool(per_hour / 60.0) {
            out.push((cur, t));
            cur = t + 1;
            t = cur;
        }
    }
    if cur < e {
        out.push((cur, e));
    }
    out
}

fn sessions(role: Role, days: u32, r: &mut Rng) -> Vec<(i64, i64)> {
    let end = i64::from(days + 1) * 1440;
    let mut raw: Vec<(i64, i64)> = vec![];
    match role {
        Role::Iot => raw.push((0, end)),
        Role::Phone => {
            // Home overnight; out for the day on most days; sometimes an evening outing.
            let mut start = 0;
            for d in 0..=i64::from(days) {
                let base = d * 1440;
                if r.bool(0.75) {
                    let leave = base + hm(r, 7.5, 9.0);
                    let back = base + hm(r, 16.5, 19.5);
                    raw.push((start, leave));
                    start = back;
                }
                if r.bool(0.3) {
                    let out = (base + hm(r, 19.5, 21.0)).max(start + 30);
                    let back = out + hm(r, 1.0, 3.0);
                    raw.push((start, out));
                    start = back;
                }
            }
            raw.push((start, end));
        }
        Role::Laptop => {
            for d in 0..=i64::from(days) {
                let base = d * 1440;
                if r.bool(0.8) {
                    raw.push((base + hm(r, 7.0, 10.0), base + hm(r, 12.0, 14.0)));
                }
                if r.bool(0.8) {
                    raw.push((base + hm(r, 14.0, 18.0), base + hm(r, 21.0, 24.0)));
                }
            }
        }
        Role::Tablet => {
            for d in 0..=i64::from(days) {
                if r.bool(0.7) {
                    let base = d * 1440;
                    raw.push((base + hm(r, 18.0, 20.0), base + hm(r, 21.0, 23.0)));
                }
            }
        }
    }
    let per_hour = match role {
        Role::Phone => 0.04,
        Role::Laptop | Role::Tablet => 0.03,
        _ => 0.0,
    };
    raw.into_iter().filter(|(s, e)| e > s).flat_map(|(s, e)| with_reconnects(s, e, per_hour, r)).collect()
}

fn pick_scheme(cfg: &Config, r: &mut Rng) -> Scheme {
    *r.weighted(&[(Scheme::PerSsid, cfg.schemes.0), (Scheme::PerConnect, cfg.schemes.1), (Scheme::Daily, cfg.schemes.2)])
}

fn phone(owner: &str, cfg: &Config, model: &str, r: &mut Rng) -> (Os, Option<String>) {
    if r.bool(cfg.android_share) {
        let host = match r.f64() {
            x if x < 0.5 => None,
            x if x < 0.8 => Some(model.to_string()),
            _ => Some(format!("android-{:016x}", r.next_u64())),
        };
        (Os::Android, host)
    } else {
        let host = if r.bool(cfg.generic_hostname_p) { "iPhone".to_string() } else { format!("{owner}s-iPhone") };
        (Os::Ios, Some(host))
    }
}

fn household(cfg: &Config, rng: &Rng) -> Vec<Device> {
    let mut r = rng.fork(SALT_HOUSE);
    let mut devs = vec![];
    let shared_model = ANDROID_MODELS[r.range(0, ANDROID_MODELS.len() as u64 - 1) as usize];
    for (i, owner) in NAMES.iter().copied().enumerate().take(cfg.residents as usize) {
        let mut dr = rng.fork(SALT_HOUSE + 1 + i as u64);
        let model = if dr.bool(cfg.shared_model_p) { shared_model } else { *dr.pick(&ANDROID_MODELS) };
        let (os, hostname) = phone(owner, cfg, model, &mut dr);
        let scheme = pick_scheme(cfg, &mut dr);
        devs.push(Device { os, scheme, hostname, class: "phone", sessions: sessions(Role::Phone, cfg.days, &mut dr) });
        if dr.bool(cfg.laptop_p) {
            let mac_like = dr.bool(0.5);
            let (os, hostname) = if mac_like {
                (Os::Mac, Some(format!("{owner}s-MacBook-Pro")))
            } else {
                (Os::Windows, Some(format!("DESKTOP-{:07X}", dr.next_u64() & 0x0FFF_FFFF)))
            };
            let scheme = if dr.bool(cfg.laptop_randomized_p) { pick_scheme(cfg, &mut dr) } else { Scheme::Global };
            devs.push(Device { os, scheme, hostname, class: "laptop", sessions: sessions(Role::Laptop, cfg.days, &mut dr) });
        }
        if dr.bool(cfg.tablet_p) {
            let scheme = pick_scheme(cfg, &mut dr);
            devs.push(Device {
                os: Os::Ios,
                scheme,
                hostname: Some(if dr.bool(cfg.generic_hostname_p) { "iPad".into() } else { format!("{owner}s-iPad") }),
                class: "tablet",
                sessions: sessions(Role::Tablet, cfg.days, &mut dr),
            });
        }
    }
    for i in 0..cfg.iot {
        let mut dr = rng.fork(SALT_HOUSE + 100 + u64::from(i));
        devs.push(Device {
            os: Os::Iot,
            scheme: Scheme::Global,
            hostname: dr.bool(0.5).then(|| format!("ESP_{:06X}", dr.next_u64() & 0xFF_FFFF)),
            class: "iot",
            sessions: sessions(Role::Iot, cfg.days, &mut dr),
        });
    }
    // Guests: up to three visits a day, 1–4 h in the afternoon or evening, each a different phone.
    let mut gr = rng.fork(SALT_HOUSE + 500);
    let mut g = 0;
    for d in 0..i64::from(cfg.days) {
        for _ in 0..3 {
            if !gr.bool(cfg.guests_per_day / 3.0) {
                continue;
            }
            let owner = NAMES[(cfg.residents as usize + g) % NAMES.len()];
            let model = if gr.bool(cfg.shared_model_p) { shared_model } else { *gr.pick(&ANDROID_MODELS) };
            let (os, hostname) = phone(owner, cfg, model, &mut gr);
            let s = d * 1440 + hm(&mut gr, 12.0, 20.0);
            let e = s + hm(&mut gr, 1.0, 4.0);
            devs.push(Device { os, scheme: Scheme::PerSsid, hostname, class: "phone", sessions: vec![(s, e)] });
            g += 1;
        }
    }
    devs
}

fn os_fields(os: Os) -> (Option<&'static str>, Option<&'static str>, Vec<&'static str>, Vec<u16>, u8) {
    match os {
        Os::Ios => (Some("1,121,3,6,15,108,114,119,252,95,44,46"), None, vec!["_companion-link._tcp", "_apple-mobdev2._tcp"], vec![62078], 64),
        Os::Android => (Some("1,3,6,15,26,28,51,58,59,43,114,108"), Some("android-dhcp-14"), vec![], vec![], 64),
        Os::Mac => (Some("1,121,3,6,15,108,114,119,252,95,44,46"), None, vec!["_companion-link._tcp", "_airplay._tcp", "_raop._tcp"], vec![22], 64),
        Os::Windows => (Some("1,3,6,15,31,33,43,44,46,47,119,121,249,252"), Some("MSFT 5.0"), vec![], vec![135, 139, 445], 128),
        Os::Iot => (Some("1,3,28,6,15,44,46,47,31,33,121,43"), None, vec![], vec![80], 255),
    }
}

/// Records with their truth device (index into `devs`) and scheme.
fn records(devs: &[Device], cfg: &Config, start: DateTime<Utc>, rng: &Rng) -> Vec<(Record, usize)> {
    let midnight = start - Duration::minutes(i64::from(start.hour()) * 60 + i64::from(start.minute()));
    let win = (
        i64::from(start.hour()) * 60 + i64::from(start.minute()),
        i64::from(start.hour()) * 60 + i64::from(start.minute()) + i64::from(cfg.days) * 1440,
    );
    let mut out = vec![];
    let mut n = 0;
    for (di, d) in devs.iter().enumerate() {
        let mut r = rng.fork(SALT_OBS + di as u64);
        // MAC per session.
        let oui = match d.os {
            Os::Ios | Os::Mac => "f0:99:bf",
            Os::Android => "a4:50:46",
            Os::Windows => "3c:22:fb",
            Os::Iot => "50:02:91",
        };
        let vendor = match d.os {
            Os::Ios | Os::Mac => "Apple",
            Os::Android => "Samsung",
            Os::Windows => "Intel",
            Os::Iot => "Espressif",
        };
        let mut mac = if d.scheme == Scheme::Global { r.mac_with_oui(oui) } else { r.random_mac() };
        let mut last_rot = d.sessions.first().map_or(0, |s| s.0);
        let mut by_mac: Vec<(String, i64, i64)> = vec![];
        for (k, (s, e)) in d.sessions.iter().enumerate() {
            let rotate = match d.scheme {
                Scheme::PerConnect => k > 0,
                Scheme::Daily => s - last_rot >= 1440,
                _ => false,
            };
            if rotate {
                mac = r.random_mac();
                last_rot = *s;
            }
            let (s, e) = ((*s).max(win.0), (*e).min(win.1));
            if e <= s {
                continue;
            }
            match by_mac.last_mut() {
                Some(x) if x.0 == mac => x.2 = e,
                _ => by_mac.push((mac.clone(), s, e)),
            }
        }
        let (dhcp, vc, services, ports, ttl) = os_fields(d.os);
        for (mac, s, e) in by_mac {
            let first = s + r.range(0, 3) as i64;
            let last = (e - r.range(0, 8) as i64).max(first);
            let dhcp_seen = r.bool(cfg.dhcp_seen_p);
            let announces = matches!(d.os, Os::Ios | Os::Mac) && r.bool(cfg.mdns_p);
            let scanned = !ports.is_empty() && r.bool(cfg.port_scan_p) && (d.os != Os::Ios || r.bool(0.5));
            let class = if !r.bool(cfg.class_p) {
                None
            } else if r.bool(cfg.class_err_p) {
                Some((*r.pick(&["phone", "tablet", "laptop", "iot", "unknown"])).to_string())
            } else {
                Some(d.class.to_string())
            };
            let randomized = d.scheme != Scheme::Global;
            out.push((
                Record {
                    device_id: format!("rec-{n:04}"),
                    label: format!("{} ({mac})", d.hostname.clone().filter(|_| dhcp_seen).unwrap_or_else(|| "unnamed".into())),
                    mac: Some(mac.clone()),
                    mac_randomized: randomized,
                    hostname: if dhcp_seen { d.hostname.clone() } else { None },
                    dhcp_params: dhcp_seen.then(|| dhcp.map(str::to_string)).flatten(),
                    vendor_class: dhcp_seen.then(|| vc.map(str::to_string)).flatten(),
                    mdns_names: if announces { d.hostname.iter().map(|h| format!("{h}.local")).collect() } else { vec![] },
                    services: if announces { services.iter().map(|s| (*s).to_string()).collect() } else { vec![] },
                    open_ports: if scanned { ports.iter().copied().collect() } else { BTreeSet::new() },
                    ttl: r.bool(cfg.ttl_p).then_some(ttl),
                    vendor: (!randomized).then(|| vendor.to_string()),
                    device_class: class,
                    first_seen: midnight + Duration::minutes(first),
                    last_seen: midnight + Duration::minutes(last),
                },
                di,
            ));
            n += 1;
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Scoring.
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Default, Clone)]
struct Pairs {
    truth: u64,
    pred: u64,
    tp: u64,
}

impl Pairs {
    fn prf(&self) -> (f64, f64, f64) {
        let p = if self.pred == 0 { f64::NAN } else { self.tp as f64 / self.pred as f64 };
        let r = if self.truth == 0 { f64::NAN } else { self.tp as f64 / self.truth as f64 };
        let f = if p + r > 0.0 { 2.0 * p * r / (p + r) } else { 0.0 };
        (p, r, f)
    }
}

#[derive(Debug, Default, Clone)]
struct Tally {
    direct: Pairs,
    direct_possible: Pairs,
    closure: Pairs,
    /// Closure over Link and Possible decisions (still refusing concurrent merges).
    closure_possible: Pairs,
    /// Same-device pairs whose records share a distinctive name (hostname or mDNS): the "easy" pairs.
    named: Pairs,
    candidate_truth: u64,
    b3: Vec<f64>,
    conf: Vec<f64>,
    correct: Vec<bool>,
    /// scheme → closure pairs
    by_scheme: BTreeMap<Scheme, Pairs>,
    /// os → closure pairs
    by_os: BTreeMap<Os, Pairs>,
    records: u64,
    devices: u64,
    candidates: u64,
    /// decision → (n, correct)
    by_decision: BTreeMap<&'static str, (u64, u64)>,
}

fn evaluate(recs: &[(Record, usize)], devs: &[Device], model: &FsModel, t: &mut Tally, calibrate: bool) {
    let rs: Vec<Record> = recs.iter().map(|(r, _)| r.clone()).collect();
    let links = id::link(&rs, model, &BTreeMap::new());
    let cl = id::clusters(&rs, &links);
    let promoted: Vec<_> = links
        .iter()
        .cloned()
        .map(|mut l| {
            if l.decision == LinkDecision::Possible {
                l.decision = LinkDecision::Link;
            }
            l
        })
        .collect();
    let clp = id::clusters(&rs, &promoted);
    let name_of = |r: &Record| -> BTreeSet<String> {
        r.hostname
            .iter()
            .chain(r.mdns_names.iter())
            .map(|n| n.to_ascii_lowercase().trim_end_matches(".local").to_string())
            .filter(|n| n != "iphone" && n != "ipad" && !ANDROID_MODELS.iter().any(|m| m.eq_ignore_ascii_case(n)))
            .collect()
    };
    let direct: BTreeSet<(String, String)> =
        links.iter().filter(|l| l.decision == LinkDecision::Link).map(|l| (l.a_device_id.clone(), l.b_device_id.clone())).collect();
    let possible: BTreeSet<(String, String)> = links.iter().map(|l| (l.a_device_id.clone(), l.b_device_id.clone())).collect();
    t.records += rs.len() as u64;
    t.devices += recs.iter().map(|(_, d)| *d).collect::<BTreeSet<_>>().len() as u64;
    for i in 0..rs.len() {
        for j in i + 1..rs.len() {
            let (a, b) = (&rs[i], &rs[j]);
            let same = recs[i].1 == recs[j].1;
            let key =
                if a.device_id <= b.device_id { (a.device_id.clone(), b.device_id.clone()) } else { (b.device_id.clone(), a.device_id.clone()) };
            let d = direct.contains(&key);
            let dp = possible.contains(&key);
            let c = cl[&a.device_id] == cl[&b.device_id];
            let cp = clp[&a.device_id] == clp[&b.device_id];
            for (p, pred) in [(&mut t.direct, d), (&mut t.direct_possible, dp), (&mut t.closure, c), (&mut t.closure_possible, cp)] {
                p.truth += u64::from(same);
                p.pred += u64::from(pred);
                p.tp += u64::from(same && pred);
            }
            if same && name_of(a).intersection(&name_of(b)).next().is_some() {
                t.named.truth += 1;
                t.named.tp += u64::from(c);
            }
            if same {
                let dev = &devs[recs[i].1];
                for p in [t.by_scheme.entry(dev.scheme).or_default(), t.by_os.entry(dev.os).or_default()] {
                    p.truth += 1;
                    p.tp += u64::from(c);
                }
            } else if c {
                for di in [recs[i].1, recs[j].1] {
                    let dev = &devs[di];
                    t.by_scheme.entry(dev.scheme).or_default().pred += 1;
                    t.by_os.entry(dev.os).or_default().pred += 1;
                }
            }
            if let Some(l) = id::compare(a, b, model) {
                t.candidates += 1;
                t.candidate_truth += u64::from(same);
                if calibrate {
                    t.conf.push(l.probability);
                    t.correct.push(same);
                    let k = match l.decision {
                        LinkDecision::Link => "link",
                        LinkDecision::Possible => "possible",
                        LinkDecision::NonLink => "non_link",
                    };
                    let e = t.by_decision.entry(k).or_default();
                    e.0 += 1;
                    e.1 += u64::from(same == (l.decision != LinkDecision::NonLink));
                }
            }
        }
    }
    let truth: Vec<String> = recs.iter().map(|(_, d)| d.to_string()).collect();
    let pred: Vec<String> = rs.iter().map(|r| cl[&r.device_id].clone()).collect();
    t.b3.push(clustering::b_cubed(&truth, &pred).2);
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

fn mean(v: &[f64]) -> f64 {
    if v.is_empty() { f64::NAN } else { v.iter().sum::<f64>() / v.len() as f64 }
}

fn os_name(o: Os) -> &'static str {
    match o {
        Os::Ios => "iOS-like",
        Os::Android => "Android-like",
        Os::Mac => "macOS-like",
        Os::Windows => "Windows-like",
        Os::Iot => "IoT",
    }
}

/// Run the identity experiment.
pub fn run(m: &ExperimentManifest, progress: Progress<'_>) -> Result<Outcome, String> {
    let cfg = config(m);
    let root = Rng::new(m.seed);
    let reps = m.replicates.max(1);
    let variants = ["EM-fitted", "default m/u (no EM)"];
    let mut tallies = vec![Tally::default(); variants.len()];
    // field → (Σ m, Σ u, fits)
    let mut fitted: BTreeMap<String, (f64, f64, u64)> = BTreeMap::new();
    let mut prev_sum = 0.0;
    let mut fits = 0u64;
    for r in 0..reps {
        progress("identity", u64::from(r), u64::from(reps));
        let rr = root.fork(u64::from(r));
        let devs = household(&cfg, &rr);
        let recs = records(&devs, &cfg, m.start, &rr);
        let rs: Vec<Record> = recs.iter().map(|(x, _)| x.clone()).collect();
        let mut model = FsModel::default();
        id::fit_em(&rs, &mut model, cfg.em_iterations);
        if model.fitted_pairs > 0 {
            fits += 1;
            prev_sum += model.prevalence;
            for (k, p) in &model.fields {
                let e = fitted.entry(k.clone()).or_default();
                e.0 += p.m;
                e.1 += p.u;
                e.2 += 1;
            }
        }
        evaluate(&recs, &devs, &model, &mut tallies[0], true);
        evaluate(&recs, &devs, &FsModel::default(), &mut tallies[1], false);
    }
    progress("identity", u64::from(reps), u64::from(reps));

    let t = &tallies[0];
    let mut metrics = vec![];
    let (dp, dr, df) = t.direct.prf();
    let (cp, cr, cf) = t.closure.prf();
    let (_, pr, _) = t.direct_possible.prf();
    let ci = |k: u64, n: u64| (n > 0).then(|| intervals::wilson(k, n, 1.96));
    metrics.push(metric("pairwise_precision", cp, t.closure.pred, ci(t.closure.tp, t.closure.pred), &[]));
    metrics.push(metric("pairwise_recall", cr, t.closure.truth, ci(t.closure.tp, t.closure.truth), &[]));
    metrics.push(metric("pairwise_f1", cf, t.closure.truth, None, &[]));
    metrics.push(metric("direct_link_precision", dp, t.direct.pred, ci(t.direct.tp, t.direct.pred), &[]));
    metrics.push(metric("direct_link_recall", dr, t.direct.truth, ci(t.direct.tp, t.direct.truth), &[]));
    metrics.push(metric("direct_link_f1", df, t.direct.truth, None, &[]));
    metrics.push(metric("link_or_possible_recall", pr, t.direct_possible.truth, None, &[]));
    metrics.push(metric("pairwise_f1_incl_possible", t.closure_possible.prf().2, t.closure_possible.truth, None, &[]));
    metrics.push(metric("named_pair_recall", t.named.tp as f64 / t.named.truth.max(1) as f64, t.named.truth, None, &[]));
    metrics.push(metric("bcubed_f1", mean(&t.b3), t.b3.len() as u64, None, &[]));
    metrics.push(metric("blocking_recall", t.candidate_truth as f64 / t.direct.truth.max(1) as f64, t.direct.truth, None, &[]));
    if !t.conf.is_empty() {
        metrics.push(metric("ece", calibration::ece(&t.conf, &t.correct, 10), t.conf.len() as u64, None, &[]));
    }
    for (v, x) in variants.iter().zip(&tallies).skip(1) {
        let (_, _, f) = x.closure.prf();
        metrics.push(metric("pairwise_f1", f, x.closure.truth, None, &[("model", v)]));
        metrics.push(metric("bcubed_f1", mean(&x.b3), x.b3.len() as u64, None, &[("model", v)]));
    }
    let calibration_bins = calibration::reliability(&t.conf, &t.correct, 10);

    let mut tables = vec![];
    tables.push(ResultTable {
        title: "Pairwise scores (same-device record pairs; closure = clusters from Link decisions, refusing merges of concurrently present records)"
            .into(),
        columns: ["model", "scope", "truth pairs", "predicted pairs", "precision", "recall", "F1"].map(String::from).to_vec(),
        rows: variants
            .iter()
            .zip(&tallies)
            .flat_map(|(v, x)| {
                [
                    ("closure (clusters)", &x.closure),
                    ("closure incl. Possible", &x.closure_possible),
                    ("direct Link pairs", &x.direct),
                    ("direct Link + Possible", &x.direct_possible),
                ]
                .map(|(s, p)| {
                    let (a, b, c) = p.prf();
                    vec![(*v).to_string(), s.to_string(), p.truth.to_string(), p.pred.to_string(), f3(a), f3(b), f3(c)]
                })
            })
            .collect(),
    });
    let breakdown = |title: &str, rows: Vec<(String, &Pairs)>| ResultTable {
        title: title.into(),
        columns: ["group", "truth pairs", "recall", "false pairs touching group"].map(String::from).to_vec(),
        rows: rows
            .into_iter()
            .map(|(g, p)| vec![g, p.truth.to_string(), f3(if p.truth == 0 { f64::NAN } else { p.tp as f64 / p.truth as f64 }), p.pred.to_string()])
            .collect(),
    };
    tables.push(breakdown("Closure recall by rotation scheme (EM-fitted)", t.by_scheme.iter().map(|(k, p)| (k.name().to_string(), p)).collect()));
    tables.push(breakdown("Closure recall by OS family (EM-fitted)", t.by_os.iter().map(|(k, p)| (os_name(*k).to_string(), p)).collect()));
    tables.push(ResultTable {
        title: "Decision tiers over all candidate pairs (correct = Link/Possible on a true pair, NonLink on a false pair)".into(),
        columns: ["decision", "pairs", "correct", "accuracy"].map(String::from).to_vec(),
        rows: t
            .by_decision
            .iter()
            .map(|(k, (n, c))| vec![(*k).to_string(), n.to_string(), c.to_string(), f3(*c as f64 / (*n).max(1) as f64)])
            .collect(),
    });
    let d = FsModel::default();
    tables.push(ResultTable {
        title: format!("EM-fitted m/u (mean over {fits} fit(s); mean prevalence {:.3}) vs defaults", prev_sum / fits.max(1) as f64),
        columns: ["field", "default m", "default u", "fitted m", "fitted u", "agree weight (bits)", "disagree weight (bits)"]
            .map(String::from)
            .to_vec(),
        rows: id::FIELDS
            .iter()
            .map(|f| {
                let dp = d.fields[*f];
                let (m, u) = fitted.get(*f).map_or((f64::NAN, f64::NAN), |(m, u, k)| (m / *k as f64, u / *k as f64));
                vec![
                    (*f).to_string(),
                    f3(dp.m),
                    f3(dp.u),
                    f3(m),
                    f3(u),
                    format!("{:.2}", (m / u).log2()),
                    format!("{:.2}", ((1.0 - m) / (1.0 - u)).log2()),
                ]
            })
            .collect(),
    });
    let notes = vec![
        format!(
            "{reps} simulated household(s) × {} day(s): {} residents, {} IoT, ~{} guest visit(s)/day; {} records of {} devices; {} candidate pairs after blocking, {} of them true.",
            cfg.days, cfg.residents, cfg.iot, cfg.guests_per_day, t.records, t.devices, t.candidates, t.candidate_truth
        ),
        "Truth pairs = every pair of records of the same physical device. 'pairwise_*' (headline) scores the clusters induced by Link decisions (transitive closure, refusing merges of concurrently present records); 'direct_link_*' scores the proposed Link pairs themselves (non-adjacent records of one device are often only joined through the chain).".into(),
        "Acceptance target (plan §9b): pairwise F1 ≥ 0.9 under rotation scenarios.".into(),
        "blocking_recall = share of truth pairs that the blocking rule lets through (a ceiling on direct recall). named_pair_recall = closure recall on same-device pairs whose records share a distinctive hostname/mDNS name (not iPhone/iPad or a phone model name): the pairs with identifying evidence.".into(),
        "Calibration: Match probability of every candidate pair vs truth (EM-fitted model).".into(),
    ];
    let mut algorithms = BTreeMap::new();
    algorithms.insert(id::ALGORITHM.0.to_string(), id::ALGORITHM.1.to_string());
    Ok(Outcome { metrics, calibration: calibration_bins, tables, notes, algorithms })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::experiments::{output_hash, presets};

    fn preset(name: &str) -> ExperimentManifest {
        presets().into_iter().find(|p| p.name.starts_with(name)).unwrap()
    }

    #[test]
    fn records_follow_rotation_schemes() {
        let cfg = Config { days: 3, residents: 4, ..Config::default() };
        let start = preset("identity-rotation").start;
        let rng = Rng::new(11);
        let devs = household(&cfg, &rng);
        let recs = records(&devs, &cfg, start, &rng);
        for (di, d) in devs.iter().enumerate() {
            let mine: Vec<&Record> = recs.iter().filter(|(_, x)| *x == di).map(|(r, _)| r).collect();
            if matches!(d.scheme, Scheme::Global | Scheme::PerSsid) {
                assert!(mine.len() <= 1, "device {di} has {} records", mine.len());
            }
            // One device never holds two MACs at the same time.
            for w in mine.windows(2) {
                assert!(w[0].last_seen <= w[1].first_seen, "device {di}");
            }
            for r in &mine {
                assert!(r.first_seen <= r.last_seen);
                assert_eq!(r.mac_randomized, d.scheme != Scheme::Global);
            }
        }
        assert!(devs.iter().any(|d| d.scheme == Scheme::PerConnect));
    }

    #[test]
    fn rotation_preset_is_reproducible() {
        let mut m = preset("identity-rotation");
        m.replicates = 3;
        let a = run(&m, &mut |_, _, _| {}).unwrap();
        assert_eq!(output_hash(&a), output_hash(&run(&m, &mut |_, _, _| {}).unwrap()));
        m.seed = 5;
        assert_ne!(output_hash(&a), output_hash(&run(&m, &mut |_, _, _| {}).unwrap()));
        let f1 = a.metrics.iter().find(|x| x.name == "pairwise_f1" && x.params.is_empty()).unwrap().value;
        assert!(f1 > 0.5, "pairwise F1 {f1}");
    }
}
