//! Presence experiment (Phase 9): simulated household beacon streams → `nc_engine::presence` → metrics.
//!
//! One replicate = one household AP observed for `hours` simulated hours. Devices (phones, laptops, always-on IoT)
//! associate and disassociate on a day/night schedule drawn from the manifest's seed; some rotate their MAC on
//! every (re)connect. Every 2 s the observer reads the connected BSS's latest beacon: BSS Load station count
//! (true associated count incl. this computer, plus noise) and TIM AIDs of sleeping stations with buffered
//! frames. The real tracker, attribution and device-count code run on those reads and are scored against truth.
//!
//! Truth is the **association** timeline as the AP sees it. A phone that walks out of range is disassociated by
//! the AP only after its idle timeout; that physical-vs-association lag is not modelled here.
//!
//! Parameters (all optional; defaults in [`Config::default`]):
//! - generator: `hours`, `devices` (Wi-Fi household devices, excl. this computer), `wired`, `rotating_share`
//! - visibility: `glitch_p`, `glitch_run_p`, `probe_response_p`, `bss_load_missing_p`, `stale_p`, `refresh_s`,
//!   `transient_per_hour`, `dhcp_p`, `last_seen_p`, `distractors_per_hour`, `sweep_rounds`, `sweep_q_scale`,
//!   `passive_p`, `checkpoint_min`
use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration, Timelike, Utc};
use nc_engine::presence::{self as pe, PresenceConfig, PresenceTracker, Sighting};
use nc_model::{ExperimentManifest, MetricValue, PresenceEvent, PresenceEventKind, RadioSample, ResultTable};

use crate::experiments::{Outcome, Progress};
use crate::metrics::{calibration, intervals};
use crate::rng::Rng;

const SAMPLE_MS: i64 = 2_000;
/// A predicted event matches a truth event of the same direction within ±10 s.
const MATCH_MS: i64 = 10_000;
const BSSID: &str = "20:0c:86:5a:00:01";
const SALT_HOUSE: u64 = 0x9E5E_0000;
const SALT_NOISE: u64 = 0x9015_0000;
const SALT_SIGHT: u64 = 0x5167_0000;
const SALT_COUNT: u64 = 0xC0C0_0000;

#[derive(Debug, Clone, PartialEq)]
pub struct Config {
    pub hours: u32,
    pub devices: u32,
    pub wired: u32,
    pub rotating_share: f64,
    /// Per read: the station count is off by ±1 for one read.
    pub glitch_p: f64,
    /// Given a glitch, probability it persists for a second read (defeats a 2-read debounce).
    pub glitch_run_p: f64,
    /// Per read: the entry is a probe response (no TIM; BSS Load still present).
    pub probe_response_p: f64,
    pub bss_load_missing_p: f64,
    /// Per read: the entry is stale (age 5–30 s; content from that time).
    pub stale_p: f64,
    /// The AP refreshes the advertised BSS Load count only every `refresh_s` seconds (0 = every beacon).
    pub refresh_s: i64,
    /// Short associations (3–12 s: failed auth, roaming bounce) per hour; not presence in the truth.
    pub transient_per_hour: f64,
    pub dhcp_p: f64,
    pub last_seen_p: f64,
    pub distractors_per_hour: f64,
    pub sweep_rounds: u32,
    pub sweep_q_scale: f64,
    pub passive_p: f64,
    pub checkpoint_min: i64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            hours: 24,
            devices: 6,
            wired: 2,
            rotating_share: 0.5,
            glitch_p: 0.005,
            glitch_run_p: 0.0,
            probe_response_p: 0.02,
            bss_load_missing_p: 0.005,
            stale_p: 0.005,
            refresh_s: 0,
            transient_per_hour: 0.1,
            dhcp_p: 0.7,
            last_seen_p: 0.5,
            distractors_per_hour: 1.0,
            sweep_rounds: 4,
            sweep_q_scale: 1.0,
            passive_p: 0.3,
            checkpoint_min: 30,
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
    Config {
        hours: num(g, "hours", f64::from(d.hours)).clamp(1.0, 24.0 * 14.0) as u32,
        devices: num(g, "devices", f64::from(d.devices)).clamp(1.0, 200.0) as u32,
        wired: num(g, "wired", f64::from(d.wired)).clamp(0.0, 200.0) as u32,
        rotating_share: prob(g, "rotating_share", d.rotating_share),
        glitch_p: prob(v, "glitch_p", d.glitch_p),
        glitch_run_p: prob(v, "glitch_run_p", d.glitch_run_p),
        probe_response_p: prob(v, "probe_response_p", d.probe_response_p),
        bss_load_missing_p: prob(v, "bss_load_missing_p", d.bss_load_missing_p),
        stale_p: prob(v, "stale_p", d.stale_p),
        refresh_s: num(v, "refresh_s", d.refresh_s as f64).clamp(0.0, 60.0) as i64,
        transient_per_hour: num(v, "transient_per_hour", d.transient_per_hour).clamp(0.0, 60.0),
        dhcp_p: prob(v, "dhcp_p", d.dhcp_p),
        last_seen_p: prob(v, "last_seen_p", d.last_seen_p),
        distractors_per_hour: num(v, "distractors_per_hour", d.distractors_per_hour).clamp(0.0, 600.0),
        sweep_rounds: num(v, "sweep_rounds", f64::from(d.sweep_rounds)).clamp(0.0, 20.0) as u32,
        sweep_q_scale: num(v, "sweep_q_scale", d.sweep_q_scale).clamp(0.0, 2.0),
        passive_p: prob(v, "passive_p", d.passive_p),
        checkpoint_min: num(v, "checkpoint_min", d.checkpoint_min as f64).clamp(1.0, 24.0 * 60.0) as i64,
    }
}

// ---------------------------------------------------------------------------------------------
// Household truth.
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Class {
    Phone,
    Laptop,
    Iot,
}

impl Class {
    fn name(self) -> &'static str {
        match self {
            Class::Phone => "phone",
            Class::Laptop => "laptop",
            Class::Iot => "iot",
        }
    }
    /// Per-read probability that a sleeping station of this class has buffered frames (TIM bit set).
    fn tim_p(self) -> f64 {
        match self {
            Class::Phone => 0.15,
            Class::Laptop => 0.05,
            Class::Iot => 0.3,
        }
    }
    /// Per-round probability of answering an active sweep (before `sweep_q_scale`).
    fn sweep_q(self) -> f64 {
        match self {
            Class::Phone => 0.5,
            Class::Laptop => 0.85,
            Class::Iot => 0.35,
        }
    }
    /// Quick reconnects (leave + join within 5–60 s) per present hour.
    fn reconnect_per_hour(self) -> f64 {
        match self {
            Class::Phone => 0.08,
            Class::Laptop => 0.04,
            Class::Iot => 0.02,
        }
    }
    /// Departure rate per hour while associated, by local hour of day.
    fn leave_per_hour(self, h: f64) -> f64 {
        match self {
            Class::Phone if (7.0..9.0).contains(&h) => 0.6,
            Class::Phone if (9.0..17.0).contains(&h) => 0.2,
            Class::Phone if (17.0..22.0).contains(&h) => 0.25,
            Class::Phone => 0.02,
            Class::Laptop if !(1.0..22.0).contains(&h) => 0.5,
            Class::Laptop if (8.0..9.0).contains(&h) => 0.3,
            Class::Laptop => 0.06,
            Class::Iot => 0.0,
        }
    }
    /// Arrival rate per hour while away, by local hour of day.
    fn arrive_per_hour(self, h: f64) -> f64 {
        match self {
            Class::Phone if h < 7.0 => 0.1,
            Class::Phone if h < 12.0 => 0.3,
            Class::Phone if h < 17.0 => 0.4,
            Class::Phone if h < 21.0 => 1.0,
            Class::Phone => 0.8,
            Class::Laptop if (7.0..10.0).contains(&h) => 0.8,
            Class::Laptop if (10.0..22.0).contains(&h) => 0.4,
            Class::Laptop => 0.03,
            Class::Iot => 1.0,
        }
    }
    fn home_at_start(self, h: f64) -> f64 {
        match self {
            Class::Phone if (8.0..17.0).contains(&h) => 0.35,
            Class::Phone => 0.85,
            Class::Laptop if (9.0..22.0).contains(&h) => 0.6,
            Class::Laptop => 0.3,
            Class::Iot => 1.0,
        }
    }
}

#[derive(Debug, Clone)]
struct Device {
    id: String,
    class: Class,
    hostname: Option<String>,
}

/// One association change (ms since the run start).
#[derive(Debug, Clone)]
struct TruthEvent {
    t: i64,
    dev: usize,
    join: bool,
    /// Join half of a quick reconnect (the leave just before it is a plain leave).
    rejoin: bool,
    mac: String,
    aid: u16,
}

struct Household {
    devices: Vec<Device>,
    wired: Vec<String>,
    initial: Vec<bool>,
    initial_aids: BTreeMap<usize, u16>,
    /// Sorted by (t, dev).
    events: Vec<TruthEvent>,
    /// (t, associated count incl. this computer) after each change, starting at t = 0.
    history: Vec<(i64, u16)>,
}

impl Household {
    fn count_at(&self, t: i64) -> u16 {
        let i = self.history.partition_point(|x| x.0 <= t);
        self.history[i.saturating_sub(1)].1
    }

    fn present_at(&self, dev: usize, t: i64) -> bool {
        self.events.iter().take_while(|e| e.t <= t).filter(|e| e.dev == dev).last().map_or(self.initial[dev], |e| e.join)
    }
}

fn hour_of_day(start: DateTime<Utc>, ms: i64) -> f64 {
    let h0 = f64::from(start.hour()) + f64::from(start.minute()) / 60.0;
    (h0 + ms as f64 / 3_600_000.0).rem_euclid(24.0)
}

fn new_mac(class: Class, rotating: bool, rng: &mut Rng) -> String {
    if rotating {
        return rng.random_mac();
    }
    rng.mac_with_oui(match class {
        Class::Phone => "f0:99:bf",
        Class::Laptop => "3c:22:fb",
        Class::Iot => "50:02:91",
    })
}

fn household(cfg: &Config, start: DateTime<Utc>, rng: &Rng) -> Household {
    let n = cfg.devices as usize;
    let phones = (n * 2).div_ceil(5);
    let iot = ((n * 3 + 5) / 10).min(n - phones);
    let laptops = n - phones - iot;
    let total_ms = i64::from(cfg.hours) * 3_600_000;
    let h0 = hour_of_day(start, 0);
    let mut devices = vec![];
    let mut initial = vec![];
    let mut events = vec![];
    for i in 0..n {
        let class = if i < phones {
            Class::Phone
        } else if i < phones + laptops {
            Class::Laptop
        } else {
            Class::Iot
        };
        let mut r = rng.fork(SALT_HOUSE + i as u64);
        let rotating = class != Class::Iot && r.bool(cfg.rotating_share);
        let hostname = r.bool(0.7).then(|| format!("{}-{i}", class.name()));
        let d = Device { id: format!("{}-{i}", class.name()), class, hostname };
        let mut present = r.bool(class.home_at_start(h0));
        initial.push(present);
        let mut mac = new_mac(class, rotating, &mut r);
        let mut back_after = 0i64;
        let mut busy_until = 0i64;
        for m in 0..i64::from(cfg.hours) * 60 {
            let t0 = m * 60_000;
            if t0 < busy_until {
                continue;
            }
            let t = t0 + r.range(0, 59_999) as i64;
            let h = hour_of_day(start, t0);
            let ev = |t: i64, join: bool, rejoin: bool, mac: &str| TruthEvent { t, dev: i, join, rejoin, mac: mac.to_string(), aid: 0 };
            if present {
                if r.bool(class.leave_per_hour(h) / 60.0) {
                    events.push(ev(t, false, false, &mac));
                    present = false;
                    back_after = t + 5 * 60_000;
                } else if r.bool(class.reconnect_per_hour() / 60.0) {
                    let gap = r.range(5_000, 60_000) as i64;
                    if t + gap < total_ms {
                        events.push(ev(t, false, false, &mac));
                        if rotating {
                            mac = new_mac(class, true, &mut r);
                        }
                        events.push(ev(t + gap, true, true, &mac));
                        busy_until = t + gap + 1;
                    }
                }
            } else if t >= back_after && r.bool(class.arrive_per_hour(h) / 60.0) {
                if rotating {
                    mac = new_mac(class, true, &mut r);
                }
                events.push(ev(t, true, false, &mac));
                present = true;
                busy_until = t + 1;
            }
        }
        devices.push(d);
    }
    events.sort_by_key(|e| (e.t, e.dev));
    // AIDs: this computer holds AID 1; the AP hands out the lowest free AID and reuses AIDs after a leave.
    let mut used: BTreeSet<u16> = BTreeSet::from([1]);
    let lowest_free = |used: &BTreeSet<u16>| (1..=2007u16).find(|a| !used.contains(a)).unwrap_or(2007);
    let mut aid_of: BTreeMap<usize, u16> = BTreeMap::new();
    for (i, p) in initial.iter().enumerate() {
        if *p {
            let a = lowest_free(&used);
            used.insert(a);
            aid_of.insert(i, a);
        }
    }
    let initial_aids = aid_of.clone();
    let mut count = 1 + initial.iter().filter(|p| **p).count() as u16;
    let mut history = vec![(0, count)];
    for e in &mut events {
        if e.join {
            let a = lowest_free(&used);
            used.insert(a);
            aid_of.insert(e.dev, a);
            e.aid = a;
            count += 1;
        } else {
            let a = aid_of.remove(&e.dev).unwrap_or(0);
            used.remove(&a);
            e.aid = a;
            count -= 1;
        }
        history.push((e.t, count));
    }
    let wired = (0..cfg.wired).map(|i| format!("wired-{i}")).collect();
    Household { devices, wired, initial, initial_aids, events, history }
}

// ---------------------------------------------------------------------------------------------
// Observations: beacon reads and sightings.
// ---------------------------------------------------------------------------------------------

fn at(start: DateTime<Utc>, ms: i64) -> DateTime<Utc> {
    start + Duration::milliseconds(ms)
}

fn samples(h: &Household, cfg: &Config, start: DateTime<Utc>, rng: &mut Rng) -> (Vec<RadioSample>, usize) {
    let total_ms = i64::from(cfg.hours) * 3_600_000;
    // Transient associations (not presence): (start, end).
    let mut transients = vec![];
    for m in 0..i64::from(cfg.hours) * 60 {
        if rng.bool(cfg.transient_per_hour / 60.0) {
            let s = m * 60_000 + rng.range(0, 59_999) as i64;
            transients.push((s, s + rng.range(3_000, 12_000) as i64));
        }
    }
    let refresh = cfg.refresh_s * 1_000;
    let mut assoc = h.initial_aids.clone();
    let mut ei = 0;
    let mut glitch_left = 0u32;
    let mut glitch_sign = 1i32;
    let mut out = Vec::with_capacity(usize::try_from(total_ms / SAMPLE_MS).unwrap_or(0));
    let advertised = |t: i64| -> u16 {
        let ta = if refresh > 0 { t - t.rem_euclid(refresh) } else { t };
        h.count_at(ta) + transients.iter().filter(|(s, e)| *s <= ta && ta < *e).count() as u16
    };
    let mut t = 0;
    while t < total_ms {
        while ei < h.events.len() && h.events[ei].t <= t {
            let e = &h.events[ei];
            if e.join {
                assoc.insert(e.dev, e.aid);
            } else {
                assoc.remove(&e.dev);
            }
            ei += 1;
        }
        let mut n = advertised(t);
        let glitch = if glitch_left > 0 {
            glitch_left -= 1;
            true
        } else if rng.bool(cfg.glitch_p) {
            glitch_sign = if rng.bool(0.5) { 1 } else { -1 };
            if rng.bool(cfg.glitch_run_p) {
                glitch_left = 1;
            }
            true
        } else {
            false
        };
        if glitch {
            n = (i32::from(n) + glitch_sign).max(1) as u16;
        }
        let (age_ms, n) = if rng.bool(cfg.stale_p) {
            let age = rng.range(5_001, 30_000) as i64;
            (age, advertised(t - age))
        } else {
            (rng.range(5, 1_500) as i64, n)
        };
        let stations = (!rng.bool(cfg.bss_load_missing_p)).then_some(n);
        let tim_present = !rng.bool(cfg.probe_response_p);
        let mut tim_aids = vec![];
        if tim_present {
            for (d, a) in &assoc {
                if rng.bool(h.devices[*d].class.tim_p()) {
                    tim_aids.push(*a);
                }
            }
            tim_aids.sort_unstable();
        }
        out.push(RadioSample {
            at: at(start, t),
            bssid: BSSID.into(),
            channel: 36,
            stations,
            utilization_pct: Some((2.0 + rng.f64() * 30.0).round() as f32),
            tim_aids,
            tim_present,
            dtim_period: Some(1),
            multicast_buffered: rng.bool(0.1),
            age_ms,
        });
        t += SAMPLE_MS;
    }
    (out, transients.len())
}

fn sightings(h: &Household, cfg: &Config, start: DateTime<Utc>, rng: &mut Rng) -> Vec<Sighting> {
    let mut out = vec![];
    let s = |t: i64, dev: &Device, mac: Option<&str>, appeared: bool, source: &str| Sighting {
        at: at(start, t),
        device_id: Some(dev.id.clone()),
        mac: mac.map(str::to_owned),
        hostname: dev.hostname.clone(),
        appeared,
        source: source.into(),
    };
    for e in &h.events {
        let d = &h.devices[e.dev];
        if e.join && rng.bool(cfg.dhcp_p) {
            out.push(s(e.t + rng.range(2_000, 40_000) as i64, d, Some(&e.mac), true, "dhcp"));
        } else if !e.join && rng.bool(cfg.last_seen_p) {
            out.push(s(e.t - rng.range(0, 600_000) as i64, d, Some(&e.mac), false, "arp"));
        }
    }
    // Distractors: present devices waking up (mDNS after sleep) or going quiet, and wired devices.
    let wired: Vec<Device> = h.wired.iter().map(|w| Device { id: w.clone(), class: Class::Iot, hostname: Some(w.clone()) }).collect();
    for m in 0..i64::from(cfg.hours) * 60 {
        if !rng.bool(cfg.distractors_per_hour / 60.0) {
            continue;
        }
        let t = m * 60_000 + rng.range(0, 59_999) as i64;
        let mut cands: Vec<&Device> = (0..h.devices.len()).filter(|d| h.present_at(*d, t)).map(|d| &h.devices[d]).collect();
        cands.extend(wired.iter());
        if cands.is_empty() {
            continue;
        }
        let d = *rng.pick(&cands);
        let appeared = rng.bool(0.5);
        out.push(s(t, d, None, appeared, if appeared { "mdns" } else { "arp" }));
    }
    out.sort_by_key(|x| x.at);
    out
}

// ---------------------------------------------------------------------------------------------
// Engine run and scoring.
// ---------------------------------------------------------------------------------------------

struct Pred {
    ev: PresenceEvent,
    /// ms since start of the event (first read with the new count) and of its emission (confirming read).
    t: i64,
    emitted: i64,
}

fn run_tracker(cfg: PresenceConfig, samples: &[RadioSample], sightings: &[Sighting], start: DateTime<Utc>) -> Vec<Pred> {
    let mut tr = PresenceTracker::new(cfg);
    let mut out = vec![];
    for s in samples {
        for mut ev in tr.push(s) {
            pe::attribute(&mut ev, sightings);
            out.push(Pred { t: (ev.at - start).num_milliseconds(), emitted: (s.at - start).num_milliseconds(), ev });
        }
    }
    out
}

/// Greedy one-to-one matching by |Δt| (a prediction whose count changed by k may absorb k truth events).
/// Returns, per prediction, the matched truth indices; per truth event, the matched prediction.
fn match_events(truth: &[TruthEvent], preds: &[Pred]) -> (Vec<Vec<usize>>, Vec<Option<usize>>) {
    let mut pairs = vec![];
    for (pi, p) in preds.iter().enumerate() {
        let up = p.ev.kind != PresenceEventKind::Leave;
        let lo = truth.partition_point(|e| e.t < p.t - MATCH_MS);
        for (ti, e) in truth.iter().enumerate().skip(lo) {
            if e.t > p.t + MATCH_MS {
                break;
            }
            if e.join == up {
                pairs.push(((p.t - e.t).abs(), pi, ti));
            }
        }
    }
    pairs.sort_unstable();
    let mut per_pred: Vec<Vec<usize>> = vec![vec![]; preds.len()];
    let mut per_truth = vec![None; truth.len()];
    for (_, pi, ti) in pairs {
        let cap = usize::from(preds[pi].ev.stations_before.abs_diff(preds[pi].ev.stations_after)).max(1);
        if per_truth[ti].is_none() && per_pred[pi].len() < cap {
            per_truth[ti] = Some(pi);
            per_pred[pi].push(ti);
        }
    }
    (per_pred, per_truth)
}

#[derive(Debug, Default, Clone)]
struct Tally {
    join: [u64; 4],
    leave: [u64; 4],
    rejoin: [u64; 4],
    false_events: u64,
    latency_s: Vec<f64>,
    timing_err_s: Vec<f64>,
    matched_pred: u64,
    attributed: u64,
    attributed_ok: u64,
    attributed_unmatched: u64,
    conf: Vec<f64>,
    correct: Vec<bool>,
    /// [truth AID in aids_added, matched truth joins, AIDs reported in aids_added, matched join predictions]
    aid_hint: [u64; 4],
    /// class → (truth events, detected, attributed, attributed correctly)
    per_class: BTreeMap<Class, [u64; 4]>,
    hours: f64,
}

/// Index layout of the join/leave/rejoin arrays: [truth, predicted, truth matched, predicted matched].
const T: usize = 0;
const P: usize = 1;
const TM: usize = 2;
const PM: usize = 3;

impl Tally {
    fn add(&mut self, h: &Household, preds: &[Pred], hours: f64) {
        self.hours += hours;
        let truth = &h.events;
        let (per_pred, per_truth) = match_events(truth, preds);
        for (ti, e) in truth.iter().enumerate() {
            let m = per_truth[ti].map(|pi| &preds[pi]);
            let arr = if e.join { &mut self.join } else { &mut self.leave };
            arr[T] += 1;
            if let Some(p) = m {
                arr[TM] += 1;
                self.latency_s.push((p.emitted - e.t) as f64 / 1000.0);
                self.timing_err_s.push((p.t - e.t) as f64 / 1000.0);
            }
            if e.rejoin {
                self.rejoin[T] += 1;
                if m.is_some_and(|p| p.ev.kind == PresenceEventKind::Rejoin) {
                    self.rejoin[TM] += 1;
                }
            }
            let c = self.per_class.entry(h.devices[e.dev].class).or_default();
            c[0] += 1;
            if let Some(p) = m {
                c[1] += 1;
                if let Some(id) = &p.ev.device_id {
                    c[2] += 1;
                    c[3] += u64::from(*id == h.devices[e.dev].id);
                }
            }
        }
        for (pi, p) in preds.iter().enumerate() {
            let ms = &per_pred[pi];
            let arr = if p.ev.kind == PresenceEventKind::Leave { &mut self.leave } else { &mut self.join };
            arr[P] += 1;
            let matched = !ms.is_empty();
            if matched {
                arr[PM] += 1;
                self.matched_pred += 1;
            } else {
                self.false_events += 1;
            }
            let is_rejoin_truth = ms.iter().any(|ti| truth[*ti].rejoin);
            if p.ev.kind == PresenceEventKind::Rejoin {
                self.rejoin[P] += 1;
                self.rejoin[PM] += u64::from(is_rejoin_truth);
            }
            let attr_ok = p.ev.device_id.as_ref().map(|id| ms.iter().any(|ti| h.devices[truth[*ti].dev].id == *id));
            match (attr_ok, matched) {
                (Some(ok), true) => {
                    self.attributed += 1;
                    self.attributed_ok += u64::from(ok);
                }
                (Some(_), false) => self.attributed_unmatched += 1,
                _ => {}
            }
            let kind_ok = p.ev.kind != PresenceEventKind::Rejoin || is_rejoin_truth;
            self.conf.push(p.ev.confidence);
            self.correct.push(matched && kind_ok && attr_ok.unwrap_or(true));
            if matched && p.ev.kind != PresenceEventKind::Leave {
                self.aid_hint[2] += p.ev.aids_added.len() as u64;
                self.aid_hint[3] += 1;
                for ti in ms {
                    self.aid_hint[1] += 1;
                    self.aid_hint[0] += u64::from(p.ev.aids_added.contains(&truth[*ti].aid));
                }
            }
        }
    }

    fn precision(a: &[u64; 4]) -> f64 {
        if a[P] == 0 { f64::NAN } else { a[PM] as f64 / a[P] as f64 }
    }
    fn recall(a: &[u64; 4]) -> f64 {
        if a[T] == 0 { f64::NAN } else { a[TM] as f64 / a[T] as f64 }
    }
    fn false_per_day(&self) -> f64 {
        self.false_events as f64 / (self.hours / 24.0).max(1e-9)
    }
}

fn median(v: &[f64]) -> f64 {
    if v.is_empty() {
        return f64::NAN;
    }
    let mut s = v.to_vec();
    s.sort_by(f64::total_cmp);
    let n = s.len();
    if n % 2 == 1 { s[n / 2] } else { (s[n / 2 - 1] + s[n / 2]) / 2.0 }
}

// ---------------------------------------------------------------------------------------------
// Device count.
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Default, Clone)]
struct CountTally {
    n: u64,
    covered: u64,
    below: u64,
    above: u64,
    abs_err: f64,
    width: f64,
}

fn count_eval(h: &Household, cfg: &Config, start: DateTime<Utc>, rng: &mut Rng, with_bss: &mut CountTally, chao_only: &mut CountTally) {
    let total_ms = i64::from(cfg.hours) * 3_600_000;
    let step = cfg.checkpoint_min * 60_000;
    let mut t = step;
    while t <= total_ms {
        let wifi: Vec<usize> = (0..h.devices.len()).filter(|d| h.present_at(*d, t)).collect();
        // (key, answer probability, is Wi-Fi)
        let mut pop: Vec<(String, f64, bool)> = wifi.iter().map(|d| (h.devices[*d].id.clone(), h.devices[*d].class.sweep_q(), true)).collect();
        pop.extend(h.wired.iter().map(|w| (w.clone(), 0.9, false)));
        let mut rounds = vec![BTreeSet::new(); cfg.sweep_rounds as usize];
        let mut passive = BTreeSet::new();
        for (k, q, _) in &pop {
            for r in &mut rounds {
                if rng.bool((q * cfg.sweep_q_scale).min(1.0)) {
                    r.insert(k.clone());
                }
            }
            if rng.bool(cfg.passive_p) {
                passive.insert(k.clone());
            }
        }
        let swept: BTreeSet<&String> = rounds.iter().flatten().collect();
        let seen: BTreeSet<&String> = swept.iter().copied().chain(passive.iter()).collect();
        let passive_only = passive.iter().filter(|k| !swept.contains(k)).count() as u32;
        let truth_total = (wifi.len() + 1 + h.wired.len()) as f64;
        let unseen_wifi = pop.iter().filter(|(k, _, w)| *w && !seen.contains(k)).count() as f64;
        let unseen_all = pop.iter().filter(|(k, _, _)| !seen.contains(k)).count() as f64;
        let assoc = u32::from(h.count_at(t));
        let when = at(start, t);
        for (dc, truth_unseen, tally) in [
            (pe::device_count(when, Some(assoc), seen.len() as u32, passive_only, &rounds), unseen_wifi, &mut *with_bss),
            (pe::device_count(when, None, seen.len() as u32, passive_only, &rounds), unseen_all, &mut *chao_only),
        ] {
            let (Some(lo), Some(hi)) = (dc.total_low, dc.total_high) else { continue };
            tally.n += 1;
            let (lo, hi) = (f64::from(lo), f64::from(hi));
            if truth_total < lo {
                tally.below += 1;
            } else if truth_total > hi {
                tally.above += 1;
            } else {
                tally.covered += 1;
            }
            tally.width += hi - lo;
            tally.abs_err += (f64::from(dc.unseen_estimate.unwrap_or(0)) - truth_unseen).abs();
        }
        t += step;
    }
}

// ---------------------------------------------------------------------------------------------
// Experiment.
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

fn ratio(num: u64, den: u64) -> (f64, Option<(f64, f64)>) {
    if den == 0 { (f64::NAN, None) } else { (num as f64 / den as f64, Some(intervals::wilson(num, den, 1.96))) }
}

fn f3(x: f64) -> String {
    if x.is_nan() { "–".into() } else { format!("{x:.3}") }
}

fn configs() -> Vec<(&'static str, PresenceConfig)> {
    let d = PresenceConfig::default();
    vec![
        ("default (confirm 2, rejoin gap 90 s)", d.clone()),
        ("confirm_samples = 3", PresenceConfig { confirm_samples: 3, ..d.clone() }),
        ("confirm_samples = 4", PresenceConfig { confirm_samples: 4, ..d.clone() }),
        ("rejoin_gap_s = 60", PresenceConfig { rejoin_gap_s: 60, ..d }),
    ]
}

/// Run the presence experiment.
pub fn run(m: &ExperimentManifest, progress: Progress<'_>) -> Result<Outcome, String> {
    let cfg = config(m);
    let root = Rng::new(m.seed);
    let reps = m.replicates.max(1);
    let cfgs = configs();
    let mut tallies = vec![Tally::default(); cfgs.len()];
    let (mut with_bss, mut chao_only) = (CountTally::default(), CountTally::default());
    let (mut n_samples, mut n_transients, mut n_sightings) = (0usize, 0usize, 0usize);
    for r in 0..reps {
        progress("presence", u64::from(r), u64::from(reps));
        let rr = root.fork(u64::from(r));
        let h = household(&cfg, m.start, &rr);
        let (s, tr) = samples(&h, &cfg, m.start, &mut rr.fork(SALT_NOISE));
        let sg = sightings(&h, &cfg, m.start, &mut rr.fork(SALT_SIGHT));
        n_samples += s.len();
        n_transients += tr;
        n_sightings += sg.len();
        for ((_, pc), t) in cfgs.iter().zip(tallies.iter_mut()) {
            let preds = run_tracker(pc.clone(), &s, &sg, m.start);
            t.add(&h, &preds, f64::from(cfg.hours));
        }
        count_eval(&h, &cfg, m.start, &mut rr.fork(SALT_COUNT), &mut with_bss, &mut chao_only);
    }
    progress("presence", u64::from(reps), u64::from(reps));

    let t = &tallies[0];
    let mut metrics = vec![];
    for (name, num, den) in [
        ("join_precision", t.join[PM], t.join[P]),
        ("join_recall", t.join[TM], t.join[T]),
        ("leave_precision", t.leave[PM], t.leave[P]),
        ("leave_recall", t.leave[TM], t.leave[T]),
        ("rejoin_precision", t.rejoin[PM], t.rejoin[P]),
        ("rejoin_recall", t.rejoin[TM], t.rejoin[T]),
    ] {
        let (v, ci) = ratio(num, den);
        metrics.push(metric(name, v, den, ci));
    }
    metrics.push(metric("median_detection_latency_s", median(&t.latency_s), t.latency_s.len() as u64, None));
    metrics.push(metric("median_timestamp_error_s", median(&t.timing_err_s), t.timing_err_s.len() as u64, None));
    let (v, ci) = ratio(t.attributed_ok, t.attributed);
    metrics.push(metric("attribution_accuracy", v, t.attributed, ci));
    let (v, ci) = ratio(t.attributed, t.matched_pred);
    metrics.push(metric("attribution_coverage", v, t.matched_pred, ci));
    let (v, ci) = ratio(t.attributed_ok, t.attributed + t.attributed_unmatched);
    metrics.push(metric("attribution_accuracy_incl_false_events", v, t.attributed + t.attributed_unmatched, ci));
    metrics.push(metric("false_events_per_day", t.false_per_day(), t.false_events, None));
    let (v, ci) = ratio(t.aid_hint[0], t.aid_hint[1]);
    metrics.push(metric("join_aid_hint_recall", v, t.aid_hint[1], ci));
    metrics.push(metric("join_aids_added_mean", t.aid_hint[2] as f64 / t.aid_hint[3].max(1) as f64, t.aid_hint[3], None));
    let calibration_bins = calibration::reliability(&t.conf, &t.correct, 10);
    if !t.conf.is_empty() {
        metrics.push(metric("ece", calibration::ece(&t.conf, &t.correct, 10), t.conf.len() as u64, None));
    }
    for (method, c) in [("bss_load+chao1", &with_bss), ("chao1", &chao_only)] {
        let (v, ci) = ratio(c.covered, c.n);
        metrics.push(with_param(metric("count_interval_coverage", v, c.n, ci), "method", method));
        metrics.push(with_param(metric("unseen_estimate_mae", c.abs_err / c.n.max(1) as f64, c.n, None), "method", method));
    }

    let mut tables = vec![];
    let row = |kind: &str, a: &[u64; 4]| {
        vec![kind.to_string(), a[T].to_string(), a[P].to_string(), a[TM].to_string(), f3(Tally::precision(a)), f3(Tally::recall(a))]
    };
    tables.push(ResultTable {
        title: "Event detection (default tracker; ±10 s, same direction; joins include rejoins)".into(),
        columns: ["kind", "truth", "predicted", "truth matched", "precision", "recall"].map(String::from).to_vec(),
        rows: vec![row("join", &t.join), row("leave", &t.leave), row("rejoin", &t.rejoin)],
    });
    tables.push(ResultTable {
        title: "Debounce / rejoin sensitivity on the same beacon streams".into(),
        columns: ["config", "join P", "join R", "leave P", "leave R", "rejoin P", "rejoin R", "false/day", "median latency s"]
            .map(String::from)
            .to_vec(),
        rows: cfgs
            .iter()
            .zip(&tallies)
            .map(|((name, _), x)| {
                vec![
                    (*name).to_string(),
                    f3(Tally::precision(&x.join)),
                    f3(Tally::recall(&x.join)),
                    f3(Tally::precision(&x.leave)),
                    f3(Tally::recall(&x.leave)),
                    f3(Tally::precision(&x.rejoin)),
                    f3(Tally::recall(&x.rejoin)),
                    format!("{:.2}", x.false_per_day()),
                    format!("{:.1}", median(&x.latency_s)),
                ]
            })
            .collect(),
    });
    tables.push(ResultTable {
        title: "By device class (truth association changes)".into(),
        columns: ["class", "truth events", "detected", "attributed", "attribution accuracy"].map(String::from).to_vec(),
        rows: t
            .per_class
            .iter()
            .map(|(c, a)| {
                vec![
                    c.name().to_string(),
                    a[0].to_string(),
                    f3(a[1] as f64 / a[0].max(1) as f64),
                    a[2].to_string(),
                    f3(if a[2] == 0 { f64::NAN } else { a[3] as f64 / a[2] as f64 }),
                ]
            })
            .collect(),
    });
    tables.push(ResultTable {
        title: "Confidence tiers (correct = real event, right kind for Rejoin, right device when attributed)".into(),
        columns: ["confidence", "events", "accuracy", "95% CI"].map(String::from).to_vec(),
        rows: calibration::tier_table(&t.conf, &t.correct)
            .iter()
            .map(|r| vec![format!("{:.3}", r.confidence), r.n.to_string(), f3(r.accuracy), format!("{:.3}–{:.3}", r.ci_low, r.ci_high)])
            .collect(),
    });
    tables.push(ResultTable {
        title: "Device count (Chao1 over sweep rounds) at checkpoints".into(),
        columns: ["method", "checkpoints", "interval coverage", "truth below low", "truth above high", "mean width", "unseen MAE"]
            .map(String::from)
            .to_vec(),
        rows: [("bss_load+chao1", &with_bss), ("chao1 only (no BSS Load)", &chao_only)]
            .iter()
            .map(|(name, c)| {
                let k = c.n.max(1) as f64;
                vec![
                    (*name).to_string(),
                    c.n.to_string(),
                    f3(c.covered as f64 / k),
                    c.below.to_string(),
                    c.above.to_string(),
                    format!("{:.2}", c.width / k),
                    format!("{:.2}", c.abs_err / k),
                ]
            })
            .collect(),
    });

    let notes = vec![
        format!(
            "{reps} simulated household(s) × {} h, {} Wi-Fi devices + this computer + {} wired; {n_samples} beacon reads, {n_transients} transient associations, {n_sightings} sightings.",
            cfg.hours, cfg.devices, cfg.wired
        ),
        "Truth is the AP's association timeline; the physical departure → AP idle-timeout lag is not modelled.".into(),
        "Transient associations (3–12 s) are counted by the AP but are not presence: events they cause count as false.".into(),
        "Detection latency = confirming read − truth change; timestamp error = reported event time − truth change.".into(),
        "Attribution accuracy is over attributed events that matched a truth event; '_incl_false_events' also counts attributed false events as wrong.".into(),
        "Device-count truth = Wi-Fi devices present + this computer + wired devices; unseen truth = present Wi-Fi devices (bss_load mode) or all devices (chao1 mode) not seen by sweeps or passive listening.".into(),
    ];
    let mut algorithms = BTreeMap::new();
    algorithms.insert(pe::ALGORITHM.0.to_string(), pe::ALGORITHM.1.to_string());
    Ok(Outcome { metrics, calibration: calibration_bins, tables, notes, algorithms })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::experiments::{self, output_hash, presets};

    fn preset(name: &str) -> ExperimentManifest {
        presets().into_iter().find(|p| p.name.starts_with(name)).unwrap()
    }

    fn value(o: &Outcome, name: &str) -> f64 {
        o.metrics.iter().find(|m| m.name == name && m.params.is_empty()).map(|m| m.value).unwrap()
    }

    #[test]
    fn config_defaults_and_overrides() {
        let mut m = preset("presence-household");
        m.generator = serde_json::json!({ "hours": 2, "devices": 3 });
        m.visibility = serde_json::json!({ "glitch_p": 7.0 });
        let c = config(&m);
        assert_eq!((c.hours, c.devices, c.glitch_p), (2, 3, 1.0));
        assert_eq!(c.dhcp_p, Config::default().dhcp_p);
    }

    #[test]
    fn household_truth_is_consistent() {
        let cfg = Config::default();
        let start = preset("presence-household").start;
        let h = household(&cfg, start, &Rng::new(5));
        assert!(h.events.windows(2).all(|w| w[0].t <= w[1].t));
        // Counts never drop below this computer; AIDs of joins are reused lowest-free AIDs (never 1 = this computer).
        assert!(h.history.iter().all(|(_, c)| *c >= 1));
        assert!(h.events.iter().all(|e| e.aid >= 2));
        // Each device alternates join/leave.
        for d in 0..h.devices.len() {
            let mut p = h.initial[d];
            for e in h.events.iter().filter(|e| e.dev == d) {
                assert_ne!(p, e.join, "device {d} at {}", e.t);
                p = e.join;
            }
        }
    }

    #[test]
    fn matching_respects_window_direction_and_capacity() {
        let te = |t: i64, join: bool| TruthEvent { t, dev: 0, join, rejoin: false, mac: String::new(), aid: 2 };
        let truth = vec![te(1_000, true), te(2_000, true), te(30_000, false)];
        let start = DateTime::from_timestamp(0, 0).unwrap();
        let pred = |t: i64, before: u16, after: u16| {
            let mut tr = PresenceTracker::new(PresenceConfig::default());
            let mk = |n: u16, ms: i64| RadioSample {
                at: at(start, ms),
                bssid: BSSID.into(),
                channel: 36,
                stations: Some(n),
                utilization_pct: None,
                tim_aids: vec![],
                tim_present: true,
                dtim_period: None,
                multicast_buffered: false,
                age_ms: 0,
            };
            tr.push(&mk(before, t - 2_000));
            tr.push(&mk(after, t));
            tr.push(&mk(after, t + 2_000));
            let ev = tr.flush().expect("held event");
            Pred { t, emitted: t + 2_000, ev }
        };
        // One +2 event absorbs both joins; the leave at 30 s is 15 s away from a leave prediction at 45 s.
        let preds = vec![pred(3_000, 3, 5), pred(45_000, 5, 4)];
        let (pp, pt) = match_events(&truth, &preds);
        assert_eq!(pp[0].len(), 2);
        assert!(pp[1].is_empty());
        assert_eq!(pt, vec![Some(0), Some(0), None]);
    }

    #[tokio::test]
    async fn reproducible_and_seed_sensitive() {
        let mut m = preset("presence-household");
        m.replicates = 2;
        m.generator["hours"] = serde_json::json!(6);
        let a = experiments::run(ulid::Ulid::nil(), &m, None, Utc::now(), &mut |_, _, _| {}).await;
        let b = experiments::run(ulid::Ulid::nil(), &m, None, Utc::now(), &mut |_, _, _| {}).await;
        assert_eq!(a.status, nc_model::ExperimentStatus::Completed, "{:?}", a.error);
        assert_eq!(a.output_hash, b.output_hash);
        m.seed = 99;
        let c = experiments::run(ulid::Ulid::nil(), &m, None, Utc::now(), &mut |_, _, _| {}).await;
        assert_ne!(a.output_hash, c.output_hash);
    }

    #[test]
    fn household_preset_meets_thresholds() {
        let mut m = preset("presence-household");
        m.replicates = 6;
        let o = run(&m, &mut |_, _, _| {}).unwrap();
        assert_eq!(output_hash(&o), output_hash(&run(&m, &mut |_, _, _| {}).unwrap()));
        for (name, min) in
            [("join_recall", 0.8), ("leave_recall", 0.8), ("join_precision", 0.9), ("leave_precision", 0.9), ("attribution_accuracy", 0.6)]
        {
            let v = value(&o, name);
            assert!(v >= min, "{name} = {v} < {min}");
        }
        // presence-bssload 0.2.0 holds each change 12 s to drop short associations.
        assert!(value(&o, "median_detection_latency_s") <= 16.0);
        assert!(value(&o, "false_events_per_day") <= 3.0);
        assert!(!o.calibration.is_empty());
    }
}
