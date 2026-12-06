//! Phase 10 lab experiments: change detection on synthetic per-minute series (`ChangeDetection`) and
//! hour-of-week forecasts vs seasonal-naive on synthetic weekly series (`Forecast`).
//!
//! ChangeDetection — one replicate = one network observed for `days` simulated days, four series:
//! - `link.queue_ms` (LogLevel): log-normal around 1–2 ms (p95 ≈ 3× median · noise_scale), single-minute Wi-Fi
//!   spikes and 2-minute excursions (must not alarm), saturation episodes (×5–15 for 10–90 min: two real
//!   changes) and own-traffic episodes (×3–10 for 10–40 min, `own_traffic_busy` set: must be suppressed).
//! - `link.hop_loss` (Rate): 240 probes/min, base 0–0.5 %, single-minute and 2-minute loss bursts (transients)
//!   and sustained burst-loss episodes (2–8 % for 10–120 min: two real changes).
//! - `radio.stations` (Level): integer level 3–15 with ±1 one-minute glitches, 2-minute ±3 excursions and
//!   sustained steps of ±2–5.
//! - `rtt` (LogLevel): 5–20 ms (p95 ≈ 1.5×), roams (level × 0.5–0.8 or 1.25–2, `roaming` set on the roam minute
//!   and the next: must be suppressed) and route episodes (×1.6–3 for 20–180 min: two real changes).
//!
//! Changes start after 3 h (warm-up). An event matches an unmatched truth change of the same series and
//! direction when |at − truth| ≤ `tolerance_min` and it was detected no earlier than 1 min before the truth.
//! False alarm = unsuppressed event matching nothing.
//!
//! Forecast — one replicate = `weeks` of 5-minute samples with an hour-of-week pattern (weekday vs weekend),
//! day-level and sample noise, in three scenarios: `stable`, `regime_shift` (level × 0.6–0.75 or 1.4–1.6 during
//! the evaluation period) and `no_season` (a slow random walk, no weekly pattern). Daily origins over the last
//! `eval_days` forecast the next 24 hourly means via `temporal_predictions` and are scored against
//! `seasonal_naive` with `score_temporal`.
use std::collections::BTreeMap;

use chrono::{DateTime, Datelike, Duration, Timelike, Utc};
use nc_engine::timeseries::{self as ts, AlertBudgeter, ChangeDetector, Context, DetectorConfig, Sample, SeriesModel};
use nc_model::{ChangeDirection, ChangeEvent, ExperimentManifest, MetricValue, ResultTable};

use crate::experiments::{Outcome, Progress};
use crate::metrics::{calibration, intervals};
use crate::rng::Rng;

fn num(v: &serde_json::Value, key: &str, default: f64) -> f64 {
    v.get(key).and_then(serde_json::Value::as_f64).filter(|x| x.is_finite()).unwrap_or(default)
}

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

fn f2(x: f64) -> String {
    if x.is_nan() { "–".into() } else { format!("{x:.2}") }
}

fn f3(x: f64) -> String {
    if x.is_nan() { "–".into() } else { format!("{x:.3}") }
}

fn quantile(v: &[f64], q: f64) -> f64 {
    if v.is_empty() {
        return f64::NAN;
    }
    let mut s = v.to_vec();
    s.sort_by(f64::total_cmp);
    let r = ((q * s.len() as f64).ceil() as usize).clamp(1, s.len());
    s[r - 1]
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

fn uniform(rng: &mut Rng, lo: f64, hi: f64) -> f64 {
    lo + (hi - lo) * rng.f64()
}

/// Poisson draw (Knuth; fine for small means), capped at `cap`.
fn poisson(rng: &mut Rng, mean: f64, cap: u32) -> u32 {
    if mean <= 0.0 {
        return 0;
    }
    if mean > 30.0 {
        return (mean + mean.sqrt() * rng.normal()).round().clamp(0.0, f64::from(cap)) as u32;
    }
    let l = (-mean).exp();
    let (mut k, mut p) = (0u32, 1.0);
    loop {
        p *= rng.f64();
        if p <= l || k >= cap {
            return k.min(cap);
        }
        k += 1;
    }
}

// =============================================================================================== change detection

#[derive(Debug, Clone, PartialEq)]
pub struct ChangeConfig {
    pub days: u32,
    pub noise_scale: f64,
    /// Per minute per series: single-minute spike.
    pub spike_p: f64,
    /// Per day per series: 2-minute excursions (transients that must not alarm).
    pub transient_per_day: f64,
    pub saturation_per_day: f64,
    pub own_traffic_per_day: f64,
    pub loss_burst_per_day: f64,
    pub station_changes_per_day: f64,
    pub roam_per_day: f64,
    pub rtt_changes_per_day: f64,
    pub budget_per_day: u32,
    pub tolerance_min: i64,
}

impl Default for ChangeConfig {
    fn default() -> Self {
        Self {
            days: 3,
            noise_scale: 1.0,
            spike_p: 0.01,
            transient_per_day: 4.0,
            saturation_per_day: 1.5,
            own_traffic_per_day: 2.0,
            loss_burst_per_day: 1.0,
            station_changes_per_day: 3.0,
            roam_per_day: 3.0,
            rtt_changes_per_day: 1.0,
            budget_per_day: 5,
            tolerance_min: 10,
        }
    }
}

pub fn change_config(m: &ExperimentManifest) -> ChangeConfig {
    let d = ChangeConfig::default();
    let (g, v) = (&m.generator, &m.visibility);
    let rate = |o: &serde_json::Value, k: &str, d: f64| num(o, k, d).clamp(0.0, 48.0);
    ChangeConfig {
        days: num(g, "days", f64::from(d.days)).clamp(1.0, 30.0) as u32,
        noise_scale: num(v, "noise_scale", d.noise_scale).clamp(0.2, 4.0),
        spike_p: num(v, "spike_p", d.spike_p).clamp(0.0, 0.2),
        transient_per_day: rate(v, "transient_per_day", d.transient_per_day),
        saturation_per_day: rate(g, "saturation_per_day", d.saturation_per_day),
        own_traffic_per_day: rate(g, "own_traffic_per_day", d.own_traffic_per_day),
        loss_burst_per_day: rate(g, "loss_burst_per_day", d.loss_burst_per_day),
        station_changes_per_day: rate(g, "station_changes_per_day", d.station_changes_per_day),
        roam_per_day: rate(g, "roam_per_day", d.roam_per_day),
        rtt_changes_per_day: rate(g, "rtt_changes_per_day", d.rtt_changes_per_day),
        budget_per_day: num(v, "budget_per_day", f64::from(d.budget_per_day)).clamp(0.0, 1000.0) as u32,
        tolerance_min: num(v, "tolerance_min", d.tolerance_min as f64).clamp(1.0, 120.0) as i64,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TruthKind {
    Real,
    Roam,
    OwnTraffic,
}

#[derive(Debug, Clone, Copy)]
struct Truth {
    minute: i64,
    dir: ChangeDirection,
    kind: TruthKind,
}

struct SeriesData {
    key: &'static str,
    label: &'static str,
    model: SeriesModel,
    samples: Vec<(Sample, Context)>,
    truth: Vec<Truth>,
}

const WARM_MIN: i64 = 180;

/// Event start minutes: exponential gaps with mean 1440/per_day, at least `min_gap` apart, after the warm-up.
fn schedule(rng: &mut Rng, total: i64, per_day: f64, min_gap: i64) -> Vec<i64> {
    let mut out = vec![];
    if per_day <= 0.0 {
        return out;
    }
    let mean = 1440.0 / per_day;
    let mut t = WARM_MIN;
    loop {
        let gap = (-(1.0 - rng.f64()).max(1e-12).ln() * mean) as i64;
        t += gap.max(min_gap);
        if t >= total - 30 {
            return out;
        }
        out.push(t);
    }
}

/// Two kinds of episodes on one schedule (they never overlap): (start, duration, is_first_kind).
fn episodes(rng: &mut Rng, total: i64, a_per_day: f64, b_per_day: f64, dur_a: (i64, i64), dur_b: (i64, i64)) -> Vec<(i64, i64, bool)> {
    let per_day = a_per_day + b_per_day;
    let mut out: Vec<(i64, i64, bool)> = vec![];
    for s in schedule(rng, total, per_day, 30) {
        if out.last().is_some_and(|(ps, pd, _)| s < ps + pd + 20) {
            continue;
        }
        let first = rng.f64() * per_day < a_per_day;
        let (lo, hi) = if first { dur_a } else { dur_b };
        let d = rng.range(lo as u64, hi as u64) as i64;
        if s + d + 15 < total {
            out.push((s, d, first));
        }
    }
    out
}

/// Minutes covered by 2-minute transients (start minutes).
fn transients(rng: &mut Rng, total: i64, per_day: f64) -> Vec<i64> {
    schedule(rng, total, per_day, 20)
}

fn in_any(t: i64, starts: &[i64], len: i64) -> bool {
    starts.iter().any(|s| t >= *s && t < s + len)
}

fn up_down(s: i64, d: i64, kind: TruthKind, up_first: bool) -> [Truth; 2] {
    let (a, b) = if up_first { (ChangeDirection::Up, ChangeDirection::Down) } else { (ChangeDirection::Down, ChangeDirection::Up) };
    [Truth { minute: s, dir: a, kind }, Truth { minute: s + d, dir: b, kind }]
}

fn gen_queue(cfg: &ChangeConfig, total: i64, rng: &mut Rng) -> SeriesData {
    let base = uniform(rng, 1.0, 2.0);
    let p95 = 1.0 + 2.0 * cfg.noise_scale;
    let eps = episodes(rng, total, cfg.saturation_per_day, cfg.own_traffic_per_day, (10, 90), (10, 40));
    let factors: Vec<f64> = eps.iter().map(|(_, _, sat)| if *sat { uniform(rng, 5.0, 15.0) } else { uniform(rng, 3.0, 10.0) }).collect();
    let tr = transients(rng, total, cfg.transient_per_day);
    let mut truth = vec![];
    for (s, d, sat) in &eps {
        truth.extend(up_down(*s, *d, if *sat { TruthKind::Real } else { TruthKind::OwnTraffic }, true));
    }
    let mut samples = Vec::with_capacity(total as usize);
    for t in 0..total {
        let mut mult = 1.0;
        let mut busy = false;
        for ((s, d, sat), f) in eps.iter().zip(&factors) {
            if t >= *s && t < s + d {
                mult = *f;
                busy = !sat;
            }
        }
        let med = base * mult;
        let mut v = rng.lognormal_median_p95(med, med * p95);
        if rng.bool(cfg.spike_p) || in_any(t, &tr, 2) {
            v *= uniform(rng, 5.0, 20.0);
        }
        samples.push((Sample::Value(v), Context { roaming: false, own_traffic_busy: busy }));
    }
    SeriesData { key: "link.queue_ms", label: "queue ms (log-level)", model: SeriesModel::LogLevel, samples, truth }
}

fn gen_loss(cfg: &ChangeConfig, total: i64, rng: &mut Rng) -> SeriesData {
    let n = 240u32;
    let base = uniform(rng, 0.0, 0.005);
    let eps = episodes(rng, total, cfg.loss_burst_per_day, 0.0, (10, 120), (10, 120));
    let rates: Vec<f64> = eps.iter().map(|_| uniform(rng, 0.02, 0.08)).collect();
    let tr = transients(rng, total, cfg.transient_per_day);
    let truth = eps.iter().flat_map(|(s, d, _)| up_down(*s, *d, TruthKind::Real, true)).collect();
    let mut samples = Vec::with_capacity(total as usize);
    for t in 0..total {
        let mut p = base;
        for ((s, d, _), r) in eps.iter().zip(&rates) {
            if t >= *s && t < s + d {
                p = *r;
            }
        }
        let mut k = poisson(rng, p * f64::from(n), n);
        if rng.bool(cfg.spike_p) || in_any(t, &tr, 2) {
            k = (k + rng.range(5, 20) as u32).min(n);
        }
        samples.push((Sample::Counts { k, n }, Context::default()));
    }
    SeriesData { key: "link.hop_loss", label: "hop loss (rate)", model: SeriesModel::Rate, samples, truth }
}

fn gen_stations(cfg: &ChangeConfig, total: i64, rng: &mut Rng) -> SeriesData {
    let mut level = rng.range(3, 15) as i64;
    let steps = schedule(rng, total, cfg.station_changes_per_day, 30);
    let tr = transients(rng, total, cfg.transient_per_day);
    let tr_sign: Vec<i64> = tr.iter().map(|_| if rng.bool(0.5) { 3 } else { -3 }).collect();
    let mut truth = vec![];
    let mut samples = Vec::with_capacity(total as usize);
    let mut si = 0;
    for t in 0..total {
        if si < steps.len() && steps[si] == t {
            let mut d = rng.range(2, 5) as i64;
            if rng.bool(0.5) || level + d > 40 {
                d = -d;
            }
            if level + d < 1 {
                d = -d;
            }
            level += d;
            truth.push(Truth { minute: t, dir: if d > 0 { ChangeDirection::Up } else { ChangeDirection::Down }, kind: TruthKind::Real });
            si += 1;
        }
        let mut v = level;
        if rng.bool(0.05 * cfg.noise_scale) {
            v += if rng.bool(0.5) { 1 } else { -1 };
        }
        for (s, sg) in tr.iter().zip(&tr_sign) {
            if t >= *s && t < s + 2 {
                v += sg;
            }
        }
        samples.push((Sample::Value(v.max(0) as f64), Context::default()));
    }
    SeriesData { key: "radio.stations", label: "stations (level)", model: SeriesModel::Level, samples, truth }
}

fn gen_rtt(cfg: &ChangeConfig, total: i64, rng: &mut Rng) -> SeriesData {
    let mut level = uniform(rng, 5.0, 20.0);
    let p95 = 1.0 + 0.5 * cfg.noise_scale;
    // Roams are instants (duration 0 in the episode schedule sense): use 1-minute "episodes" of kind roam.
    let eps = episodes(rng, total, cfg.rtt_changes_per_day, cfg.roam_per_day, (20, 180), (1, 1));
    let factors: Vec<f64> = eps
        .iter()
        .map(|(_, _, route)| {
            if *route {
                uniform(rng, 1.6, 3.0)
            } else if rng.bool(0.5) {
                uniform(rng, 0.5, 0.8)
            } else {
                uniform(rng, 1.25, 2.0)
            }
        })
        .collect();
    let tr = transients(rng, total, cfg.transient_per_day);
    let mut truth = vec![];
    for ((s, d, route), f) in eps.iter().zip(&factors) {
        if *route {
            truth.extend(up_down(*s, *d, TruthKind::Real, true));
        } else {
            truth.push(Truth { minute: *s, dir: if *f > 1.0 { ChangeDirection::Up } else { ChangeDirection::Down }, kind: TruthKind::Roam });
        }
    }
    let mut samples = Vec::with_capacity(total as usize);
    for t in 0..total {
        let mut mult = 1.0;
        let mut roaming = false;
        for ((s, d, route), f) in eps.iter().zip(&factors) {
            if *route && t >= *s && t < s + d {
                mult = *f;
            }
            if !route && t == *s {
                level = (level * f).clamp(2.0, 80.0);
            }
            if !route && (t == *s || t == s + 1) {
                roaming = true;
            }
        }
        let med = level * mult;
        let mut v = rng.lognormal_median_p95(med, med * p95);
        if rng.bool(cfg.spike_p) || in_any(t, &tr, 2) {
            v *= uniform(rng, 3.0, 10.0);
        }
        samples.push((Sample::Value(v), Context { roaming, own_traffic_busy: false }));
    }
    SeriesData { key: "rtt", label: "rtt ms (log-level)", model: SeriesModel::LogLevel, samples, truth }
}

#[derive(Debug, Default, Clone)]
struct SeriesTally {
    real: u64,
    real_detected: u64,
    real_wrongly_suppressed: u64,
    ctx: u64,
    ctx_detected: u64,
    ctx_correct: u64,
    false_alarms: u64,
    false_suppressed: u64,
    events: u64,
    delays: Vec<f64>,
    at_err: Vec<f64>,
}

#[derive(Debug, Default)]
struct ChangeTally {
    by_series: BTreeMap<&'static str, (SeriesModel, SeriesTally)>,
    conf: Vec<f64>,
    correct: Vec<bool>,
    budget_suppressed: u64,
    budget_suppressed_real: u64,
    alerts: u64,
    fa_per_network_day: Vec<f64>,
}

fn evaluate(sd: &SeriesData, events: &[ChangeEvent], start: DateTime<Utc>, tol: i64, t: &mut SeriesTally) -> Vec<bool> {
    let minute_of = |x: DateTime<Utc>| (x - start).num_seconds() as f64 / 60.0;
    let mut used = vec![false; sd.truth.len()];
    let mut matched = vec![];
    for tr in &sd.truth {
        match tr.kind {
            TruthKind::Real => t.real += 1,
            _ => t.ctx += 1,
        }
    }
    for e in events {
        t.events += 1;
        let at = minute_of(e.at);
        let det = minute_of(e.detected_at);
        let best = sd
            .truth
            .iter()
            .enumerate()
            .filter(|(i, tr)| !used[*i] && tr.dir == e.direction && (at - tr.minute as f64).abs() <= tol as f64 && det >= tr.minute as f64 - 1.0)
            .min_by(|a, b| (at - a.1.minute as f64).abs().total_cmp(&(at - b.1.minute as f64).abs()))
            .map(|(i, _)| i);
        match best {
            Some(i) => {
                used[i] = true;
                let tr = sd.truth[i];
                match tr.kind {
                    TruthKind::Real => {
                        t.real_detected += 1;
                        if matches!(e.suppressed.as_deref(), Some("roaming" | "own_traffic")) {
                            t.real_wrongly_suppressed += 1;
                        }
                        t.delays.push(det - tr.minute as f64);
                        t.at_err.push((at - tr.minute as f64).abs());
                    }
                    TruthKind::Roam | TruthKind::OwnTraffic => {
                        t.ctx_detected += 1;
                        let want = if tr.kind == TruthKind::Roam { "roaming" } else { "own_traffic" };
                        if e.suppressed.as_deref() == Some(want) {
                            t.ctx_correct += 1;
                        }
                    }
                }
                matched.push(true);
            }
            None => {
                if e.suppressed.is_none() {
                    t.false_alarms += 1;
                } else {
                    t.false_suppressed += 1;
                }
                matched.push(false);
            }
        }
    }
    matched
}

fn sample_time(start: DateTime<Utc>, t: i64) -> DateTime<Utc> {
    start + Duration::minutes(t)
}

/// Run the change-detection experiment.
pub fn run(m: &ExperimentManifest, progress: Progress<'_>) -> Result<Outcome, String> {
    let cfg = change_config(m);
    let root = Rng::new(m.seed);
    let reps = m.replicates.max(1);
    let total = i64::from(cfg.days) * 1440;
    let mut tally = ChangeTally::default();
    for r in 0..reps {
        progress("changepoint", u64::from(r), u64::from(reps));
        let rr = root.fork(u64::from(r));
        let series = [
            gen_queue(&cfg, total, &mut rr.fork(1)),
            gen_loss(&cfg, total, &mut rr.fork(2)),
            gen_stations(&cfg, total, &mut rr.fork(3)),
            gen_rtt(&cfg, total, &mut rr.fork(4)),
        ];
        let mut all: Vec<(ChangeEvent, bool)> = vec![];
        let mut fa_net = 0u64;
        for sd in &series {
            let mut det = ChangeDetector::new(sd.key, sd.model, DetectorConfig::default());
            let mut evs = vec![];
            for (t, (s, ctx)) in sd.samples.iter().enumerate() {
                evs.extend(det.push(sample_time(m.start, t as i64), *s, *ctx));
            }
            let entry = tally.by_series.entry(sd.label).or_insert_with(|| (sd.model, SeriesTally::default()));
            let before = entry.1.false_alarms;
            let matched = evaluate(sd, &evs, m.start, cfg.tolerance_min, &mut entry.1);
            fa_net += entry.1.false_alarms - before;
            for (e, ok) in evs.into_iter().zip(matched) {
                if e.suppressed.as_deref() != Some("warmup") {
                    tally.conf.push(e.confidence);
                    tally.correct.push(ok);
                }
                all.push((e, ok));
            }
        }
        tally.fa_per_network_day.push(fa_net as f64 / f64::from(cfg.days));
        all.sort_by_key(|(e, _)| e.detected_at);
        let mut budget = AlertBudgeter::new(cfg.budget_per_day);
        for (e, ok) in &mut all {
            budget.apply(e);
            match e.suppressed.as_deref() {
                Some("budget") => {
                    tally.budget_suppressed += 1;
                    tally.budget_suppressed_real += u64::from(*ok);
                }
                None => tally.alerts += 1,
                _ => {}
            }
        }
    }
    progress("changepoint", u64::from(reps), u64::from(reps));

    let net_days = f64::from(reps) * f64::from(cfg.days);
    let mut metrics = vec![];
    let mut tot = SeriesTally::default();
    let mut rows = vec![];
    for (label, (model, t)) in &tally.by_series {
        tot.real += t.real;
        tot.real_detected += t.real_detected;
        tot.real_wrongly_suppressed += t.real_wrongly_suppressed;
        tot.ctx += t.ctx;
        tot.ctx_detected += t.ctx_detected;
        tot.ctx_correct += t.ctx_correct;
        tot.false_alarms += t.false_alarms;
        tot.false_suppressed += t.false_suppressed;
        tot.events += t.events;
        tot.delays.extend(&t.delays);
        tot.at_err.extend(&t.at_err);
        let (rec, ci) = ratio(t.real_detected, t.real);
        metrics.push(with_param(metric("recall", rec, t.real, ci), "series", label));
        metrics.push(with_param(metric("median_delay_min", median(&t.delays), t.delays.len() as u64, None), "series", label));
        metrics.push(with_param(metric("false_alarms_per_day", t.false_alarms as f64 / net_days, t.false_alarms, None), "series", label));
        rows.push(vec![
            (*label).to_string(),
            format!("{model:?}"),
            t.real.to_string(),
            f3(rec),
            f2(median(&t.delays)),
            f2(quantile(&t.delays, 0.9)),
            f2(median(&t.at_err)),
            t.false_alarms.to_string(),
            f3(t.false_alarms as f64 / net_days),
            format!("{}/{}", t.ctx_correct, t.ctx_detected),
            t.real_wrongly_suppressed.to_string(),
        ]);
    }
    let (rec, ci) = ratio(tot.real_detected, tot.real);
    metrics.insert(0, metric("recall", rec, tot.real, ci));
    let med_delay = median(&tot.delays);
    metrics.insert(1, metric("median_delay_min", med_delay, tot.delays.len() as u64, None));
    metrics.insert(2, metric("p90_delay_min", quantile(&tot.delays, 0.9), tot.delays.len() as u64, None));
    let fa_day = tot.false_alarms as f64 / net_days;
    metrics.insert(3, metric("false_alarms_per_day_per_network", fa_day, tot.false_alarms, None));
    metrics.insert(4, metric("median_change_time_error_min", median(&tot.at_err), tot.at_err.len() as u64, None));
    let (v, ci) = ratio(tot.ctx_correct, tot.ctx_detected);
    metrics.insert(5, metric("context_suppression_correct", v, tot.ctx_detected, ci));
    let (v, ci) = ratio(tot.real_wrongly_suppressed, tot.real_detected);
    metrics.insert(6, metric("real_changes_wrongly_suppressed", v, tot.real_detected, ci));
    let (v, ci) = ratio(tot.ctx_detected, tot.ctx);
    metrics.push(metric("context_changes_seen", v, tot.ctx, ci));
    metrics.push(metric("acceptance_median_delay_lt_5min", f64::from(u8::from(med_delay < 5.0)), tot.delays.len() as u64, None));
    metrics.push(metric("acceptance_fa_lt_1_per_day", f64::from(u8::from(fa_day < 1.0)), tot.false_alarms, None));
    metrics.push(metric("alerts_per_day_per_network", tally.alerts as f64 / net_days, tally.alerts, None));
    metrics.push(metric("budget_suppressed_per_day", tally.budget_suppressed as f64 / net_days, tally.budget_suppressed, None));
    let calibration_bins = calibration::reliability(&tally.conf, &tally.correct, 10);
    if !tally.conf.is_empty() {
        metrics.push(metric("ece", calibration::ece(&tally.conf, &tally.correct, 10), tally.conf.len() as u64, None));
    }

    let mut tables = vec![ResultTable {
        title: format!("Per series (tolerance ±{} min; delay = detected_at − true change, minutes)", cfg.tolerance_min),
        columns: [
            "series",
            "model",
            "true changes",
            "recall",
            "median delay",
            "p90 delay",
            "median |at err|",
            "false alarms",
            "FA/day",
            "context suppressed ok",
            "real wrongly suppressed",
        ]
        .map(String::from)
        .to_vec(),
        rows,
    }];
    tables.push(ResultTable {
        title: "Acceptance (plan Phase 10): median delay < 5 min and < 1 false alarm/day/network".into(),
        columns: ["criterion", "value", "pass"].map(String::from).to_vec(),
        rows: vec![
            vec!["median detection delay (min)".into(), f2(med_delay), (med_delay < 5.0).to_string()],
            vec!["false alarms / day / network (all series)".into(), f3(fa_day), (fa_day < 1.0).to_string()],
            vec!["worst network-day FA rate (per replicate)".into(), f3(tally.fa_per_network_day.iter().copied().fold(0.0, f64::max)), "–".into()],
        ],
    });
    tables.push(ResultTable {
        title: format!("Alert budget ({} per UTC day per network), applied after suppression", cfg.budget_per_day),
        columns: ["alerts/day", "budget-suppressed/day", "of which real changes"].map(String::from).to_vec(),
        rows: vec![vec![f3(tally.alerts as f64 / net_days), f3(tally.budget_suppressed as f64 / net_days), tally.budget_suppressed_real.to_string()]],
    });
    tables.push(ResultTable {
        title: "Confidence reliability (correct = matches a true or context change; warm-up excluded)".into(),
        columns: ["bin", "events", "mean confidence", "accuracy"].map(String::from).to_vec(),
        rows: calibration_bins
            .iter()
            .map(|b| vec![format!("{:.1}–{:.1}", b.lower, b.upper), b.count.to_string(), f3(b.mean_confidence), f3(b.accuracy)])
            .collect(),
    });
    let notes = vec![
        format!("{reps} simulated network(s) × {} day(s), 4 per-minute series each; noise_scale {}, spike_p {}, {} transients/day/series.", cfg.days, cfg.noise_scale, cfg.spike_p, cfg.transient_per_day),
        "Recall counts a true change as detected whether or not the event was suppressed; 'real wrongly suppressed' counts real changes hidden by a roaming/own-traffic context.".into(),
        "False alarms are unsuppressed events matching no truth change (warm-up events are suppressed and so excluded); suppressed non-matches are reported separately.".into(),
        format!(
            "{} event(s) matched nothing but were suppressed; {} event(s) in total.",
            tot.false_suppressed, tot.events
        ),
        "The detector does not know about episodes: each up and down edge is a separate change.".into(),
        "Changes are clean steps; slow ramps, diurnal drift and heavy-tailed noise beyond log-normal are not modelled.".into(),
    ];
    let mut algorithms = BTreeMap::new();
    algorithms.insert(ts::ALGORITHM.0.to_string(), ts::ALGORITHM.1.to_string());
    Ok(Outcome { metrics, calibration: calibration_bins, tables, notes, algorithms })
}

// =============================================================================================== forecast

#[derive(Debug, Clone, PartialEq)]
pub struct ForecastConfig {
    pub weeks: u32,
    pub step_min: i64,
    pub base: f64,
    pub amp: f64,
    pub noise: f64,
    pub day_noise: f64,
    pub eval_days: i64,
    pub short_days: i64,
}

impl Default for ForecastConfig {
    fn default() -> Self {
        Self { weeks: 5, step_min: 5, base: 10.0, amp: 0.8, noise: 0.15, day_noise: 0.08, eval_days: 14, short_days: 10 }
    }
}

pub fn forecast_config(m: &ExperimentManifest) -> ForecastConfig {
    let d = ForecastConfig::default();
    let (g, v) = (&m.generator, &m.visibility);
    ForecastConfig {
        weeks: num(g, "weeks", f64::from(d.weeks)).clamp(3.0, 8.0) as u32,
        step_min: num(g, "step_min", d.step_min as f64).clamp(1.0, 60.0) as i64,
        base: num(g, "base", d.base).clamp(0.1, 1e6),
        amp: num(g, "amp", d.amp).clamp(0.0, 3.0),
        noise: num(v, "noise", d.noise).clamp(0.0, 2.0),
        day_noise: num(v, "day_noise", d.day_noise).clamp(0.0, 1.0),
        eval_days: num(v, "eval_days", d.eval_days as f64).clamp(1.0, 21.0) as i64,
        short_days: num(v, "short_days", d.short_days as f64).clamp(1.0, 13.0) as i64,
    }
}

/// Activity profile in [0, 1] by weekday / hour (households: evenings, weekend days).
fn profile(t: DateTime<Utc>) -> f64 {
    let h = t.hour();
    let weekend = t.weekday().number_from_monday() >= 6;
    if weekend {
        match h {
            0..=7 => 0.15,
            8..=10 => 0.6,
            11..=21 => 0.85,
            _ => 0.4,
        }
    } else {
        match h {
            0..=5 => 0.1,
            6..=8 => 0.7,
            9..=16 => 0.3,
            17..=22 => 1.0,
            _ => 0.35,
        }
    }
}

const SCENARIOS: [&str; 3] = ["stable", "regime_shift", "no_season"];

fn gen_forecast_series(cfg: &ForecastConfig, scenario: &str, start: DateTime<Utc>, rng: &mut Rng) -> Vec<(DateTime<Utc>, f64)> {
    let total_min = i64::from(cfg.weeks) * 7 * 1440;
    let eval_start = total_min - cfg.eval_days * 1440;
    let shift_at = eval_start + rng.range(0, 3 * 1440) as i64;
    let shift = if rng.bool(0.5) { uniform(rng, 0.6, 0.75) } else { uniform(rng, 1.4, 1.6) };
    let mut out = Vec::with_capacity((total_min / cfg.step_min) as usize);
    let mut day_factor = 1.0;
    let mut walk = 0.0f64;
    let mut t = 0;
    while t < total_min {
        if t % 1440 == 0 {
            day_factor = (cfg.day_noise * rng.normal()).exp();
        }
        let at = start + Duration::minutes(t);
        let v = match scenario {
            "no_season" => {
                walk += 0.02 * rng.normal() * (cfg.step_min as f64).sqrt();
                cfg.base * walk.exp() * (cfg.noise * rng.normal()).exp()
            }
            _ => {
                let level = if scenario == "regime_shift" && t >= shift_at { cfg.base * shift } else { cfg.base };
                level * (1.0 + cfg.amp * (profile(at) - 0.5)).max(0.05) * day_factor * (cfg.noise * rng.normal()).exp()
            }
        };
        out.push((at, v));
        t += cfg.step_min;
    }
    out
}

#[derive(Debug, Default, Clone)]
struct FcTally {
    loss_how: f64,
    loss_sn: f64,
    n: u64,
    cover_how: u64,
    cover_sn: u64,
    origins: u64,
    shown: u64,
    shown_positive: u64,
    hidden_positive: u64,
    shown_loss_how: f64,
    shown_loss_sn: f64,
}

/// Run the forecast experiment.
pub fn run_forecast(m: &ExperimentManifest, progress: Progress<'_>) -> Result<Outcome, String> {
    let cfg = forecast_config(m);
    let root = Rng::new(m.seed);
    let reps = m.replicates.max(1);
    let total = Duration::weeks(i64::from(cfg.weeks));
    let mut tallies: BTreeMap<&str, FcTally> = BTreeMap::new();
    let (mut short_preds, mut short_hidden) = (0u64, 0u64);
    for r in 0..reps {
        progress("forecast", u64::from(r), u64::from(reps));
        let rr = root.fork(u64::from(r));
        for (si, sc) in SCENARIOS.iter().enumerate() {
            let pts = gen_forecast_series(&cfg, sc, m.start, &mut rr.fork(si as u64 + 1));
            let hourly: BTreeMap<DateTime<Utc>, f64> =
                ts::rollup(&pts, m.start, m.start + total, 3600).into_iter().map(|b| (b.start, b.mean)).collect();
            let t = tallies.entry(sc).or_default();
            // Like the server: models see hourly means.
            let hourly_pts: Vec<(DateTime<Utc>, f64)> = hourly.iter().map(|(t, v)| (*t, *v)).collect();
            for d in (0..cfg.eval_days).rev() {
                let origin = m.start + total - Duration::days(d + 1);
                let before: Vec<(DateTime<Utc>, f64)> = hourly_pts.iter().filter(|(x, _)| *x < origin).copied().collect();
                let preds = ts::temporal_predictions("lab.series", &before, origin, 24);
                let (mut lh, mut ls, mut n) = (0.0, 0.0, 0u64);
                let mut hidden = true;
                for p in &preds {
                    hidden = p.hidden;
                    let Some(hs) = p.resolves_at.map(|e| e - Duration::hours(1)) else { continue };
                    let Some(obs) = hourly.get(&hs) else { continue };
                    let Some(sn) = ts::seasonal_naive(&before, hs) else { continue };
                    let s = ts::score_temporal(p, *obs, Some(sn));
                    let (Some(a), Some(b), Some(q)) = (s.score, s.baseline_score, p.quantiles) else { continue };
                    lh += a;
                    ls += b;
                    n += 1;
                    t.cover_how += u64::from(q.0 <= *obs && *obs <= q.2);
                    t.cover_sn += u64::from(sn.0 <= *obs && *obs <= sn.2);
                }
                if n == 0 {
                    continue;
                }
                t.loss_how += lh;
                t.loss_sn += ls;
                t.n += n;
                t.origins += 1;
                let positive = lh < ls;
                if hidden {
                    t.hidden_positive += u64::from(positive);
                } else {
                    t.shown += 1;
                    t.shown_positive += u64::from(positive);
                    t.shown_loss_how += lh;
                    t.shown_loss_sn += ls;
                }
            }
            // Short history: every forecast must be hidden.
            let origin = m.start + Duration::days(cfg.short_days);
            let before: Vec<(DateTime<Utc>, f64)> = hourly_pts.iter().filter(|(x, _)| *x < origin).copied().collect();
            for p in ts::temporal_predictions("lab.series", &before, origin, 24) {
                short_preds += 1;
                short_hidden += u64::from(p.hidden);
            }
        }
    }
    progress("forecast", u64::from(reps), u64::from(reps));

    let mut metrics = vec![];
    let mut rows = vec![];
    for (sc, t) in &tallies {
        let skill = if t.loss_sn > 0.0 { 1.0 - t.loss_how / t.loss_sn } else { f64::NAN };
        let shown_skill = if t.shown_loss_sn > 0.0 { 1.0 - t.shown_loss_how / t.shown_loss_sn } else { f64::NAN };
        let (cov, ci) = ratio(t.cover_how, t.n);
        let (cov_sn, _) = ratio(t.cover_sn, t.n);
        let (shown_rate, _) = ratio(t.shown, t.origins);
        metrics.push(with_param(metric("skill_vs_seasonal_naive", skill, t.n, None), "scenario", sc));
        metrics.push(with_param(metric("coverage_p10_p90", cov, t.n, ci), "scenario", sc));
        metrics.push(with_param(metric("shown_rate", shown_rate, t.origins, None), "scenario", sc));
        metrics.push(with_param(metric("skill_of_shown", shown_skill, t.shown, None), "scenario", sc));
        rows.push(vec![
            (*sc).to_string(),
            t.n.to_string(),
            f3(t.loss_how / t.n.max(1) as f64),
            f3(t.loss_sn / t.n.max(1) as f64),
            f3(skill),
            f3(cov),
            f3(cov_sn),
            format!("{}/{}", t.shown, t.origins),
            format!("{}/{}", t.shown_positive, t.shown),
            format!("{}/{}", t.hidden_positive, t.origins - t.shown),
            f3(shown_skill),
        ]);
    }
    let (v, ci) = ratio(short_hidden, short_preds);
    metrics.push(metric("short_history_hidden_rate", v, short_preds, ci));
    let tables = vec![
        ResultTable {
            title: format!(
                "Hour-of-week vs seasonal-naive, daily origins over the last {} days, next 24 hourly means (mean pinball p10/p50/p90)",
                cfg.eval_days
            ),
            columns: [
                "scenario",
                "forecasts",
                "loss HoW",
                "loss SN",
                "skill",
                "HoW p10–p90 coverage",
                "SN p10–p90 coverage",
                "origins shown",
                "shown & beat SN",
                "hidden & would have beaten SN",
                "skill of shown",
            ]
            .map(String::from)
            .to_vec(),
            rows,
        },
        ResultTable {
            title: "Hiding rule".into(),
            columns: ["check", "value"].map(String::from).to_vec(),
            rows: vec![vec![
                format!("forecasts made with {} days of history that are hidden", cfg.short_days),
                format!("{short_hidden}/{short_preds}"),
            ]],
        },
    ];
    let notes = vec![
        format!(
            "{reps} replicate(s) × {} scenarios; {} weeks of {}-minute samples; base {}, amplitude {}, sample noise σ_log {}, day-level noise σ_log {}.",
            SCENARIOS.len(),
            cfg.weeks,
            cfg.step_min,
            cfg.base,
            cfg.amp,
            cfg.noise,
            cfg.day_noise
        ),
        "Shown = the origin's forecasts were not hidden (≥ 14 days and positive last-week backtest skill). Plan acceptance: forecasts beat seasonal-naive or are hidden.".into(),
        "regime_shift: the level changes once within the first 3 days of the evaluation period; no_season: a slow random walk without weekly pattern.".into(),
        "Synthetic data only: the plan's acceptance asks for ≥ 2 weeks of real data, which this lab cannot provide.".into(),
    ];
    let mut algorithms = BTreeMap::new();
    algorithms.insert(ts::ALGORITHM.0.to_string(), ts::ALGORITHM.1.to_string());
    Ok(Outcome { metrics, calibration: vec![], tables, notes, algorithms })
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
    fn changepoint_is_reproducible_and_meets_acceptance() {
        let mut m = preset("changepoint-home");
        m.replicates = 3;
        let a = run(&m, &mut |_, _, _| {}).unwrap();
        let b = run(&m, &mut |_, _, _| {}).unwrap();
        assert_eq!(output_hash(&a), output_hash(&b));
        m.seed = 7;
        let c = run(&m, &mut |_, _, _| {}).unwrap();
        assert_ne!(output_hash(&a), output_hash(&c));
        assert!(value(&a, "recall") > 0.8, "{:?}", a.metrics);
        assert!(value(&a, "median_delay_min") < 5.0);
        assert!(value(&a, "false_alarms_per_day_per_network") < 1.0);
        assert!(value(&a, "context_suppression_correct") > 0.9);
    }

    #[test]
    fn forecast_hides_short_history_and_is_reproducible() {
        let mut m = preset("forecast-weekly");
        m.replicates = 1;
        let a = run_forecast(&m, &mut |_, _, _| {}).unwrap();
        let b = run_forecast(&m, &mut |_, _, _| {}).unwrap();
        assert_eq!(output_hash(&a), output_hash(&b));
        assert_eq!(value(&a, "short_history_hidden_rate"), 1.0);
    }
}
