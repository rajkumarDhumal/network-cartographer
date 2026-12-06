//! Phase 10 time-series analytics (plan M8, M13): rollups, online change detection, alert budget,
//! hour-of-week baselines and self-scored temporal forecasts.
//!
//! Change detection (per-minute samples):
//! - `Level` / `LogLevel`: robust baseline (rolling median / MAD of accepted samples) → robust z (winsorised at
//!   `z_clip`) → two-sided CUSUM. A CUSUM crossing is *confirmed* only if the shift persists (all but
//!   `persist_outliers` of the last `min_persist` samples, and the median of the whole segment, ≥ `confirm_z`);
//!   a crossing whose recent samples are
//!   back to normal is a transient and resets that side. BOCPD (Adams & MacKay 2007; Normal-Gamma prior,
//!   Student-t predictive, constant hazard, run-length truncation) runs on the same winsorised values and is
//!   used to estimate the change time and as part of the confidence.
//! - `Rate` (k of n, e.g. lost probes): Beta-Binomial shift test of the pooled last `rate_window` minutes
//!   against the baseline posterior Beta(1 + k_b, 1 + n_b − k_b); confirmed only if the last 2 minutes are
//!   still shifted and the window's `persist_outliers + 1` least extreme minutes are still shifted (spike rejection).
//!
//! After a confirmed change the baseline restarts from the post-change samples (the new level becomes normal).
//! Events during warm-up or near a roaming / own-traffic context are returned with `suppressed` set.
//! All forecasting works on hourly means of complete hours.
use std::collections::{BTreeMap, VecDeque};

use chrono::{DateTime, Duration, NaiveDate, SecondsFormat, TimeZone, Utc};
use nc_model::{AlertBudget, ChangeDirection, ChangeEvent, Detector, Epistemic, Prediction, PredictionKind, Rollup};

pub const ALGORITHM: (&str, &str) = ("changepoint", "0.1.0");

const MAD_TO_SIGMA: f64 = 1.4826;

// ------------------------------------------------------------------------------------------------ helpers

fn sorted(v: &[f64]) -> Vec<f64> {
    let mut s: Vec<f64> = v.iter().copied().filter(|x| x.is_finite()).collect();
    s.sort_by(f64::total_cmp);
    s
}

/// Median (average of the middle two for even lengths). NaN on empty.
fn median(v: &[f64]) -> f64 {
    let s = sorted(v);
    let n = s.len();
    if n == 0 {
        return f64::NAN;
    }
    if n % 2 == 1 { s[n / 2] } else { (s[n / 2 - 1] + s[n / 2]) / 2.0 }
}

fn mad(v: &[f64], med: f64) -> f64 {
    let d: Vec<f64> = v.iter().map(|x| (x - med).abs()).collect();
    median(&d)
}

/// Nearest-rank quantile of sorted data (q in (0, 1]).
fn nearest_rank(s: &[f64], q: f64) -> f64 {
    let n = s.len();
    let r = ((q * n as f64).ceil() as usize).clamp(1, n);
    s[r - 1]
}

/// Linear-interpolation quantile of sorted data.
fn interp_quantile(s: &[f64], q: f64) -> f64 {
    let n = s.len();
    if n == 1 {
        return s[0];
    }
    let pos = q.clamp(0.0, 1.0) * (n - 1) as f64;
    let i = pos.floor() as usize;
    let f = pos - i as f64;
    if i + 1 >= n { s[n - 1] } else { s[i] * (1.0 - f) + s[i + 1] * f }
}

/// ln Γ(x) (Lanczos, g = 7).
fn ln_gamma(x: f64) -> f64 {
    const C: [f64; 9] = [
        0.999_999_999_999_809_9,
        676.520_368_121_885_1,
        -1_259.139_216_722_402_8,
        771.323_428_777_653_1,
        -176.615_029_162_140_6,
        12.507_343_278_686_905,
        -0.138_571_095_265_720_12,
        9.984_369_578_019_572e-6,
        1.505_632_735_149_311_6e-7,
    ];
    use std::f64::consts::PI;
    if x < 0.5 {
        return PI.ln() - (PI * x).sin().ln() - ln_gamma(1.0 - x);
    }
    let x = x - 1.0;
    let t = x + 7.5;
    let a = C[0] + C.iter().enumerate().skip(1).map(|(i, c)| c / (x + i as f64)).sum::<f64>();
    0.5 * (2.0 * PI).ln() + (x + 0.5) * t.ln() - t + a.ln()
}

fn ln_beta(a: f64, b: f64) -> f64 {
    ln_gamma(a) + ln_gamma(b) - ln_gamma(a + b)
}

/// ln P(K = k) under Beta-Binomial(n, a, b).
fn bb_ln_pmf(k: u64, n: u64, a: f64, b: f64) -> f64 {
    let (k, n) = (k as f64, n as f64);
    ln_gamma(n + 1.0) - ln_gamma(k + 1.0) - ln_gamma(n - k + 1.0) + ln_beta(k + a, n - k + b) - ln_beta(a, b)
}

/// P(K ≥ k) under Beta-Binomial(n, a, b).
fn bb_upper(k: u64, n: u64, a: f64, b: f64) -> f64 {
    if k == 0 {
        return 1.0;
    }
    if k > n {
        return 0.0;
    }
    let mut p = bb_ln_pmf(k, n, a, b).exp();
    let mut sum = p;
    let (nf, mut j) = (n as f64, k);
    while j < n {
        let jf = j as f64;
        let ratio = (nf - jf) / (jf + 1.0) * (jf + a) / (nf - jf - 1.0 + b);
        p *= ratio;
        sum += p;
        j += 1;
        if ratio < 1.0 && p < sum * 1e-15 {
            break;
        }
    }
    sum.clamp(0.0, 1.0)
}

/// P(K ≤ k) under Beta-Binomial(n, a, b).
fn bb_lower(k: u64, n: u64, a: f64, b: f64) -> f64 {
    if k >= n {
        return 1.0;
    }
    let mut p = bb_ln_pmf(k, n, a, b).exp();
    let mut sum = p;
    let (nf, mut j) = (n as f64, k);
    while j > 0 {
        let jf = j as f64;
        let ratio = jf / (nf - jf + 1.0) * (nf - jf + b) / (jf - 1.0 + a);
        p *= ratio;
        sum += p;
        j -= 1;
        if ratio < 1.0 && p < sum * 1e-15 {
            break;
        }
    }
    sum.clamp(0.0, 1.0)
}

// ------------------------------------------------------------------------------------------------ rollup

/// Aggregate points into buckets of `resolution_s` seconds aligned to multiples of the resolution since the
/// Unix epoch (so hourly buckets start on the hour), keeping buckets that start in [floor(start), end).
/// Points outside [start, end) and non-finite values are ignored; empty buckets are omitted. p50/p95 are
/// nearest-rank.
pub fn rollup(points: &[(DateTime<Utc>, f64)], start: DateTime<Utc>, end: DateTime<Utc>, resolution_s: u32) -> Vec<Rollup> {
    if resolution_s == 0 || end <= start {
        return vec![];
    }
    let res = i64::from(resolution_s);
    let mut buckets: BTreeMap<i64, Vec<f64>> = BTreeMap::new();
    for (t, v) in points {
        if *t < start || *t >= end || !v.is_finite() {
            continue;
        }
        buckets.entry(t.timestamp().div_euclid(res)).or_default().push(*v);
    }
    buckets
        .into_iter()
        .filter_map(|(b, vals)| {
            let s = sorted(&vals);
            let start = Utc.timestamp_opt(b * res, 0).single()?;
            Some(Rollup {
                start,
                resolution_s,
                n: s.len() as u32,
                mean: s.iter().sum::<f64>() / s.len() as f64,
                min: s[0],
                max: s[s.len() - 1],
                p50: nearest_rank(&s, 0.5),
                p95: nearest_rank(&s, 0.95),
            })
        })
        .collect()
}

// ------------------------------------------------------------------------------------------------ detector

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SeriesModel {
    /// Values on their own scale (station counts, utilisation %).
    Level,
    /// Heavy-tailed positive values (queue ms, RTT): detection works on ln(x + `log_eps`).
    LogLevel,
    /// Counts k of n (lost probes): Beta-Binomial shift test.
    Rate,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Sample {
    Value(f64),
    Counts { k: u32, n: u32 },
}

/// What was going on around a sample. The caller sets only the flags relevant to the series (e.g. roaming
/// for latency / radio series, own traffic for the queue series); the detector suppresses on any flag set.
#[derive(Debug, Clone, Copy, Default)]
pub struct Context {
    pub roaming: bool,
    pub own_traffic_busy: bool,
}

#[derive(Debug, Clone)]
pub struct DetectorConfig {
    /// Accepted samples kept for the robust baseline.
    pub baseline_n: usize,
    /// Samples needed before anything is tested.
    pub min_baseline: usize,
    /// Events before this many samples are flagged "warmup" (see [`ChangeDetector::warm`]).
    pub warmup_n: usize,
    /// CUSUM reference value (in robust σ) and decision threshold.
    pub k: f64,
    pub h: f64,
    /// Robust z is winsorised to ±z_clip before CUSUM and BOCPD (one spike can add at most z_clip − k).
    pub z_clip: f64,
    /// Samples a shift must persist before it is confirmed.
    pub min_persist: usize,
    /// Of the last `min_persist` samples, this many may be back to normal (a spike next to a 2-minute
    /// transient must not look like a change).
    pub persist_outliers: usize,
    /// Robust z (in the change direction) required of the persisting samples and of the segment median.
    pub confirm_z: f64,
    /// Level model: σ floor, absolute (series units) and relative to |median|.
    pub min_sigma: f64,
    pub min_rel_sigma: f64,
    /// LogLevel model: offset added before the log, and σ floor in log units.
    pub log_eps: f64,
    pub log_min_sigma: f64,
    /// BOCPD constant hazard (1 / expected run length in samples) and run-length truncation.
    pub hazard: f64,
    pub max_run: usize,
    /// Rate model: pooled window (minutes), its tail-probability threshold.
    pub rate_window: usize,
    pub rate_alpha: f64,
    /// A context flag within this many seconds before the estimated change time suppresses the event.
    pub context_slack_s: i64,
    /// A same-direction confirmation within this many seconds of the previous event is merged (not emitted).
    pub merge_s: i64,
    /// A gap longer than this resets CUSUM / BOCPD (the baseline is kept).
    pub gap_reset_s: i64,
}

impl Default for DetectorConfig {
    /// Tuned for per-minute samples on the synthetic lab series (`changepoint-*` presets).
    fn default() -> Self {
        Self {
            baseline_n: 120,
            min_baseline: 15,
            warmup_n: 60,
            k: 0.5,
            h: 6.0,
            z_clip: 5.0,
            min_persist: 5,
            persist_outliers: 1,
            confirm_z: 2.0,
            min_sigma: 0.5,
            min_rel_sigma: 0.02,
            log_eps: 0.05,
            log_min_sigma: 0.05,
            hazard: 1.0 / 240.0,
            max_run: 360,
            rate_window: 5,
            rate_alpha: 1e-3,
            context_slack_s: 600,
            merge_s: 600,
            gap_reset_s: 1800,
        }
    }
}

const BOCPD_KAPPA0: f64 = 0.1;
const BOCPD_ALPHA0: f64 = 1.0;

/// Bayesian online change-point detection with a Normal-Gamma prior (unknown mean and variance).
/// Run length r = the current segment holds the last r + 1 observations.
#[derive(Debug, Clone)]
struct Bocpd {
    p: Vec<f64>,
    mu: Vec<f64>,
    kappa: Vec<f64>,
    beta: Vec<f64>,
    cnt: Vec<usize>,
    hazard: f64,
    max_run: usize,
    /// lg[c] = lnΓ(α_c + ½) − lnΓ(α_c), α_c = α0 + c/2.
    lg: Vec<f64>,
}

impl Bocpd {
    fn new(hazard: f64, max_run: usize) -> Self {
        let max_run = max_run.max(2);
        let lg = (0..=max_run + 2)
            .map(|c| {
                let a = BOCPD_ALPHA0 + c as f64 / 2.0;
                ln_gamma(a + 0.5) - ln_gamma(a)
            })
            .collect();
        Self { p: vec![], mu: vec![], kappa: vec![], beta: vec![], cnt: vec![], hazard: hazard.clamp(1e-9, 0.5), max_run, lg }
    }

    fn clear(&mut self) {
        self.p.clear();
        self.mu.clear();
        self.kappa.clear();
        self.beta.clear();
        self.cnt.clear();
    }

    fn ln_pred(&self, x: f64, mu: f64, kappa: f64, beta: f64, cnt: usize) -> f64 {
        let alpha = BOCPD_ALPHA0 + cnt as f64 / 2.0;
        let nu = 2.0 * alpha;
        let s2 = (beta * (kappa + 1.0) / (alpha * kappa)).max(1e-12);
        let lg = self.lg[cnt.min(self.lg.len() - 1)];
        lg - 0.5 * (nu * std::f64::consts::PI * s2).ln() - (nu + 1.0) / 2.0 * (1.0 + (x - mu).powi(2) / (nu * s2)).ln()
    }

    fn post(mu: f64, kappa: f64, beta: f64, cnt: usize, x: f64) -> (f64, f64, f64, usize) {
        ((kappa * mu + x) / (kappa + 1.0), kappa + 1.0, beta + kappa * (x - mu).powi(2) / (2.0 * (kappa + 1.0)), cnt + 1)
    }

    /// Observe x with prior (mu0, sigma0) for a new segment.
    fn update(&mut self, x: f64, mu0: f64, sigma0: f64) {
        let beta0 = BOCPD_ALPHA0 * sigma0 * sigma0;
        let (m0, k0, b0, c0) = Self::post(mu0, BOCPD_KAPPA0, beta0, 0, x);
        if self.p.is_empty() {
            self.p = vec![1.0];
            self.mu = vec![m0];
            self.kappa = vec![k0];
            self.beta = vec![b0];
            self.cnt = vec![c0];
            return;
        }
        let ln_h = self.hazard.ln();
        let ln_1h = (1.0 - self.hazard).ln();
        let n = self.p.len();
        let mut lp = Vec::with_capacity(n + 1);
        lp.push(ln_h + self.ln_pred(x, mu0, BOCPD_KAPPA0, beta0, 0));
        for i in 0..n {
            lp.push(self.p[i].max(1e-300).ln() + ln_1h + self.ln_pred(x, self.mu[i], self.kappa[i], self.beta[i], self.cnt[i]));
        }
        let mx = lp.iter().copied().fold(f64::NEG_INFINITY, f64::max);
        let mut p: Vec<f64> = lp.iter().map(|l| (l - mx).exp()).collect();
        let (mut mu, mut kappa, mut beta, mut cnt) = (vec![m0], vec![k0], vec![b0], vec![c0]);
        for i in 0..n {
            let (a, b, c, d) = Self::post(self.mu[i], self.kappa[i], self.beta[i], self.cnt[i], x);
            mu.push(a);
            kappa.push(b);
            beta.push(c);
            cnt.push(d);
        }
        while p.len() > self.max_run {
            let last = p.pop().unwrap_or(0.0);
            if let Some(l) = p.last_mut() {
                *l += last;
            }
            mu.pop();
            kappa.pop();
            beta.pop();
            cnt.pop();
        }
        let s: f64 = p.iter().sum();
        for v in &mut p {
            *v /= s;
        }
        (self.p, self.mu, self.kappa, self.beta, self.cnt) = (p, mu, kappa, beta, cnt);
    }

    /// (posterior mass of run lengths ≤ upto, MAP run length among them).
    fn recent(&self, upto: usize) -> (f64, usize) {
        let mut mass = 0.0;
        let (mut best, mut best_p) = (0, -1.0);
        for (r, p) in self.p.iter().enumerate().take(upto + 1) {
            mass += p;
            if *p > best_p {
                best = r;
                best_p = *p;
            }
        }
        (mass, best)
    }
}

#[derive(Debug, Clone, Copy)]
struct Obs {
    at: DateTime<Utc>,
    y: f64,
    z: f64,
    k: u32,
    n: u32,
}

impl Obs {
    fn rate(&self) -> f64 {
        f64::from(self.k) / f64::from(self.n.max(1))
    }
}

/// Online change detector for one series. Feed samples in time order with [`ChangeDetector::push`].
#[derive(Debug, Clone)]
pub struct ChangeDetector {
    series: String,
    model: SeriesModel,
    cfg: DetectorConfig,
    n_seen: usize,
    last_at: Option<DateTime<Utc>>,
    /// Accepted samples (the baseline).
    hist: VecDeque<Obs>,
    /// Samples not yet accepted into the baseline (while a CUSUM side is active / the rate window is suspicious).
    pending: VecDeque<Obs>,
    s_up: f64,
    s_dn: f64,
    up_start: Option<DateTime<Utc>>,
    dn_start: Option<DateTime<Utc>>,
    /// After a change: the previous σ is used as a floor until the new baseline has 30 samples.
    sigma_hold: Option<f64>,
    /// Rate model: testing allowed on a short baseline right after a change.
    rate_hold: bool,
    bocpd: Bocpd,
    times: VecDeque<DateTime<Utc>>,
    last_roam: Option<DateTime<Utc>>,
    last_busy: Option<DateTime<Utc>>,
    last_event: Option<(DateTime<Utc>, ChangeDirection)>,
}

enum Dir {
    Up,
    Down,
}

impl Dir {
    fn sign(&self) -> f64 {
        match self {
            Dir::Up => 1.0,
            Dir::Down => -1.0,
        }
    }
    fn direction(&self) -> ChangeDirection {
        match self {
            Dir::Up => ChangeDirection::Up,
            Dir::Down => ChangeDirection::Down,
        }
    }
}

const HOLD_UNTIL: usize = 30;

impl ChangeDetector {
    pub fn new(series: &str, model: SeriesModel, cfg: DetectorConfig) -> Self {
        let bocpd = Bocpd::new(cfg.hazard, cfg.max_run);
        Self {
            series: series.to_string(),
            model,
            cfg,
            n_seen: 0,
            last_at: None,
            hist: VecDeque::new(),
            pending: VecDeque::new(),
            s_up: 0.0,
            s_dn: 0.0,
            up_start: None,
            dn_start: None,
            sigma_hold: None,
            rate_hold: false,
            bocpd,
            times: VecDeque::new(),
            last_roam: None,
            last_busy: None,
            last_event: None,
        }
    }

    /// True once `warmup_n` samples have been seen (earlier events are flagged "warmup").
    pub fn warm(&self) -> bool {
        self.n_seen >= self.cfg.warmup_n
    }

    /// Feed one sample (time order; out-of-order or duplicate times are ignored). Returns confirmed changes.
    pub fn push(&mut self, at: DateTime<Utc>, s: Sample, ctx: Context) -> Vec<ChangeEvent> {
        if self.last_at.is_some_and(|p| at <= p) {
            return vec![];
        }
        let valid = match (self.model, s) {
            (SeriesModel::Rate, Sample::Counts { n, k }) => n > 0 && k <= n,
            (SeriesModel::Rate, Sample::Value(_)) => false,
            (_, Sample::Value(x)) => x.is_finite(),
            (_, Sample::Counts { n, .. }) => n > 0,
        };
        if !valid {
            return vec![];
        }
        if let Some(p) = self.last_at
            && (at - p).num_seconds() > self.cfg.gap_reset_s
        {
            self.reset_after_gap();
        }
        self.last_at = Some(at);
        if ctx.roaming {
            self.last_roam = Some(at);
        }
        if ctx.own_traffic_busy {
            self.last_busy = Some(at);
        }
        self.n_seen += 1;
        self.times.push_back(at);
        while self.times.len() > self.cfg.max_run + 8 {
            self.times.pop_front();
        }
        match (self.model, s) {
            (SeriesModel::Rate, Sample::Counts { k, n }) => self.push_rate(at, k, n),
            (_, Sample::Value(x)) => self.push_level(at, x),
            (_, Sample::Counts { k, n }) => self.push_level(at, f64::from(k) / f64::from(n)),
        }
    }

    fn reset_after_gap(&mut self) {
        self.s_up = 0.0;
        self.s_dn = 0.0;
        self.up_start = None;
        self.dn_start = None;
        while let Some(o) = self.pending.pop_front() {
            self.hist.push_back(o);
        }
        self.trim_hist();
        self.bocpd.clear();
        self.times.clear();
    }

    fn trim_hist(&mut self) {
        while self.hist.len() > self.cfg.baseline_n.max(1) {
            self.hist.pop_front();
        }
    }

    fn transform(&self, x: f64) -> f64 {
        match self.model {
            SeriesModel::LogLevel => (x.max(0.0) + self.cfg.log_eps).ln(),
            _ => x,
        }
    }

    fn back(&self, y: f64) -> f64 {
        match self.model {
            SeriesModel::LogLevel => (y.exp() - self.cfg.log_eps).max(0.0),
            _ => y,
        }
    }

    fn baseline(&self) -> Option<(f64, f64)> {
        if self.hist.is_empty() || (self.hist.len() < self.cfg.min_baseline && self.sigma_hold.is_none()) {
            return None;
        }
        let ys: Vec<f64> = self.hist.iter().map(|o| o.y).collect();
        let med = median(&ys);
        let mut sigma = MAD_TO_SIGMA * mad(&ys, med);
        if let Some(h) = self.sigma_hold {
            sigma = sigma.max(h);
        }
        let floor = match self.model {
            SeriesModel::LogLevel => self.cfg.log_min_sigma,
            _ => self.cfg.min_sigma.max(self.cfg.min_rel_sigma * med.abs()),
        };
        Some((med, sigma.max(floor).max(1e-12)))
    }

    fn suppression(&self, at: DateTime<Utc>, now: DateTime<Utc>, warm: bool) -> Option<String> {
        let near = |t: Option<DateTime<Utc>>| t.is_some_and(|t| t >= at - Duration::seconds(self.cfg.context_slack_s) && t <= now);
        if !warm {
            Some("warmup".into())
        } else if near(self.last_roam) {
            Some("roaming".into())
        } else if near(self.last_busy) {
            Some("own_traffic".into())
        } else {
            None
        }
    }

    /// Merge check and bookkeeping for a confirmed change. Returns false when the change is merged.
    fn admit(&mut self, now: DateTime<Utc>, dir: ChangeDirection) -> bool {
        let merged = self.last_event.is_some_and(|(t, d)| d == dir && (now - t).num_seconds() < self.cfg.merge_s);
        self.last_event = Some((now, dir));
        !merged
    }

    #[allow(clippy::too_many_arguments)]
    fn event(
        &self,
        detector: Detector,
        at: DateTime<Utc>,
        now: DateTime<Utc>,
        dir: ChangeDirection,
        before: f64,
        after: f64,
        confidence: f64,
        warm: bool,
        evidence: Vec<String>,
    ) -> ChangeEvent {
        ChangeEvent {
            id: format!("{}@{}", self.series, at.timestamp()),
            series: self.series.clone(),
            detector,
            at,
            detected_at: now,
            direction: dir,
            before: Some(before),
            after: Some(after),
            confidence: confidence.clamp(0.0, 1.0),
            epistemic: Epistemic::Inferred,
            suppressed: self.suppression(at, now, warm),
            device_id: None,
            evidence,
        }
    }

    // ------------------------------------------------------------------ level / log-level

    fn push_level(&mut self, at: DateTime<Utc>, x: f64) -> Vec<ChangeEvent> {
        let y = self.transform(x);
        if !y.is_finite() {
            return vec![];
        }
        let Some((med, sigma)) = self.baseline() else {
            self.hist.push_back(Obs { at, y, z: 0.0, k: 0, n: 0 });
            self.trim_hist();
            return vec![];
        };
        let z = (y - med) / sigma;
        let zc = z.clamp(-self.cfg.z_clip, self.cfg.z_clip);
        self.bocpd.update(med + zc * sigma, med, sigma);
        let k = self.cfg.k;
        let cap = 2.0 * self.cfg.h;
        if self.s_up == 0.0 && zc - k > 0.0 {
            self.up_start = Some(at);
        }
        self.s_up = (self.s_up + zc - k).clamp(0.0, cap);
        if self.s_dn == 0.0 && -zc - k > 0.0 {
            self.dn_start = Some(at);
        }
        self.s_dn = (self.s_dn - zc - k).clamp(0.0, cap);
        if self.s_up == 0.0 {
            self.up_start = None;
        }
        if self.s_dn == 0.0 {
            self.dn_start = None;
        }
        self.pending.push_back(Obs { at, y, z, k: 0, n: 0 });
        let mut out = vec![];
        let mut confirmed = false;
        for dir in [Dir::Up, Dir::Down] {
            let s = if matches!(dir, Dir::Up) { self.s_up } else { self.s_dn };
            if s > self.cfg.h
                && let Some(ev) = self.try_confirm_level(&dir, med, sigma, at, &mut confirmed)
            {
                out.push(ev);
            }
            if confirmed {
                break;
            }
        }
        if self.s_up == 0.0 && self.s_dn == 0.0 {
            while let Some(o) = self.pending.pop_front() {
                self.hist.push_back(o);
            }
        }
        while self.pending.len() > 2 * self.cfg.baseline_n {
            if let Some(o) = self.pending.pop_front() {
                self.hist.push_back(o);
            }
        }
        self.trim_hist();
        if self.sigma_hold.is_some() && self.hist.len() >= HOLD_UNTIL {
            self.sigma_hold = None;
        }
        out
    }

    fn try_confirm_level(&mut self, dir: &Dir, med: f64, sigma: f64, now: DateTime<Utc>, confirmed: &mut bool) -> Option<ChangeEvent> {
        let sign = dir.sign();
        let start = match dir {
            Dir::Up => self.up_start,
            Dir::Down => self.dn_start,
        }
        .unwrap_or(now);
        let seg: Vec<Obs> = self.pending.iter().filter(|o| o.at >= start).copied().collect();
        let m = self.cfg.min_persist.max(1);
        if seg.len() < m {
            return None;
        }
        let dz: Vec<f64> = seg.iter().map(|o| sign * o.z).collect();
        // All but `persist_outliers` of the last m samples shifted, and the newest sample still at least 1 σ out
        // (an excursion that has just ended is not confirmed).
        let last = sorted(&dz[dz.len() - m..])[self.cfg.persist_outliers.min(m - 1)];
        let all = median(&dz);
        let newest = dz[dz.len() - 1];
        if last < self.cfg.confirm_z || all < self.cfg.confirm_z || newest < 1.0 {
            if last < 1.0 {
                // The excursion is over: a transient, not a change.
                match dir {
                    Dir::Up => {
                        self.s_up = 0.0;
                        self.up_start = None;
                    }
                    Dir::Down => {
                        self.s_dn = 0.0;
                        self.dn_start = None;
                    }
                }
            }
            return None;
        }
        *confirmed = true;
        let warm = self.warm();
        let (p_recent, map_r) = self.bocpd.recent(seg.len() + 5);
        let mut at = seg[0].at;
        let mut used_bocpd = false;
        if p_recent >= 0.5 && map_r < self.times.len() {
            let t = self.times[self.times.len() - 1 - map_r];
            if t >= now - Duration::seconds(60 * (seg.len() as i64 + 5)) {
                at = t;
                used_bocpd = true;
            }
        }
        let post: Vec<f64> = self.pending.iter().filter(|o| o.at >= at).map(|o| o.y).collect();
        let post = if !post.is_empty() { post } else { seg.iter().map(|o| o.y).collect() };
        let after_y = median(&post);
        let shift = ((after_y - med) / sigma).abs();
        // Confidence: BOCPD agreement and effect size (mapping checked against the lab's reliability bins).
        let eff = 1.0 - (-(shift - 1.0).max(0.0) / 2.0).exp();
        let confidence = 0.3 + 0.69 * (0.5 * p_recent + 0.5 * eff);
        let (before, after) = (self.back(med), self.back(after_y));
        let unit = if self.model == SeriesModel::LogLevel { "log-level" } else { "level" };
        let evidence = vec![
            format!(
                "CUSUM{} = {:.1} crossed h = {:.1} (k = {:.1}, robust z winsorised at ±{:.0})",
                if sign > 0.0 { "+" } else { "−" },
                if sign > 0.0 { self.s_up } else { self.s_dn },
                self.cfg.h,
                self.cfg.k,
                self.cfg.z_clip
            ),
            format!(
                "Baseline ({unit}) median {before:.3}, robust σ {sigma:.3} from {} samples; new level {after:.3} ({shift:.1} σ)",
                self.hist.len()
            ),
            format!(
                "Persisted: median z of the last {m} samples {:.1}, of all {} samples since the CUSUM start {:.1} (≥ {:.1} required)",
                sign * last,
                seg.len(),
                sign * all,
                self.cfg.confirm_z
            ),
            format!(
                "BOCPD: P(change in the last {} samples) = {p_recent:.2}; change time from {}",
                seg.len() + 5,
                if used_bocpd { "the BOCPD MAP run length" } else { "the CUSUM start" }
            ),
        ];
        let ev = self.event(Detector::Cusum, at, now, dir.direction(), before, after, confidence, warm, evidence);
        // Re-baseline on the new level.
        self.hist = self.pending.iter().filter(|o| o.at >= at).copied().collect();
        if self.hist.is_empty() {
            self.hist = seg.into_iter().collect();
        }
        for o in &mut self.hist {
            o.z = 0.0;
        }
        self.pending.clear();
        self.s_up = 0.0;
        self.s_dn = 0.0;
        self.up_start = None;
        self.dn_start = None;
        self.sigma_hold = Some(sigma);
        if self.admit(now, dir.direction()) { Some(ev) } else { None }
    }

    // ------------------------------------------------------------------ rate (Beta-Binomial)

    fn tail(dir: &Dir, k: u64, n: u64, a: f64, b: f64) -> f64 {
        match dir {
            Dir::Up => bb_upper(k, n, a, b),
            Dir::Down => bb_lower(k, n, a, b),
        }
    }

    fn pooled<'a>(it: impl Iterator<Item = &'a Obs>) -> (u64, u64) {
        it.fold((0, 0), |(k, n), o| (k + u64::from(o.k), n + u64::from(o.n)))
    }

    /// Pooled baseline counts, robust to loss spikes: minutes with k > 2·q75(rate)·n + 3 are left out (a few
    /// one-minute bursts would otherwise inflate the baseline and make quiet minutes look like a drop).
    fn rate_baseline(&self) -> (u64, u64) {
        let rates: Vec<f64> = self.hist.iter().map(Obs::rate).collect();
        let q75 = nearest_rank(&sorted(&rates), 0.75);
        Self::pooled(self.hist.iter().filter(|o| f64::from(o.k) <= 2.0 * q75 * f64::from(o.n) + 3.0))
    }

    fn push_rate(&mut self, at: DateTime<Utc>, k: u32, n: u32) -> Vec<ChangeEvent> {
        let o = Obs { at, y: f64::from(k) / f64::from(n), z: 0.0, k, n };
        if self.hist.is_empty() || (self.hist.len() < self.cfg.min_baseline && !self.rate_hold) {
            self.hist.push_back(o);
            return vec![];
        }
        self.pending.push_back(o);
        let w = self.cfg.rate_window.max(3);
        let mut out = vec![];
        let mut suspicious = false;
        if self.pending.len() >= w {
            let (kb, nb) = self.rate_baseline();
            let (a, b) = (1.0 + kb as f64, 1.0 + (nb - kb) as f64);
            let win: Vec<Obs> = self.pending.iter().skip(self.pending.len() - w).copied().collect();
            let (kw, nw) = Self::pooled(win.iter());
            for dir in [Dir::Up, Dir::Down] {
                let p = Self::tail(&dir, kw, nw, a, b);
                if p < 0.01 {
                    suspicious = true;
                }
                if p >= self.cfg.rate_alpha {
                    continue;
                }
                let (k2, n2) = Self::pooled(win.iter().skip(w - 2));
                let p2 = Self::tail(&dir, k2, n2, a, b);
                let mut by: Vec<Obs> = win.clone();
                by.sort_by(|x, y| (dir.sign() * x.rate()).total_cmp(&(dir.sign() * y.rate())));
                let (k3, n3) = Self::pooled(by.iter().take(self.cfg.persist_outliers + 1));
                let p3 = Self::tail(&dir, k3, n3, a, b);
                if p2 < 0.05 && p3 < 0.05 {
                    if let Some(ev) = self.confirm_rate(&dir, a, b, kw as f64 / nw.max(1) as f64, p, at) {
                        out.push(ev);
                    }
                    suspicious = false;
                    break;
                }
            }
        }
        if !suspicious {
            while self.pending.len() > w {
                if let Some(o) = self.pending.pop_front() {
                    self.hist.push_back(o);
                }
            }
        }
        while self.pending.len() > 2 * self.cfg.baseline_n {
            if let Some(o) = self.pending.pop_front() {
                self.hist.push_back(o);
            }
        }
        self.trim_hist();
        if self.rate_hold && self.hist.len() >= HOLD_UNTIL {
            self.rate_hold = false;
        }
        out
    }

    fn confirm_rate(&mut self, dir: &Dir, a: f64, b: f64, win_rate: f64, p: f64, now: DateTime<Utc>) -> Option<ChangeEvent> {
        let warm = self.warm();
        let base = a / (a + b);
        let mid = (base + win_rate) / 2.0;
        let beyond = |o: &Obs| dir.sign() * (o.rate() - mid) > 0.0;
        let len = self.pending.len();
        let w = self.cfg.rate_window.max(3);
        let mut i = len - w;
        while i > 0 && beyond(&self.pending[i - 1]) && len - i < 60 {
            i -= 1;
        }
        while i < len - 1 && !beyond(&self.pending[i]) {
            i += 1;
        }
        let at = self.pending[i].at;
        let post: Vec<Obs> = self.pending.iter().skip(i).copied().collect();
        let (kp, np) = Self::pooled(post.iter());
        let after = kp as f64 / np.max(1) as f64;
        let lp = -p.max(1e-300).log10();
        let confidence = (0.25 + 0.075 * lp).clamp(0.4, 0.99);
        let evidence = vec![
            format!(
                "Beta-Binomial: {:.2}% loss over the last {w} min vs baseline {:.2}% (posterior Beta({a:.0}, {b:.0})); tail p = {p:.1e} < {:.0e}",
                100.0 * win_rate,
                100.0 * base,
                self.cfg.rate_alpha
            ),
            "Still shifted in the last 2 minutes and in the window's least extreme minutes (spike rejection)".into(),
            format!("Change time: first minute past the midpoint rate {:.2}%; {} minute(s) since", 100.0 * mid, post.len()),
        ];
        let ev = self.event(Detector::BetaBinomial, at, now, dir.direction(), base, after, confidence, warm, evidence);
        self.hist = post.into_iter().collect();
        self.pending.clear();
        self.rate_hold = true;
        if self.admit(now, dir.direction()) { Some(ev) } else { None }
    }
}

// ------------------------------------------------------------------------------------------------ budget

/// False-alarm budget: at most `per_day` unsuppressed alerts per UTC calendar day (per network).
/// Online, events are admitted first-come: a later, more confident event on an exhausted day is suppressed
/// ("budget") even if an earlier admitted one was weaker — highest-confidence-first would need hindsight.
/// Events that are already suppressed (warm-up, roaming, own traffic) do not consume budget. Events from a
/// day earlier than the current one are left unchanged.
#[derive(Debug, Clone)]
pub struct AlertBudgeter {
    per_day: u32,
    day: Option<NaiveDate>,
    used: u32,
    suppressed: u32,
}

impl AlertBudgeter {
    pub fn new(per_day: u32) -> Self {
        Self { per_day, day: None, used: 0, suppressed: 0 }
    }

    pub fn apply(&mut self, ev: &mut ChangeEvent) {
        let d = ev.detected_at.date_naive();
        match self.day {
            Some(cur) if d < cur => return,
            Some(cur) if d == cur => {}
            _ => {
                self.day = Some(d);
                self.used = 0;
                self.suppressed = 0;
            }
        }
        if ev.suppressed.is_some() {
            return;
        }
        if self.used < self.per_day {
            self.used += 1;
        } else {
            ev.suppressed = Some("budget".into());
            self.suppressed += 1;
        }
    }

    /// Today's usage; `suppressed_today` counts budget suppressions only.
    pub fn budget(&self, now: DateTime<Utc>) -> AlertBudget {
        if self.day == Some(now.date_naive()) {
            AlertBudget { per_day: self.per_day, used_today: self.used, suppressed_today: self.suppressed }
        } else {
            AlertBudget { per_day: self.per_day, used_today: 0, suppressed_today: 0 }
        }
    }
}

// ------------------------------------------------------------------------------------------------ hour of week

const WEEK_H: i64 = 168;
const MAX_WEEKS: i64 = 6;

/// Hour index since the epoch.
fn hour_of(t: DateTime<Utc>) -> i64 {
    t.timestamp().div_euclid(3600)
}

fn hour_start(h: i64) -> DateTime<Utc> {
    Utc.timestamp_opt(h * 3600, 0).single().unwrap_or_default()
}

/// Hour of week, Monday 00:00 UTC = 0 (1970-01-01 was a Thursday).
fn how_bucket(h: i64) -> usize {
    let dow = (h.div_euclid(24) + 3).rem_euclid(7);
    (dow * 24 + h.rem_euclid(24)) as usize
}

type Hourly = BTreeMap<i64, f64>;

/// Hourly means of complete hours ending at or before `cutoff` (all hours when None).
fn hourly_means(points: &[(DateTime<Utc>, f64)], cutoff: Option<DateTime<Utc>>) -> Hourly {
    let mut acc: BTreeMap<i64, (f64, u32)> = BTreeMap::new();
    for (t, v) in points {
        if !v.is_finite() {
            continue;
        }
        let h = hour_of(*t);
        if cutoff.is_some_and(|c| (h + 1) * 3600 > c.timestamp()) {
            continue;
        }
        let e = acc.entry(h).or_insert((0.0, 0));
        e.0 += v;
        e.1 += 1;
    }
    acc.into_iter().map(|(h, (s, n))| (h, s / f64::from(n))).collect()
}

fn quantile3(res: &mut [f64]) -> (f64, f64, f64) {
    res.sort_by(f64::total_cmp);
    (interp_quantile(res, 0.1), interp_quantile(res, 0.5), interp_quantile(res, 0.9))
}

/// Hour-of-week forecast of the hourly mean at hour `target`, using hours < `target` within the last
/// `MAX_WEEKS` weeks: centre = median of the same hour in previous weeks + recent level offset (median
/// leave-one-out residual of the last 72 available hours); spread = empirical p10/p50/p90 of leave-one-out residuals of hours
/// within ±2 h of the same hour of day.
fn how_forecast(hourly: &Hourly, target: i64) -> Option<(f64, f64, f64)> {
    let lo = target - WEEK_H * MAX_WEEKS;
    // Dense window [lo, target): index = hour − lo.
    let mut dense = vec![None; (WEEK_H * MAX_WEEKS) as usize];
    for (h, v) in hourly.range(lo..target) {
        dense[(h - lo) as usize] = Some(*v);
    }
    let get = |h: i64| if h >= lo && h < target { dense[(h - lo) as usize] } else { None };
    let same: Vec<f64> = (1..=MAX_WEEKS).filter_map(|w| get(target - WEEK_H * w)).collect();
    if same.is_empty() {
        return None;
    }
    let centre = median(&same);
    let loo = |h: i64| -> Option<f64> {
        let v = get(h)?;
        let others: Vec<f64> = (-MAX_WEEKS..=MAX_WEEKS).filter(|w| *w != 0).filter_map(|w| get(h + WEEK_H * w)).collect();
        (!others.is_empty()).then(|| v - median(&others))
    };
    let hod = target.rem_euclid(24);
    let near_hod = |h: i64| {
        let d = (h.rem_euclid(24) - hod).rem_euclid(24);
        d.min(24 - d) <= 2
    };
    let mut res: Vec<f64> = (lo..target).filter(|h| near_hod(*h)).filter_map(loo).collect();
    if res.len() < 8 {
        res = (lo..target).filter_map(loo).collect();
    }
    if res.len() < 8 {
        return None;
    }
    // Recent level offset over the last 72 available hours (shorter windows chase day-to-day noise).
    let last = hourly.range(..target).next_back().map_or(target - 1, |(h, _)| *h);
    let recent: Vec<f64> = (last - 71..=last).filter_map(loo).collect();
    let offset = if recent.len() >= 12 { median(&recent) } else { 0.0 };
    let (q10, q50, q90) = quantile3(&mut res);
    let c = centre + offset;
    // The offset is estimated from ~3 days that share day-level noise: widen the spread for its variance.
    let infl = if recent.len() >= 12 { (1.0f64 + 1.0 / 3.0).sqrt() } else { 1.0 };
    Some((c + q50 + infl * (q10 - q50), c + q50, c + q50 + infl * (q90 - q50)))
}

/// Seasonal-naive forecast on an hourly map: value one week earlier ± empirical spread of week-over-week
/// differences of hours < target.
fn sn_forecast(hourly: &Hourly, target: i64) -> Option<(f64, f64, f64)> {
    let v = *hourly.get(&(target - WEEK_H))?;
    let mut res: Vec<f64> = hourly.range(target - WEEK_H * MAX_WEEKS..target).filter_map(|(h, x)| hourly.get(&(h - WEEK_H)).map(|p| x - p)).collect();
    if res.len() < 3 {
        return Some((v, v, v));
    }
    let (q10, _, q90) = quantile3(&mut res);
    Some(((v + q10).min(v), v, (v + q90).max(v)))
}

/// Hour-of-week baseline over a series.
#[derive(Debug, Clone)]
pub struct HourOfWeek {
    raw: Vec<Vec<f64>>,
    hourly: Hourly,
    first: Option<DateTime<Utc>>,
    last: Option<DateTime<Utc>>,
    k_mad: f64,
}

/// Build an hour-of-week baseline (band = bucket median ± k_mad · 1.4826 · MAD over the raw points).
pub fn hour_of_week(points: &[(DateTime<Utc>, f64)], k_mad: f64) -> HourOfWeek {
    let mut raw = vec![vec![]; WEEK_H as usize];
    let (mut first, mut last): (Option<DateTime<Utc>>, Option<DateTime<Utc>>) = (None, None);
    for (t, v) in points.iter().filter(|(_, v)| v.is_finite()) {
        raw[how_bucket(hour_of(*t))].push(*v);
        first = Some(first.map_or(*t, |f| f.min(*t)));
        last = Some(last.map_or(*t, |l| l.max(*t)));
    }
    for b in &mut raw {
        b.sort_by(f64::total_cmp);
    }
    HourOfWeek { raw, hourly: hourly_means(points, None), first, last, k_mad }
}

impl HourOfWeek {
    /// (median, low, high) of the raw values in this hour of week; low is clamped at 0 when all values are ≥ 0.
    pub fn band(&self, at: DateTime<Utc>) -> Option<(f64, f64, f64)> {
        let b = &self.raw[how_bucket(hour_of(at))];
        if b.is_empty() {
            return None;
        }
        let med = median(b);
        let w = self.k_mad * MAD_TO_SIGMA * mad(b, med);
        let low = if b[0] >= 0.0 { (med - w).max(0.0) } else { med - w };
        Some((med, low, med + w))
    }

    /// Span of the data in weeks.
    pub fn weeks(&self) -> f64 {
        match (self.first, self.last) {
            (Some(f), Some(l)) => (l - f).num_seconds() as f64 / (WEEK_H * 3600) as f64,
            _ => 0.0,
        }
    }

    /// (p10, p50, p90) forecast of the hourly mean in the hour containing `at`, from hours before it.
    pub fn quantiles(&self, at: DateTime<Utc>) -> Option<(f64, f64, f64)> {
        how_forecast(&self.hourly, hour_of(at))
    }
}

/// Mean pinball loss over the p10 / p50 / p90 quantiles (a CRPS approximation; lower is better).
pub fn pinball_loss(q: (f64, f64, f64), observed: f64) -> f64 {
    let one = |tau: f64, qv: f64| {
        let d = observed - qv;
        (tau * d).max((tau - 1.0) * d)
    };
    (one(0.1, q.0) + one(0.5, q.1) + one(0.9, q.2)) / 3.0
}

/// Seasonal-naive forecast of the hourly mean in the hour containing `at`: the value one week earlier, with
/// p10/p90 from the empirical spread of week-over-week differences before that hour (point forecast when fewer
/// than 3 differences). None without a value one week earlier. Uses only complete hours before `at`'s hour.
pub fn seasonal_naive(points: &[(DateTime<Utc>, f64)], at: DateTime<Utc>) -> Option<(f64, f64, f64)> {
    let target = hour_of(at);
    let hourly = hourly_means(points, Some(hour_start(target)));
    sn_forecast(&hourly, target)
}

fn history_days(hourly: &Hourly, now: DateTime<Utc>) -> f64 {
    hourly.keys().next().map_or(0.0, |h| (now - hour_start(*h)).num_seconds() as f64 / 86_400.0)
}

/// Mean pinball losses (hour-of-week, seasonal-naive, n) over daily origins in the last week before the hour of
/// `now`; each origin forecasts its next 24 hours from data before the origin.
fn backtest(hourly: &Hourly, now: i64) -> (f64, f64, usize) {
    let (mut lh, mut ls, mut n) = (0.0, 0.0, 0usize);
    for d in 1..=7 {
        let origin = now - 24 * d;
        let train: Hourly = hourly.range(..origin).map(|(h, v)| (*h, *v)).collect();
        for target in origin..origin + 24 {
            if target >= now {
                break;
            }
            let Some(obs) = hourly.get(&target) else { continue };
            if let (Some(a), Some(b)) = (how_forecast(&train, target), sn_forecast(&train, target)) {
                lh += pinball_loss(a, *obs);
                ls += pinball_loss(b, *obs);
                n += 1;
            }
        }
    }
    (lh, ls, n)
}

/// Rolling-origin backtest skill over the last week: 1 − loss(hour-of-week) / loss(seasonal-naive), mean
/// pinball over hourly means. None with < 14 days of history or nothing comparable.
pub fn backtest_skill(points: &[(DateTime<Utc>, f64)], now: DateTime<Utc>) -> Option<f64> {
    let hourly = hourly_means(points, Some(now));
    if history_days(&hourly, now) < 14.0 {
        return None;
    }
    let (lh, ls, n) = backtest(&hourly, hour_of(now));
    (n > 0 && ls > 0.0).then(|| 1.0 - lh / ls)
}

/// Hourly quantile forecasts of the hourly mean for the next `horizon_hours` complete hours after `now`.
/// Target "<series>@<RFC3339 hour start>", id "temporal:<target>" (one forecast per target hour: the first one
/// stored wins). Hidden unless ≥ 14 days of history and positive backtest skill over seasonal-naive.
pub fn temporal_predictions(series: &str, points: &[(DateTime<Utc>, f64)], now: DateTime<Utc>, horizon_hours: u32) -> Vec<Prediction> {
    let hourly = hourly_means(points, Some(now));
    let days = history_days(&hourly, now);
    let skill = if days >= 14.0 { backtest_skill(points, now) } else { None };
    let hidden = !(days >= 14.0 && skill.is_some_and(|s| s > 0.0));
    let why = if days < 14.0 {
        format!("Hidden: {days:.1} days of history; temporal forecasts need ≥ 14.")
    } else {
        match skill {
            Some(s) if s > 0.0 => format!("Shown: beats seasonal-naive in the last-week backtest (skill {s:.2})."),
            Some(s) => format!("Hidden: does not beat seasonal-naive in the last-week backtest (skill {s:.2})."),
            None => "Hidden: the backtest had nothing to compare.".into(),
        }
    };
    let first = hour_of(now) + 1;
    let mut out = vec![];
    for h in first..first + i64::from(horizon_hours) {
        let Some(q) = how_forecast(&hourly, h) else { continue };
        let start = hour_start(h);
        let target = format!("{series}@{}", start.to_rfc3339_opts(SecondsFormat::Secs, true));
        out.push(Prediction {
            id: format!("temporal:{target}"),
            kind: PredictionKind::Temporal,
            target: target.clone(),
            statement: format!(
                "Mean {series} during the hour from {} UTC: about {:.2} (80% interval {:.2}–{:.2})",
                start.format("%a %Y-%m-%d %H:00"),
                q.1,
                q.0,
                q.2
            ),
            made_at: now,
            resolves_at: Some(start + Duration::hours(1)),
            probability: None,
            quantiles: Some(q),
            epistemic: Epistemic::Predicted,
            evidence: vec![
                format!("Hour-of-week model ({}): median of the same hour in up to {MAX_WEEKS} previous weeks + recent level offset; p10/p90 from leave-one-out residuals.", ALGORITHM.1),
                format!("{days:.1} days of hourly history."),
                why.clone(),
            ],
            outcome: None,
            score: None,
            baseline_score: None,
            hidden,
        });
    }
    out
}

/// Score a temporal prediction against the observed hourly mean: score = mean pinball loss of its quantiles,
/// baseline_score = the same for the seasonal-naive quantiles (when given).
pub fn score_temporal(p: &Prediction, observed: f64, baseline: Option<(f64, f64, f64)>) -> Prediction {
    let mut s = p.clone();
    s.outcome = Some(format!("{observed:.3}"));
    s.score = p.quantiles.map(|q| pinball_loss(q, observed));
    s.baseline_score = baseline.map(|q| pinball_loss(q, observed));
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t0() -> DateTime<Utc> {
        // A Monday.
        Utc.with_ymd_and_hms(2026, 1, 5, 0, 0, 0).unwrap()
    }

    fn minute(i: i64) -> DateTime<Utc> {
        t0() + Duration::minutes(i)
    }

    /// Small deterministic pseudo-noise in [-1, 1].
    fn noise(i: i64) -> f64 {
        let x = (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xD6E8_FEB8_6659_FD93;
        let x = (x ^ (x >> 29)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        ((x >> 11) as f64 / (1u64 << 53) as f64) * 2.0 - 1.0
    }

    #[test]
    fn rollup_buckets_and_quantiles() {
        let pts: Vec<_> = (0..10).map(|i| (minute(i), f64::from(i as u8 + 1))).chain([(minute(70), 5.0)]).collect();
        let r = rollup(&pts, t0(), t0() + Duration::hours(3), 3600);
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].n, 10);
        assert_eq!(r[0].mean, 5.5);
        assert_eq!((r[0].min, r[0].max, r[0].p50, r[0].p95), (1.0, 10.0, 5.0, 10.0));
        assert_eq!(r[1].start, t0() + Duration::hours(1));
        assert!(rollup(&pts, t0(), t0(), 60).is_empty());
    }

    #[test]
    fn cusum_detects_a_step_quickly_and_once() {
        let mut d = ChangeDetector::new("radio.stations", SeriesModel::Level, DetectorConfig::default());
        let mut events = vec![];
        for i in 0..300 {
            let level = if i < 200 { 10.0 } else { 16.0 };
            events.extend(d.push(minute(i), Sample::Value(level + noise(i)), Context::default()));
        }
        assert!(d.warm());
        assert_eq!(events.len(), 1, "{events:?}");
        let e = &events[0];
        assert_eq!(e.direction, ChangeDirection::Up);
        assert_eq!(e.detector, Detector::Cusum);
        assert!(e.suppressed.is_none());
        let delay = (e.detected_at - minute(200)).num_minutes();
        assert!((2..=5).contains(&delay), "delay {delay}");
        assert!((e.at - minute(200)).num_minutes().abs() <= 1, "at {}", e.at);
        assert!((e.before.unwrap() - 10.0).abs() < 1.0 && (e.after.unwrap() - 16.0).abs() < 1.0, "{e:?}");
        assert_eq!(e.id, format!("radio.stations@{}", e.at.timestamp()));
    }

    #[test]
    fn transient_spikes_do_not_alarm() {
        let mut d = ChangeDetector::new("link.queue_ms", SeriesModel::LogLevel, DetectorConfig::default());
        let mut n = 0;
        for i in 0..600 {
            let mut v = 1.5 * (0.3 * noise(i)).exp();
            if i % 97 == 50 || (i % 131 == 70) || (i % 131 == 71) {
                v *= 20.0; // 1–2 minute spikes
            }
            n += d.push(minute(i), Sample::Value(v), Context::default()).len();
        }
        assert_eq!(n, 0);
    }

    #[test]
    fn roaming_and_own_traffic_suppress() {
        let mut d = ChangeDetector::new("rtt", SeriesModel::LogLevel, DetectorConfig::default());
        let mut ev = vec![];
        for i in 0..200 {
            let v = if i < 120 { 10.0 } else { 25.0 } * (0.1 * noise(i)).exp();
            ev.extend(d.push(minute(i), Sample::Value(v), Context { roaming: i == 120, own_traffic_busy: false }));
        }
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].suppressed.as_deref(), Some("roaming"));
        let mut d = ChangeDetector::new("q", SeriesModel::LogLevel, DetectorConfig::default());
        let mut ev = vec![];
        for i in 0..200 {
            let busy = (120..150).contains(&i);
            let v = if busy { 12.0 } else { 1.5 } * (0.2 * noise(i)).exp();
            ev.extend(d.push(minute(i), Sample::Value(v), Context { roaming: false, own_traffic_busy: busy }));
        }
        assert_eq!(ev.len(), 2, "{ev:?}");
        assert!(ev.iter().all(|e| e.suppressed.as_deref() == Some("own_traffic")));
        // Warm-up: a change before warmup_n samples is flagged.
        let mut d = ChangeDetector::new("s", SeriesModel::Level, DetectorConfig::default());
        let mut ev = vec![];
        for i in 0..50 {
            ev.extend(d.push(minute(i), Sample::Value(if i < 25 { 5.0 } else { 12.0 }), Context::default()));
        }
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].suppressed.as_deref(), Some("warmup"));
    }

    #[test]
    fn beta_binomial_tails_are_exact_on_small_cases() {
        // Beta(1,1) prior → uniform over k ∈ {0..n}.
        assert!((bb_upper(3, 4, 1.0, 1.0) - 0.4).abs() < 1e-12);
        assert!((bb_lower(1, 4, 1.0, 1.0) - 0.4).abs() < 1e-12);
        assert!((bb_upper(0, 4, 1.0, 1.0) - 1.0).abs() < 1e-12);
        assert!((ln_gamma(5.0) - 24f64.ln()).abs() < 1e-10);
        assert!((ln_gamma(0.5) - std::f64::consts::PI.sqrt().ln()).abs() < 1e-10);
    }

    #[test]
    fn beta_binomial_detects_a_loss_jump() {
        let mut d = ChangeDetector::new("link.hop_loss", SeriesModel::Rate, DetectorConfig::default());
        let mut ev = vec![];
        for i in 0..240 {
            // 0.4 % baseline (1 lost in 240 every ~minute), 5 % from minute 150; one single-minute glitch at 80.
            let k = if i >= 150 {
                12
            } else if i == 80 {
                15
            } else {
                u32::from(i % 2 == 0)
            };
            ev.extend(d.push(minute(i), Sample::Counts { k, n: 240 }, Context::default()));
        }
        assert_eq!(ev.len(), 1, "{ev:?}");
        let e = &ev[0];
        assert_eq!((e.detector, e.direction), (Detector::BetaBinomial, ChangeDirection::Up));
        assert_eq!(e.at, minute(150));
        assert!((e.detected_at - minute(150)).num_minutes() <= 4);
        assert!((e.after.unwrap() - 0.05).abs() < 1e-9);
        assert!(e.before.unwrap() < 0.01);
    }

    #[test]
    fn bocpd_run_length_resets_at_a_change() {
        let mut b = Bocpd::new(1.0 / 100.0, 200);
        for i in 0..50 {
            b.update(0.1 * noise(i), 0.0, 0.1);
        }
        let (_, map) = b.recent(200);
        assert!(map >= 45, "map {map}");
        for i in 50..53 {
            b.update(5.0 + 0.1 * noise(i), 0.0, 0.1);
        }
        let (mass, map) = b.recent(5);
        assert_eq!(map, 2);
        assert!(mass > 0.95, "mass {mass}");
    }

    fn ev_at(day: u32, conf: f64) -> ChangeEvent {
        let t = Utc.with_ymd_and_hms(2026, 1, day, 12, 0, 0).unwrap();
        ChangeEvent {
            id: "x".into(),
            series: "x".into(),
            detector: Detector::Cusum,
            at: t,
            detected_at: t,
            direction: ChangeDirection::Up,
            before: None,
            after: None,
            confidence: conf,
            epistemic: Epistemic::Inferred,
            suppressed: None,
            device_id: None,
            evidence: vec![],
        }
    }

    #[test]
    fn budget_per_utc_day() {
        let mut b = AlertBudgeter::new(2);
        let mut evs: Vec<ChangeEvent> = (0..4).map(|_| ev_at(5, 0.9)).collect();
        evs[1].suppressed = Some("roaming".into());
        for e in &mut evs {
            b.apply(e);
        }
        assert_eq!(evs[0].suppressed, None);
        assert_eq!(evs[1].suppressed.as_deref(), Some("roaming"));
        assert_eq!(evs[2].suppressed, None);
        assert_eq!(evs[3].suppressed.as_deref(), Some("budget"));
        let now = Utc.with_ymd_and_hms(2026, 1, 5, 23, 0, 0).unwrap();
        assert_eq!(b.budget(now), AlertBudget { per_day: 2, used_today: 2, suppressed_today: 1 });
        let mut e = ev_at(6, 0.5);
        b.apply(&mut e);
        assert_eq!(e.suppressed, None);
        assert_eq!(b.budget(now + Duration::hours(2)).used_today, 1);
        assert_eq!(b.budget(now).used_today, 0);
    }

    #[test]
    fn hour_of_week_band_and_quantiles() {
        // Three weeks of per-minute data: value = hour of day, ±0.5 alternating.
        let pts: Vec<_> = (0..3 * 7 * 1440).map(|i| (minute(i), f64::from((i / 60 % 24) as u8) + if i % 2 == 0 { 0.5 } else { -0.5 })).collect();
        let how = hour_of_week(&pts, 3.0);
        assert!((how.weeks() - 3.0).abs() < 0.01);
        let (m, lo, hi) = how.band(t0() + Duration::hours(7) + Duration::minutes(30)).unwrap();
        assert_eq!(m, 7.0);
        assert!((lo - (7.0 - 3.0 * 1.4826 * 0.5)).abs() < 1e-9 && (hi - (7.0 + 3.0 * 1.4826 * 0.5)).abs() < 1e-9);
        // Hourly means are exactly the hour of day → zero residuals → degenerate quantiles at 9.
        let q = how.quantiles(t0() + Duration::days(21) + Duration::hours(9)).unwrap();
        assert!((q.0 - 9.0).abs() < 1e-9 && (q.2 - 9.0).abs() < 1e-9);
        assert_eq!(how_bucket(hour_of(t0())), 0);
        assert_eq!(how_bucket(hour_of(t0() + Duration::days(6) + Duration::hours(23))), 167);
    }

    #[test]
    fn pinball_loss_hand_checked() {
        assert_eq!(pinball_loss((1.0, 2.0, 3.0), 2.0), (0.1 + 0.0 + 0.1) / 3.0);
        // observed 5: 0.1·4 + 0.5·3 + 0.9·2 = 3.7
        assert!((pinball_loss((1.0, 2.0, 3.0), 5.0) - 3.7 / 3.0).abs() < 1e-12);
        // observed 0: 0.9·1 + 0.5·2 + 0.1·3 = 2.2
        assert!((pinball_loss((1.0, 2.0, 3.0), 0.0) - 2.2 / 3.0).abs() < 1e-12);
    }

    #[test]
    fn forecasts_hidden_until_two_weeks_and_scored() {
        let daily = |i: i64| 10.0 + 5.0 * ((i as f64 / 60.0) * std::f64::consts::TAU / 24.0).sin();
        let pts: Vec<_> = (0..21 * 24).map(|h| (t0() + Duration::hours(h), daily(h * 60) + 0.5 * noise(h))).collect();
        let now = t0() + Duration::days(10);
        let early: Vec<_> = pts.iter().filter(|(t, _)| *t < now).copied().collect();
        let p = temporal_predictions("radio.stations", &early, now, 24);
        assert!(!p.is_empty() && p.iter().all(|x| x.hidden));
        assert!(backtest_skill(&early, now).is_none());
        let now = t0() + Duration::days(21);
        let p = temporal_predictions("radio.stations", &pts, now, 24);
        assert_eq!(p.len(), 24);
        assert_eq!(p[0].target, "radio.stations@2026-01-26T01:00:00Z");
        assert_eq!(p[0].resolves_at, Some(Utc.with_ymd_and_hms(2026, 1, 26, 2, 0, 0).unwrap()));
        let skill = backtest_skill(&pts, now).unwrap();
        assert_eq!(p[0].hidden, skill <= 0.0);
        let sn = seasonal_naive(&pts, now + Duration::hours(1)).unwrap();
        let s = score_temporal(&p[0], 11.0, Some(sn));
        assert!(s.score.is_some() && s.baseline_score.is_some() && s.outcome.is_some());
    }
}
