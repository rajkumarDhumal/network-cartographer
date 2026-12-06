//! R8 spike (Phase 12), LAB part: (A) clock-skew identity, (B) IP-ID activity inference.
//!
//! PURELY SYNTHETIC: this binary sends no network traffic. The only file it reads is R1's measured RTT CSVs
//! (`results/r1_raw/{gw,lo}_host.csv`) to drive the observer-noise model; it falls back to R1's quantiles.
//!
//! A. Clock skew (Kohno, Broido & claffy 2005): simulated remote clocks (TCP timestamps at 10/100/1000 Hz, ICMP
//!    timestamps = 1000 Hz ms-since-midnight) over 3 days per device, crystal skew + temperature drift
//!    (0.1–1 ppm/°C, diurnal + heating episodes), five clock-discipline modes (free-running crystal, NTP
//!    frequency-disciplined, SNTP step every 1 h / 24 h, SNTP slew every 1 h), observer delay from R1 Wi-Fi
//!    (or loopback-derived "wired"), 100 ns host timestamps. Estimators: Kohno LP upper bound (upper convex
//!    hull, edge spanning mean x), least squares, segmented LP (jump/slew detection on block maxima).
//!    Measures: error vs duration/rate, day-to-day stability, identity gain β (slope of ŝ on the crystal skew),
//!    same-model AUC, Fellegi–Sunter m/u bins and the F1 uplift on a Phase 9b-calibrated linker model.
//! B. IP-ID: global / global-non-DF (FreeBSD-like) / per-destination / Linux hashed-bucket with random
//!    jiffies increment / random / zero counters, usage archetypes with idle/light/heavy states, IPv6 share,
//!    probing at 0.1–1 pps with reply loss; counter classification, wrap-aware rate estimation (incl. adaptive
//!    probe rate), Spearman vs true usage, 3-state accuracy, and a household share-of-devices table.
//!
//! Usage: r8_skew [--quick] [--out results/r8_skew.json] [--threads 8]
use std::fmt::Write as _;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::json;

// ---------------------------------------------------------------- RNG (xoshiro256**, splitmix seeding)
#[derive(Clone)]
struct Rng {
    s: [u64; 4],
}
fn splitmix(z: &mut u64) -> u64 {
    *z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut r = *z;
    r = (r ^ (r >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    r = (r ^ (r >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    r ^ (r >> 31)
}
fn mix(a: u64, b: u64) -> u64 {
    let mut z = a ^ b.wrapping_mul(0xD6E8_FEB8_6659_FD93);
    splitmix(&mut z)
}
impl Rng {
    fn new(seed: u64) -> Self {
        let mut z = seed;
        Rng { s: [splitmix(&mut z), splitmix(&mut z), splitmix(&mut z), splitmix(&mut z)] }
    }
    fn next_u64(&mut self) -> u64 {
        let r = self.s[1].wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let t = self.s[1] << 17;
        self.s[2] ^= self.s[0];
        self.s[3] ^= self.s[1];
        self.s[1] ^= self.s[2];
        self.s[0] ^= self.s[3];
        self.s[2] ^= t;
        self.s[3] = self.s[3].rotate_left(45);
        r
    }
    fn f64(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 * (1.0 / (1u64 << 53) as f64)
    }
    fn below(&mut self, n: usize) -> usize {
        ((self.f64() * n as f64) as usize).min(n - 1)
    }
    fn chance(&mut self, p: f64) -> bool {
        self.f64() < p
    }
    fn uni(&mut self, a: f64, b: f64) -> f64 {
        a + (b - a) * self.f64()
    }
    fn exp(&mut self, mean: f64) -> f64 {
        -mean * (1.0 - self.f64()).ln()
    }
    fn normal(&mut self) -> f64 {
        let u1 = 1.0 - self.f64();
        let u2 = self.f64();
        (-2.0 * u1.ln()).sqrt() * (std::f64::consts::TAU * u2).cos()
    }
    fn poisson(&mut self, mean: f64) -> u64 {
        if mean <= 0.0 {
            return 0;
        }
        if mean > 30.0 {
            return (mean + mean.sqrt() * self.normal()).round().max(0.0) as u64;
        }
        let l = (-mean).exp();
        let (mut k, mut p) = (0u64, 1.0);
        loop {
            p *= self.f64();
            if p <= l {
                return k;
            }
            k += 1;
        }
    }
    fn weighted(&mut self, w: &[f64]) -> usize {
        let tot: f64 = w.iter().sum();
        let mut x = self.f64() * tot;
        for (i, &wi) in w.iter().enumerate() {
            if x < wi {
                return i;
            }
            x -= wi;
        }
        w.len() - 1
    }
}

// ---------------------------------------------------------------- small stats helpers
fn erfc(x: f64) -> f64 {
    let z = x.abs();
    let t = 1.0 / (1.0 + 0.5 * z);
    let r = t
        * (-z * z - 1.26551223
            + t * (1.00002368
                + t * (0.37409196
                    + t * (0.09678418
                        + t * (-0.18628806 + t * (0.27886807 + t * (-1.13520398 + t * (1.48851587 + t * (-0.82215223 + t * 0.17087277)))))))))
            .exp();
    if x >= 0.0 { r } else { 2.0 - r }
}
/// Upper tail P(Z > z).
fn qnorm_tail(z: f64) -> f64 {
    0.5 * erfc(z / std::f64::consts::SQRT_2)
}
fn quantile(v: &[f64], p: f64) -> f64 {
    if v.is_empty() {
        return f64::NAN;
    }
    let mut s = v.to_vec();
    s.sort_by(|a, b| a.total_cmp(b));
    let pos = p * (s.len() - 1) as f64;
    let i = pos.floor() as usize;
    let j = (i + 1).min(s.len() - 1);
    s[i] + (s[j] - s[i]) * (pos - i as f64)
}
fn ranks(v: &[f64]) -> Vec<f64> {
    let mut idx: Vec<usize> = (0..v.len()).collect();
    idx.sort_by(|&a, &b| v[a].total_cmp(&v[b]));
    let mut r = vec![0.0; v.len()];
    let mut i = 0;
    while i < idx.len() {
        let mut j = i;
        while j + 1 < idx.len() && v[idx[j + 1]] == v[idx[i]] {
            j += 1;
        }
        let avg = (i + j) as f64 / 2.0 + 1.0;
        for k in i..=j {
            r[idx[k]] = avg;
        }
        i = j + 1;
    }
    r
}
fn pearson(a: &[f64], b: &[f64]) -> f64 {
    let n = a.len() as f64;
    if a.len() < 3 {
        return f64::NAN;
    }
    let (ma, mb) = (a.iter().sum::<f64>() / n, b.iter().sum::<f64>() / n);
    let (mut sab, mut saa, mut sbb) = (0.0, 0.0, 0.0);
    for (x, y) in a.iter().zip(b) {
        sab += (x - ma) * (y - mb);
        saa += (x - ma) * (x - ma);
        sbb += (y - mb) * (y - mb);
    }
    if saa <= 0.0 || sbb <= 0.0 {
        return f64::NAN;
    }
    sab / (saa * sbb).sqrt()
}
fn spearman(a: &[f64], b: &[f64]) -> f64 {
    pearson(&ranks(a), &ranks(b))
}
/// AUC = P(score_pos < score_neg) (+ ties/2): small |Δskew| should indicate "same device".
fn auc_lower(pos: &[f64], neg: &[f64]) -> f64 {
    if pos.is_empty() || neg.is_empty() {
        return f64::NAN;
    }
    let mut all: Vec<(f64, bool)> = pos.iter().map(|&x| (x, true)).chain(neg.iter().map(|&x| (x, false))).collect();
    all.sort_by(|a, b| a.0.total_cmp(&b.0));
    let vals: Vec<f64> = all.iter().map(|x| x.0).collect();
    let r = ranks(&vals);
    let sum_neg: f64 = all.iter().zip(&r).filter(|(x, _)| !x.1).map(|(_, r)| *r).sum();
    let nn = neg.len() as f64;
    let np = pos.len() as f64;
    (sum_neg - nn * (nn + 1.0) / 2.0) / (nn * np)
}

fn par_map<T: Send, F: Fn(usize) -> T + Sync>(n: usize, threads: usize, f: F) -> Vec<T> {
    let next = AtomicUsize::new(0);
    let out: Mutex<Vec<(usize, T)>> = Mutex::new(Vec::with_capacity(n));
    std::thread::scope(|sc| {
        for _ in 0..threads.max(1) {
            sc.spawn(|| loop {
                let k = next.fetch_add(1, Ordering::SeqCst);
                if k >= n {
                    break;
                }
                let r = f(k);
                out.lock().unwrap().push((k, r));
            });
        }
    });
    let mut v = out.into_inner().unwrap();
    v.sort_by_key(|x| x.0);
    v.into_iter().map(|x| x.1).collect()
}

// ---------------------------------------------------------------- observer noise (from R1)
struct Noise {
    name: &'static str,
    source: String,
    /// One-way excess delay samples, µs (sorted).
    excess_us: Vec<f64>,
    base_us: f64,
    drift_sd_us: f64,
    drift_tau_s: f64,
    loss: f64,
}
fn load_excess(file: &str, size: u32) -> Option<Vec<f64>> {
    let path = format!("{}/results/r1_raw/{}", env!("CARGO_MANIFEST_DIR"), file);
    let txt = std::fs::read_to_string(path).ok()?;
    let mut v = Vec::new();
    for line in txt.lines().skip(1) {
        let c: Vec<&str> = line.split(',').collect();
        if c.len() < 9 || c[3].parse::<u32>().ok()? != size || c[4] != "1" {
            continue;
        }
        let (a, b) = (c[7].parse::<i128>().ok()?, c[8].parse::<i128>().ok()?);
        if a > 0 && b > a {
            v.push((b - a) as f64 / 1000.0);
        }
    }
    if v.len() < 50 {
        return None;
    }
    v.sort_by(|a, b| a.total_cmp(b));
    let m = v[0];
    Some(v.into_iter().map(|x| x - m).collect())
}
fn from_quantiles(pts: &[(f64, f64)]) -> Vec<f64> {
    (0..=400)
        .map(|k| {
            let u = k as f64 / 400.0;
            let i = pts.iter().rposition(|p| p.0 <= u).unwrap_or(0).min(pts.len() - 2);
            let (u0, v0, u1, v1) = (pts[i].0, pts[i].1, pts[i + 1].0, pts[i + 1].1);
            v0 + (v1 - v0) * ((u - u0) / (u1 - u0)).clamp(0.0, 1.0)
        })
        .collect()
}
fn noise_profiles() -> Vec<Noise> {
    let (gw, gw_src) = match load_excess("gw_host.csv", 64) {
        Some(v) => (v, "R1 gw_host.csv Npcap 64 B RTT excess / 2".to_string()),
        None => (from_quantiles(&[(0.0, 0.0), (0.01, 193.0), (0.05, 550.0), (0.5, 1848.0), (0.95, 6891.0), (1.0, 20000.0)]), "R1 gateway quantiles / 2".into()),
    };
    let (lo, lo_src) = match load_excess("lo_host.csv", 64) {
        Some(v) => (v, "R1 lo_host.csv Npcap 64 B RTT excess / 2 + U(0,30) µs NIC moderation (assumed)".to_string()),
        None => (from_quantiles(&[(0.0, 0.0), (0.01, 6.6), (0.05, 24.7), (0.5, 36.4), (0.95, 62.4), (1.0, 120.0)]), "R1 loopback quantiles / 2".into()),
    };
    vec![
        // One-way = half of the RTT excess; floor 500 µs; slow floor drift ≈ ±250 µs/min (R1) as OU σ 150 µs, τ 30 s.
        Noise { name: "wifi", source: gw_src, excess_us: gw.iter().map(|x| x / 2.0).collect(), base_us: 500.0, drift_sd_us: 150.0, drift_tau_s: 30.0, loss: 0.03 },
        Noise { name: "wired", source: lo_src, excess_us: lo.iter().map(|x| x / 2.0).collect(), base_us: 60.0, drift_sd_us: 5.0, drift_tau_s: 30.0, loss: 0.005 },
    ]
}

// ================================================================ PART A: clock skew
#[derive(Clone, Copy, PartialEq, Debug)]
enum Mode {
    Raw,
    NtpFreq,
    Step1h,
    Step24h,
    Slew1h,
}
impl Mode {
    fn name(self) -> &'static str {
        match self {
            Mode::Raw => "raw",
            Mode::NtpFreq => "ntp_freq",
            Mode::Step1h => "sntp_step_1h",
            Mode::Step24h => "sntp_step_24h",
            Mode::Slew1h => "sntp_slew_1h",
        }
    }
}
const MODES: [Mode; 5] = [Mode::Raw, Mode::NtpFreq, Mode::Step1h, Mode::Step24h, Mode::Slew1h];
const HZS: [f64; 3] = [10.0, 100.0, 1000.0];
const DURS: [f64; 4] = [600.0, 3600.0, 21600.0, 86400.0];
const DUR_NAMES: [&str; 4] = ["10 min", "1 h", "6 h", "24 h"];
const STRIDES: [usize; 3] = [1, 10, 60];
const RATE_NAMES: [&str; 3] = ["1 pps", "0.1 pps", "1/min"];
const EST_NAMES: [&str; 3] = ["LP", "LS", "LP-seg"];
const NDAYS: usize = 3;
const DAY: usize = 86400;

#[derive(Clone)]
struct DevA {
    s0: f64,
    kt: f64,
    phone: bool,
}

/// Temperature per minute for one day.
fn day_temps(dev: &DevA, rng: &mut Rng) -> Vec<f64> {
    let t_day = 23.0 + 1.5 * rng.normal();
    let amp = rng.uni(0.5, 2.5);
    let peak = rng.uni(13.0, 17.0) * 60.0;
    let mut heat = vec![0.0f64; 1440];
    let n_ep = if dev.phone { rng.poisson(4.0) } else { rng.poisson(1.0) };
    for _ in 0..n_ep {
        let st = rng.below(1440);
        let dur = rng.exp(30.0).max(5.0) as usize;
        let dt = if dev.phone { rng.uni(3.0, 10.0) } else { rng.uni(1.0, 3.0) };
        for h in heat.iter_mut().take((st + dur).min(1440)).skip(st) {
            *h += dt;
        }
    }
    let a = (-1.0f64 / 10.0).exp(); // 10 min thermal lag
    let mut lag = 0.0;
    (0..1440)
        .map(|m| {
            lag = lag * a + heat[m] * (1.0 - a);
            t_day + amp * (std::f64::consts::TAU * (m as f64 - peak) / 1440.0).cos() + lag
        })
        .collect()
}

struct DayClock {
    /// Remote-clock offset (s) at the start of each minute, including steps and slews.
    off: Vec<f64>,
    /// Actual rate per minute (ppm), including slews.
    rate: Vec<f64>,
    /// "Nominal" cumulative offset without steps/slews (s): the truth for measurement error.
    nom: Vec<f64>,
    nom_rate: Vec<f64>,
    theta: f64,
}
impl DayClock {
    fn offset(&self, t: f64) -> f64 {
        let m = ((t / 60.0) as usize).min(1439);
        self.off[m] + (t - 60.0 * m as f64) * self.rate[m] * 1e-6
    }
    fn nom_at(&self, t: f64) -> f64 {
        let m = ((t / 60.0) as usize).min(1439);
        self.nom[m] + (t - 60.0 * m as f64) * self.nom_rate[m] * 1e-6
    }
    fn nom_skew(&self, t0: f64, t1: f64) -> f64 {
        (self.nom_at(t1) - self.nom_at(t0)) / (t1 - t0) * 1e6
    }
}

fn make_day(dev: &DevA, mode: Mode, temps: &[f64], rng: &mut Rng) -> DayClock {
    let c: Vec<f64> = temps.iter().map(|t| dev.s0 + dev.kt * (t - 25.0)).collect();
    let mut off = vec![0.0; 1441];
    let mut nom = vec![0.0; 1441];
    let mut rate = vec![0.0; 1440];
    let mut nom_rate = vec![0.0; 1440];
    let max_corr = 500e-6 * 60.0; // 500 ppm slew limit per minute
    let mut pending = 0.0f64;
    let (period, phase, slew) = match mode {
        Mode::Step1h => (60usize, rng.below(60), false),
        Mode::Step24h => (1440usize, rng.below(1440), false),
        Mode::Slew1h => (60usize, rng.below(60), true),
        _ => (0, 0, false),
    };
    // clock error relative to true time at day start (s)
    let e0 = 0.005 * rng.normal() + if period > 0 { c[0] * 1e-6 * 60.0 * rng.below(period) as f64 } else { 0.0 };
    off[0] = e0;
    let mut f_est = c[0] + 0.3 * rng.normal();
    let mut ou = 0.0f64;
    let ntp_events: Vec<usize> = if mode == Mode::NtpFreq { (0..rng.poisson(2.0)).map(|_| rng.below(1440)).collect() } else { vec![] };
    let (ka, oa) = ((-1.0f64 / 120.0).exp(), (-1.0f64 / 60.0).exp());
    for m in 0..1440 {
        let nr = match mode {
            Mode::NtpFreq => {
                // frequency loop (τ 2 h) tracks the crystal; residual OU 0.05 ppm; rare phase slews of ~5 ms
                f_est = f_est * ka + c[m] * (1.0 - ka);
                ou = ou * oa + 0.05 * (1.0 - oa * oa).sqrt() * rng.normal();
                for &e in &ntp_events {
                    if e == m {
                        pending += 0.005 * rng.normal();
                    }
                }
                c[m] - f_est + ou
            }
            _ => c[m],
        };
        if period > 0 && m % period == phase {
            let x = -off[m] + 0.003 * rng.normal();
            if slew {
                pending += x;
            } else {
                off[m] += x;
            }
        }
        let corr = pending.clamp(-max_corr, max_corr);
        pending -= corr;
        nom_rate[m] = nr;
        rate[m] = nr + corr / 60.0 * 1e6;
        off[m + 1] = off[m] + 60.0 * rate[m] * 1e-6;
        nom[m + 1] = nom[m] + 60.0 * nr * 1e-6;
    }
    DayClock { off, rate, nom, nom_rate, theta: rng.uni(1e4, 1e6) }
}

/// One day of 1 pps observations: (probe index, local rx time x, offset y = remote/Hz − x).
fn observe_day(clk: &DayClock, hz: f64, nz: &Noise, rng: &mut Rng) -> Vec<(u32, f64, f64)> {
    let mut out = Vec::with_capacity(DAY);
    let theta_ticks = (clk.theta * hz).floor();
    let a = (-1.0 / nz.drift_tau_s).exp();
    let mut drift = 0.0f64;
    let n = nz.excess_us.len();
    for k in 0..DAY {
        // randomised probe phase (avoids phase-locking to the remote tick)
        let t = k as f64 + rng.uni(0.1, 0.9);
        drift = drift * a + nz.drift_sd_us * (1.0 - a * a).sqrt() * rng.normal();
        if rng.chance(nz.loss) {
            continue;
        }
        let ts = ((clk.theta + t + clk.offset(t)) * hz).floor() - theta_ticks;
        let mut d_us = (nz.base_us + drift).max(0.2 * nz.base_us) + nz.excess_us[rng.below(n)];
        if nz.name == "wired" {
            d_us += rng.uni(0.0, 30.0);
        }
        let x = ((t + d_us * 1e-6) * 1e7).floor() / 1e7;
        out.push((k as u32, x, ts / hz - x));
    }
    out
}

/// Kohno LP: minimise Σ(δx_i + φ − y_i) s.t. δx_i + φ ≥ y_i. Optimal at the upper-hull edge spanning mean x.
fn lp_fit(p: &[(f64, f64)]) -> Option<f64> {
    if p.len() < 3 {
        return None;
    }
    let x0 = p[0].0;
    let y0 = p[0].1;
    let mut h: Vec<(f64, f64)> = Vec::with_capacity(64);
    let mut sx = 0.0;
    for &(x, y) in p {
        let q = (x - x0, y - y0);
        sx += q.0;
        while h.len() >= 2 {
            let (o, a) = (h[h.len() - 2], h[h.len() - 1]);
            let cr = (a.0 - o.0) * (q.1 - o.1) - (a.1 - o.1) * (q.0 - o.0);
            if cr >= 0.0 {
                h.pop();
            } else {
                break;
            }
        }
        h.push(q);
    }
    let mx = sx / p.len() as f64;
    for w in h.windows(2) {
        if w[0].0 <= mx && mx <= w[1].0 && w[1].0 > w[0].0 {
            return Some((w[1].1 - w[0].1) / (w[1].0 - w[0].0) * 1e6);
        }
    }
    None
}
fn ls_fit(p: &[(f64, f64)]) -> Option<f64> {
    if p.len() < 3 {
        return None;
    }
    let n = p.len() as f64;
    let x0 = p[0].0;
    let mx = p.iter().map(|q| q.0 - x0).sum::<f64>() / n;
    let my = p.iter().map(|q| q.1).sum::<f64>() / n;
    let (mut sxy, mut sxx) = (0.0, 0.0);
    for q in p {
        let dx = q.0 - x0 - mx;
        sxy += dx * (q.1 - my);
        sxx += dx * dx;
    }
    if sxx <= 0.0 { None } else { Some(sxy / sxx * 1e6) }
}
/// Segmented LP: block maxima (≥ 60 s and ≥ 5 samples), flag robust-detrended jumps of the upper envelope
/// above max(4 ms, 2.5 ticks), drop the blocks next to a jump, LP per segment (≥ 900 s for windows ≥ 1 h,
/// else ≥ 300 s), combine slopes weighted by T².
fn lp_seg(p: &[(f64, f64)], hz: f64, rate: f64) -> Option<f64> {
    if p.len() < 6 {
        return None;
    }
    let blk = (60.0f64).max(5.0 / rate);
    let x0 = p[0].0;
    let dur = p[p.len() - 1].0 - x0;
    let nb = ((dur / blk).floor() as usize).max(1);
    let mut bmax = vec![f64::NEG_INFINITY; nb + 1];
    let mut bidx = Vec::with_capacity(p.len());
    for q in p {
        let b = (((q.0 - x0) / blk) as usize).min(nb);
        bidx.push(b);
        if q.1 > bmax[b] {
            bmax[b] = q.1;
        }
    }
    let valid: Vec<usize> = (0..=nb).filter(|&b| bmax[b].is_finite()).collect();
    let mut bad = vec![false; nb + 1];
    if valid.len() >= 3 {
        let diffs: Vec<f64> = valid.windows(2).map(|w| (bmax[w[1]] - bmax[w[0]]) / (w[1] - w[0]) as f64).collect();
        let med = quantile(&diffs, 0.5);
        let thr = (0.004f64).max(2.5 / hz);
        for (i, w) in valid.windows(2).enumerate() {
            if (diffs[i] - med).abs() > thr {
                bad[w[0]] = true;
                bad[w[1]] = true;
            }
        }
    }
    if !bad.iter().any(|&b| b) {
        return lp_fit(p);
    }
    let min_seg = if dur >= 3600.0 { 900.0 } else { 300.0 };
    let (mut num, mut den) = (0.0, 0.0);
    let mut seg: Vec<(f64, f64)> = vec![];
    let mut flush = |seg: &mut Vec<(f64, f64)>| {
        if seg.len() >= 4 {
            let t = seg[seg.len() - 1].0 - seg[0].0;
            if t >= min_seg {
                if let Some(s) = lp_fit(seg) {
                    num += s * t * t;
                    den += t * t;
                }
            }
        }
        seg.clear();
    };
    for (q, &b) in p.iter().zip(&bidx) {
        if bad[b] {
            flush(&mut seg);
        } else {
            seg.push(*q);
        }
    }
    flush(&mut seg);
    if den > 0.0 { Some(num / den) } else { None }
}

#[derive(Clone, Copy)]
struct Cfg {
    mode: Mode,
    hz: f64,
    noise: usize,
}
#[derive(Clone, Copy)]
struct RecA {
    cfg: u8,
    dur: u8,
    rate: u8,
    est: u8,
    dev: u16,
    day: u8,
    s_hat: f64,
    win_true: f64,
}

fn run_device_a(d: usize, dev: &DevA, cfgs: &[Cfg], noises: &[Noise]) -> Vec<RecA> {
    let mut out = vec![];
    for day in 0..NDAYS {
        let temps = day_temps(dev, &mut Rng::new(mix(0xA8_7E39, (d * 16 + day) as u64)));
        let mut wrng = Rng::new(mix(0xA8_3170, (d * 16 + day) as u64));
        let starts: Vec<f64> = DURS.iter().map(|&dd| if dd >= DAY as f64 { 0.0 } else { wrng.uni(0.0, DAY as f64 - dd) }).collect();
        for (ci, cfg) in cfgs.iter().enumerate() {
            // the clock of one mode is the same across Hz / observer configs (paired comparison)
            let mi = MODES.iter().position(|&m| m == cfg.mode).unwrap();
            let clk = make_day(dev, cfg.mode, &temps, &mut Rng::new(mix(0xA8_C10C, ((d * 16 + day) * 8 + mi) as u64)));
            let obs = observe_day(&clk, cfg.hz, &noises[cfg.noise], &mut Rng::new(mix(0xA8_0B5E, ((d * 16 + day) * 64 + ci) as u64)));
            for (di, &dd) in DURS.iter().enumerate() {
                let (t0, t1) = (starts[di], starts[di] + dd);
                let lo = obs.partition_point(|o| o.1 < t0);
                let hi = obs.partition_point(|o| o.1 < t1);
                let win_true = clk.nom_skew(t0.max(1.0), t1.min(DAY as f64 - 1.0));
                for (ri, &st) in STRIDES.iter().enumerate() {
                    let pts: Vec<(f64, f64)> = obs[lo..hi].iter().filter(|o| o.0 as usize % st == (d * 7 + day) % st).map(|o| (o.1, o.2)).collect();
                    let rate = 1.0 / st as f64;
                    let ests = [lp_fit(&pts), ls_fit(&pts), lp_seg(&pts, cfg.hz, rate)];
                    for (ei, e) in ests.iter().enumerate() {
                        if let Some(s) = e {
                            out.push(RecA { cfg: ci as u8, dur: di as u8, rate: ri as u8, est: ei as u8, dev: d as u16, day: day as u8, s_hat: *s, win_true });
                        }
                    }
                }
            }
        }
    }
    out
}

/// Per cell: errors and day-pair differences.
struct CellA {
    /// Identity gain: LS slope of ŝ on s0 across device-days (≈ 1 if the crystal skew survives, ≈ 0 if disciplined away).
    beta: f64,
    meas_abs: Vec<f64>,
    /// ŝ, then (after fitting β) e = ŝ − β·s0, indexed [dev][day] (NaN if missing)
    e: Vec<[f64; NDAYS]>,
}
const MODEL_SD: f64 = 20.0;

fn same_diffs(c: &CellA, sigma_obs: f64, rng: &mut Rng) -> Vec<f64> {
    let mut v = vec![];
    for e in &c.e {
        let o: Vec<f64> = (0..NDAYS).map(|_| sigma_obs * rng.normal()).collect();
        for a in 0..NDAYS {
            for b in a + 1..NDAYS {
                if e[a].is_finite() && e[b].is_finite() {
                    v.push(((e[a] - o[a]) - (e[b] - o[b])).abs());
                }
            }
        }
    }
    v
}
/// Different-device |Δ| for pairs; `same_model_frac` of pairs share a model (σ_dev), the rest differ (model SD
/// 20 ppm). The population difference in crystal skew passes through the clock with gain β.
fn diff_diffs(c: &CellA, sigma_obs: f64, sigma_dev: f64, same_model_frac: f64, n: usize, rng: &mut Rng) -> Vec<f64> {
    let nd = c.e.len();
    let mut v = vec![];
    if nd < 2 {
        return v;
    }
    let mut tries = 0;
    while v.len() < n && tries < n * 10 {
        tries += 1;
        let i = rng.below(nd);
        let j = rng.below(nd);
        if i == j {
            continue;
        }
        let (a, b) = (rng.below(NDAYS), rng.below(NDAYS));
        let (ea, eb) = (c.e[i][a], c.e[j][b]);
        if !ea.is_finite() || !eb.is_finite() {
            continue;
        }
        let dc = if rng.chance(same_model_frac) {
            c.beta * std::f64::consts::SQRT_2 * sigma_dev * rng.normal()
        } else {
            c.beta * std::f64::consts::SQRT_2 * (MODEL_SD * MODEL_SD + sigma_dev * sigma_dev).sqrt() * rng.normal()
        };
        let (oa, ob) = (sigma_obs * rng.normal(), sigma_obs * rng.normal());
        v.push((dc + (ea - oa) - (eb - ob)).abs());
    }
    v
}

const BIN_EDGES: [f64; 7] = [0.25, 0.5, 1.0, 2.0, 4.0, 8.0, f64::INFINITY];
fn bin_of(x: f64) -> usize {
    BIN_EDGES.iter().position(|&e| x < e).unwrap()
}
/// Fellegi–Sunter weights per |Δskew| bin (log2 m/u, add-0.5 smoothing).
fn fs_bins(same: &[f64], diff: &[f64]) -> (Vec<f64>, Vec<f64>, Vec<f64>) {
    let nb = BIN_EDGES.len();
    let (mut ms, mut us) = (vec![0.5; nb], vec![0.5; nb]);
    for &x in same {
        ms[bin_of(x)] += 1.0;
    }
    for &x in diff {
        us[bin_of(x)] += 1.0;
    }
    let (tm, tu): (f64, f64) = (ms.iter().sum(), us.iter().sum());
    let m: Vec<f64> = ms.iter().map(|x| x / tm).collect();
    let u: Vec<f64> = us.iter().map(|x| x / tu).collect();
    let w = m.iter().zip(&u).map(|(a, b)| (a / b).log2()).collect();
    (m, u, w)
}

// ---- F1 uplift on a Phase 9b-calibrated Fellegi–Sunter model
struct Base9b {
    f_named: f64,
    q_tail: f64,
}
const PREV: f64 = 0.05;
const NAMED: (f64, f64) = (14.0, 3.0);
const WEAK: (f64, f64) = (2.5, 3.0);
const NM_BULK: (f64, f64) = (-6.0, 3.5);
const NM_TAIL: (f64, f64) = (3.0, 3.0);
fn thr_9b() -> f64 {
    (0.9f64 / 0.1).log2() - (PREV / (1.0 - PREV)).log2()
}
fn calibrate_9b(r_target: f64, p_target: f64) -> Base9b {
    let thr = thr_9b();
    let pn = qnorm_tail((thr - NAMED.0) / NAMED.1);
    let pw = qnorm_tail((thr - WEAK.0) / WEAK.1);
    let f_named = ((r_target - pw) / (pn - pw)).clamp(0.0, 1.0);
    let fp_target = PREV * r_target * (1.0 / p_target - 1.0) / (1.0 - PREV);
    let pb = qnorm_tail((thr - NM_BULK.0) / NM_BULK.1);
    let pt = qnorm_tail((thr - NM_TAIL.0) / NM_TAIL.1);
    let q_tail = ((fp_target - pb) / (pt - pb)).clamp(0.0, 1.0);
    Base9b { f_named, q_tail }
}
/// Returns (precision, recall, F1, recall on weak (unnamed) matches).
fn f1_sim(b: &Base9b, skew: Option<(&[f64], &[f64], &[f64])>, a_named: f64, a_weak: f64, a_nonmatch: f64, n: usize, seed: u64) -> (f64, f64, f64, f64) {
    let mut rng = Rng::new(seed);
    let thr = thr_9b();
    let (mut tp, mut fp, mut fneg, mut wtp, mut wn) = (0usize, 0usize, 0usize, 0usize, 0usize);
    for _ in 0..n {
        let is_match = rng.chance(PREV);
        let (mut w, named) = if is_match {
            if rng.chance(b.f_named) { (NAMED.0 + NAMED.1 * rng.normal(), true) } else { (WEAK.0 + WEAK.1 * rng.normal(), false) }
        } else if rng.chance(b.q_tail) {
            (NM_TAIL.0 + NM_TAIL.1 * rng.normal(), false)
        } else {
            (NM_BULK.0 + NM_BULK.1 * rng.normal(), false)
        };
        if let Some((same, diff, wts)) = skew {
            let avail = if is_match { if named { a_named } else { a_weak } } else { a_nonmatch };
            if rng.chance(avail) {
                let d = if is_match { same[rng.below(same.len())] } else { diff[rng.below(diff.len())] };
                w += wts[bin_of(d)];
            }
        }
        let link = w >= thr;
        if is_match && !named {
            wn += 1;
            if link {
                wtp += 1;
            }
        }
        match (is_match, link) {
            (true, true) => tp += 1,
            (false, true) => fp += 1,
            (true, false) => fneg += 1,
            _ => {}
        }
    }
    let p = tp as f64 / (tp + fp).max(1) as f64;
    let r = tp as f64 / (tp + fneg).max(1) as f64;
    (p, r, 2.0 * p * r / (p + r).max(1e-12), wtp as f64 / wn.max(1) as f64)
}

// ================================================================ PART B: IP-ID
#[derive(Clone, Copy, PartialEq, Debug)]
enum Ctr {
    Global,
    GlobalNonDf,
    PerDest,
    LinuxHashed(u32),
    Random,
    Zero,
}
impl Ctr {
    fn name(self) -> String {
        match self {
            Ctr::Global => "global".into(),
            Ctr::GlobalNonDf => "global_nondf".into(),
            Ctr::PerDest => "per_dest".into(),
            Ctr::LinuxHashed(hz) => format!("linux_hashed_hz{hz}"),
            Ctr::Random => "random".into(),
            Ctr::Zero => "zero".into(),
        }
    }
    fn is_global(self) -> bool {
        matches!(self, Ctr::Global | Ctr::GlobalNonDf)
    }
}
#[derive(Clone, Copy, PartialEq, Debug)]
enum Cls {
    Global,
    PerDest,
    LinuxRand,
    Random,
    Zero,
    Unknown,
}
const CLS_ALL: [Cls; 6] = [Cls::Global, Cls::PerDest, Cls::LinuxRand, Cls::Random, Cls::Zero, Cls::Unknown];

struct StateDef {
    label: u8,
    lo: f64,
    hi: f64,
    dwell_min: f64,
    weight: f64,
    burst: f64,
}
struct Arche {
    name: &'static str,
    v6_capable: bool,
    states: Vec<StateDef>,
}
fn sd(label: u8, lo: f64, hi: f64, dwell_min: f64, weight: f64, burst: f64) -> StateDef {
    StateDef { label, lo, hi, dwell_min, weight, burst }
}
fn archetypes() -> Vec<Arche> {
    vec![
        Arche { name: "iot_plug", v6_capable: false, states: vec![sd(0, 0.03, 0.3, 240.0, 0.97, 3.0), sd(1, 2.0, 6.0, 3.0, 0.03, 5.0)] },
        Arche { name: "printer", v6_capable: true, states: vec![sd(0, 0.05, 0.5, 300.0, 0.95, 2.0), sd(1, 2.0, 10.0, 5.0, 0.03, 4.0), sd(2, 60.0, 300.0, 4.0, 0.02, 1.0)] },
        Arche { name: "console", v6_capable: true, states: vec![sd(0, 0.2, 1.2, 120.0, 0.5, 2.0), sd(1, 3.0, 30.0, 30.0, 0.2, 5.0), sd(2, 60.0, 120.0, 90.0, 0.2, 1.0), sd(2, 800.0, 3000.0, 20.0, 0.1, 1.0)] },
        Arche { name: "old_pc", v6_capable: true, states: vec![sd(0, 0.3, 1.2, 60.0, 0.4, 3.0), sd(1, 3.0, 40.0, 30.0, 0.4, 20.0), sd(2, 150.0, 600.0, 60.0, 0.2, 1.0)] },
        Arche { name: "phone_like", v6_capable: true, states: vec![sd(0, 0.1, 1.0, 30.0, 0.5, 5.0), sd(1, 2.0, 30.0, 10.0, 0.4, 15.0), sd(2, 100.0, 400.0, 20.0, 0.1, 1.0)] },
        Arche { name: "nas_bulk", v6_capable: true, states: vec![sd(0, 0.3, 1.2, 120.0, 0.6, 3.0), sd(2, 4000.0, 9000.0, 60.0, 0.4, 1.0)] },
    ]
}

struct Usage {
    total: Vec<u32>,
    counted: Vec<u32>,
    state: Vec<u8>,
}
fn sim_usage(ar: &Arche, ctr: Ctr, household_v6: bool, rng: &mut Rng) -> Usage {
    let (mut total, mut counted, mut state) = (vec![0u32; DAY], vec![0u32; DAY], vec![0u8; DAY]);
    let weights: Vec<f64> = ar.states.iter().map(|s| s.weight).collect();
    let mut t = 0usize;
    while t < DAY {
        let si = rng.weighted(&weights);
        let s = &ar.states[si];
        let dwell = (rng.exp(s.dwell_min * 60.0).max(60.0)) as usize;
        // log-uniform base rate within the state's range
        let base = (s.lo.ln() + rng.f64() * (s.hi.ln() - s.lo.ln())).exp();
        let v6 = if household_v6 && ar.v6_capable { if s.label == 2 { rng.uni(0.3, 0.8) } else { rng.uni(0.0, 0.5) } } else { 0.0 };
        let df_share = if ctr == Ctr::GlobalNonDf { rng.uni(0.2, 1.0) } else { 1.0 }; // fraction of v4 that increments
        let mut minute_rate = base;
        for k in t..(t + dwell).min(DAY) {
            if (k - t) % 60 == 0 {
                minute_rate = base * (0.3 * rng.normal()).exp();
            }
            let n = if s.burst <= 1.0 {
                rng.poisson(minute_rate)
            } else {
                let nb = rng.poisson(minute_rate / s.burst);
                (0..nb).map(|_| 1 + rng.poisson(s.burst - 1.0)).sum()
            };
            let mut c = 0u64;
            if n > 0 {
                let p = (1.0 - v6) * df_share;
                c = if n > 50 { ((n as f64 * p) + (n as f64 * p * (1.0 - p)).sqrt() * rng.normal()).round().clamp(0.0, n as f64) as u64 } else { (0..n).filter(|_| rng.chance(p)).count() as u64 };
            }
            total[k] = n as u32;
            counted[k] = c as u32;
            state[k] = s.label;
        }
        t += dwell;
    }
    Usage { total, counted, state }
}

/// Probe samples: (time, id, probe index). Each probe increments a counter once (our reply); replies lost w.p.
/// `loss`. `adaptive`: halve the interval (down to 1 s) when a step exceeds 16384, double it back (up to the base
/// interval) when steps stay below 4096 — keeps a global counter unambiguous mod 2^16 under bulk traffic.
/// Returns samples and the mean probe rate.
fn probe(u: &Usage, ctr: Ctr, interval: f64, loss: f64, adaptive: bool, rng: &mut Rng) -> (Vec<(f64, u16, u32)>, f64) {
    let mut cum = vec![0u64; DAY + 1];
    for k in 0..DAY {
        cum[k + 1] = cum[k] + u.counted[k] as u64;
    }
    let base = rng.below(65536) as u64;
    let mut out: Vec<(f64, u16, u32)> = vec![];
    let mut lin_id = base;
    let mut last_j = 0u64;
    let mut iv = interval;
    let mut t_next = 0.5 * interval;
    let mut k = 0u32;
    while t_next < DAY as f64 - 1.0 {
        let t = (t_next + rng.uni(-0.2, 0.2) * iv).clamp(0.0, DAY as f64 - 1.0);
        let s = t as usize;
        let c_at = cum[s] as f64 + (t - s as f64) * u.counted[s] as f64;
        let id: u64 = match ctr {
            Ctr::Global | Ctr::GlobalNonDf => base + c_at as u64 + k as u64,
            Ctr::PerDest => base + k as u64,
            Ctr::LinuxHashed(hz) => {
                let j = (t * hz as f64) as u64;
                let delta = if k == 0 { 0 } else { (rng.f64() * j.saturating_sub(last_j) as f64) as u64 };
                last_j = j;
                lin_id += delta;
                let v = lin_id;
                lin_id += 1;
                v
            }
            Ctr::Random => rng.below(65536) as u64,
            Ctr::Zero => 0,
        };
        if !rng.chance(loss) {
            let idv = (id % 65536) as u16;
            if adaptive {
                if let Some(prev) = out.last() {
                    let d = idv.wrapping_sub(prev.1);
                    if d > 16384 {
                        iv = (iv / 2.0).max(1.0);
                    } else if d < 4096 {
                        iv = (iv * 2.0).min(interval);
                    }
                }
            }
            out.push((t, idv, k));
        }
        k += 1;
        t_next += iv;
    }
    let rate = k as f64 / DAY as f64;
    (out, rate)
}

fn classify(s: &[(f64, u16, u32)]) -> Cls {
    if s.len() < 6 {
        return Cls::Unknown;
    }
    if s.iter().all(|x| x.1 == 0) {
        return Cls::Zero;
    }
    let mut ex = vec![];
    let mut back = 0usize;
    for w in s.windows(2) {
        let d = w[1].1.wrapping_sub(w[0].1) as i64;
        let own = (w[1].2 - w[0].2) as i64;
        if d > 32768 {
            back += 1;
        }
        ex.push((d - own, w[1].0 - w[0].0));
    }
    let n = ex.len() as f64;
    if back as f64 / n > 0.2 {
        return Cls::Random;
    }
    if ex.iter().filter(|e| e.0 == 0).count() as f64 / n >= 0.99 {
        return Cls::PerDest;
    }
    // Linux hashed bucket: increments − own ~ U[0, elapsed jiffies) for one HZ (KS at 99 %)
    for hz in [100.0, 250.0, 300.0, 1000.0] {
        let mut u: Vec<f64> = ex.iter().map(|e| e.0 as f64 / (e.1 * hz)).collect();
        if u.iter().any(|&x| x < -1e-9 || x > 1.02) {
            continue;
        }
        u.sort_by(|a, b| a.total_cmp(b));
        let m = u.len() as f64;
        let dks = u.iter().enumerate().map(|(i, &x)| ((i as f64 + 1.0) / m - x).abs().max((x - i as f64 / m).abs())).fold(0.0, f64::max);
        if dks < 1.63 / m.sqrt() {
            return Cls::LinuxRand;
        }
    }
    Cls::Global
}

/// Wrap-aware per-interval device packet counts, spread uniformly into windows of `w` seconds.
fn estimate_windows(s: &[(f64, u16, u32)], w: f64, predictive: bool) -> Vec<f64> {
    let nw = (DAY as f64 / w) as usize;
    let mut acc = vec![0.0; nw];
    let mut cover = vec![0.0; nw];
    let mut rate_prev = 0.0f64;
    for p in s.windows(2) {
        let (t0, t1) = (p[0].0, p[1].0);
        let dt = t1 - t0;
        if dt <= 0.0 {
            continue;
        }
        let d = p[1].1.wrapping_sub(p[0].1) as f64;
        let own = (p[1].2 - p[0].2) as f64;
        let mut best = d;
        if predictive {
            let pred = own + rate_prev * dt;
            let mut bd = f64::INFINITY;
            for k in 0..6 {
                let c = d + 65536.0 * k as f64;
                if (c - pred).abs() < bd {
                    bd = (c - pred).abs();
                    best = c;
                }
            }
        }
        let pk = (best - own).max(0.0);
        let r = pk / dt;
        rate_prev = if rate_prev == 0.0 { r } else { 0.5 * rate_prev + 0.5 * r };
        let (mut a, b) = (t0, t1);
        while a < b - 1e-9 {
            let wi = ((a / w) as usize).min(nw - 1);
            let e = ((wi + 1) as f64 * w).min(b);
            if e <= a {
                break;
            }
            acc[wi] += r * (e - a);
            cover[wi] += e - a;
            a = e;
        }
    }
    acc.iter().zip(&cover).map(|(a, c)| if *c > 0.5 * w { a / c } else { f64::NAN }).collect()
}

fn cls_of_rate(r: f64) -> u8 {
    if r < 1.5 {
        0
    } else if r < 50.0 {
        1
    } else {
        2
    }
}

// ================================================================ main
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let quick = args.iter().any(|a| a == "--quick");
    let arg = |k: &str| args.iter().position(|a| a == k).and_then(|i| args.get(i + 1)).cloned();
    let out_path = arg("--out").unwrap_or_else(|| format!("{}/results/r8_skew.json", env!("CARGO_MANIFEST_DIR")));
    let threads: usize = arg("--threads").and_then(|s| s.parse().ok()).unwrap_or(8);
    let t0 = std::time::Instant::now();
    let mut md = String::new();
    println!("R8 skew / IP-ID — synthetic only, no network traffic.");
    let noises = noise_profiles();
    for nz in &noises {
        writeln!(md, "- noise `{}`: {} ; one-way base {} µs, OU drift σ {} µs τ {} s, loss {}; excess p50 {:.0} µs p95 {:.0} µs", nz.name, nz.source, nz.base_us, nz.drift_sd_us, nz.drift_tau_s, nz.loss, quantile(&nz.excess_us, 0.5), quantile(&nz.excess_us, 0.95)).unwrap();
    }

    // ---------------------------------------------------------------- A
    let n_dev = if quick { 24 } else { 120 };
    let devs: Vec<DevA> = (0..n_dev)
        .map(|d| {
            let mut r = Rng::new(mix(0xA8_DE71, d as u64));
            let s0 = (MODEL_SD * r.normal()).clamp(-100.0, 100.0);
            let kt = r.uni(0.1, 1.0) * if r.chance(0.5) { 1.0 } else { -1.0 };
            DevA { s0, kt, phone: d % 2 == 0 }
        })
        .collect();
    let mut cfgs = vec![];
    for &m in &MODES {
        for &hz in &HZS {
            cfgs.push(Cfg { mode: m, hz, noise: 0 });
        }
    }
    for &hz in &HZS {
        cfgs.push(Cfg { mode: Mode::Raw, hz, noise: 1 });
    }
    let recs: Vec<RecA> = par_map(n_dev, threads, |d| run_device_a(d, &devs[d], &cfgs, &noises)).into_iter().flatten().collect();
    println!("A: {} devices × {} days × {} configs → {} estimates in {:.1}s", n_dev, NDAYS, cfgs.len(), recs.len(), t0.elapsed().as_secs_f64());

    let key = |c: usize, d: usize, r: usize, e: usize| ((c * DURS.len() + d) * STRIDES.len() + r) * 3 + e;
    let ncell = cfgs.len() * DURS.len() * STRIDES.len() * 3;
    let mut cells: Vec<CellA> = (0..ncell).map(|_| CellA { beta: 0.0, meas_abs: vec![], e: vec![[f64::NAN; NDAYS]; n_dev] }).collect();
    for r in &recs {
        let c = &mut cells[key(r.cfg as usize, r.dur as usize, r.rate as usize, r.est as usize)];
        c.meas_abs.push((r.s_hat - r.win_true).abs());
        c.e[r.dev as usize][r.day as usize] = r.s_hat;
    }
    // identity gain β per cell, then e = ŝ − β·s0 (removes the device's own crystal skew; e is what varies day to day)
    for c in cells.iter_mut() {
        let mut pts = vec![];
        for (dv, row) in c.e.iter().enumerate() {
            for &x in row.iter() {
                if x.is_finite() {
                    pts.push((devs[dv].s0, x));
                }
            }
        }
        if pts.len() < 10 {
            continue;
        }
        let n = pts.len() as f64;
        let (mx, my) = (pts.iter().map(|p| p.0).sum::<f64>() / n, pts.iter().map(|p| p.1).sum::<f64>() / n);
        let sxy: f64 = pts.iter().map(|p| (p.0 - mx) * (p.1 - my)).sum();
        let sxx: f64 = pts.iter().map(|p| (p.0 - mx) * (p.0 - mx)).sum();
        c.beta = if sxx > 0.0 { sxy / sxx } else { 0.0 };
        let b = c.beta;
        for (dv, row) in c.e.iter_mut().enumerate() {
            for x in row.iter_mut() {
                *x -= b * devs[dv].s0;
            }
        }
    }
    let cfg_name = |c: &Cfg| format!("{} {:.0} Hz {}", c.mode.name(), c.hz, noises[c.noise].name);
    let mut cell_json = vec![];
    struct Summ {
        beta: f64,
        meas50: f64,
        meas90: f64,
        st50: f64,
        st90: f64,
        within1: f64,
        st90_obs: f64,
        within1_obs: f64,
        auc_model: f64,
        auc_any: f64,
    }
    let mut summ: Vec<Option<Summ>> = (0..ncell).map(|_| None).collect();
    for ci in 0..cfgs.len() {
        for di in 0..DURS.len() {
            for ri in 0..STRIDES.len() {
                for ei in 0..3 {
                    let k = key(ci, di, ri, ei);
                    let c = &cells[k];
                    if c.meas_abs.len() < 10 {
                        continue;
                    }
                    let mut rng = Rng::new(mix(0xA8_5A, k as u64));
                    let s0 = same_diffs(c, 0.0, &mut rng);
                    let s5 = same_diffs(c, 0.5, &mut rng);
                    let dm = diff_diffs(c, 0.2, 3.0, 1.0, 3000, &mut rng);
                    let da = diff_diffs(c, 0.2, 3.0, 0.2, 3000, &mut rng);
                    let s2 = same_diffs(c, 0.2, &mut rng);
                    let sm = Summ {
                        beta: c.beta,
                        meas50: quantile(&c.meas_abs, 0.5),
                        meas90: quantile(&c.meas_abs, 0.9),
                        st50: quantile(&s0, 0.5),
                        st90: quantile(&s0, 0.9),
                        within1: s0.iter().filter(|&&x| x <= 1.0).count() as f64 / s0.len().max(1) as f64,
                        st90_obs: quantile(&s5, 0.9),
                        within1_obs: s5.iter().filter(|&&x| x <= 1.0).count() as f64 / s5.len().max(1) as f64,
                        auc_model: auc_lower(&s2, &dm),
                        auc_any: auc_lower(&s2, &da),
                    };
                    cell_json.push(json!({"config": cfg_name(&cfgs[ci]), "mode": cfgs[ci].mode.name(), "hz": cfgs[ci].hz, "observer": noises[cfgs[ci].noise].name,
                        "duration": DUR_NAMES[di], "rate": RATE_NAMES[ri], "estimator": EST_NAMES[ei], "n": c.meas_abs.len(), "identity_gain_beta": sm.beta,
                        "meas_err_p50_ppm": sm.meas50, "meas_err_p90_ppm": sm.meas90, "day_to_day_p50_ppm": sm.st50, "day_to_day_p90_ppm": sm.st90,
                        "frac_within_1ppm": sm.within1, "day_to_day_p90_obs0p5_ppm": sm.st90_obs, "frac_within_1ppm_obs0p5": sm.within1_obs,
                        "auc_same_model_sdev3": sm.auc_model, "auc_household_mix": sm.auc_any}));
                    summ[k] = Some(sm);
                }
            }
        }
    }
    let ci_of = |m: Mode, hz: f64, nz: usize| cfgs.iter().position(|c| c.mode == m && c.hz == hz && c.noise == nz).unwrap();

    // Table A1: measurement error vs duration, rate, estimator (raw, wifi)
    writeln!(md, "\n### A1. Skew measurement error |ŝ − true window skew| (ppm, p50 / p90), raw crystal clock, Wi-Fi observer\n").unwrap();
    writeln!(md, "| Hz | rate | estimator | 10 min | 1 h | 6 h | 24 h |\n|---|---|---|---|---|---|---|").unwrap();
    for &hz in &HZS {
        for ri in 0..3 {
            for ei in [0usize, 1] {
                let ci = ci_of(Mode::Raw, hz, 0);
                let mut row = format!("| {hz:.0} | {} | {} |", RATE_NAMES[ri], EST_NAMES[ei]);
                for di in 0..4 {
                    match &summ[key(ci, di, ri, ei)] {
                        Some(s) => write!(row, " {:.2} / {:.2} |", s.meas50, s.meas90).unwrap(),
                        None => row.push_str(" – |"),
                    }
                }
                writeln!(md, "{row}").unwrap();
            }
        }
    }
    writeln!(md, "\nWired observer (raw, LP):\n\n| Hz | rate | 10 min | 1 h | 6 h | 24 h |\n|---|---|---|---|---|---|").unwrap();
    for &hz in &HZS {
        for ri in 0..3 {
            let ci = ci_of(Mode::Raw, hz, 1);
            let mut row = format!("| {hz:.0} | {} |", RATE_NAMES[ri]);
            for di in 0..4 {
                match &summ[key(ci, di, ri, 0)] {
                    Some(s) => write!(row, " {:.2} / {:.2} |", s.meas50, s.meas90).unwrap(),
                    None => row.push_str(" – |"),
                }
            }
            writeln!(md, "{row}").unwrap();
        }
    }

    // Table A2: day-to-day stability by mode
    writeln!(md, "\n### A2. Day-to-day stability of the same device: |ŝ_day_a − ŝ_day_b| p50 / p90 (ppm) and share ≤ 1 ppm; 1000 Hz, Wi-Fi, LP-seg, observer clock perfect. β = identity gain (slope of ŝ on the crystal skew; 1 = skew carries identity, 0 = none)\n").unwrap();
    writeln!(md, "| mode | rate | 10 min | 1 h | 6 h | 24 h |\n|---|---|---|---|---|---|").unwrap();
    for &m in &MODES {
        for ri in 0..3 {
            let ci = ci_of(m, 1000.0, 0);
            let mut row = format!("| {} | {} |", m.name(), RATE_NAMES[ri]);
            for di in 0..4 {
                match &summ[key(ci, di, ri, 2)] {
                    Some(s) => write!(row, " {:.2} / {:.2} ({:.0} %), β {:.2} |", s.st50, s.st90, 100.0 * s.within1, s.beta).unwrap(),
                    None => row.push_str(" – |"),
                }
            }
            writeln!(md, "{row}").unwrap();
        }
    }
    writeln!(md, "\nSame, with an uncalibrated observer clock (per-day observer skew N(0, 0.5 ppm)): p90 (share ≤ 1 ppm), 1 pps\n\n| mode | 10 min | 1 h | 6 h | 24 h |\n|---|---|---|---|---|").unwrap();
    for &m in &MODES {
        let ci = ci_of(m, 1000.0, 0);
        let mut row = format!("| {} |", m.name());
        for di in 0..4 {
            match &summ[key(ci, di, 0, 2)] {
                Some(s) => write!(row, " {:.2} ({:.0} %) |", s.st90_obs, 100.0 * s.within1_obs).unwrap(),
                None => row.push_str(" – |"),
            }
        }
        writeln!(md, "{row}").unwrap();
    }
    writeln!(md, "\nEstimator comparison (1000 Hz, 1 pps, 6 h): measurement error p50 / p90, identity gain β, day-to-day p90\n\n| mode | LP | LS | LP-seg |\n|---|---|---|---|").unwrap();
    for &m in &MODES {
        let ci = ci_of(m, 1000.0, 0);
        let mut row = format!("| {} |", m.name());
        for ei in 0..3 {
            match &summ[key(ci, 2, 0, ei)] {
                Some(s) => write!(row, " {:.2} / {:.2}; β {:.2}; d2d {:.2} |", s.meas50, s.meas90, s.beta, s.st90).unwrap(),
                None => row.push_str(" – |"),
            }
        }
        writeln!(md, "{row}").unwrap();
    }

    // stability split by phone / fixed and |kT|
    writeln!(md, "\n### A3. What drives day-to-day instability (raw, 1000 Hz, 1 pps, LP-seg): p90 |Δ| ppm\n\n| group | n | 1 h | 6 h | 24 h |\n|---|---|---|---|---|").unwrap();
    type GroupFn = Box<dyn Fn(&DevA) -> bool>;
    let groups: Vec<(&str, GroupFn)> = vec![
        ("phones (heating episodes)", Box::new(|d: &DevA| d.phone)),
        ("fixed devices", Box::new(|d: &DevA| !d.phone)),
        ("|kT| < 0.3 ppm/°C", Box::new(|d: &DevA| d.kt.abs() < 0.3)),
        ("0.3 ≤ |kT| ≤ 0.7", Box::new(|d: &DevA| d.kt.abs() >= 0.3 && d.kt.abs() <= 0.7)),
        ("|kT| > 0.7 ppm/°C", Box::new(|d: &DevA| d.kt.abs() > 0.7)),
    ];
    let mut group_json = vec![];
    for (gname, gf) in &groups {
        let ci = ci_of(Mode::Raw, 1000.0, 0);
        let mut row = format!("| {gname} | {} |", devs.iter().filter(|d| gf(d)).count());
        let mut gj = vec![];
        for di in 1..4 {
            let c = &cells[key(ci, di, 0, 2)];
            let mut v = vec![];
            for (dv, e) in c.e.iter().enumerate() {
                if !gf(&devs[dv]) {
                    continue;
                }
                for a in 0..NDAYS {
                    for b in a + 1..NDAYS {
                        if e[a].is_finite() && e[b].is_finite() {
                            v.push((e[a] - e[b]).abs());
                        }
                    }
                }
            }
            let q = quantile(&v, 0.9);
            let w1 = v.iter().filter(|&&x| x <= 1.0).count() as f64 / v.len().max(1) as f64;
            gj.push(json!({"p90": q, "within1": w1}));
            write!(row, " {q:.2} ({:.0} % ≤ 1) |", 100.0 * w1).unwrap();
        }
        group_json.push(json!({"group": gname, "1h_6h_24h": gj}));
        writeln!(md, "{row}").unwrap();
    }

    // AUC
    writeln!(md, "\n### A4. Distinguishing power: AUC of |Δŝ| for same device (different days) vs different devices (observer residual 0.2 ppm/day)\n").unwrap();
    writeln!(md, "Same model: crystal SD between units σ_dev = 3 ppm. Household mix: 20 % same-model pairs, 80 % different models (model SD 20 ppm). LP-seg.\n").unwrap();
    writeln!(md, "| mode | Hz | rate | dur | β | AUC same-model | AUC household |\n|---|---|---|---|---|---|---|").unwrap();
    for &m in &MODES {
        for &(hz, ri, di) in &[(1000.0, 0usize, 0usize), (1000.0, 0, 1), (1000.0, 1, 1), (1000.0, 0, 2), (1000.0, 1, 2), (10.0, 0, 1), (10.0, 1, 2)] {
            let ci = ci_of(m, hz, 0);
            if let Some(s) = &summ[key(ci, di, ri, 2)] {
                writeln!(md, "| {} | {hz:.0} | {} | {} | {:.2} | {:.3} | {:.3} |", m.name(), RATE_NAMES[ri], DUR_NAMES[di], s.beta, s.auc_model, s.auc_any).unwrap();
            }
        }
    }
    writeln!(md, "\nσ_dev sweep (raw, 1000 Hz, 1 pps, 1 h, LP-seg; same-model pairs):\n\n| σ_dev ppm | AUC |\n|---|---|").unwrap();
    let mut sdev_json = vec![];
    {
        let ci = ci_of(Mode::Raw, 1000.0, 0);
        let c = &cells[key(ci, 1, 0, 2)];
        for &sdv in &[0.5, 1.0, 3.0, 10.0] {
            let mut rng = Rng::new(mix(0xA8_5D, (sdv * 10.0) as u64));
            let s = same_diffs(c, 0.2, &mut rng);
            let dm = diff_diffs(c, 0.2, sdv, 1.0, 4000, &mut rng);
            let a = auc_lower(&s, &dm);
            sdev_json.push(json!({"sigma_dev": sdv, "auc": a}));
            writeln!(md, "| {sdv} | {a:.3} |").unwrap();
        }
    }

    // FS bins + F1 uplift
    let base = calibrate_9b(0.59, 0.99);
    let (p0, r0, f0, w0) = f1_sim(&base, None, 0.0, 0.0, 0.0, 400_000, 0xA8F1);
    writeln!(md, "\n### A5. Fellegi–Sunter skew field and F1 uplift on a Phase 9b-calibrated linker model\n").unwrap();
    writeln!(md, "Baseline model calibrated to Phase 9b rotation (P 0.99, R 0.59): named-match share {:.3}, non-match tail share {:.4}, link threshold {:.2} bits (P(match) ≥ 0.9 at prevalence 0.05). Simulated baseline: P {p0:.3} R {r0:.3} F1 **{f0:.3}**, recall on unnamed matches {w0:.3}.\n", base.f_named, base.q_tail, thr_9b()).unwrap();
    let fs_cfgs: Vec<(&str, Mode, usize, usize)> = vec![
        ("raw TCP-TS 1 kHz, 1 h @ 1 pps", Mode::Raw, 1, 0),
        ("raw TCP-TS 1 kHz, 6 h @ 0.1 pps", Mode::Raw, 2, 1),
        ("raw 1 kHz, 10 min @ 1 pps", Mode::Raw, 0, 0),
        ("SNTP-step 24 h (Android-like ICMP ts?), 1 h @ 1 pps", Mode::Step24h, 1, 0),
        ("SNTP-step 1 h (IoT SNTP), 1 h @ 1 pps", Mode::Step1h, 1, 0),
        ("NTP-frequency-disciplined, 1 h @ 1 pps", Mode::NtpFreq, 1, 0),
    ];
    let scen: [(&str, f64, f64, f64); 5] = [
        ("all records measurable", 1.0, 1.0, 1.0),
        ("50 % of records", 0.5, 0.5, 0.5),
        ("unnamed phones 25 %, others 50 %", 0.5, 0.25, 0.4),
        ("unnamed phones 10 %, others 25 %", 0.25, 0.1, 0.2),
        ("unnamed phones 0 % (no open TCP port, no ICMP ts)", 0.25, 0.0, 0.15),
    ];
    writeln!(md, "| skew source / window | FS weights per |Δ| bin <0.25,<0.5,<1,<2,<4,<8,≥8 ppm (bits) | {} |", scen.iter().map(|s| s.0).collect::<Vec<_>>().join(" | ")).unwrap();
    writeln!(md, "|---|---|{}", "---|".repeat(scen.len())).unwrap();
    let mut f1_json = vec![];
    for (name, m, di, ri) in &fs_cfgs {
        let ci = ci_of(*m, 1000.0, 0);
        let c = &cells[key(ci, *di, *ri, 2)];
        let mut rng = Rng::new(mix(0xA8F5, ci as u64 * 100 + *di as u64));
        let same = same_diffs(c, 0.2, &mut rng);
        let diff = diff_diffs(c, 0.2, 3.0, 0.2, 20000, &mut rng);
        let (mm, uu, ww) = fs_bins(&same, &diff);
        let mut row = format!("| {name} | {} |", ww.iter().map(|w| format!("{w:+.1}")).collect::<Vec<_>>().join(", "));
        let mut sj = vec![];
        for (si, (sname, an, aw, anm)) in scen.iter().enumerate() {
            let (p, r, f, wr) = f1_sim(&base, Some((&same, &diff, &ww)), *an, *aw, *anm, 400_000, mix(0xA8F1, si as u64));
            write!(row, " F1 {f:.3} (P {p:.3}, R {r:.3}, unnamed R {wr:.2}) |").unwrap();
            sj.push(json!({"scenario": sname, "a_named": an, "a_unnamed": aw, "a_nonmatch": anm, "precision": p, "recall": r, "f1": f, "unnamed_recall": wr}));
        }
        writeln!(md, "{row}").unwrap();
        f1_json.push(json!({"source": name, "beta": c.beta, "m": mm, "u": uu, "w_bits": ww, "bins_ppm": BIN_EDGES.iter().map(|x| if x.is_finite() { *x } else { 1e9 }).collect::<Vec<_>>(), "scenarios": sj}));
    }
    println!("A analysis done at {:.1}s", t0.elapsed().as_secs_f64());
    let partial = json!({"partA": {"cells": cell_json.clone()}, "markdown_so_far": md.clone()});
    let _ = std::fs::write(&out_path, serde_json::to_string_pretty(&partial).unwrap());

    // ---------------------------------------------------------------- B
    let arch = archetypes();
    let mut devb: Vec<(Ctr, usize)> = vec![];
    let reps: usize = if quick { 2 } else { 8 };
    for ai in 0..arch.len() {
        for _ in 0..reps {
            devb.push((Ctr::Global, ai));
        }
    }
    for ai in [1usize, 2, 3, 4] {
        for _ in 0..reps.div_ceil(2) {
            devb.push((Ctr::GlobalNonDf, ai));
        }
    }
    for ai in 0..arch.len() {
        devb.push((Ctr::PerDest, ai));
        for hz in [100u32, 250, 300, 1000] {
            devb.push((Ctr::LinuxHashed(hz), ai));
        }
        devb.push((Ctr::Random, ai));
        devb.push((Ctr::Zero, ai));
    }
    let intervals = [10.0, 5.0, 2.0, 1.0];
    let windows = [60.0, 300.0];
    struct DevRes {
        ctr: Ctr,
        arch: usize,
        cls: Vec<Cls>,
        /// per interval, per window: (est, true_total, true_counted, state_label) per window
        series: Vec<Vec<Vec<(f64, f64, f64, u8)>>>,
        /// per interval: 300 s windows (naive est, adaptive+predictive est, true counted, mean adaptive pps)
        wrap: Vec<(Vec<(f64, f64, f64)>, f64)>,
    }
    let resb: Vec<DevRes> = par_map(devb.len(), threads, |i| {
        let (ctr, ai) = devb[i];
        let mut rng = Rng::new(mix(0xB8_05E, i as u64));
        let hv6 = rng.chance(0.5);
        let u = sim_usage(&arch[ai], ctr, hv6, &mut rng);
        let mut cls = vec![];
        let mut series = vec![];
        let mut wrap = vec![];
        for (ii, &iv) in intervals.iter().enumerate() {
            let (s, _) = probe(&u, ctr, iv, 0.03, false, &mut Rng::new(mix(0xB8_9B0, (i * 8 + ii) as u64)));
            let first: Vec<(f64, u16, u32)> = s.iter().copied().filter(|x| x.0 < 1800.0).collect();
            cls.push(classify(&first));
            let mut per_w = vec![];
            for &w in &windows {
                let est = estimate_windows(&s, w, true);
                let wl = w as usize;
                let mut v = vec![];
                for (k, e) in est.iter().enumerate() {
                    let tot: f64 = u.total[k * wl..(k + 1) * wl].iter().map(|&x| x as f64).sum::<f64>() / w;
                    let cnt: f64 = u.counted[k * wl..(k + 1) * wl].iter().map(|&x| x as f64).sum::<f64>() / w;
                    let mut lc = [0usize; 3];
                    for &st in &u.state[k * wl..(k + 1) * wl] {
                        lc[st as usize] += 1;
                    }
                    let lab = (0..3).max_by_key(|&j| lc[j]).unwrap() as u8;
                    v.push((*e, tot, cnt, lab));
                }
                per_w.push(v);
            }
            let naive = estimate_windows(&s, 300.0, false);
            let (sa, ra) = probe(&u, ctr, iv, 0.03, true, &mut Rng::new(mix(0xB8_ADA, (i * 8 + ii) as u64)));
            let adap = estimate_windows(&sa, 300.0, true);
            let wv: Vec<(f64, f64, f64)> = per_w[1].iter().enumerate().map(|(k, a)| (naive[k], adap[k], a.2)).collect();
            wrap.push((wv, ra));
            series.push(per_w);
        }
        DevRes { ctr, arch: ai, cls, series, wrap }
    });
    println!("B: {} devices simulated at {:.1}s", resb.len(), t0.elapsed().as_secs_f64());

    // B1 classification confusion
    writeln!(md, "\n### B1. Counter classification from the first 30 min of probes (rows = true counter, columns = classified)\n").unwrap();
    let mut conf_json = vec![];
    for (ii, &iv) in intervals.iter().enumerate() {
        writeln!(md, "\nProbe interval {iv} s ({} pps):\n\n| true \\ classified | {} |\n|---|{}", 1.0 / iv, CLS_ALL.iter().map(|c| format!("{c:?}")).collect::<Vec<_>>().join(" | "), "---|".repeat(CLS_ALL.len())).unwrap();
        let mut kinds: Vec<String> = vec![];
        for r in &resb {
            let n = match r.ctr {
                Ctr::LinuxHashed(_) => "linux_hashed (HZ 100/250/300/1000)".to_string(),
                c => c.name(),
            };
            if !kinds.contains(&n) {
                kinds.push(n);
            }
        }
        for kname in &kinds {
            let sel: Vec<&DevRes> = resb.iter().filter(|r| (matches!(r.ctr, Ctr::LinuxHashed(_)) && kname.starts_with("linux")) || r.ctr.name() == *kname).collect();
            let counts: Vec<usize> = CLS_ALL.iter().map(|c| sel.iter().filter(|r| r.cls[ii] == *c).count()).collect();
            writeln!(md, "| {kname} (n={}) | {} |", sel.len(), counts.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(" | ")).unwrap();
            conf_json.push(json!({"interval_s": iv, "true": kname, "n": sel.len(), "classified": CLS_ALL.iter().zip(&counts).map(|(c, n)| (format!("{c:?}"), *n)).collect::<std::collections::BTreeMap<_,_>>()}));
        }
    }
    // B2 activity
    writeln!(md, "\n### B2. Activity estimate on devices with a true global counter (classified Global), Spearman vs true packets sent (all IPv4+IPv6) and 3-state accuracy (idle < 1.5 pps ≤ light < 50 pps ≤ heavy)\n").unwrap();
    writeln!(md, "| probe rate | window | n dev | per-device Spearman median (p10) | pooled Spearman | pooled Spearman vs state label | 3-state acc vs label | 3-state acc vs true-rate class | `global` (lwIP-like) only: pooled ρ / acc |\n|---|---|---|---|---|---|---|---|---|").unwrap();
    let mut act_json = vec![];
    for (ii, &iv) in intervals.iter().enumerate() {
        for (wi, &w) in windows.iter().enumerate() {
            let sel: Vec<&DevRes> = resb.iter().filter(|r| r.ctr.is_global() && r.cls[ii] == Cls::Global).collect();
            let mut per = vec![];
            let (mut pe, mut pt, mut pl) = (vec![], vec![], vec![]);
            let (mut ok_l, mut ok_t, mut nn) = (0usize, 0usize, 0usize);
            let (mut ge, mut gt, mut gok, mut gn) = (vec![], vec![], 0usize, 0usize);
            for r in &sel {
                let v: Vec<&(f64, f64, f64, u8)> = r.series[ii][wi].iter().filter(|x| x.0.is_finite()).collect();
                let e: Vec<f64> = v.iter().map(|x| x.0).collect();
                let t: Vec<f64> = v.iter().map(|x| x.1).collect();
                let sp = spearman(&e, &t);
                if sp.is_finite() {
                    per.push(sp);
                }
                for x in &v {
                    pe.push(x.0);
                    pt.push(x.1);
                    pl.push(x.3 as f64);
                    nn += 1;
                    if cls_of_rate(x.0) == x.3 {
                        ok_l += 1;
                    }
                    if cls_of_rate(x.0) == cls_of_rate(x.1) {
                        ok_t += 1;
                    }
                    if r.ctr == Ctr::Global {
                        ge.push(x.0);
                        gt.push(x.1);
                        gn += 1;
                        if cls_of_rate(x.0) == x.3 {
                            gok += 1;
                        }
                    }
                }
            }
            let (pm, p10) = (quantile(&per, 0.5), quantile(&per, 0.1));
            let (ps, pls) = (spearman(&pe, &pt), spearman(&pe, &pl));
            let gs = spearman(&ge, &gt);
            writeln!(md, "| {} pps | {} s | {} | {:.3} ({:.3}) | {:.3} | {:.3} | {:.3} | {:.3} | {:.3} / {:.3} |", 1.0 / iv, w, sel.len(), pm, p10, ps, pls, ok_l as f64 / nn.max(1) as f64, ok_t as f64 / nn.max(1) as f64, gs, gok as f64 / gn.max(1) as f64).unwrap();
            act_json.push(json!({"pps": 1.0 / iv, "window_s": w, "n_dev": sel.len(), "per_device_spearman_median": pm, "per_device_spearman_p10": p10, "pooled_spearman": ps, "pooled_spearman_vs_state": pls, "acc_vs_state": ok_l as f64 / nn.max(1) as f64, "acc_vs_true_rate_class": ok_t as f64 / nn.max(1) as f64, "global_only_pooled_spearman": gs, "global_only_acc": gok as f64 / gn.max(1) as f64}));
        }
    }
    writeln!(md, "\nPer archetype (true `global`, 300 s windows): per-device Spearman median vs all packets / vs IPv4-counted packets (the counter's own truth), at 0.1 pps and 1 pps\n\n| archetype | n | 0.1 pps: ρ all / ρ counted | 1 pps: ρ all / ρ counted |\n|---|---|---|---|").unwrap();
    let mut arch_json = vec![];
    for (ai, a) in arch.iter().enumerate() {
        let sel: Vec<&DevRes> = resb.iter().filter(|r| r.ctr == Ctr::Global && r.arch == ai).collect();
        let mut row = format!("| {} | {} |", a.name, sel.len());
        let mut aj = vec![];
        for ii in [0usize, 3] {
            let (mut s1, mut s2) = (vec![], vec![]);
            for r in &sel {
                let v: Vec<&(f64, f64, f64, u8)> = r.series[ii][1].iter().filter(|x| x.0.is_finite()).collect();
                let e: Vec<f64> = v.iter().map(|x| x.0).collect();
                let t: Vec<f64> = v.iter().map(|x| x.1).collect();
                let c: Vec<f64> = v.iter().map(|x| x.2).collect();
                let (a1, a2) = (spearman(&e, &t), spearman(&e, &c));
                if a1.is_finite() {
                    s1.push(a1);
                }
                if a2.is_finite() {
                    s2.push(a2);
                }
            }
            write!(row, " {:.3} / {:.3} |", quantile(&s1, 0.5), quantile(&s2, 0.5)).unwrap();
            aj.push(json!({"pps": 1.0 / intervals[ii], "rho_all": quantile(&s1, 0.5), "rho_counted": quantile(&s2, 0.5)}));
        }
        writeln!(md, "{row}").unwrap();
        arch_json.push(json!({"archetype": a.name, "n": sel.len(), "by_rate": aj}));
    }
    writeln!(md, "\nWrap handling (nas_bulk 4–9 kpps bursts, true `global`, heavy 300 s windows): median relative error |est − counted| / counted\n\n| base probe rate | naive mod 2^16 | predictive unwrap | adaptive rate + predictive | adaptive mean probe rate |\n|---|---|---|---|---|").unwrap();
    let nas = arch.iter().position(|a| a.name == "nas_bulk").unwrap();
    let mut wrap_json = vec![];
    for (ii, &iv) in intervals.iter().enumerate() {
        let (mut en, mut ep, mut ea, mut rates) = (vec![], vec![], vec![], vec![]);
        for r in resb.iter().filter(|r| r.ctr == Ctr::Global && r.arch == nas) {
            rates.push(r.wrap[ii].1);
            for (k, x) in r.series[ii][1].iter().enumerate() {
                let (nv, av, cnt) = r.wrap[ii].0[k];
                if x.3 == 2 && cnt > 0.0 && x.0.is_finite() && nv.is_finite() && av.is_finite() {
                    ep.push((x.0 - cnt).abs() / cnt);
                    en.push((nv - cnt).abs() / cnt);
                    ea.push((av - cnt).abs() / cnt);
                }
            }
        }
        let mr = rates.iter().sum::<f64>() / rates.len().max(1) as f64;
        writeln!(md, "| {} pps | {:.3} | {:.3} | {:.3} | {:.3} pps |", 1.0 / iv, quantile(&en, 0.5), quantile(&ep, 0.5), quantile(&ea, 0.5), mr).unwrap();
        wrap_json.push(json!({"pps": 1.0 / iv, "naive_rel_err_p50": quantile(&en, 0.5), "predictive_rel_err_p50": quantile(&ep, 0.5), "adaptive_rel_err_p50": quantile(&ea, 0.5), "adaptive_mean_pps": mr}));
    }
    let mut fp: Vec<String> = vec![];
    for r in resb.iter().filter(|r| !r.ctr.is_global()) {
        for (ii, c) in r.cls.iter().enumerate() {
            if *c == Cls::Global {
                fp.push(format!("{} {} @{}s", r.ctr.name(), arch[r.arch].name, intervals[ii]));
            }
        }
    }
    writeln!(md, "\nNon-global counters classified Global (false activity): {} of {} device×rate cases{}", fp.len(), resb.iter().filter(|r| !r.ctr.is_global()).count() * intervals.len(), if fp.is_empty() { String::new() } else { format!(": {}", fp.join("; ")) }).unwrap();
    let naive_lin = resb.iter().filter(|r| matches!(r.ctr, Ctr::LinuxHashed(_))).count();
    writeln!(md, "Without the Linux random-increment test, all {naive_lin} Linux hashed-bucket devices would read as busy global counters (mean apparent rate ≈ HZ/2 = 50–500 pps, independent of use).").unwrap();

    // B3 household share
    writeln!(md, "\n### B3. Share of a modern home's devices exposing a usable global IP-ID counter (assumption table; sources in r8_skew.md)\n").unwrap();
    // (class, count, p_answers_probe, p_global low, central, high)
    let home: [(&str, f64, f64, f64, f64, f64); 13] = [
        ("iPhone/iPad (XNU: random / zero)", 3.0, 0.9, 0.0, 0.0, 0.0),
        ("Android phone/tablet (Linux hashed + random increment)", 2.0, 0.8, 0.0, 0.0, 0.0),
        ("Windows 10/11 PC (per-bucket/per-dest; firewall drops echo by default)", 1.5, 0.3, 0.0, 0.0, 0.05),
        ("Mac (XNU)", 1.0, 0.9, 0.0, 0.0, 0.0),
        ("TV / streaming stick (Linux, Android TV, Tizen, webOS, Roku)", 2.0, 0.9, 0.0, 0.02, 0.1),
        ("Smart speaker / display (Linux, Fuchsia)", 2.0, 0.9, 0.0, 0.0, 0.1),
        ("Cheap Wi-Fi plug/bulb (ESP8266/ESP32/BK72xx, lwIP)", 4.0, 0.9, 0.5, 0.8, 0.95),
        ("IP camera / doorbell (mostly embedded Linux)", 1.0, 0.8, 0.0, 0.15, 0.4),
        ("Printer (embedded stacks, mixed)", 0.5, 0.95, 0.2, 0.5, 0.8),
        ("Game console (PlayStation: FreeBSD-derived; Xbox: Windows; Switch: proprietary)", 0.7, 0.7, 0.0, 0.35, 0.7),
        ("Old Windows ≤ 7 PC / legacy device", 0.2, 0.5, 0.8, 1.0, 1.0),
        ("Thermostat / hub / appliance (mixed RTOS + Linux)", 1.5, 0.8, 0.2, 0.4, 0.7),
        ("NAS / router extras (Linux)", 0.6, 0.9, 0.0, 0.0, 0.05),
    ];
    writeln!(md, "| device class | count | P(answers echo) | P(global) low / central / high |\n|---|---|---|---|").unwrap();
    let tot: f64 = home.iter().map(|h| h.1).sum();
    let (mut lo, mut ce, mut hi) = (0.0, 0.0, 0.0);
    let mut home_json = vec![];
    for h in &home {
        writeln!(md, "| {} | {} | {} | {} / {} / {} |", h.0, h.1, h.2, h.3, h.4, h.5).unwrap();
        lo += h.1 * h.2 * h.3;
        ce += h.1 * h.2 * h.4;
        hi += h.1 * h.2 * h.5;
        home_json.push(json!({"class": h.0, "count": h.1, "p_answers": h.2, "p_global": [h.3, h.4, h.5]}));
    }
    let iot_ce = home[6].1 * home[6].2 * home[6].4;
    writeln!(md, "\nHousehold of {tot:.0} devices: devices with a usable global counter ≈ **{ce:.1} central ({:.0} %)**, range {lo:.1}–{hi:.1} ({:.0}–{:.0} %). Of the central figure, {:.0} % are cheap lwIP plugs/bulbs. Phones, tablets, laptops and TVs: ≈ 0.", 100.0 * ce / tot, 100.0 * lo / tot, 100.0 * hi / tot, 100.0 * iot_ce / ce).unwrap();

    let elapsed = t0.elapsed().as_secs_f64();
    println!("{md}");
    println!("total {elapsed:.1}s");
    let doc = json!({
        "spike": "r8_skew", "quick": quick, "elapsed_s": elapsed, "synthetic_only": true,
        "noise": noises.iter().map(|n| json!({"name": n.name, "source": n.source, "base_us": n.base_us, "drift_sd_us": n.drift_sd_us, "drift_tau_s": n.drift_tau_s, "loss": n.loss, "excess_p50_us": quantile(&n.excess_us, 0.5), "excess_p95_us": quantile(&n.excess_us, 0.95)})).collect::<Vec<_>>(),
        "partA": {"devices": n_dev, "days": NDAYS, "model_sd_ppm": MODEL_SD, "cells": cell_json, "stability_groups": group_json, "sigma_dev_sweep": sdev_json,
                  "baseline_9b": {"f_named": base.f_named, "q_tail": base.q_tail, "threshold_bits": thr_9b(), "precision": p0, "recall": r0, "f1": f0, "unnamed_recall": w0}, "f1_uplift": f1_json},
        "partB": {"devices": resb.len(), "confusion": conf_json, "activity": act_json, "per_archetype": arch_json, "wrap": wrap_json, "false_global": fp, "home_share": {"classes": home_json, "total": tot, "low": lo, "central": ce, "high": hi}},
        "markdown": md,
    });
    std::fs::write(&out_path, serde_json::to_string_pretty(&doc).unwrap()).expect("write json");
    println!("wrote {out_path}");
}
