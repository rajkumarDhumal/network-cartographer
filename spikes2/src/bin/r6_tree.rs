//! R6 spike (Phase 12): can the hidden L2 tree (switches, AP radios, mesh satellites between the observer and
//! the LAN devices) be recovered from end-to-end shared-path metrics that one Wi-Fi laptop can collect?
//!
//! PURELY SYNTHETIC: this binary sends no network traffic. The only file it reads is R1's measured RTT CSVs
//! (`results/r1_raw/{gw,lo}_host.csv`) to drive the observer-noise model; it falls back to R1's quantiles.
//!
//! Pipeline (see results/r6_tree.md):
//!   1. random home / SOHO L2 trees (≤ 30 devices), per-link fluid cross-traffic queues, loss, wireless access,
//!      power save, device response jitter, and observer access noise drawn from R1's measured distribution
//!      (Gaussian copula: a fraction `rho` of it is common to all probes of one back-to-back stripe);
//!   2. measurements: back-to-back stripes (gateway + all devices) → delay covariance and loss correlation;
//!      sandwich probes (small→i, large→j, small→i) per pair → dispersion;
//!   3. shared-path metric estimators + tree builders (Rooted Neighbor-Joining with threshold, binary
//!      average-linkage "ALT" + edge pruning), threshold = kappa × median standard error;
//!   4. scoring: normalised Robinson–Foulds (as crates/nc-lab metrics/trees.rs), split recall/precision,
//!      same-parent ("same switch / same AP radio") pair decisions; baselines star and random binary tree.
//!
//! Usage: r6_tree [--quick] [--out results/r6_tree.json] [--threads 8]
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::json;

const NONE: usize = usize::MAX;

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
    fn exp(&mut self, mean: f64) -> f64 {
        -mean * (1.0 - self.f64()).ln()
    }
    fn normal(&mut self) -> f64 {
        let u1 = 1.0 - self.f64();
        let u2 = self.f64();
        (-2.0 * u1.ln()).sqrt() * (std::f64::consts::TAU * u2).cos()
    }
    fn shuffle<T>(&mut self, v: &mut [T]) {
        for i in (1..v.len()).rev() {
            let j = self.below(i + 1);
            v.swap(i, j);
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
fn phi(z: f64) -> f64 {
    0.5 * erfc(-z / std::f64::consts::SQRT_2)
}
fn quantile_sorted(v: &[f64], p: f64) -> f64 {
    if v.is_empty() {
        return f64::NAN;
    }
    let pos = p * (v.len() - 1) as f64;
    let i = (pos.floor() as usize).min(v.len() - 1);
    let j = (i + 1).min(v.len() - 1);
    let fr = pos - i as f64;
    if fr == 0.0 || v[i] == v[j] {
        return v[i];
    }
    v[i] * (1.0 - fr) + v[j] * fr
}
fn median(mut v: Vec<f64>) -> f64 {
    v.retain(|x| x.is_finite());
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    quantile_sorted(&v, 0.5)
}
fn median_all(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    quantile_sorted(&v, 0.5)
}
fn mean_sd(v: &[f64]) -> (f64, f64) {
    if v.is_empty() {
        return (f64::NAN, f64::NAN);
    }
    let m = v.iter().sum::<f64>() / v.len() as f64;
    let var = if v.len() > 1 { v.iter().map(|x| (x - m) * (x - m)).sum::<f64>() / (v.len() - 1) as f64 } else { 0.0 };
    (m, var.sqrt())
}

// ---------------------------------------------------------------- observer access-noise model (from R1)
struct Noise {
    name: &'static str,
    q: Vec<f64>, // sorted samples (µs above the minimum); inverse CDF by interpolation
    scale: f64,
    extra_exp: f64, // independent per-packet exponential (µs), e.g. NIC interrupt moderation
    drift_sd: f64,  // slow common floor drift (OU), stationary SD µs
    drift_tau: f64, // µs
    source: String,
}
impl Noise {
    fn draw(&self, z: f64, rng: &mut Rng) -> f64 {
        let u = phi(z);
        let v = quantile_sorted(&self.q, u) * self.scale;
        v + if self.extra_exp > 0.0 { rng.exp(self.extra_exp) } else { 0.0 }
    }
    fn stats(&self) -> (f64, f64, f64, f64) {
        let mut rng = Rng::new(7);
        let mut v: Vec<f64> = (0..200_000).map(|_| { let z = rng.normal(); self.draw(z, &mut rng) }).collect();
        v.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let (_, sd) = mean_sd(&v);
        let lo = quantile_sorted(&v, 0.025);
        let hi = quantile_sorted(&v, 0.975);
        let w: Vec<f64> = v.iter().map(|x| x.clamp(lo, hi)).collect();
        (sd, mean_sd(&w).1, quantile_sorted(&v, 0.5), quantile_sorted(&v, 0.95))
    }
}
struct Drift {
    v: f64,
    t: f64,
}
impl Drift {
    fn step(&mut self, t: f64, n: &Noise, rng: &mut Rng) -> f64 {
        if n.drift_sd == 0.0 {
            return 0.0;
        }
        let a = (-(t - self.t).max(0.0) / n.drift_tau).exp();
        self.v = self.v * a + n.drift_sd * (1.0 - a * a).sqrt() * rng.normal();
        self.t = t;
        self.v
    }
}

fn load_rtts(file: &str, size: u32) -> Option<Vec<f64>> {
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
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let m = v[0];
    Some(v.into_iter().map(|x| x - m).collect())
}
fn from_quantiles(pts: &[(f64, f64)]) -> Vec<f64> {
    // pts: (u, value) increasing; expand to 401 points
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
    let (lo, lo_src) = match load_rtts("lo_host.csv", 64) {
        Some(v) => (v, "R1 lo_host.csv Npcap 64 B RTTs".to_string()),
        None => (from_quantiles(&[(0.0, 0.0), (0.01, 6.6), (0.05, 24.7), (0.5, 36.4), (0.95, 62.4), (1.0, 120.0)]), "R1 loopback quantiles".into()),
    };
    let (gw, gw_src) = match load_rtts("gw_host.csv", 64) {
        Some(v) => (v, "R1 gw_host.csv Npcap 64 B RTTs".to_string()),
        None => (from_quantiles(&[(0.0, 0.0), (0.01, 193.0), (0.05, 550.0), (0.5, 1848.0), (0.95, 6891.0), (1.0, 20000.0)]), "R1 gateway quantiles".into()),
    };
    let tau = 30e6;
    vec![
        Noise { name: "loopback", q: lo.clone(), scale: 1.0, extra_exp: 0.0, drift_sd: 5.0, drift_tau: tau, source: lo_src.clone() },
        Noise { name: "wired", q: lo, scale: 1.0, extra_exp: 25.0, drift_sd: 10.0, drift_tau: tau, source: format!("{lo_src} + Exp(25 µs) NIC moderation (assumed)") },
        Noise { name: "wifi_r1", q: gw.clone(), scale: 1.0, extra_exp: 0.0, drift_sd: 185.0, drift_tau: tau, source: gw_src.clone() },
        Noise { name: "wifi_bad", q: gw, scale: 3.0, extra_exp: 0.0, drift_sd: 550.0, drift_tau: tau, source: format!("{gw_src} ×3") },
    ]
}

// ---------------------------------------------------------------- topology
#[derive(Clone, Copy, PartialEq, Debug)]
enum Nk {
    Ap,
    Sat,
    Switch,
    Radio,
    Dev,
}
#[derive(Clone, Copy, PartialEq, Debug)]
enum Ek {
    None,
    W1g,
    W100m,
    Backhaul,
    Radio,
    WifiCli,
    WiredCli,
}
struct Topo {
    id: usize,
    calib: bool,
    family: &'static str,
    parent: Vec<usize>,
    nk: Vec<Nk>,
    ek: Vec<Ek>,
    devs: Vec<usize>,
    dev_of: Vec<usize>, // node -> device index or NONE
    paths: Vec<Vec<usize>>, // per device: nodes from just below root (AP0) down to the device
    truth: Norm,
}

fn gen_topo(id: usize, calib: bool, seed: u64) -> Topo {
    let mut rng = Rng::new(seed);
    let family: &'static str = if id % 2 == 0 { "home" } else { "soho" };
    let mut parent = vec![NONE];
    let mut nk = vec![Nk::Ap];
    let mut ek = vec![Ek::None];
    let add = |p: usize, k: Nk, e: Ek, parent: &mut Vec<usize>, nk: &mut Vec<Nk>, ek: &mut Vec<Ek>| {
        parent.push(p);
        nk.push(k);
        ek.push(e);
        parent.len() - 1
    };
    let r0 = add(0, Nk::Radio, Ek::Radio, &mut parent, &mut nk, &mut ek);
    let mut radios: Vec<(usize, f64)> = vec![(r0, 2.0)];
    let mut wired: Vec<(usize, usize, usize)> = vec![(0, 4, 0)]; // (node, free ports, switch depth)
    let n_sat = if family == "home" {
        let r = rng.f64();
        if r < 0.4 { 0 } else if r < 0.75 { 1 } else { 2 }
    } else if rng.chance(0.2) {
        1
    } else {
        0
    };
    let mut sats: Vec<usize> = vec![];
    for _ in 0..n_sat {
        let p = if !sats.is_empty() && rng.chance(0.3) { *sats.last().unwrap() } else { 0 };
        let e = if rng.chance(0.75) {
            Ek::Backhaul
        } else {
            if let Some(w) = wired.iter_mut().find(|w| w.0 == p && w.1 > 0) {
                w.1 -= 1;
            }
            Ek::W1g
        };
        let s = add(p, Nk::Sat, e, &mut parent, &mut nk, &mut ek);
        let r = add(s, Nk::Radio, Ek::Radio, &mut parent, &mut nk, &mut ek);
        radios.push((r, 1.0));
        wired.push((s, 2, 0));
        sats.push(s);
    }
    let n_sw = if family == "home" {
        let r = rng.f64();
        if r < 0.4 { 0 } else if r < 0.8 { 1 } else { 2 }
    } else {
        2 + rng.below(4)
    };
    for _ in 0..n_sw {
        let cand: Vec<usize> = (0..wired.len()).filter(|&k| wired[k].1 > 0 && wired[k].2 < 3).collect();
        if cand.is_empty() {
            break;
        }
        let w: Vec<f64> = cand.iter().map(|&k| wired[k].1 as f64).collect();
        let k = cand[rng.weighted(&w)];
        wired[k].1 -= 1;
        let e = if rng.chance(if family == "home" { 0.2 } else { 0.15 }) { Ek::W100m } else { Ek::W1g };
        let s = add(wired[k].0, Nk::Switch, e, &mut parent, &mut nk, &mut ek);
        let ports = if family == "home" { 4 } else { 7 };
        let depth = wired[k].2 + 1;
        wired.push((s, ports, depth));
    }
    let nd = 6 + rng.below(25);
    let wifi_frac = if family == "home" { 0.65 } else { 0.3 };
    for _ in 0..nd {
        let free: Vec<usize> = (0..wired.len()).filter(|&k| wired[k].1 > 0).collect();
        if rng.chance(wifi_frac) || free.is_empty() {
            let w: Vec<f64> = radios.iter().map(|r| r.1).collect();
            let r = radios[rng.weighted(&w)].0;
            add(r, Nk::Dev, Ek::WifiCli, &mut parent, &mut nk, &mut ek);
        } else {
            let w: Vec<f64> = free.iter().map(|&k| wired[k].1 as f64).collect();
            let k = free[rng.weighted(&w)];
            wired[k].1 -= 1;
            add(wired[k].0, Nk::Dev, Ek::WiredCli, &mut parent, &mut nk, &mut ek);
        }
    }
    let devs: Vec<usize> = (0..parent.len()).filter(|&v| nk[v] == Nk::Dev).collect();
    let mut dev_of = vec![NONE; parent.len()];
    for (i, &v) in devs.iter().enumerate() {
        dev_of[v] = i;
    }
    let paths: Vec<Vec<usize>> = devs
        .iter()
        .map(|&d| {
            let mut p = vec![];
            let mut v = d;
            while v != 0 {
                p.push(v);
                v = parent[v];
            }
            p.reverse();
            p
        })
        .collect();
    let truth = normalize(&parent, &dev_of, devs.len());
    Topo { id, calib, family, parent, nk, ek, devs, dev_of, paths, truth }
}

/// Normalised view of a rooted tree whose root hangs off the observer (OBS): non-trivial splits (bitmask over
/// devices) and each device's effective parent after pruning empty subtrees and splicing degree-2 nodes.
#[derive(Clone)]
struct Norm {
    splits: BTreeSet<u64>,
    eff_parent: Vec<usize>,
}
fn normalize(parent: &[usize], dev_of: &[usize], nd: usize) -> Norm {
    let n = parent.len();
    let mut mask = vec![0u64; n];
    let mut kids = vec![0usize; n]; // non-empty children count
    // parent ids are not necessarily larger than child ids; propagate by walking up from each device
    for v in 0..n {
        if dev_of[v] != NONE {
            let b = 1u64 << dev_of[v];
            let mut u = v;
            mask[u] |= b;
            while parent[u] != NONE {
                u = parent[u];
                mask[u] |= b;
            }
        }
    }
    for v in 0..n {
        if mask[v] != 0 && parent[v] != NONE {
            kids[parent[v]] += 1;
        }
    }
    let mut splits = BTreeSet::new();
    for v in 0..n {
        let c = mask[v].count_ones() as usize;
        if dev_of[v] == NONE && c >= 2 && c + 1 <= nd {
            splits.insert(mask[v]);
        }
    }
    let mut eff_parent = vec![NONE; nd];
    for v in 0..n {
        if dev_of[v] != NONE {
            let mut p = parent[v];
            while p != NONE && kids[p] < 2 {
                p = parent[p];
            }
            eff_parent[dev_of[v]] = p;
        }
    }
    Norm { splits, eff_parent }
}

#[derive(Clone, Copy, Default)]
struct Score {
    nrf: f64,
    recall: f64,
    precision: f64,
    sp_acc: f64,
    sp_f1: f64,
}
fn score(truth: &Norm, pred: &Norm, nd: usize) -> Score {
    let inter = truth.splits.intersection(&pred.splits).count();
    let rf = truth.splits.len() + pred.splits.len() - 2 * inter;
    let denom = 2.0 * (nd as f64 + 1.0 - 3.0);
    let recall = if truth.splits.is_empty() { 1.0 } else { inter as f64 / truth.splits.len() as f64 };
    let precision = if pred.splits.is_empty() { 1.0 } else { inter as f64 / pred.splits.len() as f64 };
    let (mut tp, mut fp, mut fneg, mut ok, mut tot) = (0usize, 0usize, 0usize, 0usize, 0usize);
    for i in 0..nd {
        for j in i + 1..nd {
            let t = truth.eff_parent[i] == truth.eff_parent[j];
            let p = pred.eff_parent[i] == pred.eff_parent[j];
            tot += 1;
            if t == p {
                ok += 1;
            }
            match (t, p) {
                (true, true) => tp += 1,
                (false, true) => fp += 1,
                (true, false) => fneg += 1,
                _ => {}
            }
        }
    }
    let f1 = if tp + fp + fneg == 0 { 1.0 } else { 2.0 * tp as f64 / (2 * tp + fp + fneg) as f64 };
    Score { nrf: rf as f64 / denom, recall, precision, sp_acc: ok as f64 / tot as f64, sp_f1: f1 }
}
fn dev_identity(nd: usize) -> Vec<usize> {
    (0..nd).collect()
}

// ---------------------------------------------------------------- tree builders
/// Agglomerative builder on a similarity (shared-path length) matrix `m` with per-entry standard errors `se`.
/// Heterogeneous noise (wired vs Wi-Fi leaves differ by 100×) makes a single global threshold fail, so every
/// decision is a z-test at `kappa` standard errors:
/// - the pair to merge maximises the lower confidence bound s(a,b) − κ·se(a,b);
/// - general = true, Rooted Neighbor-Joining with threshold (Ni, Xie, Tatikonda & Yang 2011): every other k with
///   s(a,b) − ½(s(a,k)+s(b,k)) ≤ κ·√(se²(a,b) + ¼(se²(a,k)+se²(b,k))) becomes a sibling under the same parent;
/// - general = false, binary average-linkage ("ALT"/DBT-style, Duffield et al.): only (a,b) merge;
/// - the new node's similarity to k is the inverse-variance mean over its children;
/// - finally every internal edge with depth(child) − depth(parent) ≤ κ·√(var_child + var_parent) is collapsed.
fn build_tree(m: &Mat, se: &Mat, kappa: f64, general: bool) -> Vec<usize> {
    let n = m.len();
    let cap = 2 * n;
    let mut s = vec![vec![0.0f64; cap]; cap];
    let mut va = vec![vec![0.0f64; cap]; cap];
    for i in 0..n {
        for j in 0..n {
            s[i][j] = m[i][j];
            va[i][j] = if se[i][j].is_finite() { se[i][j] * se[i][j] } else { 0.0 };
        }
    }
    let mut parent = vec![NONE; n];
    let mut depth = vec![f64::INFINITY; n];
    let mut dvar = vec![0.0; n];
    let mut active: Vec<usize> = (0..n).collect();
    while active.len() > 1 {
        let (mut a, mut b, mut best) = (NONE, NONE, f64::NEG_INFINITY);
        for x in 0..active.len() {
            for y in x + 1..active.len() {
                let (p, q) = (active[x], active[y]);
                let v = s[p][q] - kappa * va[p][q].sqrt();
                if v > best {
                    best = v;
                    a = p;
                    b = q;
                }
            }
        }
        let (sab, vab) = (s[a][b], va[a][b]);
        let mut ch = vec![a, b];
        if general {
            for &k in &active {
                if k != a && k != b && sab - 0.5 * (s[a][k] + s[b][k]) <= kappa * (vab + 0.25 * (va[a][k] + va[b][k])).sqrt() {
                    ch.push(k);
                }
            }
        }
        let f = parent.len();
        parent.push(NONE);
        depth.push(sab);
        dvar.push(vab);
        for &c in &ch {
            parent[c] = f;
        }
        active.retain(|x| !ch.contains(x));
        for &k in &active {
            let (mut sw, mut sv) = (0.0, 0.0);
            for &c in &ch {
                let w = 1.0 / va[c][k].max(1e-12);
                sw += w;
                sv += w * s[c][k];
            }
            s[f][k] = sv / sw;
            s[k][f] = sv / sw;
            va[f][k] = 1.0 / sw;
            va[k][f] = 1.0 / sw;
        }
        active.push(f);
    }
    // collapse short internal edges, top-down (parents have larger ids)
    let tot = parent.len();
    let mut spliced = vec![false; tot];
    for v in (n..tot).rev() {
        if parent[v] == NONE {
            continue;
        }
        let mut p = parent[v];
        while spliced[p] {
            p = parent[p];
        }
        if depth[v] - depth[p] <= kappa * (dvar[v] + dvar[p]).sqrt() {
            spliced[v] = true;
        }
    }
    let mut out = parent.clone();
    for v in 0..tot {
        if out[v] == NONE {
            continue;
        }
        let mut p = parent[v];
        while spliced[p] {
            p = parent[p];
        }
        out[v] = p;
    }
    for v in 0..tot {
        if spliced[v] {
            out[v] = NONE;
        }
    }
    out
}
fn norm_pred(parent: &[usize], nd: usize) -> Norm {
    let mut dev_of = vec![NONE; parent.len()];
    dev_of[..nd].copy_from_slice(&dev_identity(nd));
    normalize(parent, &dev_of, nd)
}
fn random_binary(nd: usize, rng: &mut Rng) -> Vec<usize> {
    let mut parent = vec![NONE; nd];
    let mut active: Vec<usize> = (0..nd).collect();
    while active.len() > 1 {
        let i = rng.below(active.len());
        let a = active.swap_remove(i);
        let j = rng.below(active.len());
        let b = active.swap_remove(j);
        let f = parent.len();
        parent.push(NONE);
        parent[a] = f;
        parent[b] = f;
        active.push(f);
    }
    parent
}
fn star(nd: usize) -> Vec<usize> {
    let mut p = vec![nd; nd];
    p.push(NONE);
    p
}

// ---------------------------------------------------------------- link / queue model
/// Fluid queue fed by compound-Poisson cross-traffic bursts (exponential burst bytes), drained at `c` B/µs.
#[derive(Clone)]
struct Fluid {
    lam: f64,
    mean_b: f64,
    c: f64,
    t: f64,
    w: f64,
    horizon: f64,
}
impl Fluid {
    fn new(util: f64, mean_b: f64, c: f64) -> Self {
        let lam = if util > 0.0 { util * c / mean_b } else { 0.0 };
        Fluid { lam, mean_b, c, t: f64::NEG_INFINITY, w: 0.0, horizon: 40.0 * mean_b / c / (1.0 - util).max(0.2) }
    }
    /// backlog in bytes at time t (µs); t must be non-decreasing (earlier t returns the current state)
    fn at(&mut self, t: f64, rng: &mut Rng) -> f64 {
        if self.lam == 0.0 || t <= self.t {
            return self.w;
        }
        if t - self.t > self.horizon {
            self.t = t - self.horizon;
            self.w = 0.0;
        }
        loop {
            let dt = rng.exp(1.0 / self.lam);
            if self.t + dt > t {
                break;
            }
            self.w = (self.w - self.c * dt).max(0.0) + rng.exp(self.mean_b);
            self.t += dt;
        }
        self.w = (self.w - self.c * (t - self.t)).max(0.0);
        self.t = t;
        self.w
    }
}
#[derive(Clone)]
struct Edge {
    down: Fluid,
    up: Fluid,
    c: f64,
    buf: f64,
    resid: f64,
    wireless: bool,
    acc_down: f64,
    acc_up: f64,
    acc_common: bool, // forward access delay shared by the whole stripe (A-MPDU aggregation on backhaul)
    ps_p: f64,
    ps_max: f64,
    seq_frame: f64, // AP radio serves the stripe's frames one TXOP at a time: per-frame access (µs)
}
const BURST_B: f64 = 30_000.0;
const L_BIG: f64 = 1500.0;
const S_SMALL: f64 = 64.0;

fn traffic_level(name: &str) -> f64 {
    match name {
        "idle" => 0.0,
        "low" => 0.01,
        "med" => 0.05,
        "high" => 0.20,
        _ => panic!("traffic"),
    }
}
fn make_edges(topo: &Topo, level: f64, seed: u64) -> Vec<Edge> {
    let mut rng = Rng::new(seed);
    let util = |wireless: bool, cap: f64, rng: &mut Rng| -> f64 {
        if level == 0.0 || rng.chance(0.3) {
            0.0
        } else {
            (level * if wireless { 2.0 } else { 1.0 } * (0.8 * rng.normal()).exp()).min(cap)
        }
    };
    topo.ek
        .iter()
        .map(|&e| {
            let (c, buf, resid, wireless, acc_down, acc_up, acc_common, ps_p, seq) = match e {
                Ek::None => (125.0, 1e12, 0.0, false, 0.0, 0.0, false, 0.0, 0.0),
                Ek::W1g => (125.0, 128e3, 0.0, false, 0.0, 0.0, false, 0.0, 0.0),
                Ek::W100m => (12.5, 64e3, 0.0, false, 0.0, 0.0, false, 0.0, 0.0),
                Ek::Backhaul => (50.0, 1e6, 0.002, true, 150.0, 150.0, true, 0.0, 0.0),
                Ek::Radio => (25.0, 2e6, 0.0, true, 0.0, 0.0, false, 0.0, 100.0),
                Ek::WifiCli => (25.0, 1e6, 0.003, true, 400.0, 300.0, false, 0.03, 0.0),
                Ek::WiredCli => (if rng.chance(0.3) { 12.5 } else { 125.0 }, 128e3, 0.0, false, 0.0, 0.0, false, 0.0, 0.0),
            };
            let cap = if wireless { 0.8 } else { 0.6 };
            let ud = if e == Ek::None { 0.0 } else { util(wireless, cap, &mut rng) };
            let uu = if e == Ek::None { 0.0 } else { util(wireless, cap, &mut rng) };
            Edge {
                down: Fluid::new(ud, BURST_B, c),
                up: Fluid::new(uu, BURST_B, c),
                c,
                buf,
                resid,
                wireless,
                acc_down,
                acc_up,
                acc_common,
                ps_p,
                ps_max: 100_000.0,
                seq_frame: seq,
            }
        })
        .collect()
}
fn dev_resp(rng: &mut Rng, mean: f64) -> f64 {
    rng.exp(mean) + if rng.chance(0.02) { rng.f64() * 3000.0 } else { 0.0 }
}

// ---------------------------------------------------------------- measurement simulators
/// Back-to-back stripes: gateway (col 0) + every device, in random order, one stripe per (nd+1)/20 s.
/// Returns delays (row-major n × (nd+1), µs) and received flags.
fn sim_stripes(topo: &Topo, edges: &mut [Edge], noise: &Noise, rho: f64, n: usize, seed: u64, signal_only: bool) -> (Vec<f32>, Vec<bool>) {
    let mut rng = Rng::new(seed);
    let nd = topo.devs.len();
    let cols = nd + 1;
    let nn = topo.parent.len();
    let period = cols as f64 * 50_000.0;
    let mut t = 1e7;
    let mut drift = Drift { v: noise.drift_sd * rng.normal(), t };
    let (mut qf, mut lossf, mut acc, mut rcum) = (vec![0.0; nn], vec![false; nn], vec![0.0; nn], vec![0.0; nn]);
    let mut order: Vec<usize> = (0..nd).collect();
    let (mut fwd, mut lost) = (vec![0.0; nd], vec![false; nd]);
    let mut tr: Vec<(f64, usize)> = vec![(0.0, 0); nd];
    let mut d = vec![0f32; n * cols];
    let mut recv = vec![true; n * cols];
    let (sr, sc) = (rho.sqrt(), (1.0 - rho).sqrt());
    for r in 0..n {
        let zc = rng.normal();
        let dr = drift.step(t, noise, &mut rng);
        for v in 1..nn {
            let e = &mut edges[v];
            let w = e.down.at(t, &mut rng);
            qf[v] = w / e.c;
            lossf[v] = w > e.buf;
            acc[v] = if e.acc_common { rng.exp(e.acc_down) } else { 0.0 };
            rcum[v] = 0.0;
        }
        rng.shuffle(&mut order);
        for &i in &order {
            let (mut f, mut l) = (0.0, false);
            for &v in &topo.paths[i] {
                let e = &edges[v];
                f += qf[v] + acc[v];
                l |= lossf[v];
                if e.seq_frame > 0.0 {
                    rcum[v] += rng.exp(e.seq_frame);
                    f += rcum[v];
                }
                if signal_only {
                    continue;
                }
                if !e.acc_common && e.acc_down > 0.0 {
                    f += rng.exp(e.acc_down);
                }
                if e.ps_p > 0.0 && rng.chance(e.ps_p) {
                    f += rng.f64() * e.ps_max;
                }
                if e.resid > 0.0 && rng.chance(e.resid) {
                    l = true;
                }
            }
            let resp = if signal_only { 0.0 } else { dev_resp(&mut rng, 40.0) };
            fwd[i] = f + resp;
            lost[i] = l;
            tr[i] = (t + f + resp, i);
        }
        if signal_only {
            for i in 0..nd {
                d[r * cols + 1 + i] = fwd[i] as f32;
                recv[r * cols + 1 + i] = !lost[i];
            }
            t += period;
            continue;
        }
        let mut trs = tr.clone();
        trs.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap());
        for &(ti, i) in &trs {
            let (mut b, mut l) = (0.0, lost[i]);
            for &v in topo.paths[i].iter().rev() {
                let e = &mut edges[v];
                let w = e.up.at(ti, &mut rng);
                b += w / e.c;
                l |= w > e.buf;
                if e.acc_up > 0.0 {
                    b += rng.exp(e.acc_up);
                }
                if e.resid > 0.0 && rng.chance(e.resid) {
                    l = true;
                }
            }
            let x = noise.draw(sr * zc + sc * rng.normal(), &mut rng) + dr;
            d[r * cols + 1 + i] = (x + fwd[i] + b) as f32;
            recv[r * cols + 1 + i] = !l && !rng.chance(0.001);
        }
        let x0 = noise.draw(sr * zc + sc * rng.normal(), &mut rng) + dr;
        d[r * cols] = (x0 + dev_resp(&mut rng, 80.0)) as f32;
        recv[r * cols] = !rng.chance(0.001);
        t += period;
    }
    (d, recv)
}

fn shared_prefix(a: &[usize], b: &[usize]) -> usize {
    a.iter().zip(b).take_while(|(x, y)| x == y).count()
}
/// Exact extra delay of the second small packet stuck behind the large one on the shared store-and-forward
/// links (a wireless shared hop aggregates the three frames: spacing restarts from 0 after it).
fn sandwich_spacing(topo: &Topo, edges: &[Edge], a: usize, b: usize) -> f64 {
    let k = shared_prefix(&topo.paths[a], &topo.paths[b]);
    let mut sp = 0.0;
    let mut c_prev = 125.0; // AP internal bridge → switch chip at 1 Gb/s
    for &v in &topo.paths[a][..k] {
        let e = &edges[v];
        if e.wireless {
            sp = 0.0;
            c_prev = e.c;
            continue;
        }
        sp += (L_BIG / e.c - S_SMALL / c_prev).max(0.0);
        c_prev = e.c;
    }
    sp
}
fn unshared_wireless(topo: &Topo, edges: &[Edge], a: usize, b: usize) -> bool {
    let k = shared_prefix(&topo.paths[a], &topo.paths[b]);
    topo.paths[a][k..].iter().any(|&v| edges[v].wireless)
}
/// Sandwich probes per unordered pair, alternating orientation (even sample: small→i/large→j; odd: reversed).
/// One sandwich per 150 ms (3 packets at 20 pps). Returns per pair the measured Δ = RTT(small2) − RTT(small1).
fn sim_sandwich(topo: &Topo, edges: &mut [Edge], noise: &Noise, rho: f64, n: usize, seed: u64) -> Vec<Vec<f32>> {
    let mut rng = Rng::new(seed);
    let nd = topo.devs.len();
    let mut t = 1e7;
    let mut drift = Drift { v: 0.0, t };
    let (sr, sc) = (rho.sqrt(), (1.0 - rho).sqrt());
    let mut out = Vec::with_capacity(nd * (nd - 1) / 2);
    let mut sp = vec![0.0; nd * nd];
    let mut agg_risk = vec![false; nd * nd];
    for a in 0..nd {
        for b in 0..nd {
            if a != b {
                sp[a * nd + b] = sandwich_spacing(topo, edges, a, b);
                agg_risk[a * nd + b] = unshared_wireless(topo, edges, a, b);
            }
        }
    }
    for i in 0..nd {
        for j in i + 1..nd {
            let mut v = Vec::with_capacity(n);
            for s in 0..n {
                let (a, b) = if s % 2 == 0 { (i, j) } else { (j, i) };
                let zc = rng.normal();
                let _ = drift.step(t, noise, &mut rng); // common to both replies: cancels
                let mut space = sp[a * nd + b] + 0.5 * rng.normal();
                if agg_risk[a * nd + b] {
                    if rng.chance(0.6) {
                        space = 0.0; // both small frames delivered in one A-MPDU
                    } else {
                        for &v2 in &topo.paths[a][shared_prefix(&topo.paths[a], &topo.paths[b])..] {
                            let e = &edges[v2];
                            if e.acc_down > 0.0 {
                                space += rng.exp(e.acc_down) - rng.exp(e.acc_down);
                            }
                        }
                    }
                }
                let (r1, r2) = (dev_resp(&mut rng, 40.0), dev_resp(&mut rng, 40.0));
                let base = t + 2000.0; // forward delay common to both small packets: cancels
                let (t1, t2) = (base + r1, base + space + r2);
                let (first, second) = if t1 <= t2 { (t1, t2) } else { (t2, t1) };
                let (mut rf, mut rs) = (0.0, 0.0);
                for &v2 in topo.paths[a].iter().rev() {
                    let e = &mut edges[v2];
                    rf += e.up.at(first, &mut rng) / e.c;
                    rs += e.up.at(second, &mut rng) / e.c;
                    if e.acc_up > 0.0 {
                        rf += rng.exp(e.acc_up);
                        rs += rng.exp(e.acc_up);
                    }
                }
                let (ru1, ru2) = if t1 <= t2 { (rf, rs) } else { (rs, rf) };
                let x1 = noise.draw(sr * zc + sc * rng.normal(), &mut rng);
                let x2 = noise.draw(sr * zc + sc * rng.normal(), &mut rng);
                v.push(((x2 + space + r2 + ru2) - (x1 + r1 + ru1)) as f32);
                t += 150_000.0;
            }
            out.push(v);
        }
    }
    out
}

// ---------------------------------------------------------------- estimators → (similarity matrix, SE matrix)
type Mat = Vec<Vec<f64>>;
fn est_cov(d: &[f32], recv: &[bool], nd: usize, n: usize, gw_diff: bool, winsor: bool) -> (Mat, Mat) {
    let cols = nd + 1;
    let mut y: Vec<Vec<f64>> = vec![vec![0.0; n]; nd];
    for i in 0..nd {
        let mut col: Vec<f64> = (0..n)
            .map(|r| {
                let ok = recv[r * cols + 1 + i] && (!gw_diff || recv[r * cols]);
                if !ok {
                    f64::NAN
                } else {
                    d[r * cols + 1 + i] as f64 - if gw_diff { d[r * cols] as f64 } else { 0.0 }
                }
            })
            .collect();
        let mut s: Vec<f64> = col.iter().copied().filter(|x| x.is_finite()).collect();
        s.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let (lo, hi, med) = if winsor { (quantile_sorted(&s, 0.025), quantile_sorted(&s, 0.975), quantile_sorted(&s, 0.5)) } else { (f64::NEG_INFINITY, f64::INFINITY, quantile_sorted(&s, 0.5)) };
        for x in col.iter_mut() {
            *x = if x.is_finite() { x.clamp(lo, hi) } else { med };
        }
        let m = col.iter().sum::<f64>() / n as f64;
        for x in col.iter_mut() {
            *x -= m;
        }
        y[i] = col;
    }
    let mut s = vec![vec![0.0; nd]; nd];
    let mut se = vec![vec![f64::NAN; nd]; nd];
    for i in 0..nd {
        for j in i..nd {
            let (mut a, mut a2) = (0.0, 0.0);
            for r in 0..n {
                let p = y[i][r] * y[j][r];
                a += p;
                a2 += p * p;
            }
            let c = a / (n - 1) as f64;
            let var_p = (a2 / n as f64 - (a / n as f64).powi(2)).max(0.0);
            s[i][j] = c;
            s[j][i] = c;
            se[i][j] = (var_p / n as f64).sqrt();
            se[j][i] = se[i][j];
        }
    }
    (s, se)
}
fn est_loss(recv: &[bool], nd: usize, n: usize) -> (Mat, Mat) {
    let cols = nd + 1;
    let p1: Vec<f64> = (0..nd).map(|i| ((0..n).filter(|&r| recv[r * cols + 1 + i]).count() as f64 + 0.5) / (n as f64 + 1.0)).collect();
    let mut s = vec![vec![0.0; nd]; nd];
    let mut se = vec![vec![f64::NAN; nd]; nd];
    for i in 0..nd {
        for j in i + 1..nd {
            let pij = ((0..n).filter(|&r| recv[r * cols + 1 + i] && recv[r * cols + 1 + j]).count() as f64 + 0.5) / (n as f64 + 1.0);
            let v = pij.ln() - p1[i].ln() - p1[j].ln();
            s[i][j] = v;
            s[j][i] = v;
            let e = ((1.0 - pij).max(1.0 / n as f64) / (n as f64 * pij)).sqrt();
            se[i][j] = e;
            se[j][i] = e;
        }
    }
    (s, se)
}
fn trimmed(v: &[f32]) -> (f64, f64) {
    let mut s: Vec<f64> = v.iter().map(|&x| x as f64).collect();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let m = s.len();
    let k = (m as f64 * 0.05) as usize;
    let core = &s[k..m - k];
    let tm = core.iter().sum::<f64>() / core.len() as f64;
    let (lo, hi) = (s[k], s[m - k - 1]);
    let w: Vec<f64> = s.iter().map(|x| x.clamp(lo, hi)).collect();
    let (_, sdw) = mean_sd(&w);
    (tm, sdw / (0.9 * (m as f64).sqrt()))
}
fn est_sandwich(samples: &[Vec<f32>], nd: usize, n: usize) -> (Mat, Mat) {
    let mut s = vec![vec![0.0; nd]; nd];
    let mut se = vec![vec![f64::NAN; nd]; nd];
    let mut p = 0;
    for i in 0..nd {
        for j in i + 1..nd {
            let v = &samples[p][..n];
            let a: Vec<f32> = v.iter().step_by(2).copied().collect();
            let b: Vec<f32> = v.iter().skip(1).step_by(2).copied().collect();
            let (ma, sa) = trimmed(&a);
            let (mb, sb) = trimmed(&b);
            let (wa, wb) = (1.0 / (sa * sa).max(1e-9), 1.0 / (sb * sb).max(1e-9));
            let m = (ma * wa + mb * wb) / (wa + wb);
            s[i][j] = m;
            s[j][i] = m;
            se[i][j] = (1.0 / (wa + wb)).sqrt();
            se[j][i] = se[i][j];
            p += 1;
        }
    }
    (s, se)
}

// ---------------------------------------------------------------- sweep
const NS: [usize; 5] = [100, 300, 1000, 2000, 5000];
const KAPPAS: [f64; 7] = [1.0, 1.5, 2.0, 3.0, 4.0, 6.0, 8.0];
const TRAFFIC: [&str; 4] = ["idle", "low", "med", "high"];

#[derive(Clone)]
struct Row {
    tree: usize,
    calib: bool,
    fam: &'static str,
    nd: usize,
    noise: &'static str,
    traffic: &'static str,
    rho: f64,
    metric: &'static str,
    algo: &'static str,
    kappa: f64,
    n: usize,
    s: Score,
    probes: f64,
}
#[derive(Clone, Copy)]
enum Kind {
    Stripes,
    Sandwich,
    Oracle,
}
#[derive(Clone, Copy)]
struct Job {
    tree: usize,
    kind: Kind,
    noise: usize,
    traffic: usize,
    rho: f64,
}

fn eval_matrix(topo: &Topo, m: &Mat, se: &Mat, kappas: &[f64], mut push: impl FnMut(&'static str, f64, Score)) {
    let nd = topo.devs.len();
    for &k in kappas {
        for (algo, general) in [("rnj", true), ("alt", false)] {
            let p = build_tree(m, se, k, general);
            push(algo, k, score(&topo.truth, &norm_pred(&p, nd), nd));
        }
    }
}

/// Covariance signal with no measurement noise at all (only shared queues / shared access), n = 20,000 stripes.
fn oracle_cov(topo: &Topo, edges: &[Edge], tseed: u64, noises: &[Noise]) -> (Mat, Mat) {
    let nd = topo.devs.len();
    let n = 20_000;
    let (d, recv) = sim_stripes(topo, &mut edges.to_vec(), &noises[0], 0.0, n, mix(tseed, 999), true);
    est_cov(&d, &recv, nd, n, false, false)
}
/// Exact expected sandwich spacing (max over the two orientations).
fn oracle_sandwich(topo: &Topo, edges: &[Edge]) -> Mat {
    let nd = topo.devs.len();
    let mut ms = vec![vec![0.0; nd]; nd];
    for a in 0..nd {
        for b in 0..nd {
            if a != b {
                let f = if unshared_wireless(topo, edges, a, b) { 0.4 } else { 1.0 };
                let v = sandwich_spacing(topo, edges, a, b) * f;
                if v > ms[a][b] {
                    ms[a][b] = v;
                    ms[b][a] = v;
                }
            }
        }
    }
    ms
}
/// Signal on each true hidden edge: for every true clade C, mean metric over pairs whose LCA is C minus mean
/// over pairs that straddle C inside its parent clade (= the additive "length" of the edge into C).
fn clade_lengths(truth: &Norm, s: &Mat, nd: usize) -> Vec<f64> {
    let all: u64 = if nd == 64 { u64::MAX } else { (1u64 << nd) - 1 };
    let mut clades: Vec<u64> = truth.splits.iter().copied().collect();
    clades.push(all);
    let smallest = |m: u64, strict: bool| -> u64 {
        *clades.iter().filter(|&&c| c & m == m && !(strict && c == m)).min_by_key(|c| c.count_ones()).unwrap()
    };
    let mut out = vec![];
    for &c in &truth.splits {
        let p = smallest(c, true);
        let (mut si, mut ni, mut so, mut no) = (0.0, 0, 0.0, 0);
        for i in 0..nd {
            for j in i + 1..nd {
                let m = (1u64 << i) | (1u64 << j);
                let l = smallest(m, false);
                let (ii, jj) = (c >> i & 1 == 1, c >> j & 1 == 1);
                if l == c {
                    si += s[i][j];
                    ni += 1;
                } else if l == p && ii != jj {
                    so += s[i][j];
                    no += 1;
                }
            }
        }
        if ni > 0 && no > 0 {
            out.push(si / ni as f64 - so / no as f64);
        }
    }
    out
}
/// Probes needed to resolve each true hidden edge at z = 3 (difference of two pair estimates), extrapolated
/// from the per-sample noise measured at n_max: n_req = 2·(3·σ_sample/ℓ)².
fn req_rows(topo: &Topo, job: Job, noise: &'static str, metric: &'static str, ells: &[f64], se: &Mat, n: usize, probes_per_sample: f64) -> Vec<Req> {
    let nd = topo.devs.len();
    let mut v = vec![];
    for i in 0..nd {
        for j in i + 1..nd {
            v.push(se[i][j]);
        }
    }
    let sigma = median(v) * (n as f64).sqrt();
    ells.iter()
        .map(|&l| {
            let n_req = if l > 0.0 { 2.0 * (3.0 * sigma / l).powi(2) } else { f64::INFINITY };
            Req { tree: topo.id, calib: topo.calib, noise, traffic: TRAFFIC[job.traffic], rho: job.rho, metric, ell: l, sigma, n_req, probes_req: n_req * probes_per_sample }
        })
        .collect()
}
#[derive(Clone)]
struct Req {
    tree: usize,
    calib: bool,
    noise: &'static str,
    traffic: &'static str,
    rho: f64,
    metric: &'static str,
    ell: f64,
    sigma: f64,
    n_req: f64,
    probes_req: f64,
}

fn run_job(topo: &Topo, job: Job, noises: &[Noise], n_max: usize, ns: &[usize]) -> (Vec<Row>, Vec<Req>) {
    let nd = topo.devs.len();
    let traffic = TRAFFIC[job.traffic];
    let tseed = mix(topo.id as u64 + 1000, job.traffic as u64);
    let mut edges = make_edges(topo, traffic_level(traffic), tseed);
    let mut rows = vec![];
    let mut reqs = vec![];
    let pairs = (nd * (nd - 1) / 2) as f64;
    let base = |noise: &'static str, metric: &'static str, algo: &'static str, kappa: f64, n: usize, s: Score, probes: f64| Row {
        tree: topo.id,
        calib: topo.calib,
        fam: topo.family,
        nd,
        noise,
        traffic,
        rho: job.rho,
        metric,
        algo,
        kappa,
        n,
        s,
        probes,
    };
    match job.kind {
        Kind::Stripes => {
            let nz = &noises[job.noise];
            let (om, _) = oracle_cov(topo, &edges, tseed, noises);
            let ells = clade_lengths(&topo.truth, &om, nd);
            let seed = mix(mix(tseed, job.noise as u64 + 77), (job.rho * 1000.0) as u64);
            let (d, recv) = sim_stripes(topo, &mut edges, nz, job.rho, n_max, seed, false);
            for &n in ns {
                let probes = (n * (nd + 1)) as f64;
                for (metric, gw) in [("cov_gw", true), ("cov_raw", false)] {
                    let (m, se) = est_cov(&d, &recv, nd, n, gw, true);
                    eval_matrix(topo, &m, &se, &KAPPAS, |a, k, s| rows.push(base(nz.name, metric, a, k, n, s, probes)));
                    if n == n_max {
                        reqs.extend(req_rows(topo, job, nz.name, metric, &ells, &se, n, (nd + 1) as f64));
                    }
                }
                let (m, se) = est_loss(&recv, nd, n);
                eval_matrix(topo, &m, &se, &KAPPAS, |a, k, s| rows.push(base(nz.name, "loss", a, k, n, s, probes)));
            }
        }
        Kind::Sandwich => {
            let nz = &noises[job.noise];
            let ells = clade_lengths(&topo.truth, &oracle_sandwich(topo, &edges), nd);
            let seed = mix(mix(tseed, job.noise as u64 + 177), (job.rho * 1000.0) as u64);
            let smp = sim_sandwich(topo, &mut edges, nz, job.rho, n_max, seed);
            for &n in ns {
                let probes = n as f64 * pairs * 3.0;
                let (m, se) = est_sandwich(&smp, nd, n);
                eval_matrix(topo, &m, &se, &KAPPAS, |a, k, s| rows.push(base(nz.name, "sandwich", a, k, n, s, probes)));
                if n == n_max {
                    reqs.extend(req_rows(topo, job, nz.name, "sandwich", &ells, &se, n, pairs * 3.0));
                }
            }
        }
        Kind::Oracle => {
            let n = 20_000;
            let (m, se) = oracle_cov(topo, &edges, tseed, noises);
            eval_matrix(topo, &m, &se, &[3.0], |a, k, s| rows.push(base("none", "cov_oracle", a, k, n, s, 0.0)));
            let ms = oracle_sandwich(topo, &edges);
            let sez = vec![vec![0.01; nd]; nd];
            eval_matrix(topo, &ms, &sez, &[1.0], |a, k, s| rows.push(base("none", "sandwich_oracle", a, k, 0, s, 0.0)));
        }
    }
    (rows, reqs)
}

#[derive(Default, Clone)]
struct Agg {
    nrf: Vec<f64>,
    rec: Vec<f64>,
    prec: Vec<f64>,
    spa: Vec<f64>,
    spf: Vec<f64>,
    star: Vec<f64>,
    rnd: Vec<f64>,
    star_spa: Vec<f64>,
    rnd_spa: Vec<f64>,
    star_spf: Vec<f64>,
    win_star: usize,
    lose_star: usize,
    win_rnd: usize,
    lt03: usize,
    probes: Vec<f64>,
    diff_star: Vec<f64>,
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let quick = args.iter().any(|a| a == "--quick");
    let arg = |k: &str| args.iter().position(|a| a == k).and_then(|i| args.get(i + 1)).cloned();
    let out = arg("--out").unwrap_or_else(|| format!("{}/results/r6_tree.json", env!("CARGO_MANIFEST_DIR")));
    let threads: usize = arg("--threads").and_then(|s| s.parse().ok()).unwrap_or(8);
    let (n_eval, n_calib) = if quick { (6, 4) } else { (24, 8) };
    let n_max = if quick { 1000 } else { 5000 };
    let ns: Vec<usize> = NS.iter().copied().filter(|&n| n <= n_max).collect();
    let noises = noise_profiles();
    let t0 = std::time::Instant::now();
    println!("R6 tree inference — synthetic only, no network traffic.");
    for nz in &noises {
        let (sd, wsd, p50, p95) = nz.stats();
        println!("noise {:9} source: {}; SD {:.0} µs, 2.5–97.5% winsorised SD {:.0} µs, p50 {:.0}, p95 {:.0} (above min), drift SD {:.0}", nz.name, nz.source, sd, wsd, p50, p95, nz.drift_sd);
    }

    let topos: Vec<Topo> = (0..n_eval + n_calib)
        .map(|k| {
            let calib = k >= n_eval;
            gen_topo(k, calib, mix(0x52_36_00, k as u64 + if calib { 10_000 } else { 0 }))
        })
        .collect();
    // baselines per tree
    let mut base_star = vec![Score::default(); topos.len()];
    let mut base_rnd = vec![Score::default(); topos.len()];
    for (k, t) in topos.iter().enumerate() {
        let nd = t.devs.len();
        base_star[k] = score(&t.truth, &norm_pred(&star(nd), nd), nd);
        let mut rng = Rng::new(mix(42, k as u64));
        let reps = 50;
        let mut acc = Score::default();
        for _ in 0..reps {
            let s = score(&t.truth, &norm_pred(&random_binary(nd, &mut rng), nd), nd);
            acc.nrf += s.nrf / reps as f64;
            acc.recall += s.recall / reps as f64;
            acc.precision += s.precision / reps as f64;
            acc.sp_acc += s.sp_acc / reps as f64;
            acc.sp_f1 += s.sp_f1 / reps as f64;
        }
        base_rnd[k] = acc;
    }
    let mut topo_desc = vec![];
    for t in &topos {
        let cnt = |k: Nk| t.nk.iter().filter(|&&x| x == k).count();
        let wifi = t.devs.iter().filter(|&&d| t.ek[d] == Ek::WifiCli).count();
        let backhaul = t.ek.iter().filter(|&&e| e == Ek::Backhaul).count();
        topo_desc.push(json!({"tree": t.id, "calib": t.calib, "family": t.family, "devices": t.devs.len(), "wifi_devices": wifi,
            "switches": cnt(Nk::Switch), "satellites": cnt(Nk::Sat), "wireless_backhauls": backhaul, "true_splits": t.truth.splits.len(),
            "star_nrf": base_star[t.id].nrf, "random_nrf": base_rnd[t.id].nrf}));
        let _ = &t.dev_of;
    }

    // jobs
    let mut jobs = vec![];
    for tree in 0..topos.len() {
        for traffic in 0..TRAFFIC.len() {
            jobs.push(Job { tree, kind: Kind::Oracle, noise: 0, traffic, rho: 0.0 });
            for noise in 0..noises.len() {
                let wifi = noises[noise].name.starts_with("wifi");
                let rhos: &[f64] = if wifi { &[0.0, 0.5, 0.9] } else { &[0.5] };
                for &rho in rhos {
                    jobs.push(Job { tree, kind: Kind::Stripes, noise, traffic, rho });
                }
                let srhos: &[f64] = if noises[noise].name == "wifi_r1" { &[0.5, 0.9] } else { &[0.5] };
                for &rho in srhos {
                    jobs.push(Job { tree, kind: Kind::Sandwich, noise, traffic, rho });
                }
            }
        }
    }
    // heavy sandwich jobs first for load balance
    jobs.sort_by_key(|j| (matches!(j.kind, Kind::Sandwich) as usize * 100 + topos[j.tree].devs.len()) as i64 * -1);
    println!("{} trees ({} eval + {} calib), {} jobs, n up to {}", topos.len(), n_eval, n_calib, jobs.len(), n_max);
    let next = AtomicUsize::new(0);
    let all: Mutex<Vec<Row>> = Mutex::new(vec![]);
    let all_req: Mutex<Vec<Req>> = Mutex::new(vec![]);
    std::thread::scope(|sc| {
        for _ in 0..threads {
            sc.spawn(|| loop {
                let k = next.fetch_add(1, Ordering::SeqCst);
                if k >= jobs.len() {
                    break;
                }
                let r = run_job(&topos[jobs[k].tree], jobs[k], &noises, n_max, &ns);
                all.lock().unwrap().extend(r.0);
                all_req.lock().unwrap().extend(r.1);
                if k % 100 == 0 {
                    eprintln!("  job {k}/{} at {:.0}s", jobs.len(), t0.elapsed().as_secs_f64());
                }
            });
        }
    });
    let rows = all.into_inner().unwrap();
    let reqs = all_req.into_inner().unwrap();
    println!("simulation done in {:.1}s, {} rows", t0.elapsed().as_secs_f64(), rows.len());

    // kappa calibration on calib trees: per (metric, algo, observer-noise class) minimise mean nRF over all
    // traffic levels, rho and n (the product can measure its own noise class, so a per-class κ is legitimate)
    let mut kstar: BTreeMap<(&str, &str, &str), f64> = BTreeMap::new();
    let mut ktab = String::new();
    for metric in ["cov_gw", "cov_raw", "loss", "sandwich"] {
        for algo in ["rnj", "alt"] {
            for nz in ["loopback", "wired", "wifi_r1", "wifi_bad"] {
                let mut best = (f64::INFINITY, 0.0);
                let _ = write!(ktab, "| {metric} | {algo} | {nz} |");
                for &k in &KAPPAS {
                    let v: Vec<f64> = rows.iter().filter(|r| r.calib && r.metric == metric && r.algo == algo && r.noise == nz && r.kappa == k).map(|r| r.s.nrf).collect();
                    let m = mean_sd(&v).0;
                    let _ = write!(ktab, " {m:.3} |");
                    if m < best.0 - 1e-9 {
                        best = (m, k);
                    }
                }
                let _ = writeln!(ktab, " **{}** |", best.1);
                kstar.insert((metric, algo, nz), best.1);
            }
        }
    }
    for algo in ["rnj", "alt"] {
        kstar.insert(("cov_oracle", algo, "none"), 3.0);
        kstar.insert(("sandwich_oracle", algo, "none"), 1.0);
    }
    println!("\n### kappa calibration (calib trees, mean nRF over traffic, rho, n)\n| metric | algo | noise | {} | chosen |", KAPPAS.map(|k| format!("κ={k}")).join(" | "));
    println!("|---|---|---|{}---|", "---|".repeat(KAPPAS.len()));
    print!("{ktab}");

    // aggregate eval rows at kappa*
    type Key = (&'static str, &'static str, &'static str, u64, &'static str, &'static str, usize);
    let mut agg: BTreeMap<Key, Agg> = BTreeMap::new();
    for r in rows.iter().filter(|r| !r.calib && r.kappa == kstar[&(r.metric, r.algo, r.noise)]) {
        for fam in ["all", r.fam] {
            let a = agg.entry((fam, r.noise, r.traffic, (r.rho * 100.0) as u64, r.metric, r.algo, r.n)).or_default();
            let (bs, br) = (base_star[r.tree], base_rnd[r.tree]);
            a.nrf.push(r.s.nrf);
            a.rec.push(r.s.recall);
            a.prec.push(r.s.precision);
            a.spa.push(r.s.sp_acc);
            a.spf.push(r.s.sp_f1);
            a.star.push(bs.nrf);
            a.rnd.push(br.nrf);
            a.star_spa.push(bs.sp_acc);
            a.rnd_spa.push(br.sp_acc);
            a.star_spf.push(bs.sp_f1);
            a.diff_star.push(r.s.nrf - bs.nrf);
            if r.s.nrf < bs.nrf - 1e-9 {
                a.win_star += 1;
            }
            if r.s.nrf > bs.nrf + 1e-9 {
                a.lose_star += 1;
            }
            if r.s.nrf < br.nrf - 1e-9 {
                a.win_rnd += 1;
            }
            if r.s.nrf < 0.3 {
                a.lt03 += 1;
            }
            a.probes.push(r.probes);
        }
    }
    let m = |v: &Vec<f64>| mean_sd(v).0;
    let mut jrows = vec![];
    for (k, a) in &agg {
        let (dm, dsd) = mean_sd(&a.diff_star);
        jrows.push(json!({
            "family": k.0, "noise": k.1, "traffic": k.2, "rho": k.3 as f64 / 100.0, "metric": k.4, "algo": k.5, "n": k.6,
            "kappa": kstar[&(k.4, k.5, k.1)], "trees": a.nrf.len(),
            "nrf_mean": m(&a.nrf), "nrf_sd": mean_sd(&a.nrf).1, "split_recall": m(&a.rec), "split_precision": m(&a.prec),
            "same_parent_acc": m(&a.spa), "same_parent_f1": m(&a.spf),
            "star_nrf": m(&a.star), "random_nrf": m(&a.rnd), "star_same_parent_acc": m(&a.star_spa), "random_same_parent_acc": m(&a.rnd_spa),
            "star_same_parent_f1": m(&a.star_spf),
            "nrf_minus_star_mean": dm, "nrf_minus_star_se": dsd / (a.diff_star.len() as f64).sqrt(),
            "wins_vs_star": a.win_star, "losses_vs_star": a.lose_star, "wins_vs_random": a.win_rnd, "trees_nrf_lt_0_3": a.lt03,
            "probes_mean": m(&a.probes), "hours_at_20pps_mean": m(&a.probes) / 20.0 / 3600.0,
        }));
    }
    // probes needed per true hidden edge (eval trees), extrapolated from the measured per-sample noise
    let mut rq: BTreeMap<(&str, &str, u64, &str), Vec<&Req>> = BTreeMap::new();
    for r in reqs.iter().filter(|r| !r.calib) {
        rq.entry((r.noise, r.traffic, (r.rho * 100.0) as u64, r.metric)).or_default().push(r);
    }
    let mut jreq = vec![];
    let mut rtab = String::new();
    for (k, v) in &rq {
        let hours: Vec<f64> = v.iter().map(|r| r.probes_req / 20.0 / 3600.0).collect();
        let frac = |h: f64| hours.iter().filter(|&&x| x <= h).count() as f64 / hours.len() as f64;
        let med_n = median_all(v.iter().map(|r| r.n_req).collect());
        let med_h = median_all(hours.clone());
        let med_l = median(v.iter().map(|r| r.ell).collect());
        let med_s = median(v.iter().map(|r| r.sigma).collect());
        let zero = v.iter().filter(|r| r.ell <= 0.0).count() as f64 / v.len() as f64;
        jreq.push(json!({"noise": k.0, "traffic": k.1, "rho": k.2 as f64 / 100.0, "metric": k.3, "edges": v.len(),
            "median_edge_signal": med_l, "median_sample_sigma": med_s, "median_samples_needed": med_n, "median_hours_at_20pps": med_h,
            "frac_edges_le_1h": frac(1.0), "frac_edges_le_8h": frac(8.0), "frac_edges_le_24h": frac(24.0), "frac_edges_zero_signal": zero}));
        let _ = writeln!(rtab, "| {} | {} | {:.1} | {} | {} | {:.3e} | {:.3e} | {:.2e} | {:.2e} | {:.2} | {:.2} | {:.2} | {:.2} |",
            k.3, k.0, k.2 as f64 / 100.0, k.1, v.len(), med_l, med_s, med_n, med_h, frac(1.0), frac(8.0), frac(24.0), zero);
    }
    println!("\n### Samples needed per true hidden edge (z=3; eval trees; extrapolated from per-sample σ at n_max)\n\n| metric | noise | rho | traffic | edges | median ℓ | median σ/sample | median n needed | median hours @20pps | ≤1 h | ≤8 h | ≤24 h | zero-signal edges |\n|---|---|---|---|---|---|---|---|---|---|---|---|---|");
    print!("{rtab}");
    let doc = json!({
        "spike": "R6 tree inference from shared-path metrics (synthetic, no traffic)",
        "noise_profiles": noises.iter().map(|nz| { let (sd, wsd, p50, p95) = nz.stats(); json!({"name": nz.name, "source": nz.source, "sd_us": sd, "winsorised_sd_us": wsd, "p50_us": p50, "p95_us": p95, "drift_sd_us": nz.drift_sd}) }).collect::<Vec<_>>(),
        "kappa_star": kstar.iter().map(|((a, b, c), k)| json!({"metric": a, "algo": b, "noise": c, "kappa": k})).collect::<Vec<_>>(),
        "trees": topo_desc,
        "ns": ns, "quick": quick,
        "rows": jrows,
        "required_samples": jreq,
    });
    std::fs::write(&out, serde_json::to_string_pretty(&doc).unwrap()).expect("write json");
    println!("wrote {out}");

    // --------- markdown summaries
    let get = |fam: &'static str, noise: &'static str, traffic: &'static str, rho: u64, metric: &'static str, algo: &'static str, n: usize| agg.get(&(fam, noise, traffic, rho, metric, algo, n));
    let trees_eval: Vec<&Topo> = topos.iter().filter(|t| !t.calib).collect();
    let mean_of = |f: &dyn Fn(&Topo) -> f64| trees_eval.iter().map(|t| f(t)).sum::<f64>() / trees_eval.len() as f64;
    println!("\nEval trees: {}; mean devices {:.1}; mean true non-trivial splits {:.1}; baselines: star nRF {:.3}, random-binary nRF {:.3}; star same-parent acc {:.3}, random {:.3}",
        trees_eval.len(), mean_of(&|t: &Topo| t.devs.len() as f64), mean_of(&|t: &Topo| t.truth.splits.len() as f64),
        mean_of(&|t: &Topo| base_star[t.id].nrf), mean_of(&|t: &Topo| base_rnd[t.id].nrf), mean_of(&|t: &Topo| base_star[t.id].sp_acc), mean_of(&|t: &Topo| base_rnd[t.id].sp_acc));

    for algo in ["rnj", "alt"] {
        println!("\n### nRF by noise × traffic (family all, algo {algo}, ρ=0.5); columns n = {:?}; then oracle, star, random", ns);
        for metric in ["cov_gw", "cov_raw", "loss", "sandwich"] {
            println!("\n**{metric}**\n\n| noise | traffic | {} | oracle | star | random | wins/losses vs star @max n |", ns.iter().map(|n| format!("n={n}")).collect::<Vec<_>>().join(" | "));
            println!("|---|---|{}---|---|---|---|", "---|".repeat(ns.len()));
            for nz in ["loopback", "wired", "wifi_r1", "wifi_bad"] {
                for tr in TRAFFIC {
                    let mut line = format!("| {nz} | {tr} |");
                    let mut last = None;
                    for &n in &ns {
                        match get("all", nz, tr, 50, metric, algo, n) {
                            Some(a) => {
                                let _ = write!(line, " {:.3} |", m(&a.nrf));
                                last = Some(a);
                            }
                            None => line.push_str(" – |"),
                        }
                    }
                    let om = if metric == "sandwich" { "sandwich_oracle" } else { "cov_oracle" };
                    let on = if metric == "sandwich" { 0 } else { 20_000 };
                    let o = get("all", "none", tr, 0, om, algo, on).map(|a| m(&a.nrf)).unwrap_or(f64::NAN);
                    let (st, rd) = last.map(|a| (m(&a.star), m(&a.rnd))).unwrap_or((f64::NAN, f64::NAN));
                    let wl = last.map(|a| format!("{}/{}", a.win_star, a.lose_star)).unwrap_or_default();
                    println!("{line} {o:.3} | {st:.3} | {rd:.3} | {wl} |");
                }
            }
        }
    }
    println!("\n### Detail at R1 Wi-Fi noise, medium traffic (algo rnj)\n\n| metric | rho | n | nRF | Δ vs star (±SE) | split recall | split precision | same-parent acc | same-parent F1 | wins/losses vs star | beats random | nRF<0.3 | probes | h @20pps |");
    println!("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|");
    for metric in ["cov_gw", "cov_raw", "loss", "sandwich"] {
        for rho in [0u64, 50, 90] {
            for &n in &ns {
                if let Some(a) = get("all", "wifi_r1", "med", rho, metric, "rnj", n) {
                    let (dm, dsd) = mean_sd(&a.diff_star);
                    println!("| {metric} | {:.1} | {n} | {:.3} | {:+.3} ± {:.3} | {:.2} | {:.2} | {:.3} | {:.2} | {}/{} | {}/{} | {}/{} | {:.0} | {:.1} |",
                        rho as f64 / 100.0, m(&a.nrf), dm, dsd / (a.diff_star.len() as f64).sqrt(), m(&a.rec), m(&a.prec), m(&a.spa), m(&a.spf),
                        a.win_star, a.lose_star, a.win_rnd, a.nrf.len(), a.lt03, a.nrf.len(), m(&a.probes), m(&a.probes) / 72000.0);
                }
            }
        }
    }
    println!("\n### Family split (cov_gw, rnj, ρ=0.5, n=max): nRF / star / split recall / same-parent F1 (star F1)\n\n| family | noise | traffic | nRF | star | recall | precision | sp F1 | star sp F1 |\n|---|---|---|---|---|---|---|---|---|");
    let nmax = *ns.last().unwrap();
    for metric in ["cov_gw", "sandwich"] {
        for fam in ["home", "soho"] {
            for nz in ["wired", "wifi_r1"] {
                for tr in ["idle", "med", "high"] {
                    if let Some(a) = get(fam, nz, tr, 50, metric, "rnj", nmax) {
                        println!("| {metric} {fam} | {nz} | {tr} | {:.3} | {:.3} | {:.2} | {:.2} | {:.2} | {:.2} |", m(&a.nrf), m(&a.star), m(&a.rec), m(&a.prec), m(&a.spf), m(&a.star_spf));
                    }
                }
            }
        }
    }
    println!("\ntotal {:.1}s", t0.elapsed().as_secs_f64());
}
