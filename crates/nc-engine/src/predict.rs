//! Phase 10 structural prediction (plan M13): address plan, naming conventions and gaps, each self-scored.
//!
//! Every prediction is falsifiable and carries a machine-readable `spec: k=v; k=v` evidence line (the stated
//! set / distribution and the baseline probability) so that [`score`] can resolve it later from the stored
//! prediction alone. Scores are Brier (lower is better); baselines are uniform guesses or base rates.
//!
//! Targets: `dhcp_pool`, `next_new_device_ip`, `hostname_pattern`, `next_new_device_class`, `address_gaps`.
//! Ids are `<target>@<YYYY-MM-DD>` so the server stores each at most once per day.
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use chrono::{DateTime, Duration, Utc};
use nc_model::{DeviceClass, DeviceSummary, DhcpObservation, Epistemic, InterfaceSnapshot, Prediction, PredictionKind, TrackRecord};

pub const ALGORITHM: (&str, &str) = ("structural-predict", "0.1.0");

const SPEC: &str = "spec: ";
/// Size of the stated address set for `next_new_device_ip`.
const IP_WINDOW: usize = 8;
/// Horizon of the `address_gaps` prediction.
const GAP_DAYS: i64 = 7;
/// Most recent items used in walk-forward backtests.
const BACKTEST_MAX: usize = 100;

const CLASSES: [DeviceClass; 14] = [
    DeviceClass::Router,
    DeviceClass::AccessPoint,
    DeviceClass::Computer,
    DeviceClass::Phone,
    DeviceClass::Tablet,
    DeviceClass::Printer,
    DeviceClass::Tv,
    DeviceClass::MediaStreamer,
    DeviceClass::SmartSpeaker,
    DeviceClass::Camera,
    DeviceClass::Nas,
    DeviceClass::GameConsole,
    DeviceClass::IotDevice,
    DeviceClass::Server,
];

fn class_name(c: DeviceClass) -> String {
    serde_json::to_value(c).ok().and_then(|v| v.as_str().map(str::to_owned)).unwrap_or_else(|| format!("{c:?}"))
}

fn is_static_class(c: DeviceClass) -> bool {
    matches!(c, DeviceClass::Router | DeviceClass::AccessPoint | DeviceClass::Printer | DeviceClass::Nas | DeviceClass::Server)
}

// ---------------------------------------------------------------- addresses

fn ip4(s: &str) -> Option<u32> {
    s.split('/').next()?.trim().parse::<Ipv4Addr>().ok().map(u32::from)
}

fn fmt_ip(ip: u32) -> String {
    Ipv4Addr::from(ip).to_string()
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct Subnet {
    net: u32,
    prefix: u32,
}

impl Subnet {
    fn mask(self) -> u32 {
        if self.prefix == 0 { 0 } else { u32::MAX << (32 - self.prefix) }
    }
    fn new(ip: u32, prefix: u32) -> Self {
        let s = Subnet { net: 0, prefix };
        Subnet { net: ip & s.mask(), prefix }
    }
    fn contains(self, ip: u32) -> bool {
        ip & self.mask() == self.net && ip != self.net && ip != (self.net | !self.mask())
    }
    fn first(self) -> u32 {
        self.net + 1
    }
    fn last(self) -> u32 {
        (self.net | !self.mask()) - 1
    }
    fn usable(self) -> u32 {
        self.last() - self.first() + 1
    }
    fn parse(s: &str) -> Option<Self> {
        let (ip, p) = s.trim().split_once('/')?;
        let p: u32 = p.parse().ok()?;
        let ip = ip4(ip)?;
        (16..=30).contains(&p).then(|| Subnet::new(ip, p))
    }
    fn show(self) -> String {
        format!("{}/{}", fmt_ip(self.net), self.prefix)
    }
}

fn ranges(set: &BTreeSet<u32>) -> Vec<(u32, u32)> {
    let mut out: Vec<(u32, u32)> = Vec::new();
    for &ip in set {
        match out.last_mut() {
            Some((_, hi)) if *hi + 1 == ip => *hi = ip,
            _ => out.push((ip, ip)),
        }
    }
    out
}

fn fmt_ranges(r: &[(u32, u32)]) -> String {
    r.iter().map(|&(a, b)| if a == b { fmt_ip(a) } else { format!("{}-{}", fmt_ip(a), fmt_ip(b)) }).collect::<Vec<_>>().join(",")
}

fn parse_ranges(s: &str) -> Vec<(u32, u32)> {
    s.split(',')
        .filter_map(|p| match p.split_once('-') {
            Some((a, b)) => Some((ip4(a)?, ip4(b)?)),
            None => ip4(p).map(|a| (a, a)),
        })
        .collect()
}

fn in_ranges(r: &[(u32, u32)], ip: u32) -> bool {
    r.iter().any(|&(a, b)| (a..=b).contains(&ip))
}

// ---------------------------------------------------------------- spec line

fn spec_line(kv: &[(&str, String)]) -> String {
    format!("{SPEC}{}", kv.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("; "))
}

fn spec(p: &Prediction, key: &str) -> Option<String> {
    let line = p.evidence.iter().find_map(|e| e.strip_prefix(SPEC))?;
    line.split("; ").find_map(|kv| kv.split_once('=').filter(|(k, _)| *k == key).map(|(_, v)| v.to_owned()))
}

fn spec_f(p: &Prediction, key: &str) -> Option<f64> {
    spec(p, key)?.parse().ok()
}

// ---------------------------------------------------------------- context

#[derive(Debug, Clone)]
struct Dev {
    ip: u32,
    first_seen: DateTime<Utc>,
    class: Option<DeviceClass>,
}

struct Ctx {
    subnet: Subnet,
    gateway: Option<u32>,
    devs: Vec<Dev>,
    acks: BTreeSet<u32>,
    occupied: BTreeSet<u32>,
}

fn known_class(d: &DeviceSummary) -> Option<DeviceClass> {
    d.fingerprint.as_ref().map(|f| f.class).filter(|c| *c != DeviceClass::Unknown)
}

fn context(devices: &[DeviceSummary], snapshot: Option<&InterfaceSnapshot>, dhcp: &[DhcpObservation]) -> Option<Ctx> {
    let own = snapshot.and_then(|s| {
        s.ipv4.iter().find_map(|a| {
            let sn = Subnet::parse(a)?;
            let ip = ip4(a)?;
            (ip >> 16 != 0xA9FE).then_some((sn, ip))
        })
    });
    let subnet = match own {
        Some((s, _)) => s,
        None => {
            // Most common /24 of the device addresses.
            let mut counts: BTreeMap<u32, usize> = BTreeMap::new();
            for ip in devices.iter().filter_map(|d| d.current_ip.as_deref().and_then(ip4)) {
                *counts.entry(ip & 0xFFFF_FF00).or_default() += 1;
            }
            let (net, _) = counts.into_iter().max_by_key(|&(n, c)| (c, std::cmp::Reverse(n)))?;
            Subnet { net, prefix: 24 }
        }
    };
    let gateway = snapshot
        .into_iter()
        .flat_map(|s| s.gateways.iter())
        .chain(dhcp.iter().flat_map(|d| d.routers.iter()))
        .filter_map(|g| ip4(g))
        .find(|&g| subnet.contains(g));
    let mut devs: Vec<Dev> = devices
        .iter()
        .filter_map(|d| {
            let ip = ip4(d.current_ip.as_deref()?)?;
            subnet.contains(ip).then(|| Dev { ip, first_seen: d.first_seen, class: known_class(d) })
        })
        .collect();
    devs.sort_by_key(|d| (d.first_seen, d.ip));
    let acks: BTreeSet<u32> = dhcp
        .iter()
        .filter(|d| d.message_type.eq_ignore_ascii_case("ack"))
        .filter_map(|d| d.your_ip.as_deref().and_then(ip4))
        .filter(|&ip| subnet.contains(ip))
        .collect();
    let mut occupied: BTreeSet<u32> = devs.iter().map(|d| d.ip).collect();
    occupied.extend(gateway);
    occupied.extend(own.map(|(_, ip)| ip));
    Some(Ctx { subnet, gateway, devs, acks, occupied })
}

// ---------------------------------------------------------------- DHCP pool

struct Pool {
    lo: u32,
    hi: u32,
    /// Non-gateway devices inside / total.
    inside: usize,
    total: usize,
    trimmed: Vec<u32>,
}

fn infer_pool(ctx: &Ctx) -> Option<Pool> {
    let mut dynamic: BTreeSet<u32> = ctx.acks.clone();
    for d in &ctx.devs {
        if Some(d.ip) != ctx.gateway && !d.class.is_some_and(is_static_class) {
            dynamic.insert(d.ip);
        }
    }
    let mut pts: Vec<u32> = dynamic.into_iter().collect();
    if pts.len() < 3 {
        return None;
    }
    // Trim small, isolated clusters at either end (static assignments at low/high addresses) unless a DHCP ACK
    // proves they are dynamic.
    let mut trimmed = Vec::new();
    for _ in 0..2 {
        let Some((i, gap)) = pts.windows(2).enumerate().map(|(i, w)| (i, w[1] - w[0])).max_by_key(|&(i, g)| (g, i)) else {
            break;
        };
        if gap < 16 {
            break;
        }
        let (low, high) = pts.split_at(i + 1);
        let small_low = low.len() <= high.len();
        let side = if small_low { low } else { high };
        if side.len() * 5 > pts.len() || side.iter().any(|ip| ctx.acks.contains(ip)) {
            break;
        }
        trimmed.extend_from_slice(side);
        pts = if small_low { high.to_vec() } else { low.to_vec() };
    }
    let (lo, hi) = (*pts.first()?, *pts.last()?);
    let sn = ctx.subnet;
    let (off_lo, off_hi) = (lo - sn.net, hi - sn.net);
    let (mut r_lo, mut r_hi) = if sn.prefix == 24 {
        let lo_c = [2u32, 10, 20, 50, 64, 100, 128, 150, 192, 200];
        let hi_c = [49u32, 99, 149, 199, 200, 249, 250, 253, 254];
        (lo_c.iter().rev().copied().find(|&c| c <= off_lo).unwrap_or(1), hi_c.iter().copied().find(|&c| c >= off_hi).unwrap_or(254))
    } else {
        ((off_lo / 16) * 16, (off_hi / 16) * 16 + 15)
    };
    r_lo = (sn.net + r_lo).max(sn.first());
    r_hi = (sn.net + r_hi).min(sn.last());
    if ctx.gateway == Some(r_lo) {
        r_lo += 1;
    }
    if ctx.gateway == Some(r_hi) {
        r_hi -= 1;
    }
    let others: Vec<u32> = ctx.devs.iter().map(|d| d.ip).filter(|&ip| Some(ip) != ctx.gateway).collect();
    let inside = others.iter().filter(|&&ip| (r_lo..=r_hi).contains(&ip)).count();
    trimmed.sort_unstable();
    Some(Pool { lo: r_lo, hi: r_hi, inside, total: others.len(), trimmed })
}

fn succession(k: usize, n: usize) -> f64 {
    (k as f64 + 1.0) / (n as f64 + 2.0)
}

fn round3(x: f64) -> f64 {
    (x * 1000.0).round() / 1000.0
}

fn new_prediction(target: &str, now: DateTime<Utc>, statement: String, probability: f64) -> Prediction {
    Prediction {
        id: format!("{target}@{}", now.format("%Y-%m-%d")),
        kind: PredictionKind::Structural,
        target: target.to_owned(),
        statement,
        made_at: now,
        resolves_at: None,
        probability: Some(round3(probability)),
        quantiles: None,
        epistemic: Epistemic::Predicted,
        evidence: Vec::new(),
        outcome: None,
        score: None,
        baseline_score: None,
        hidden: false,
    }
}

// ---------------------------------------------------------------- next IP

/// The next `IP_WINDOW` free addresses in the pool, starting after `after` (wrapping) or from the bottom.
fn free_window(lo: u32, hi: u32, occupied: &BTreeSet<u32>, after: Option<u32>) -> BTreeSet<u32> {
    let size = (hi - lo + 1) as usize;
    let start = match after {
        Some(a) if (lo..=hi).contains(&a) => (a - lo + 1) as usize,
        _ => 0,
    };
    (0..size).map(|i| lo + ((start + i) % size) as u32).filter(|ip| !occupied.contains(ip)).take(IP_WINDOW).collect()
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Alloc {
    Sequential,
    LowestFree,
}

fn alloc_set(ctx: &Ctx, pool: &Pool, prior: &[&Dev], strategy: Alloc) -> BTreeSet<u32> {
    let mut occ: BTreeSet<u32> = prior.iter().map(|d| d.ip).collect();
    occ.extend(ctx.gateway);
    let after = match strategy {
        Alloc::Sequential => prior.iter().rev().map(|d| d.ip).find(|ip| (pool.lo..=pool.hi).contains(ip)),
        Alloc::LowestFree => None,
    };
    free_window(pool.lo, pool.hi, &occ, after)
}

// ---------------------------------------------------------------- hostnames

fn base_name(s: &str) -> Option<String> {
    let s = s.trim().trim_end_matches('.');
    if s.is_empty() || ip4(s).is_some() {
        return None;
    }
    let first = s.split('.').next()?.trim();
    (!first.is_empty() && first.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ' ' | '\''))).then(|| first.to_owned())
}

fn token_shape(t: &str) -> (String, bool) {
    let has_digit = t.chars().any(|c| c.is_ascii_digit());
    let has_alpha = t.chars().any(|c| c.is_ascii_alphabetic());
    if !has_alpha && has_digit {
        ("<n>".into(), false)
    } else if has_digit && t.len() >= 4 && t.len() != 7 && t.chars().all(|c| c.is_ascii_hexdigit()) {
        ("<hex>".into(), false)
    } else if has_digit && t.len() >= 5 {
        (format!("<{} alnum>", t.len()), false)
    } else {
        (t.to_ascii_lowercase(), true)
    }
}

/// Keys of a name at three generality levels: exact shape, first word generalised, first word + wildcard.
fn name_keys(name: &str) -> Vec<(u8, String)> {
    let mut parts: Vec<(String, bool)> = Vec::new(); // (text, is_literal_word) ; separators have is_literal_word = false
    let mut tok = String::new();
    let flush = |tok: &mut String, parts: &mut Vec<(String, bool)>| {
        if !tok.is_empty() {
            let (s, lit) = token_shape(tok);
            parts.push((s, lit));
            tok.clear();
        }
    };
    let mut seps = Vec::new();
    for c in name.chars() {
        if matches!(c, '-' | '_' | ' ' | '\'') {
            flush(&mut tok, &mut parts);
            seps.push(parts.len());
            parts.push((c.to_string(), false));
        } else {
            tok.push(c);
        }
    }
    flush(&mut tok, &mut parts);
    let join = |p: &[(String, bool)]| p.iter().map(|(s, _)| s.as_str()).collect::<String>();
    let mut keys = vec![(0u8, join(&parts))];
    let words: Vec<usize> = (0..parts.len()).filter(|i| !seps.contains(i)).collect();
    if let Some(&w0) = words.first().filter(|&&w0| parts[w0].1 && words.len() >= 2) {
        if words[1..].iter().any(|&i| parts[i].1) {
            let mut g = parts.clone();
            g[w0].0 = "<name>".into();
            keys.push((1, join(&g)));
        }
        if let Some(&s) = seps.iter().find(|&&s| s > w0) {
            keys.push((2, format!("{}{}*", join(&parts[..s]), parts[s].0)));
        }
    }
    keys
}

fn matches_any(names: &[String], patterns: &[String]) -> bool {
    names.iter().any(|n| name_keys(n).iter().any(|(_, k)| patterns.contains(k)))
}

/// Greedy cover: patterns with ≥ 2 members, most specific on ties. Returns (pattern, count).
fn induce(names: &[&str]) -> Vec<(String, usize)> {
    let keyed: Vec<Vec<(u8, String)>> = names.iter().map(|n| name_keys(n)).collect();
    let mut covered = vec![false; names.len()];
    let mut out = Vec::new();
    while out.len() < 5 {
        let mut counts: BTreeMap<(u8, &str), usize> = BTreeMap::new();
        for (_, ks) in keyed.iter().enumerate().filter(|(i, _)| !covered[*i]) {
            for (lvl, k) in ks {
                *counts.entry((*lvl, k.as_str())).or_default() += 1;
            }
        }
        let Some(((_, best), c)) = counts.into_iter().max_by(|(ka, ca), (kb, cb)| ca.cmp(cb).then(kb.cmp(ka))) else {
            break;
        };
        if c < 2 {
            break;
        }
        let best = best.to_owned();
        for (i, ks) in keyed.iter().enumerate() {
            if ks.iter().any(|(_, k)| *k == best) {
                covered[i] = true;
            }
        }
        out.push((best, c));
    }
    out
}

fn device_names(d: &DeviceSummary, dhcp_names: &BTreeMap<String, String>) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    if let Some(h) = d.mac.as_ref().and_then(|m| dhcp_names.get(&m.to_ascii_lowercase())) {
        v.extend(base_name(h));
    }
    for n in &d.names {
        if let Some(b) = base_name(n).filter(|b| !v.contains(b)) {
            v.push(b);
        }
    }
    v
}

// ---------------------------------------------------------------- structural

/// All structural predictions that the evidence supports (each at most once per day by id).
pub fn structural(devices: &[DeviceSummary], snapshot: Option<&InterfaceSnapshot>, dhcp: &[DhcpObservation], now: DateTime<Utc>) -> Vec<Prediction> {
    let mut out = Vec::new();
    let version = format!("{} {}", ALGORITHM.0, ALGORITHM.1);
    let ctx = context(devices, snapshot, dhcp);
    let pool = ctx.as_ref().and_then(infer_pool);

    if let (Some(ctx), Some(pool)) = (&ctx, &pool) {
        let sn = ctx.subnet;
        let p = succession(pool.inside, pool.total).min(0.97);
        let q = f64::from(pool.hi - pool.lo + 1) / f64::from(sn.usable());
        let range = format!("{}-{}", fmt_ip(pool.lo), fmt_ip(pool.hi));
        let mut pr =
            new_prediction("dhcp_pool", now, format!("The DHCP pool is about {range}: the next new device will get an address in that range."), p);
        pr.evidence = vec![
            spec_line(&[("subnet", sn.show()), ("set", range.clone()), ("baseline", format!("{}", round3(q)))]),
            format!("{} of {} non-gateway devices lie in the range", pool.inside, pool.total),
            format!("{} DHCP ACK address(es) observed in the subnet", ctx.acks.len()),
        ];
        if let Some(g) = ctx.gateway {
            pr.evidence.push(format!("gateway {} is treated as static", fmt_ip(g)));
        }
        if !pool.trimmed.is_empty() {
            let t: Vec<String> = pool.trimmed.iter().map(|&i| fmt_ip(i)).collect();
            pr.evidence.push(format!("isolated addresses treated as static: {}", t.join(", ")));
        }
        pr.evidence.push(format!("range boundaries rounded to common router defaults; {version}"));
        out.push(pr);

        // Next new device IP: walk-forward backtest of two allocation models over the device history.
        let hist: Vec<&Dev> = ctx.devs.iter().filter(|d| Some(d.ip) != ctx.gateway && !d.class.is_some_and(is_static_class)).collect();
        let start = hist.len().saturating_sub(BACKTEST_MAX).max(3);
        let mut hits = [0usize; 2];
        let trials = hist.len().saturating_sub(start);
        for i in start..hist.len() {
            for (j, s) in [Alloc::Sequential, Alloc::LowestFree].into_iter().enumerate() {
                if alloc_set(ctx, pool, &hist[..i], s).contains(&hist[i].ip) {
                    hits[j] += 1;
                }
            }
        }
        let free_total = sn.usable() as usize - ctx.occupied.iter().filter(|&&ip| sn.contains(ip)).count();
        let (set, prob, how) = if trials >= 3 {
            let s = if hits[1] > hits[0] { Alloc::LowestFree } else { Alloc::Sequential };
            let h = hits[usize::from(s == Alloc::LowestFree)];
            let after = match s {
                Alloc::Sequential => hist.iter().rev().map(|d| d.ip).find(|ip| (pool.lo..=pool.hi).contains(ip)),
                Alloc::LowestFree => None,
            };
            let model = if s == Alloc::Sequential { "sequential after the newest device" } else { "lowest free address" };
            (
                free_window(pool.lo, pool.hi, &ctx.occupied, after),
                succession(h, trials),
                format!("allocation model '{model}' hit {h} of {trials} past arrivals (sequential {}, lowest-free {})", hits[0], hits[1]),
            )
        } else {
            let set: BTreeSet<u32> = (pool.lo..=pool.hi).filter(|ip| !ctx.occupied.contains(ip)).collect();
            (set, p, "too little history for an allocation model: stated set = free pool addresses".to_owned())
        };
        if !set.is_empty() && free_total > 0 {
            let q = (set.len() as f64 / free_total as f64).min(1.0);
            let r = fmt_ranges(&ranges(&set));
            let mut pr = new_prediction("next_new_device_ip", now, format!("The next new device will get one of: {r}."), prob.min(0.97));
            pr.evidence = vec![
                spec_line(&[("subnet", sn.show()), ("set", r), ("baseline", format!("{}", round3(q)))]),
                how,
                format!("uniform guess over {free_total} free addresses: p = {:.3}", q),
                version.clone(),
            ];
            out.push(pr);
        }

        // Address gaps outside the pool.
        let free: BTreeSet<u32> = (sn.first()..=sn.last()).filter(|ip| !ctx.occupied.contains(ip)).collect();
        let outside: BTreeSet<u32> = free.iter().copied().filter(|ip| !(pool.lo..=pool.hi).contains(ip)).collect();
        let min_len = (sn.usable() / 32).max(8);
        let mut gaps: Vec<(u32, u32)> = ranges(&outside).into_iter().filter(|(a, b)| b - a + 1 >= min_len).collect();
        gaps.sort_by_key(|(a, b)| (std::cmp::Reverse(b - a), *a));
        gaps.truncate(3);
        gaps.sort_unstable();
        if !gaps.is_empty() {
            let g: u32 = gaps.iter().map(|(a, b)| b - a + 1).sum();
            let since = now - Duration::days(30);
            let recent = ctx.devs.iter().filter(|d| d.first_seen > since && d.first_seen <= now).count();
            let span_days =
                ctx.devs.iter().map(|d| d.first_seen).min().map(|f| (now - f.max(since)).num_hours() as f64 / 24.0).unwrap_or(0.0).max(1.0);
            let rate = recent as f64 / span_days;
            let f_out = (pool.total - pool.inside) as f64 / (pool.total as f64 + 1.0) + 0.5 / (pool.total as f64 + 1.0);
            let lam = rate * GAP_DAYS as f64 * f_out * f64::from(g) / outside.len().max(1) as f64;
            let lam0 = rate * GAP_DAYS as f64 * f64::from(g) / free.len().max(1) as f64;
            let p = (-lam).exp().clamp(0.01, 0.99);
            let q = (-lam0).exp().clamp(0.01, 0.99);
            let r = fmt_ranges(&gaps);
            let mut pr = new_prediction(
                "address_gaps",
                now,
                format!("No new device will appear in {r} within {GAP_DAYS} days (likely reserved / static space)."),
                p,
            );
            pr.resolves_at = Some(now + Duration::days(GAP_DAYS));
            pr.evidence = vec![
                spec_line(&[("subnet", sn.show()), ("set", r), ("baseline", format!("{}", round3(q)))]),
                format!("{g} unused addresses outside the inferred pool"),
                format!("new-device rate {rate:.2}/day; share landing outside the pool {f_out:.2}"),
                format!("uniform baseline (arrivals anywhere in free space): p = {q:.3}"),
                version.clone(),
            ];
            out.push(pr);
        }
    }

    // Hostname patterns.
    let dhcp_names: BTreeMap<String, String> = dhcp.iter().filter_map(|d| Some((d.client_mac.to_ascii_lowercase(), d.hostname.clone()?))).collect();
    let mut named: Vec<(DateTime<Utc>, Vec<String>)> =
        devices.iter().map(|d| (d.first_seen, device_names(d, &dhcp_names))).filter(|(_, n)| !n.is_empty()).collect();
    named.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
    if named.len() >= 4 {
        let primary: Vec<&str> = named.iter().map(|(_, n)| n[0].as_str()).collect();
        let pats = induce(&primary);
        let top: Vec<(String, usize)> = pats.into_iter().take(3).collect();
        if !top.is_empty() {
            let top_p: Vec<String> = top.iter().map(|(p, _)| p.clone()).collect();
            let start = named.len().saturating_sub(BACKTEST_MAX).max(4);
            let (mut hits, mut trials) = (0, 0);
            for i in start..named.len() {
                let prior = induce(&primary[..i]);
                let pp: Vec<String> = prior.into_iter().take(3).map(|(p, _)| p).collect();
                if pp.is_empty() {
                    continue;
                }
                trials += 1;
                hits += usize::from(matches_any(&named[i].1, &pp));
            }
            let covered = named.iter().filter(|(_, n)| matches_any(n, &top_p)).count();
            let p = if trials >= 3 { succession(hits, trials) } else { succession(covered, named.len()) };
            let shares: Vec<String> = top.iter().map(|(p, c)| format!("\"{p}\" {:.0}%", 100.0 * *c as f64 / named.len() as f64)).collect();
            let mut pr = new_prediction(
                "hostname_pattern",
                now,
                format!("The next new named device will match one of the naming patterns {}.", shares.join(", ")),
                p.min(0.97),
            );
            pr.evidence = vec![
                spec_line(&[("patterns", top_p.join(" | ")), ("baseline", "0.5".into())]),
                format!("{covered} of {} named devices match the top patterns", named.len()),
                if trials >= 3 {
                    format!("walk-forward backtest: {hits} of {trials} newcomers matched patterns induced before they arrived")
                } else {
                    "too little history for a backtest: probability from current shares".into()
                },
                version.clone(),
            ];
            out.push(pr);
        }
    }

    // Next new device class.
    let mut counts: BTreeMap<DeviceClass, usize> = BTreeMap::new();
    for c in devices.iter().filter_map(known_class) {
        *counts.entry(c).or_default() += 1;
    }
    let n: usize = counts.values().sum();
    if n >= 3 {
        let alpha = 0.5;
        let denom = n as f64 + alpha * CLASSES.len() as f64;
        let mut dist: Vec<(DeviceClass, f64)> = CLASSES.iter().map(|&c| (c, (*counts.get(&c).unwrap_or(&0) as f64 + alpha) / denom)).collect();
        dist.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
        let (top_c, top_p) = dist[0];
        let top3: Vec<String> = dist.iter().take(3).map(|(c, p)| format!("{} {:.0}%", class_name(*c), p * 100.0)).collect();
        let mut pr = new_prediction(
            "next_new_device_class",
            now,
            format!("The next new device is most likely a {} ({}).", class_name(top_c), top3.join(", ")),
            top_p,
        );
        let enc: Vec<String> = dist.iter().map(|(c, p)| format!("{}:{:.4}", class_name(*c), p)).collect();
        let k = CLASSES.len() as f64;
        pr.evidence = vec![
            spec_line(&[("dist", enc.join(",")), ("baseline", format!("{:.4}", 1.0 - 1.0 / k))]),
            format!("class mix of {n} classified devices, Dirichlet(0.5) smoothing over {} classes", CLASSES.len()),
            "scored by multi-class Brier against the first classified newcomer; baseline = uniform guess".into(),
            version,
        ];
        out.push(pr);
    }
    out
}

// ---------------------------------------------------------------- scoring

fn newcomers(devices: &[DeviceSummary], made: DateTime<Utc>, now: DateTime<Utc>) -> Vec<&DeviceSummary> {
    let mut v: Vec<&DeviceSummary> = devices.iter().filter(|d| d.first_seen > made && d.first_seen <= now).collect();
    v.sort_by(|a, b| (a.first_seen, &a.id).cmp(&(b.first_seen, &b.id)));
    v
}

fn brier(p: f64, o: bool) -> f64 {
    let o = if o { 1.0 } else { 0.0 };
    (p - o).powi(2)
}

/// Resolve `p` if its outcome is known at `now`: returns it with outcome / score / baseline_score filled.
/// None when not yet resolvable, already scored, or not a structural target this module made.
pub fn score(p: &Prediction, devices: &[DeviceSummary], now: DateTime<Utc>) -> Option<Prediction> {
    if p.score.is_some() || p.kind != PredictionKind::Structural {
        return None;
    }
    let prob = p.probability?;
    let baseline = spec_f(p, "baseline");
    let fresh = newcomers(devices, p.made_at, now);
    let mut out = p.clone();
    match p.target.as_str() {
        "dhcp_pool" | "next_new_device_ip" => {
            let sn = Subnet::parse(&spec(p, "subnet")?)?;
            let set = parse_ranges(&spec(p, "set")?);
            let (d, ip) = fresh.iter().find_map(|d| d.current_ip.as_deref().and_then(ip4).filter(|&ip| sn.contains(ip)).map(|ip| (d, ip)))?;
            let hit = in_ranges(&set, ip);
            out.outcome = Some(format!("{} at {} {}", d.display_name, fmt_ip(ip), if hit { "inside" } else { "outside" }));
            out.score = Some(brier(prob, hit));
            out.baseline_score = baseline.map(|q| brier(q, hit));
        }
        "hostname_pattern" => {
            let pats: Vec<String> = spec(p, "patterns")?.split(" | ").map(str::to_owned).collect();
            let (d, names) = fresh.iter().find_map(|d| {
                let n: Vec<String> = d.names.iter().filter_map(|n| base_name(n)).collect();
                (!n.is_empty()).then_some((d, n))
            })?;
            let hit = matches_any(&names, &pats);
            out.outcome = Some(format!("{} ({}) {}", d.display_name, names[0], if hit { "matches" } else { "does not match" }));
            out.score = Some(brier(prob, hit));
            out.baseline_score = baseline.map(|q| brier(q, hit));
        }
        "next_new_device_class" => {
            let dist: BTreeMap<String, f64> =
                spec(p, "dist")?.split(',').filter_map(|kv| kv.split_once(':').and_then(|(k, v)| Some((k.to_owned(), v.parse().ok()?)))).collect();
            let (d, c) = fresh.iter().find_map(|d| known_class(d).map(|c| (d, c)))?;
            let real = class_name(c);
            let s: f64 = CLASSES
                .iter()
                .map(|k| {
                    let name = class_name(*k);
                    let pk = *dist.get(&name).unwrap_or(&0.0);
                    (pk - if name == real { 1.0 } else { 0.0 }).powi(2)
                })
                .sum();
            out.outcome = Some(format!("{} is a {real}", d.display_name));
            out.score = Some(s);
            out.baseline_score = baseline;
        }
        "address_gaps" => {
            let until = p.resolves_at?;
            if now < until {
                return None;
            }
            let sn = Subnet::parse(&spec(p, "subnet")?)?;
            let set = parse_ranges(&spec(p, "set")?);
            let intruder = newcomers(devices, p.made_at, until)
                .into_iter()
                .find(|d| d.current_ip.as_deref().and_then(ip4).is_some_and(|ip| sn.contains(ip) && in_ranges(&set, ip)));
            let none = intruder.is_none();
            out.outcome = Some(match intruder {
                Some(d) => format!("{} appeared at {}", d.display_name, d.current_ip.clone().unwrap_or_default()),
                None => "no device appeared in the gaps".into(),
            });
            out.score = Some(brier(prob, none));
            out.baseline_score = baseline.map(|q| brier(q, none));
        }
        _ => return None,
    }
    out.score = out.score.map(round6);
    out.baseline_score = out.baseline_score.map(round6);
    Some(out)
}

fn round6(x: f64) -> f64 {
    (x * 1e6).round() / 1e6
}

fn mean(v: impl Iterator<Item = f64>) -> Option<f64> {
    let (s, n) = v.fold((0.0, 0u32), |(s, n), x| (s + x, n + 1));
    (n > 0).then(|| s / f64::from(n))
}

/// Track record over stored predictions (made + scored). `by_target` groups by the target before any "@"
/// (e.g. "queue_ms@<hour>" → "queue_ms") and holds (scored count, mean score). Skill uses only predictions
/// that have both a score and a baseline score.
pub fn track_record(preds: &[Prediction]) -> TrackRecord {
    let scored: Vec<&Prediction> = preds.iter().filter(|p| p.score.is_some()).collect();
    let paired: Vec<(f64, f64)> = scored.iter().filter_map(|p| Some((p.score?, p.baseline_score?))).collect();
    let skill = match (mean(paired.iter().map(|x| x.0)), mean(paired.iter().map(|x| x.1))) {
        (Some(s), Some(b)) if b > 0.0 => Some(1.0 - s / b),
        _ => None,
    };
    let mut groups: BTreeMap<String, Vec<f64>> = BTreeMap::new();
    for p in preds {
        let key = p.target.split('@').next().unwrap_or(&p.target).to_owned();
        let e = groups.entry(key).or_default();
        if let Some(s) = p.score {
            e.push(s);
        }
    }
    TrackRecord {
        made: preds.len() as u32,
        scored: scored.len() as u32,
        mean_score: mean(scored.iter().filter_map(|p| p.score)),
        mean_baseline_score: mean(scored.iter().filter_map(|p| p.baseline_score)),
        skill,
        by_target: groups.into_iter().map(|(k, v)| (k, (v.len() as u32, mean(v.into_iter())))).collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use nc_model::{Fingerprint, FirewallProfile};

    fn t0() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 11, 1, 0, 0, 0).unwrap()
    }

    fn dev(id: &str, ip: &str, hours: i64, names: &[&str], class: Option<DeviceClass>) -> DeviceSummary {
        DeviceSummary {
            id: id.into(),
            network_id: "n".into(),
            label: None,
            display_name: id.into(),
            current_ip: Some(ip.into()),
            mac: None,
            mac_randomized: false,
            vendor: None,
            names: names.iter().map(|s| s.to_string()).collect(),
            services: vec![],
            first_seen: t0() + Duration::hours(hours),
            last_seen: t0() + Duration::hours(hours + 1),
            seen_by: vec![],
            status: "active".into(),
            fingerprint: class.map(|class| Fingerprint {
                class,
                confidence: 0.8,
                distribution: vec![],
                vendor: None,
                os_family: None,
                evidence: vec![],
                algorithm: "t".into(),
            }),
        }
    }

    fn snap() -> InterfaceSnapshot {
        InterfaceSnapshot {
            observed_at: t0(),
            interface: "wlan".into(),
            description: "Wi-Fi".into(),
            if_type: 71,
            mac: None,
            mac_randomized: false,
            ipv4: vec!["192.168.1.250/24".into()],
            ipv6: vec![],
            gateways: vec!["192.168.1.1".into()],
            dns: vec![],
            category: FirewallProfile::Private,
            wlan: None,
        }
    }

    /// Gateway, two static low hosts, then sequential DHCP from .100.
    fn sequential_home() -> Vec<DeviceSummary> {
        let mut v = vec![
            dev("gw", "192.168.1.1", 0, &[], Some(DeviceClass::Router)),
            dev("nas", "192.168.1.5", 1, &["nas"], Some(DeviceClass::Nas)),
            dev("printer", "192.168.1.6", 2, &[], Some(DeviceClass::Printer)),
        ];
        let names = [
            "Johns-iPhone",
            "DESKTOP-AB12CD3",
            "Marys-iPhone",
            "android-1a2b3c4d5e6f7a8b",
            "DESKTOP-ZX98QW1",
            "Toms-iPhone",
            "ESP_A1B2C3",
            "android-99aa88bb77cc66dd",
        ];
        let classes = [
            DeviceClass::Phone,
            DeviceClass::Computer,
            DeviceClass::Phone,
            DeviceClass::Phone,
            DeviceClass::Computer,
            DeviceClass::Phone,
            DeviceClass::IotDevice,
            DeviceClass::Phone,
        ];
        for i in 0..8 {
            v.push(dev(&format!("d{i}"), &format!("192.168.1.{}", 100 + i), 10 + 24 * i as i64, &[names[i]], Some(classes[i])));
        }
        v
    }

    fn by_target<'a>(p: &'a [Prediction], t: &str) -> &'a Prediction {
        p.iter().find(|x| x.target == t).unwrap_or_else(|| panic!("no {t}"))
    }

    #[test]
    fn sequential_dhcp_pool_and_next_ip() {
        let devs = sequential_home();
        let now = t0() + Duration::days(10);
        let preds = structural(&devs, Some(&snap()), &[], now);
        let pool = by_target(&preds, "dhcp_pool");
        assert_eq!(pool.id, "dhcp_pool@2026-11-11");
        assert_eq!(pool.epistemic, Epistemic::Predicted);
        assert_eq!(spec(pool, "set").as_deref(), Some("192.168.1.100-192.168.1.149"));
        assert!(pool.evidence.iter().any(|e| e.contains("gateway 192.168.1.1")), "{:?}", pool.evidence);
        let next = by_target(&preds, "next_new_device_ip");
        let set = parse_ranges(&spec(next, "set").unwrap());
        assert_eq!(set, vec![(ip4("192.168.1.108").unwrap(), ip4("192.168.1.115").unwrap())]);
        assert!(next.probability.unwrap() > 0.6, "{:?}", next);
        assert!(next.evidence.iter().any(|e| e.contains("sequential")));
        // A newcomer at .108 resolves both.
        let mut later = devs.clone();
        later.push(dev("new", "192.168.1.108", 24 * 11, &["Annas-iPhone"], Some(DeviceClass::Phone)));
        let at = now + Duration::days(2);
        let s = score(next, &later, at).unwrap();
        assert!(s.score.unwrap() < s.baseline_score.unwrap());
        assert!(s.outcome.unwrap().contains("inside"));
        let s = score(pool, &later, at).unwrap();
        assert!(s.score.unwrap() < 0.1);
        // Not resolvable without newcomers; not re-scored once scored.
        assert!(score(pool, &devs, at).is_none());
        let mut done = pool.clone();
        done.score = Some(0.1);
        assert!(score(&done, &later, at).is_none());
    }

    #[test]
    fn dhcp_acks_extend_pool() {
        let devs = sequential_home();
        let ack = DhcpObservation {
            at: t0(),
            message_type: "ack".into(),
            client_mac: "aa:bb:cc:dd:ee:ff".into(),
            src_mac: "00:11:22:33:44:55".into(),
            src_ip: Some("192.168.1.1".into()),
            server_id: Some("192.168.1.1".into()),
            your_ip: Some("192.168.1.230".into()),
            hostname: Some("Kates-iPad".into()),
            vendor_class: None,
            param_request_list: vec![],
            routers: vec!["192.168.1.1".into()],
            dns_servers: vec![],
        };
        let preds = structural(&devs, None, &[ack], t0() + Duration::days(10));
        let pool = by_target(&preds, "dhcp_pool");
        assert_eq!(spec(pool, "set").as_deref(), Some("192.168.1.100-192.168.1.249"));
    }

    #[test]
    fn isolated_low_address_is_static() {
        let mut devs = sequential_home();
        devs.push(dev("cam", "192.168.1.7", 3, &[], None)); // unclassified, far below the dynamic cluster
        let preds = structural(&devs, Some(&snap()), &[], t0() + Duration::days(10));
        let pool = by_target(&preds, "dhcp_pool");
        assert_eq!(spec(pool, "set").as_deref(), Some("192.168.1.100-192.168.1.149"));
        assert!(pool.evidence.iter().any(|e| e.contains("static: 192.168.1.7")), "{:?}", pool.evidence);
    }

    #[test]
    fn hostname_pattern_induction() {
        let names = [
            "Johns-iPhone",
            "Marys-iPhone",
            "DESKTOP-AB12CD3",
            "DESKTOP-ZX98QW1",
            "android-1a2b3c4d5e6f7a8b",
            "android-99aa88bb77cc66dd",
            "ESP_A1B2C3",
            "ESP_00FF11",
            "Galaxy-S21",
            "Galaxy-A52",
            "printer",
        ];
        let pats: Vec<String> = induce(&names).into_iter().map(|(p, _)| p).collect();
        for want in ["<name>-iphone", "desktop-<7 alnum>", "android-<hex>", "esp_<hex>", "galaxy-*"] {
            assert!(pats.contains(&want.to_string()), "{want} not in {pats:?}");
        }
        assert!(matches_any(&["Petes-iPhone".into()], &pats));
        assert!(matches_any(&["DESKTOP-QQ11WW2".into()], &pats));
        assert!(!matches_any(&["printer".into()], &pats));
        assert_eq!(base_name("Johns-iPhone.local.").as_deref(), Some("Johns-iPhone"));
        assert_eq!(base_name("192.168.1.4"), None);

        let devs = sequential_home();
        let now = t0() + Duration::days(10);
        let preds = structural(&devs, Some(&snap()), &[], now);
        let hp = by_target(&preds, "hostname_pattern");
        assert!(hp.statement.contains("<name>-iphone"), "{}", hp.statement);
        let mut later = devs.clone();
        later.push(dev("new", "192.168.1.108", 24 * 11, &["Annas-iPhone.local"], None));
        let s = score(hp, &later, now + Duration::days(2)).unwrap();
        assert!(s.outcome.unwrap().contains("matches"));
        assert_eq!(s.baseline_score, Some(0.25));
    }

    #[test]
    fn class_prediction_brier() {
        let devs = sequential_home();
        let now = t0() + Duration::days(10);
        let preds = structural(&devs, Some(&snap()), &[], now);
        let cp = by_target(&preds, "next_new_device_class");
        assert!(cp.statement.contains("phone"));
        let mut later = devs.clone();
        later.push(dev("new", "192.168.1.120", 24 * 11, &[], Some(DeviceClass::Phone)));
        let s = score(cp, &later, now + Duration::days(2)).unwrap();
        let k = CLASSES.len() as f64;
        assert!((s.baseline_score.unwrap() - (1.0 - 1.0 / k)).abs() < 1e-3);
        assert!(s.score.unwrap() < s.baseline_score.unwrap());
        // A rare class scores worse than the uniform guess would on a phone.
        later.pop();
        later.push(dev("new", "192.168.1.120", 24 * 11, &[], Some(DeviceClass::Camera)));
        let s2 = score(cp, &later, now + Duration::days(2)).unwrap();
        assert!(s2.score.unwrap() > s.score.unwrap());
    }

    #[test]
    fn address_gaps_resolve_after_horizon() {
        let devs = sequential_home();
        let now = t0() + Duration::days(10);
        let preds = structural(&devs, Some(&snap()), &[], now);
        let g = by_target(&preds, "address_gaps");
        let set = parse_ranges(&spec(g, "set").unwrap());
        assert!(in_ranges(&set, ip4("192.168.1.30").unwrap()));
        assert!(!in_ranges(&set, ip4("192.168.1.120").unwrap()));
        assert!(score(g, &devs, now + Duration::days(3)).is_none());
        let s = score(g, &devs, now + Duration::days(8)).unwrap();
        assert_eq!(s.outcome.as_deref(), Some("no device appeared in the gaps"));
        let mut later = devs.clone();
        later.push(dev("intruder", "192.168.1.30", 24 * 12, &[], None));
        let s = score(g, &later, now + Duration::days(8)).unwrap();
        assert!(s.outcome.unwrap().contains("intruder"));
    }

    #[test]
    fn track_record_skill() {
        let mk = |target: &str, s: Option<f64>, b: Option<f64>| {
            let mut p = new_prediction(target, t0(), "x".into(), 0.5);
            p.score = s;
            p.baseline_score = b;
            p
        };
        let preds = vec![
            mk("dhcp_pool", Some(0.04), Some(0.36)),
            mk("dhcp_pool", Some(0.16), Some(0.04)),
            mk("hostname_pattern", None, None),
            mk("queue_ms@2026-11-01T10:00:00Z", Some(0.5), None),
        ];
        let tr = track_record(&preds);
        assert_eq!((tr.made, tr.scored), (4, 3));
        assert!((tr.skill.unwrap() - (1.0 - 0.10 / 0.20)).abs() < 1e-9);
        assert_eq!(tr.by_target["dhcp_pool"].0, 2);
        assert_eq!(tr.by_target["hostname_pattern"], (0, None));
        assert_eq!(tr.by_target["queue_ms"].0, 1);
    }

    #[test]
    fn nothing_without_evidence() {
        assert!(structural(&[], None, &[], t0()).is_empty());
    }
}
