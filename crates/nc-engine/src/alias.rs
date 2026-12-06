//! Phase 11: alias resolution. Decides which interface addresses belong to the same router.
//!
//! - IP-ID: classify each address's counter, then run a MIDAR-style monotonic bounds test on interleaved
//!   samples of candidate pairs. A shared counter must stay monotonic (mod 2^16) across the merged series,
//!   at a velocity consistent with both.
//! - Point-to-point mates: the /31 or /30 partner of an address on the next hop is the far end of the
//!   same link, so it is the *previous* router's interface.
//! - Common source: a reply to a probe for A arrived from B.
//! - rDNS name match: names equal once the interface label is stripped (`NameHint::router_key`). PTRs go
//!   stale, so a name match is dropped when the topology contradicts it (the two addresses answer at different
//!   hop distances on one trace, lie only on paths to different sites, or carry different site names), unless
//!   two independent names back each address.
//!
//! # Counter classes
//!
//! One address alone cannot tell a counter shared by all interfaces from a per-interface (or
//! per-destination) counter: both look monotonic. [`classify_counter`] therefore labels every plausible
//! monotonic counter `SharedMonotonic`. [`resolve`] then demotes an address to `PerInterface` when it is
//! monotonic yet fails the shared-counter test against *every* partner that other evidence (point-to-point
//! mate, common source, name match) puts on the same router, and passes none. The demotion is diagnostic:
//! the IP-ID rejections it is based on still stand as cannot-link constraints.
//!
//! # Velocity bounds
//!
//! A step between two samples `dt` ms apart is *informative* when `max_velocity · (dt + jitter_ms) / 1000`
//! is below 65,535: only then can a jump be called implausible. Steps longer than that fit any counter
//! (wrap ambiguity) and are ignored by both tests.
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::Ipv4Addr;

use nc_model::{AliasMethod, AliasSet, Epistemic, InferredSubnet, IpIdCounter, IpIdSample, Ipv4Cidr, L3Trace, NameHint, ReplyKind};

#[derive(Debug, Clone, PartialEq)]
pub struct AliasConfig {
    /// Minimum samples per address before classifying its counter.
    pub min_samples: usize,
    /// Highest plausible counter velocity (IDs per second) for a shared counter.
    pub max_velocity: f64,
    /// Minimum confidence to emit an alias set.
    pub min_confidence: f64,
    /// Timing slack (ms) added to every gap in the velocity bound (send/receive jitter).
    pub jitter_ms: f64,
    /// Counters slower than this (IDs per second) are taken as per-interface. 0 disables the check.
    pub min_velocity: f64,
    /// The merged series' velocity must lie within this factor of each series' own velocity.
    pub velocity_ratio: f64,
    /// Cap on candidate pairs taken from traces.
    pub max_pairs: usize,
    /// MIDAR-style estimation stage: each shared counter is also tested against this many neighbours
    /// in velocity order (O(n · window), never all pairs).
    pub velocity_window: usize,
}

impl Default for AliasConfig {
    fn default() -> Self {
        Self {
            min_samples: 5,
            max_velocity: 10_000.0,
            min_confidence: 0.6,
            jitter_ms: 2.0,
            min_velocity: 0.0,
            velocity_ratio: 3.0,
            max_pairs: 50_000,
            velocity_window: 8,
        }
    }
}

/// Per-method confidence of one alias link.
pub fn method_confidence(m: AliasMethod) -> f64 {
    match m {
        AliasMethod::IpIdMonotonic => 0.9,
        AliasMethod::CommonSource => 0.8,
        AliasMethod::PointToPointMate => 0.75,
        AliasMethod::NameMatch => 0.6,
    }
}

const ID_SPACE: f64 = 65_536.0;

fn sorted(samples: &[IpIdSample]) -> Vec<IpIdSample> {
    let mut s: Vec<IpIdSample> = samples.iter().copied().filter(|x| x.at_ms.is_finite()).collect();
    s.sort_by(|a, b| a.at_ms.total_cmp(&b.at_ms));
    s
}

/// Largest plausible forward step after `dt_ms`, or `None` when any step fits (uninformative).
fn bound(dt_ms: f64, cfg: &AliasConfig) -> Option<f64> {
    let b = cfg.max_velocity * (dt_ms.max(0.0) + cfg.jitter_ms.max(0.0)) / 1000.0;
    (b < ID_SPACE - 1.0).then_some(b)
}

/// Forward distance from `a` to `b` mod 2^16.
fn step(a: u16, b: u16) -> f64 {
    f64::from(b.wrapping_sub(a))
}

/// Unwrapped velocity (IDs per second), taking every step as its smallest forward distance.
fn velocity(s: &[(f64, u16)]) -> Option<f64> {
    let span = s.last()?.0 - s.first()?.0;
    if span <= 0.0 {
        return None;
    }
    let total: f64 = s.windows(2).map(|w| step(w[0].1, w[1].1)).sum();
    Some(total * 1000.0 / span)
}

/// Counter class from one address's samples (sorted by time internally).
///
/// - fewer than `min_samples` samples, or no informative step → `Unknown`;
/// - every ID zero → `Zero`;
/// - every informative step forward by 1..=bound → `SharedMonotonic` (or `PerInterface` when slower
///   than `min_velocity`); see the module docs on why one address cannot prove "shared";
/// - at least 75% of informative steps plausible → `PerInterface` (monotonic-looking but inconsistent,
///   e.g. per-destination counters or resets);
/// - otherwise → `Random`. A constant non-zero ID also lands here (unusable for aliasing).
pub fn classify_counter(samples: &[IpIdSample], cfg: &AliasConfig) -> IpIdCounter {
    let s = sorted(samples);
    if s.len() < cfg.min_samples.max(2) {
        return IpIdCounter::Unknown;
    }
    if s.iter().all(|x| x.ip_id == 0) {
        return IpIdCounter::Zero;
    }
    let (mut informative, mut good) = (0usize, 0usize);
    for w in s.windows(2) {
        let Some(b) = bound(w[1].at_ms - w[0].at_ms, cfg) else { continue };
        informative += 1;
        let d = step(w[0].ip_id, w[1].ip_id);
        if d >= 1.0 && d <= b {
            good += 1;
        }
    }
    if informative == 0 {
        return IpIdCounter::Unknown;
    }
    if good == informative {
        let pts: Vec<(f64, u16)> = s.iter().map(|x| (x.at_ms, x.ip_id)).collect();
        let v = velocity(&pts).unwrap_or(0.0);
        if cfg.min_velocity > 0.0 && v < cfg.min_velocity { IpIdCounter::PerInterface } else { IpIdCounter::SharedMonotonic }
    } else if good * 4 >= informative * 3 {
        IpIdCounter::PerInterface
    } else {
        IpIdCounter::Random
    }
}

/// Monotonic bounds test on two addresses' samples.
/// - `Some(true)`: the merged series is consistent with one shared counter.
/// - `Some(false)`: the samples rule a shared counter out.
/// - `None`: too few samples or overlap to decide.
///
/// Both series must classify as `SharedMonotonic` (else `None`). The merged series (by time) needs at
/// least 3 informative changes of source ("interleavings", else `None`). Every informative step of the
/// merged series must then move forward by 1..=bound, and the merged velocity must lie within
/// `velocity_ratio` of each series' own velocity; otherwise `Some(false)`.
pub fn shared_counter(a: &[IpIdSample], b: &[IpIdSample], cfg: &AliasConfig) -> Option<bool> {
    if classify_counter(a, cfg) != IpIdCounter::SharedMonotonic || classify_counter(b, cfg) != IpIdCounter::SharedMonotonic {
        return None;
    }
    let (sa, sb) = (sorted(a), sorted(b));
    let mut merged: Vec<(f64, u16, bool)> = sa.iter().map(|x| (x.at_ms, x.ip_id, true)).chain(sb.iter().map(|x| (x.at_ms, x.ip_id, false))).collect();
    merged.sort_by(|x, y| x.0.total_cmp(&y.0));
    // Equal timestamps from different series: order them so the step goes forward (the true order is
    // unknown, so do not reject on it).
    for i in 1..merged.len() {
        let (p, c) = (merged[i - 1], merged[i]);
        if p.0 == c.0 && p.2 != c.2 && step(p.1, c.1) >= ID_SPACE / 2.0 {
            merged.swap(i - 1, i);
        }
    }

    let interleavings = merged.windows(2).filter(|w| w[0].2 != w[1].2 && bound(w[1].0 - w[0].0, cfg).is_some()).count();
    if interleavings < 3 {
        return None;
    }
    for w in merged.windows(2) {
        let Some(bnd) = bound(w[1].0 - w[0].0, cfg) else { continue };
        let d = step(w[0].1, w[1].1);
        if !(1.0..=bnd).contains(&d) {
            return Some(false);
        }
    }
    let pa: Vec<(f64, u16)> = sa.iter().map(|x| (x.at_ms, x.ip_id)).collect();
    let pb: Vec<(f64, u16)> = sb.iter().map(|x| (x.at_ms, x.ip_id)).collect();
    let pm: Vec<(f64, u16)> = merged.iter().map(|x| (x.0, x.1)).collect();
    if let (Some(va), Some(vb), Some(vm)) = (velocity(&pa), velocity(&pb), velocity(&pm)) {
        let r = cfg.velocity_ratio.max(1.0);
        for v in [va, vb] {
            if v <= 0.0 || vm <= 0.0 || vm / v > r || v / vm > r {
                return Some(false);
            }
        }
    }
    Some(true)
}

/// /31 mate, plus the /30 mate when the address is a usable /30 host (…01 or …10).
pub fn link_mates(b: Ipv4Addr) -> Vec<Ipv4Addr> {
    let x = u32::from(b);
    let mut out = vec![Ipv4Addr::from(x ^ 1)];
    match x & 3 {
        1 => out.push(Ipv4Addr::from(x + 1)),
        2 => out.push(Ipv4Addr::from(x - 1)),
        _ => {}
    }
    out
}

/// Responsive hops of a trace as (ttl, address), sorted by ttl; unparsable addresses are dropped.
fn hop_addrs(t: &L3Trace) -> Vec<(u8, Ipv4Addr)> {
    let mut v: Vec<(u8, Ipv4Addr)> = t.hops.iter().filter_map(|h| Some((h.ttl, h.from.as_deref()?.trim().parse().ok()?))).collect();
    v.sort_by_key(|x| x.0);
    v
}

/// Consecutive hops (a at ttl k, b at ttl k+1) of a trace.
fn adjacent(t: &L3Trace) -> Vec<(Ipv4Addr, Ipv4Addr)> {
    hop_addrs(t).windows(2).filter(|w| w[1].0 == w[0].0.wrapping_add(1) && w[0].1 != w[1].1).map(|w| (w[0].1, w[1].1)).collect()
}

fn ordered(x: Ipv4Addr, y: Ipv4Addr) -> (Ipv4Addr, Ipv4Addr) {
    if x <= y { (x, y) } else { (y, x) }
}

/// Most addresses taken from one (previous hop, ttl) bucket, keeping pair counts per bucket bounded.
const MAX_BUCKET: usize = 32;

/// Candidate address pairs worth IP-ID testing, best first. Covers addresses at the same hop distance on
/// traces through the same previous hop, plus /30-/31 mates. Capped at `max`.
///
/// - Siblings: addresses at ttl k on traces whose ttl k−1 hop is the same address (bucketed by previous
///   hop, at most 32 addresses per bucket, the most frequent first). Score: per bucket, the smaller of the
///   two addresses' trace counts.
/// - Mates: for consecutive hops a (ttl k) and b (ttl k+1), each /31-/30 mate m of b is paired with a
///   (m is the previous router's end of the link). Score: 2 per trace showing the adjacency.
///
/// Pairs sharing an rDNS router key are left to [`resolve`]. Ordered by score, then by address.
pub fn candidate_pairs(traces: &[L3Trace], max: usize) -> Vec<(Ipv4Addr, Ipv4Addr)> {
    let mut buckets: HashMap<(Ipv4Addr, u8), BTreeMap<Ipv4Addr, u32>> = HashMap::new();
    let mut score: HashMap<(Ipv4Addr, Ipv4Addr), f64> = HashMap::new();
    for t in traces {
        let hops = hop_addrs(t);
        for w in hops.windows(2) {
            let ((k0, a), (k1, b)) = (w[0], w[1]);
            if k1 != k0.wrapping_add(1) || a == b {
                continue;
            }
            *buckets.entry((a, k1)).or_default().entry(b).or_default() += 1;
            for m in link_mates(b) {
                if m != a {
                    *score.entry(ordered(a, m)).or_default() += 2.0;
                }
            }
        }
    }
    for members in buckets.values() {
        if members.len() < 2 {
            continue;
        }
        let mut top: Vec<(Ipv4Addr, u32)> = members.iter().map(|(a, c)| (*a, *c)).collect();
        top.sort_by(|x, y| y.1.cmp(&x.1).then(x.0.cmp(&y.0)));
        top.truncate(MAX_BUCKET);
        for (i, &(x, cx)) in top.iter().enumerate() {
            for &(y, cy) in &top[i + 1..] {
                *score.entry(ordered(x, y)).or_default() += f64::from(cx.min(cy));
            }
        }
    }
    let mut out: Vec<((Ipv4Addr, Ipv4Addr), f64)> = score.into_iter().collect();
    out.sort_by(|x, y| y.1.total_cmp(&x.1).then(x.0.cmp(&y.0)));
    out.truncate(max);
    out.into_iter().map(|(p, _)| p).collect()
}

/// Union-find with cannot-link constraints checked before every union.
struct Dsu {
    parent: Vec<usize>,
    /// For each root: members (of any set) that may never join it.
    cannot: Vec<Vec<usize>>,
}

impl Dsu {
    fn new(n: usize) -> Self {
        Self { parent: (0..n).collect(), cannot: vec![Vec::new(); n] }
    }
    fn find(&mut self, mut x: usize) -> usize {
        while self.parent[x] != x {
            self.parent[x] = self.parent[self.parent[x]];
            x = self.parent[x];
        }
        x
    }
    /// Must be called before any union.
    fn cannot_link(&mut self, a: usize, b: usize) {
        self.cannot[a].push(b);
        self.cannot[b].push(a);
    }
    /// `Some(merged?)`, or `None` when a cannot-link constraint forbids it.
    fn union(&mut self, a: usize, b: usize) -> Option<bool> {
        let (ra, rb) = (self.find(a), self.find(b));
        if ra == rb {
            return Some(false);
        }
        let (small, other) = if self.cannot[ra].len() <= self.cannot[rb].len() { (ra, rb) } else { (rb, ra) };
        let list = self.cannot[small].clone();
        if list.into_iter().any(|x| self.find(x) == other) {
            return None;
        }
        self.parent[small] = other;
        let moved = std::mem::take(&mut self.cannot[small]);
        self.cannot[other].extend(moved);
        Some(true)
    }
}

struct Proposal {
    a: Ipv4Addr,
    b: Ipv4Addr,
    method: AliasMethod,
    evidence: String,
}

/// What the traces and hints say about where an address sits, used to vet rDNS name matches.
struct NameTopology<'h> {
    /// Address → (trace index → ttl) for every responsive hop.
    hops: HashMap<Ipv4Addr, HashMap<usize, u8>>,
    /// Address → sites of the destinations of the traces it appears on.
    path_sites: HashMap<Ipv4Addr, BTreeSet<&'h str>>,
    /// Address → site tokens of its own per-address names.
    name_sites: HashMap<Ipv4Addr, BTreeSet<&'h str>>,
    /// (address, router key) → distinct (source, raw name) hints giving that key.
    names: HashMap<(Ipv4Addr, &'h str), BTreeSet<(String, &'h str)>>,
    /// Subnet gateway → router keys of the hop just before that subnet's hosts on traces.
    entry_keys: HashMap<Ipv4Addr, BTreeSet<&'h str>>,
}

impl<'h> NameTopology<'h> {
    fn new(traces: &[L3Trace], hints: &'h [NameHint], subnets: &[InferredSubnet]) -> Self {
        let mut ip_site: HashMap<Ipv4Addr, &str> = HashMap::new();
        let mut ranges: Vec<(Ipv4Cidr, &str)> = Vec::new();
        let mut name_sites: HashMap<Ipv4Addr, BTreeSet<&str>> = HashMap::new();
        let mut names: HashMap<(Ipv4Addr, &str), BTreeSet<(String, &str)>> = HashMap::new();
        for h in hints {
            let ip = h.ip.as_deref().and_then(|s| s.trim().parse::<Ipv4Addr>().ok());
            let site = h.site.as_deref().map(str::trim).filter(|s| !s.is_empty());
            if let (Some(ip), Some(s)) = (ip, site) {
                ip_site.entry(ip).or_insert(s);
                name_sites.entry(ip).or_default().insert(s);
            }
            if let (Some(c), Some(s)) = (h.cidr.as_deref().and_then(Ipv4Cidr::parse), site) {
                ranges.push((c, s));
            }
            if let (Some(ip), Some(k)) = (ip, h.router_key.as_deref()) {
                names.entry((ip, k)).or_default().insert((format!("{:?}", h.source), h.raw.trim()));
            }
        }
        // Most specific range first.
        ranges.sort_by(|a, b| b.0.prefix.cmp(&a.0.prefix));
        let site_of = |d: Ipv4Addr| ip_site.get(&d).copied().or_else(|| ranges.iter().find(|(c, _)| c.contains(d)).map(|x| x.1));
        let mut hops: HashMap<Ipv4Addr, HashMap<usize, u8>> = HashMap::new();
        let mut path_sites: HashMap<Ipv4Addr, BTreeSet<&str>> = HashMap::new();
        for (ti, t) in traces.iter().enumerate() {
            let site = t.dst.trim().parse::<Ipv4Addr>().ok().and_then(site_of);
            for (ttl, a) in hop_addrs(t) {
                hops.entry(a).or_default().entry(ti).or_insert(ttl);
                if let Some(s) = site {
                    path_sites.entry(a).or_default().insert(s);
                }
            }
        }
        // The router in front of each subnet gateway: the hop just before a destination of that subnet answered.
        let mut keys_of: HashMap<Ipv4Addr, BTreeSet<&str>> = HashMap::new();
        for (ip, k) in names.keys() {
            keys_of.entry(*ip).or_default().insert(*k);
        }
        let mut before: Vec<(Ipv4Addr, Ipv4Addr)> = Vec::new();
        for t in traces {
            let Ok(d) = t.dst.trim().parse::<Ipv4Addr>() else { continue };
            let h = hop_addrs(t);
            if let Some(i) = h.iter().position(|x| x.1 == d)
                && i > 0
                && h[i - 1].0.wrapping_add(1) == h[i].0
                && keys_of.contains_key(&h[i - 1].1)
            {
                before.push((d, h[i - 1].1));
            }
        }
        let mut entry_keys: HashMap<Ipv4Addr, BTreeSet<&str>> = HashMap::new();
        if !before.is_empty() {
            for s in subnets {
                let (Some(c), Some(g)) = (Ipv4Cidr::parse(&s.cidr), s.gateway.as_deref().and_then(|g| g.trim().parse::<Ipv4Addr>().ok())) else {
                    continue;
                };
                for (d, p) in &before {
                    if *d != g && *p != g && c.contains(*d) && !c.contains(*p) {
                        entry_keys.entry(g).or_default().extend(keys_of[p].iter().copied());
                    }
                }
            }
        }
        Self { hops, path_sites, name_sites, names, entry_keys }
    }

    /// Why `x` should not join the router named `k`: the router that answers just before the hosts of `x`'s
    /// subnet carries a different name (and never `k`).
    fn contradicted(&self, x: Ipv4Addr, k: &str) -> Option<String> {
        let ek = self.entry_keys.get(&x)?;
        if ek.is_empty() || ek.contains(k) {
            return None;
        }
        let other: Vec<&str> = ek.iter().copied().take(2).collect();
        Some(format!("{x} is the gateway of a subnet reached through a router named {}", other.join(" / ")))
    }

    /// Why `x` and `y` cannot be one router, if the topology says so.
    fn conflict(&self, x: Ipv4Addr, y: Ipv4Addr) -> Option<String> {
        if let (Some(hx), Some(hy)) = (self.hops.get(&x), self.hops.get(&y)) {
            let (small, big) = if hx.len() <= hy.len() { (hx, hy) } else { (hy, hx) };
            if small.iter().any(|(t, k)| big.get(t).is_some_and(|k2| k2 != k)) {
                return Some(format!("{x} and {y} answer at different hop distances on the same trace"));
            }
        }
        let disjoint = |m: &HashMap<Ipv4Addr, BTreeSet<&str>>| match (m.get(&x), m.get(&y)) {
            (Some(a), Some(b)) if !a.is_empty() && !b.is_empty() => a.is_disjoint(b),
            _ => false,
        };
        if disjoint(&self.path_sites) {
            return Some(format!("{x} and {y} lie on paths to different sites"));
        }
        if disjoint(&self.name_sites) {
            return Some(format!("{x} and {y} have different site names"));
        }
        None
    }

    /// Two or more independent names give `x` the router key `k`.
    fn corroborated(&self, x: Ipv4Addr, k: &str) -> bool {
        self.names.get(&(x, k)).is_some_and(|s| s.len() >= 2)
    }

    /// Splits the addresses sharing router key `k` into groups without a topology conflict inside (greedy,
    /// least-conflicted first). A pair whose names are both corroborated is never in conflict. Each conflict
    /// that kept two addresses apart is logged in `notes`. A member whose own position contradicts the name
    /// ([`Self::contradicted`]) and is not corroborated is left out first.
    fn consistent_groups(&self, members: &[Ipv4Addr], k: &str, notes: &mut Vec<(Ipv4Addr, String)>) -> Vec<Vec<Ipv4Addr>> {
        let mut kept: Vec<Ipv4Addr> = Vec::with_capacity(members.len());
        let mut dropped: Vec<String> = Vec::new();
        for &x in members {
            match self.contradicted(x, k).filter(|_| !self.corroborated(x, k)) {
                Some(w) => dropped.push(w),
                None => kept.push(x),
            }
        }
        if let Some(&anchor) = kept.first() {
            notes.extend(dropped.into_iter().map(|w| (anchor, format!("not merged by the router name {k}: {w}"))));
        }
        let members = kept.as_slice();
        let n = members.len();
        let mut why: HashMap<(usize, usize), String> = HashMap::new();
        for i in 0..n {
            for j in i + 1..n {
                let (x, y) = (members[i], members[j]);
                if self.corroborated(x, k) && self.corroborated(y, k) {
                    continue;
                }
                if let Some(w) = self.conflict(x, y) {
                    why.insert((i, j), w);
                }
            }
        }
        if why.is_empty() {
            return vec![members.to_vec()];
        }
        let clash = |i: usize, j: usize| why.get(&(i.min(j), i.max(j)));
        let mut order: Vec<usize> = (0..n).collect();
        order.sort_by_key(|&i| ((0..n).filter(|&j| j != i && clash(i, j).is_some()).count(), i));
        let mut groups: Vec<Vec<usize>> = Vec::new();
        for i in order {
            match groups.iter_mut().find(|g| g.iter().all(|&j| clash(i, j).is_none())) {
                Some(g) => g.push(i),
                None => {
                    // Logged against the address it clashed with, whose set is the one it was kept out of.
                    if let Some((j, w)) = groups.iter().flatten().find_map(|&j| clash(i, j).map(|w| (j, w))) {
                        notes.push((members[j], format!("{} not merged by the router name {k}: {w}", members[i])));
                    }
                    groups.push(vec![i]);
                }
            }
        }
        groups.into_iter().filter(|g| g.len() >= 2).map(|g| g.into_iter().map(|i| members[i]).collect()).collect()
    }
}

/// Combines every alias method into router alias sets with union-find. A pair rejected by the IP-ID test
/// is never merged, even when another method suggests it. Also returns the counter class per address.
///
/// Steps:
/// 1. classify each sampled address's counter;
/// 2. IP-ID-test (only both-`SharedMonotonic` pairs) the trace candidates ([`candidate_pairs`]), each
///    counter's neighbours in velocity order, and every pair another method proposes; each
///    `Some(false)` becomes a cannot-link constraint before any union;
/// 3. union in order of strength: IP-ID-confirmed pairs, common source (a probe to A answered from B),
///    point-to-point mates (if b follows a and b's /31-/30 mate m is a known address, m joins a's router;
///    with both mates known only an IP-ID-confirmed one is used), then rDNS router-key matches (vetted against the topology, see the module docs);
/// 4. demote counters (see the module docs) and emit sets with ≥ 2 addresses whose confidence
///    (1 − Π(1 − c) over the distinct methods; IP-ID 0.9, common source 0.8, mate 0.75, name 0.6) is at
///    least `min_confidence`.
///
/// The counter map covers every sampled address (key: address string).
pub fn resolve(samples: &[IpIdSample], traces: &[L3Trace], hints: &[NameHint], cfg: &AliasConfig) -> (Vec<AliasSet>, BTreeMap<String, IpIdCounter>) {
    resolve_with_subnets(samples, traces, hints, &[], cfg)
}

/// [`resolve`], with the subnets found so far: a subnet gateway's rDNS name is checked against the name of
/// the router that answers just before that subnet's hosts on the traces.
pub fn resolve_with_subnets(
    samples: &[IpIdSample],
    traces: &[L3Trace],
    hints: &[NameHint],
    subnets: &[InferredSubnet],
    cfg: &AliasConfig,
) -> (Vec<AliasSet>, BTreeMap<String, IpIdCounter>) {
    // 1. Counters.
    let mut by_addr: BTreeMap<Ipv4Addr, Vec<IpIdSample>> = BTreeMap::new();
    for s in samples {
        by_addr.entry(s.addr).or_default().push(*s);
    }
    let mut class: BTreeMap<Ipv4Addr, IpIdCounter> = by_addr.iter().map(|(a, s)| (*a, classify_counter(s, cfg))).collect();

    // Known addresses.
    let mut universe: BTreeSet<Ipv4Addr> = by_addr.keys().copied().collect();
    for t in traces {
        universe.extend(hop_addrs(t).into_iter().map(|x| x.1));
        if let Ok(d) = t.dst.trim().parse() {
            universe.insert(d);
        }
    }
    let hint_ip = |h: &NameHint| h.ip.as_deref().and_then(|s| s.trim().parse::<Ipv4Addr>().ok());
    universe.extend(hints.iter().filter_map(hint_ip));
    let addrs: Vec<Ipv4Addr> = universe.iter().copied().collect();
    let idx: HashMap<Ipv4Addr, usize> = addrs.iter().enumerate().map(|(i, a)| (*a, i)).collect();

    // 2. Proposals from the non-IP-ID methods.
    let mut ipid_cache: HashMap<(Ipv4Addr, Ipv4Addr), Option<bool>> = HashMap::new();
    let shared = |x: &Ipv4Addr| class.get(x) == Some(&IpIdCounter::SharedMonotonic);
    let mut test = |x: Ipv4Addr, y: Ipv4Addr| -> Option<bool> {
        if x == y || !shared(&x) || !shared(&y) {
            return None;
        }
        let key = ordered(x, y);
        *ipid_cache.entry(key).or_insert_with(|| shared_counter(&by_addr[&key.0], &by_addr[&key.1], cfg))
    };

    let mut common: Vec<Proposal> = Vec::new();
    let mut mates: Vec<Proposal> = Vec::new();
    for t in traces {
        let dst: Option<Ipv4Addr> = t.dst.trim().parse().ok();
        if let Some(d) = dst {
            for h in &t.hops {
                if h.kind != Some(ReplyKind::EchoReply) {
                    continue;
                }
                let Some(from) = h.from.as_deref().and_then(|f| f.trim().parse::<Ipv4Addr>().ok()) else { continue };
                if from != d {
                    common.push(Proposal {
                        a: d,
                        b: from,
                        method: AliasMethod::CommonSource,
                        evidence: format!("an echo request to {d} was answered from {from}"),
                    });
                }
            }
        }
        for (a, b) in adjacent(t) {
            let known: Vec<Ipv4Addr> = link_mates(b).into_iter().filter(|m| *m != a && *m != b && universe.contains(m)).collect();
            let m = match known.as_slice() {
                [m] => Some(*m),
                [_, _] => {
                    let ok: Vec<Ipv4Addr> = known.iter().copied().filter(|m| test(a, *m) == Some(true)).collect();
                    (ok.len() == 1).then(|| ok[0])
                }
                _ => None,
            };
            if let Some(m) = m {
                let to = dst.map_or_else(|| t.dst.clone(), |d| d.to_string());
                mates.push(Proposal {
                    a,
                    b: m,
                    method: AliasMethod::PointToPointMate,
                    evidence: format!("{m} is the point-to-point mate of {b}, the hop after {a} towards {to}, so {m} is on {a}'s router"),
                });
            }
        }
    }

    let mut names: Vec<Proposal> = Vec::new();
    let mut by_key: BTreeMap<&str, BTreeSet<Ipv4Addr>> = BTreeMap::new();
    for h in hints {
        if let (Some(ip), Some(k)) = (hint_ip(h), h.router_key.as_deref()) {
            by_key.entry(k).or_default().insert(ip);
        }
    }
    let topo = NameTopology::new(traces, hints, subnets);
    let mut name_conflicts: Vec<(Ipv4Addr, String)> = Vec::new();
    for (k, members) in &by_key {
        // A shared name alone is weak (stale PTRs name other routers): split the key's addresses into groups
        // with no topology conflict inside, unless two independent names back both ends.
        let all: Vec<Ipv4Addr> = members.iter().copied().collect();
        for m in topo.consistent_groups(&all, k, &mut name_conflicts) {
            let mut push = |x: Ipv4Addr, y: Ipv4Addr| {
                names.push(Proposal {
                    a: x,
                    b: y,
                    method: AliasMethod::NameMatch,
                    evidence: format!("rDNS names of {x} and {y} share the router name {k}"),
                });
            };
            if m.len() <= 16 {
                for i in 0..m.len() {
                    for j in i + 1..m.len() {
                        push(m[i], m[j]);
                    }
                }
            } else {
                for w in m.windows(2) {
                    push(w[0], w[1]);
                }
            }
        }
    }

    // IP-ID tests: trace candidates, velocity neighbours, and every proposal.
    let mut ipid_pairs: Vec<(Ipv4Addr, Ipv4Addr)> = candidate_pairs(traces, cfg.max_pairs);
    let mut vel: Vec<(f64, Ipv4Addr)> = by_addr
        .iter()
        .filter(|(a, _)| shared(a))
        .filter_map(|(a, s)| {
            let pts: Vec<(f64, u16)> = sorted(s).iter().map(|x| (x.at_ms, x.ip_id)).collect();
            Some((velocity(&pts)?, *a))
        })
        .collect();
    vel.sort_by(|x, y| x.0.total_cmp(&y.0).then(x.1.cmp(&y.1)));
    for i in 0..vel.len() {
        for j in i + 1..vel.len().min(i + 1 + cfg.velocity_window) {
            if vel[j].0 <= vel[i].0 * cfg.velocity_ratio.max(1.0) {
                ipid_pairs.push(ordered(vel[i].1, vel[j].1));
            }
        }
    }
    let all_props = common.iter().chain(&mates).chain(&names);
    ipid_pairs.extend(all_props.map(|p| ordered(p.a, p.b)));
    let mut seen = BTreeSet::new();
    ipid_pairs.retain(|p| seen.insert(*p));

    let mut dsu = Dsu::new(addrs.len());
    let mut confirmed: Vec<Proposal> = Vec::new();
    let mut positives: BTreeSet<Ipv4Addr> = BTreeSet::new();
    for &(x, y) in &ipid_pairs {
        match test(x, y) {
            Some(true) => {
                positives.insert(x);
                positives.insert(y);
                confirmed.push(Proposal {
                    a: x,
                    b: y,
                    method: AliasMethod::IpIdMonotonic,
                    evidence: format!("IP-IDs of {x} and {y} interleave as one monotonic counter"),
                });
            }
            Some(false) => dsu.cannot_link(idx[&x], idx[&y]),
            None => {}
        }
    }

    // Demotion (diagnostic only): a monotonic counter that failed the test against a partner another method puts on
    // the same router, and passed no test at all, is most likely per-interface.
    let mut demote: BTreeSet<Ipv4Addr> = BTreeSet::new();
    for p in common.iter().chain(&mates).chain(&names) {
        if ipid_cache.get(&ordered(p.a, p.b)) == Some(&Some(false)) {
            demote.extend([p.a, p.b].into_iter().filter(|x| !positives.contains(x)));
        }
    }
    for x in demote {
        if let Some(c) = class.get_mut(&x) {
            *c = IpIdCounter::PerInterface;
        }
    }

    // 3. Unions, strongest evidence first. Every cannot-link is already registered.
    let mut links: Vec<Proposal> = Vec::new();
    let mut blocked: Vec<(Ipv4Addr, String)> = name_conflicts;
    for p in confirmed.into_iter().chain(common).chain(mates).chain(names) {
        match dsu.union(idx[&p.a], idx[&p.b]) {
            Some(_) => links.push(p),
            None => blocked.push((p.a, format!("not merged: {} (IP-ID rules out a shared counter)", p.evidence))),
        }
    }

    // Group links by set.
    let mut sets: BTreeMap<usize, (BTreeSet<AliasMethod>, Vec<String>)> = BTreeMap::new();
    for p in &links {
        let r = dsu.find(idx[&p.a]);
        let e = sets.entry(r).or_default();
        e.0.insert(p.method);
        e.1.push(p.evidence.clone());
    }
    for (a, line) in blocked {
        let r = dsu.find(idx[&a]);
        if let Some(e) = sets.get_mut(&r) {
            e.1.push(line);
        }
    }
    let mut members: BTreeMap<usize, Vec<Ipv4Addr>> = BTreeMap::new();
    for (i, a) in addrs.iter().enumerate() {
        let r = dsu.find(i);
        if sets.contains_key(&r) {
            members.entry(r).or_default().push(*a);
        }
    }

    let mut out = Vec::new();
    for (root, (methods, evidence)) in sets {
        let mem = &members[&root];
        if mem.len() < 2 {
            continue;
        }
        let confidence = 1.0 - methods.iter().map(|m| 1.0 - method_confidence(*m)).product::<f64>();
        if confidence < cfg.min_confidence {
            continue;
        }
        let mut keys: BTreeMap<&str, usize> = BTreeMap::new();
        for h in hints {
            if let (Some(ip), Some(k)) = (hint_ip(h), h.router_key.as_deref())
                && mem.binary_search(&ip).is_ok()
            {
                *keys.entry(k).or_default() += 1;
            }
        }
        let name = keys.iter().max_by(|x, y| x.1.cmp(y.1).then(y.0.cmp(x.0))).map(|(k, _)| (*k).to_string());
        let mut seen_ev = BTreeSet::new();
        let ev: Vec<String> = evidence.into_iter().filter(|l| seen_ev.insert(l.clone())).collect();
        out.push(AliasSet {
            id: format!("rt:{}", mem[0]),
            addresses: mem.iter().map(Ipv4Addr::to_string).collect(),
            methods: methods.into_iter().collect(),
            confidence,
            epistemic: Epistemic::Inferred,
            evidence: ev,
            name,
        });
    }
    let counters = class.into_iter().map(|(a, c)| (a.to_string(), c)).collect();
    (out, counters)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nc_model::L3Hop;

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    /// Samples of a counter `base + vel·t` (IDs/s) at the given times (ms).
    fn counter(addr: &str, base: u32, vel: f64, times: impl IntoIterator<Item = f64>) -> Vec<IpIdSample> {
        times
            .into_iter()
            .map(|t| IpIdSample { addr: ip(addr), at_ms: t, ip_id: ((f64::from(base) + vel * t / 1000.0) as u64 % 65_536) as u16 })
            .collect()
    }

    /// Times 0, step, 2·step … offset by `off` (n samples).
    fn times(n: usize, step: f64, off: f64) -> Vec<f64> {
        (0..n).map(|i| off + i as f64 * step).collect()
    }

    fn rand_ids(addr: &str, n: usize, seed: u64) -> Vec<IpIdSample> {
        let mut s = seed;
        (0..n)
            .map(|i| {
                s = s.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
                IpIdSample { addr: ip(addr), at_ms: i as f64 * 50.0, ip_id: (s >> 48) as u16 }
            })
            .collect()
    }

    fn hop(ttl: u8, from: Option<&str>, kind: ReplyKind) -> L3Hop {
        L3Hop { ttl, from: from.map(str::to_string), rtt_ms: Some(1.0), reply_ttl: None, ip_id: None, kind: Some(kind) }
    }

    fn trace(dst: &str, hops: &[Option<&str>]) -> L3Trace {
        L3Trace {
            dst: dst.to_string(),
            at: chrono::DateTime::<chrono::Utc>::UNIX_EPOCH,
            hops: hops.iter().enumerate().map(|(i, h)| hop(i as u8 + 1, *h, ReplyKind::TimeExceeded)).collect(),
            reached: false,
            probes: hops.len() as u32,
            dst_distance: None,
        }
    }

    fn name_hint(addr: &str, key: &str) -> NameHint {
        NameHint {
            source: nc_model::HintSource::ReverseDns,
            ip: Some(addr.to_string()),
            cidr: None,
            raw: format!("ge-0-0-0.{key}"),
            site: None,
            role: None,
            device_role: Some("router".into()),
            router_key: Some(key.to_string()),
            confidence: 0.85,
        }
    }

    fn cfg() -> AliasConfig {
        AliasConfig::default()
    }

    #[test]
    fn classify_basic_classes() {
        let c = cfg();
        assert_eq!(classify_counter(&counter("10.0.0.1", 100, 500.0, times(3, 40.0, 0.0)), &c), IpIdCounter::Unknown);
        let zero: Vec<IpIdSample> = times(8, 40.0, 0.0).into_iter().map(|t| IpIdSample { addr: ip("10.0.0.1"), at_ms: t, ip_id: 0 }).collect();
        assert_eq!(classify_counter(&zero, &c), IpIdCounter::Zero);
        let mono = counter("10.0.0.1", 100, 500.0, times(10, 40.0, 0.0));
        assert_eq!(classify_counter(&mono, &c), IpIdCounter::SharedMonotonic);
        // Wraps past 65535 and is given out of order.
        let mut wrap = counter("10.0.0.1", 65_000, 2_000.0, times(12, 50.0, 0.0));
        wrap.reverse();
        assert_eq!(classify_counter(&wrap, &c), IpIdCounter::SharedMonotonic);
        assert_eq!(classify_counter(&rand_ids("10.0.0.1", 20, 7), &c), IpIdCounter::Random);
        // A constant non-zero ID is unusable.
        let constant: Vec<IpIdSample> = times(8, 40.0, 0.0).into_iter().map(|t| IpIdSample { addr: ip("10.0.0.1"), at_ms: t, ip_id: 4242 }).collect();
        assert_eq!(classify_counter(&constant, &c), IpIdCounter::Random);
    }

    #[test]
    fn classify_per_interface_and_uninformative() {
        // Mostly monotonic, with one reset: inconsistent → PerInterface.
        let mut s = counter("10.0.0.1", 100, 500.0, times(12, 40.0, 0.0));
        s[6].ip_id = 3;
        assert_eq!(classify_counter(&s, &cfg()), IpIdCounter::PerInterface);
        // Too slow for the configured floor.
        let slow = counter("10.0.0.1", 100, 30.0, times(10, 100.0, 0.0));
        let c = AliasConfig { min_velocity: 50.0, ..cfg() };
        assert_eq!(classify_counter(&slow, &c), IpIdCounter::PerInterface);
        assert_eq!(classify_counter(&slow, &cfg()), IpIdCounter::SharedMonotonic);
        // 10 s between samples: any step fits a 10k/s counter, so nothing can be said.
        assert_eq!(
            classify_counter(&rand_ids("10.0.0.1", 8, 3).iter().map(|x| IpIdSample { at_ms: x.at_ms * 200.0, ..*x }).collect::<Vec<_>>(), &cfg()),
            IpIdCounter::Unknown
        );
    }

    #[test]
    fn shared_counter_accepts_one_counter() {
        let a = counter("10.0.0.1", 1000, 500.0, times(10, 40.0, 0.0));
        let b = counter("10.0.1.1", 1000, 500.0, times(10, 40.0, 20.0));
        assert_eq!(shared_counter(&a, &b, &cfg()), Some(true));
        assert_eq!(shared_counter(&b, &a, &cfg()), Some(true));
        // Across the wrap.
        let a = counter("10.0.0.1", 65_400, 800.0, times(10, 40.0, 0.0));
        let b = counter("10.0.1.1", 65_400, 800.0, times(10, 40.0, 20.0));
        assert_eq!(shared_counter(&a, &b, &cfg()), Some(true));
    }

    #[test]
    fn shared_counter_rejects_independent_counters() {
        // Same velocity, different offsets.
        let a = counter("10.0.0.1", 1000, 500.0, times(10, 40.0, 0.0));
        let b = counter("10.0.1.1", 4000, 500.0, times(10, 40.0, 20.0));
        assert_eq!(shared_counter(&a, &b, &cfg()), Some(false));
        // Close values but different velocities.
        let a = counter("10.0.0.1", 1000, 200.0, times(10, 40.0, 0.0));
        let b = counter("10.0.1.1", 1000, 1500.0, times(10, 40.0, 20.0));
        assert_eq!(shared_counter(&a, &b, &cfg()), Some(false));
    }

    #[test]
    fn shared_counter_undecidable() {
        let a = counter("10.0.0.1", 1000, 500.0, times(10, 40.0, 0.0));
        // No interleaving: b entirely after a.
        let b = counter("10.0.1.1", 1000, 500.0, times(10, 40.0, 1000.0));
        assert_eq!(shared_counter(&a, &b, &cfg()), None);
        // Too few samples.
        let b = counter("10.0.1.1", 1000, 500.0, times(3, 40.0, 20.0));
        assert_eq!(shared_counter(&a, &b, &cfg()), None);
        // One counter random.
        assert_eq!(shared_counter(&a, &rand_ids("10.0.1.1", 10, 5), &cfg()), None);
        // Only two informative interleavings (the third switch comes after a 20 s gap).
        let mut b = counter("10.0.1.1", 1000, 500.0, [10.0, 30.0]);
        b.extend(counter("10.0.1.1", 1000, 500.0, times(6, 40.0, 20_000.0)));
        assert_eq!(shared_counter(&a, &b, &cfg()), None);
    }

    #[test]
    fn mates() {
        assert_eq!(link_mates(ip("10.0.0.1")), vec![ip("10.0.0.0"), ip("10.0.0.2")]);
        assert_eq!(link_mates(ip("10.0.0.2")), vec![ip("10.0.0.3"), ip("10.0.0.1")]);
        assert_eq!(link_mates(ip("10.0.0.4")), vec![ip("10.0.0.5")]);
        assert_eq!(link_mates(ip("10.0.0.7")), vec![ip("10.0.0.6")]);
    }

    #[test]
    fn candidates_siblings_and_mates() {
        let traces = vec![
            trace("10.9.0.1", &[Some("10.0.0.1"), Some("10.1.0.5"), Some("10.9.0.1")]),
            trace("10.9.0.2", &[Some("10.0.0.1"), Some("10.1.0.9"), Some("10.9.0.2")]),
            trace("10.9.0.3", &[Some("10.0.0.1"), Some("10.1.0.9"), None]),
            // Different previous hop: 10.1.0.13 is not a sibling of the others.
            trace("10.9.0.4", &[Some("10.0.0.2"), Some("10.1.0.13")]),
        ];
        let pairs = candidate_pairs(&traces, 100);
        assert!(pairs.contains(&(ip("10.1.0.5"), ip("10.1.0.9"))));
        assert!(!pairs.iter().any(|p| *p == (ip("10.1.0.5"), ip("10.1.0.13")) || *p == (ip("10.1.0.9"), ip("10.1.0.13"))));
        // Mates of 10.1.0.9 (10.1.0.8 /31, 10.1.0.10 /30) paired with the previous hop.
        assert!(pairs.contains(&(ip("10.0.0.1"), ip("10.1.0.8"))));
        assert!(pairs.contains(&(ip("10.0.0.1"), ip("10.1.0.10"))));
        // Best first: the 10.1.0.9 mates were seen on two traces.
        assert!(
            pairs.iter().position(|p| *p == (ip("10.0.0.1"), ip("10.1.0.8"))).unwrap()
                < pairs.iter().position(|p| *p == (ip("10.0.0.1"), ip("10.1.0.4"))).unwrap()
        );
        assert!(pairs.iter().all(|(a, b)| a < b));
        assert_eq!(candidate_pairs(&traces, 2).len(), 2);
        assert!(candidate_pairs(&[], 10).is_empty());
    }

    #[test]
    fn candidates_bounded_on_wide_fanout() {
        // 500 distinct addresses behind one previous hop: pairs stay bounded by the bucket cap.
        let traces: Vec<L3Trace> = (0..500u32)
            .map(|i| {
                let a = Ipv4Addr::from(u32::from(ip("10.50.0.0")) + i * 4 + 1).to_string();
                trace("10.99.0.1", &[Some("10.0.0.1"), Some(a.as_str())])
            })
            .collect();
        let pairs = candidate_pairs(&traces, usize::MAX);
        assert!(pairs.len() <= MAX_BUCKET * (MAX_BUCKET - 1) / 2 + 500 * 2, "{}", pairs.len());
    }

    /// Router R1 = {.1, .5} with one shared counter, R2 = {.9} with its own.
    fn two_routers() -> Vec<IpIdSample> {
        let mut s = counter("10.0.0.1", 1000, 500.0, times(10, 60.0, 0.0));
        s.extend(counter("10.0.0.5", 1000, 500.0, times(10, 60.0, 20.0)));
        s.extend(counter("10.0.0.9", 9000, 450.0, times(10, 60.0, 40.0)));
        s
    }

    #[test]
    fn resolve_ipid_only() {
        let (sets, counters) = resolve(&two_routers(), &[], &[], &cfg());
        assert_eq!(sets.len(), 1, "{sets:?}");
        let s = &sets[0];
        assert_eq!(s.id, "rt:10.0.0.1");
        assert_eq!(s.addresses, ["10.0.0.1", "10.0.0.5"]);
        assert_eq!(s.methods, [AliasMethod::IpIdMonotonic]);
        assert!((s.confidence - 0.9).abs() < 1e-9);
        assert_eq!(s.epistemic, Epistemic::Inferred);
        assert!(!s.evidence.is_empty());
        assert_eq!(counters.len(), 3);
        assert!(counters.values().all(|c| *c == IpIdCounter::SharedMonotonic));
    }

    #[test]
    fn resolve_name_rejected_by_ipid_stays_apart() {
        // Names claim .9 belongs with .1; the IP-ID test says no.
        let hints = vec![name_hint("10.0.0.1", "core1.nyc"), name_hint("10.0.0.9", "core1.nyc")];
        let (sets, counters) = resolve(&two_routers(), &[], &hints, &cfg());
        assert!(sets.iter().all(|s| !(s.addresses.contains(&"10.0.0.1".to_string()) && s.addresses.contains(&"10.0.0.9".to_string()))));
        let r1 = sets.iter().find(|s| s.addresses.contains(&"10.0.0.1".to_string())).unwrap();
        assert_eq!(r1.name.as_deref(), Some("core1.nyc"));
        assert!(r1.evidence.iter().any(|e| e.starts_with("not merged")), "{:?}", r1.evidence);
        // .9 failed its only same-router pairing and passed none: demoted.
        assert_eq!(counters["10.0.0.9"], IpIdCounter::PerInterface);
        assert_eq!(counters["10.0.0.1"], IpIdCounter::SharedMonotonic);
    }

    #[test]
    fn resolve_cannot_link_is_transitive() {
        // .1 and .9 are rejected by IP-ID. A sample-less address .20 shares a name with both; it may join
        // one of them, never bridge them.
        let hints = vec![name_hint("10.0.0.1", "rtr"), name_hint("10.0.0.9", "rtr"), name_hint("10.0.0.20", "rtr")];
        let (sets, _) = resolve(&two_routers(), &[], &hints, &cfg());
        for s in &sets {
            assert!(!(s.addresses.contains(&"10.0.0.1".to_string()) && s.addresses.contains(&"10.0.0.9".to_string())), "{s:?}");
        }
        assert!(sets.iter().any(|s| s.addresses.contains(&"10.0.0.20".to_string())));
    }

    #[test]
    fn resolve_name_only_and_threshold() {
        let hints = vec![name_hint("10.2.0.1", "edge1.lon"), name_hint("10.2.0.6", "edge1.lon"), name_hint("10.2.0.9", "edge2.lon")];
        let (sets, counters) = resolve(&[], &[], &hints, &cfg());
        assert_eq!(sets.len(), 1);
        assert_eq!(sets[0].addresses, ["10.2.0.1", "10.2.0.6"]);
        assert_eq!(sets[0].methods, [AliasMethod::NameMatch]);
        assert_eq!(sets[0].name.as_deref(), Some("edge1.lon"));
        assert!(counters.is_empty());
        let strict = AliasConfig { min_confidence: 0.7, ..cfg() };
        assert!(resolve(&[], &[], &hints, &strict).0.is_empty());
    }

    #[test]
    fn resolve_stale_name_across_sites_is_not_merged() {
        // 10.9.0.2 carries a stale PTR naming edge1.lon, but it answers at hop 3 on a trace where a real
        // edge1.lon interface answers at hop 2.
        let hints = vec![name_hint("10.2.0.1", "edge1.lon"), name_hint("10.2.0.6", "edge1.lon"), name_hint("10.9.0.2", "edge1.lon")];
        let t = trace("10.50.0.9", &[Some("10.0.0.1"), Some("10.2.0.1"), Some("10.9.0.2")]);
        let (sets, _) = resolve(&[], std::slice::from_ref(&t), &hints, &cfg());
        assert_eq!(sets.len(), 1, "{sets:?}");
        assert_eq!(sets[0].addresses, ["10.2.0.1", "10.2.0.6"]);
        assert!(sets[0].evidence.iter().any(|e| e.contains("different hop distances")), "{:?}", sets[0].evidence);

        // Paths to different sites (AD ranges), or different site names, also keep a name match apart.
        let site_range = |cidr: &str, site: &str| NameHint {
            source: nc_model::HintSource::ActiveDirectory,
            ip: None,
            cidr: Some(cidr.into()),
            raw: format!("AD subnet {cidr} site {site}"),
            site: Some(site.into()),
            role: None,
            device_role: None,
            router_key: None,
            confidence: 0.9,
        };
        let mut h2 = vec![name_hint("10.2.0.1", "edge1.lon"), name_hint("10.9.0.2", "edge1.lon")];
        h2.push(site_range("10.60.0.0/24", "lon"));
        h2.push(site_range("10.70.0.0/24", "nyc"));
        let traces = [trace("10.60.0.5", &[Some("10.0.0.1"), Some("10.2.0.1")]), trace("10.70.0.5", &[Some("10.0.0.1"), Some("10.9.0.2")])];
        assert!(resolve(&[], &traces, &h2, &cfg()).0.is_empty());
        let mut h3 = vec![name_hint("10.2.0.1", "edge1.lon"), name_hint("10.9.0.2", "edge1.lon")];
        h3[0].site = Some("lon".into());
        h3[1].site = Some("nyc".into());
        assert!(resolve(&[], &[], &h3, &cfg()).0.is_empty());

        // Two independent names on each address outweigh the topology.
        let mut h4 = h2.clone();
        for a in ["10.2.0.1", "10.9.0.2"] {
            let mut x = name_hint(a, "edge1.lon");
            x.raw = format!("lo0.edge1.lon ({a})");
            h4.push(x);
        }
        assert_eq!(resolve(&[], &traces, &h4, &cfg()).0.len(), 1);

        // A subnet gateway named edge1.lon whose subnet sits behind a router named edge5.nyc: a stale name.
        let mut h5 = vec![name_hint("10.2.0.1", "edge1.lon"), name_hint("10.2.0.6", "edge1.lon"), name_hint("10.5.50.1", "edge1.lon")];
        h5.push(name_hint("10.9.0.1", "edge5.nyc"));
        let mut t5 = trace("10.5.50.20", &[Some("10.0.0.1"), Some("10.9.0.1")]);
        t5.hops.push(hop(3, Some("10.5.50.20"), ReplyKind::EchoReply));
        let subnet = InferredSubnet {
            id: "sn:10.5.50.0/24".into(),
            cidr: "10.5.50.0/24".into(),
            prefix_len: 24,
            gateway: Some("10.5.50.1".into()),
            distance: Some(3),
            members: vec!["10.5.50.20".into()],
            responsive_hosts: 1,
            methods: vec![nc_model::SubnetMethod::TraceNet],
            confidence: 0.8,
            epistemic: Epistemic::Inferred,
            evidence: vec![],
            site: None,
            role: None,
        };
        let (sets, _) = resolve_with_subnets(&[], std::slice::from_ref(&t5), &h5, std::slice::from_ref(&subnet), &cfg());
        assert_eq!(sets.len(), 1, "{sets:?}");
        assert_eq!(sets[0].addresses, ["10.2.0.1", "10.2.0.6"]);
        assert!(sets[0].evidence.iter().any(|e| e.contains("reached through a router named edge5.nyc")), "{:?}", sets[0].evidence);
        // Without the subnet, the stale name still merges (the old behaviour).
        assert_eq!(resolve(&[], std::slice::from_ref(&t5), &h5, &cfg()).0[0].addresses.len(), 3);
    }

    #[test]
    fn resolve_point_to_point_mate() {
        // a = 10.0.0.1 at ttl 1, b = 10.1.1.1 at ttl 2. b's /31 mate 10.1.1.0 is known from another trace,
        // so it is a's router's far-side interface.
        let traces = vec![
            trace("10.9.0.1", &[Some("10.0.0.1"), Some("10.1.1.1"), Some("10.9.0.1")]),
            trace("10.8.0.1", &[Some("10.7.0.1"), Some("10.1.1.0")]),
        ];
        let (sets, _) = resolve(&[], &traces, &[], &cfg());
        let s = sets.iter().find(|s| s.addresses.contains(&"10.1.1.0".to_string())).expect("mate set");
        assert_eq!(s.addresses, ["10.0.0.1", "10.1.1.0"]);
        assert_eq!(s.methods, [AliasMethod::PointToPointMate]);
        assert!((s.confidence - 0.75).abs() < 1e-9);
        assert!(s.evidence[0].contains("mate of 10.1.1.1"));
    }

    #[test]
    fn resolve_mate_rejected_by_ipid() {
        let traces = vec![trace("10.9.0.1", &[Some("10.0.0.1"), Some("10.1.1.1")]), trace("10.8.0.1", &[Some("10.7.0.1"), Some("10.1.1.0")])];
        let mut samples = counter("10.0.0.1", 1000, 500.0, times(10, 60.0, 0.0));
        samples.extend(counter("10.1.1.0", 20_000, 500.0, times(10, 60.0, 30.0)));
        let (sets, counters) = resolve(&samples, &traces, &[], &cfg());
        assert!(sets.iter().all(|s| !s.addresses.contains(&"10.1.1.0".to_string())), "{sets:?}");
        assert_eq!(counters["10.1.1.0"], IpIdCounter::PerInterface);
    }

    #[test]
    fn resolve_common_source_and_combined_confidence() {
        let mut t = trace("10.5.5.5", &[Some("10.0.0.1")]);
        t.hops.push(hop(2, Some("10.5.0.1"), ReplyKind::EchoReply));
        t.reached = true;
        let hints = vec![name_hint("10.5.5.5", "gw.s03"), name_hint("10.5.0.1", "gw.s03")];
        let (sets, _) = resolve(&[], &[t], &hints, &cfg());
        assert_eq!(sets.len(), 1);
        let s = &sets[0];
        assert_eq!(s.addresses, ["10.5.0.1", "10.5.5.5"]);
        assert_eq!(s.methods, [AliasMethod::CommonSource, AliasMethod::NameMatch]);
        assert!((s.confidence - (1.0 - 0.2 * 0.4)).abs() < 1e-9);
    }

    #[test]
    fn resolve_empty() {
        let (sets, counters) = resolve(&[], &[], &[], &cfg());
        assert!(sets.is_empty() && counters.is_empty());
    }
}
