//! Phase 11: enterprise L3 mapping. Covers multi-destination traces, TraceNET-style subnet inference,
//! point-to-point subnets, the L3 graph (with articulation points, bridges and exact or sampled
//! betweenness), what-if analysis, the site → subnet → host tree, and the end-to-end pipeline shared by
//! the server (real prober) and the lab (simulated prober).
//!
//! Pure: all probing goes through the [`Prober`] trait. The caller enforces scope, authorization and rate
//! limits; this module enforces the probe budget it is given.
//!
//! Scale: nothing here is quadratic in addresses. Address sets are hashed, subnet containment is resolved
//! with a sorted sweep, range hints are looked up per prefix length, and betweenness switches to sampled
//! pivots above [`nc_model::EXACT_BETWEENNESS_MAX_NODES`] nodes.
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::net::Ipv4Addr;

use chrono::{DateTime, Utc};
use nc_graph::Graph;
use nc_model::{
    AggregateEntry, AggregateKind, AliasSet, EXACT_BETWEENNESS_MAX_NODES, Epistemic, InferredSubnet, IpIdCounter, IpIdSample, Ipv4Cidr, L3Edge,
    L3EdgeKind, L3Graph, L3Hop, L3Node, L3NodeKind, L3Trace, NameHint, ProbeReply, ReplyKind, SamplingBudget, SamplingStats, SubnetMethod,
    WhatIfRequest, WhatIfResult,
};

use crate::alias::AliasConfig;
use crate::sampling::{Sampler, SamplerConfig};

/// Sends one TTL-limited ICMP echo and waits for the answer. Implemented by the server (IcmpSendEcho2 under
/// the authorization's rate limiter) and by the lab (simulated routed network).
pub trait Prober {
    /// `None` = no answer (timeout, filtered) *or* the prober refused, because of budget, scope or cancel.
    /// Check [`Prober::exhausted`] to tell the two apart.
    fn probe(&mut self, dst: Ipv4Addr, ttl: u8) -> Option<ProbeReply>;
    /// The prober can send no more (budget spent, cancelled or out of scope). The pipeline stops cleanly.
    fn exhausted(&self) -> bool;
    fn probes_sent(&self) -> u64;
}

/// Source of IP-ID samples for alias resolution (needs raw replies; the live server has it only while
/// passive capture runs). `None` = unavailable for this address right now.
pub trait IpIdSource {
    fn sample(&mut self, addr: Ipv4Addr) -> Option<IpIdSample>;
}

/// Reverse DNS (PTR) for one address. The server rate-limits it and the lab simulates it.
pub trait NameSource {
    fn reverse(&mut self, ip: Ipv4Addr) -> Option<String>;
}

#[derive(Debug, Clone, PartialEq)]
pub struct TraceConfig {
    pub max_ttl: u8,
    /// Stop after this many consecutive anonymous hops.
    pub gap_limit: u8,
    /// Extra probes per silent TTL before calling it anonymous.
    pub retries: u8,
    /// Start TTL (1 = include the first hop).
    pub first_ttl: u8,
}

impl Default for TraceConfig {
    fn default() -> Self {
        Self { max_ttl: 30, gap_limit: 3, retries: 1, first_ttl: 1 }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct TraceNetConfig {
    /// Never grow a subnet beyond this prefix (smaller number = bigger subnet). Default /22.
    pub min_prefix: u8,
    /// Probe cap per subnet growth.
    pub max_probes_per_subnet: u32,
    /// Fraction of sampled addresses in the next-larger prefix that must be on-subnet to keep growing.
    pub grow_threshold: f64,
    /// Conventional boundary: up to this prefix, silent rings (no answer either way) do not stop growth, so
    /// a sparse LAN grows to the widest prefix without contrary evidence. Beyond it, a ring must hold an
    /// on-subnet answer. `None` = grow only on positive evidence (router-interface pivots, transit links).
    pub conventional_prefix: Option<u8>,
}

impl Default for TraceNetConfig {
    fn default() -> Self {
        Self { min_prefix: 22, max_probes_per_subnet: 96, grow_threshold: 0.5, conventional_prefix: Some(24) }
    }
}

/// At most this many member addresses are kept per subnet (see [`InferredSubnet::members`]).
pub const MAX_SUBNET_MEMBERS: usize = 256;
/// Evidence lines kept per subnet.
const MAX_EVIDENCE: usize = 48;
/// TraceNET stops after this many consecutive rings without any answer (empty address space around the pivot).
const TRACENET_EMPTY_RINGS: u32 = 3;
/// Most addresses tested per TraceNET ring (on top of conventional gateway addresses).
const TRACENET_RING_SAMPLE: u64 = 8;
/// Most known live addresses tested per TraceNET ring.
const TRACENET_KNOWN_PER_RING: usize = 6;
/// Cap on rDNS lookups per pipeline run.
pub const MAX_RDNS_LOOKUPS: usize = 5000;
/// Highest confidence any merged subnet may claim.
const MAX_MERGED_CONFIDENCE: f64 = 0.99;
/// Pivot count for sampled betweenness above the exact threshold.
const BETWEENNESS_PIVOTS: usize = 512;

fn parse_ip(s: &str) -> Option<Ipv4Addr> {
    s.trim().parse().ok()
}

fn push_evidence(ev: &mut Vec<String>, line: String) {
    if ev.len() < MAX_EVIDENCE && !ev.contains(&line) {
        ev.push(line);
    }
}

/// Network or broadcast address of `c` (only meaningful for /30 and wider).
fn is_net_or_bcast(c: &Ipv4Cidr, ip: Ipv4Addr) -> bool {
    c.prefix <= 30 && (ip == c.first() || ip == c.last())
}

// ---------------------------------------------------------------------------------------------------------
// Traces
// ---------------------------------------------------------------------------------------------------------

fn hop_from_reply(ttl: u8, r: &ProbeReply) -> L3Hop {
    L3Hop { ttl, from: Some(r.from.clone()), rtt_ms: Some(r.rtt_ms), reply_ttl: r.reply_ttl, ip_id: r.ip_id, kind: Some(r.kind) }
}

fn anonymous_hop(ttl: u8) -> L3Hop {
    L3Hop { ttl, from: None, rtt_ms: None, reply_ttl: None, ip_id: None, kind: None }
}

/// Trace one destination (Paris-style, constant flow); stops at the destination, after `gap_limit`
/// anonymous hops in a row, or when the prober is exhausted.
///
/// The flow stays constant because every probe of one trace carries the same destination and the prober
/// keeps its identifier/checksum fixed; only the TTL changes. An Echo Reply (from any address) or an
/// Unreachable from the destination itself means "reached". An Unreachable from a router ends the trace
/// without reaching. A gap limit of 0 means no gap limit.
pub fn trace(p: &mut dyn Prober, dst: Ipv4Addr, at: DateTime<Utc>, cfg: &TraceConfig) -> L3Trace {
    let start = p.probes_sent();
    let dst_s = dst.to_string();
    let mut hops = Vec::new();
    let mut reached = false;
    let mut dst_distance = None;
    let mut gap = 0u8;
    let first = cfg.first_ttl.max(1);
    'ttl: for ttl in first..=cfg.max_ttl {
        let mut reply = None;
        for _ in 0..=cfg.retries {
            if p.exhausted() {
                break 'ttl;
            }
            reply = p.probe(dst, ttl);
            if reply.is_some() {
                break;
            }
        }
        match reply {
            None => {
                if p.exhausted() {
                    // The silence may be a refusal; do not record a hop we cannot vouch for.
                    break;
                }
                hops.push(anonymous_hop(ttl));
                gap = gap.saturating_add(1);
                if cfg.gap_limit > 0 && gap >= cfg.gap_limit {
                    break;
                }
            }
            Some(r) => {
                gap = 0;
                hops.push(hop_from_reply(ttl, &r));
                match r.kind {
                    ReplyKind::EchoReply => {
                        reached = true;
                        dst_distance = Some(ttl);
                        break;
                    }
                    ReplyKind::Unreachable => {
                        if r.from == dst_s {
                            reached = true;
                            dst_distance = Some(ttl);
                        }
                        break;
                    }
                    ReplyKind::TimeExceeded => {}
                }
            }
        }
    }
    let probes = u32::try_from(p.probes_sent().saturating_sub(start)).unwrap_or(u32::MAX);
    L3Trace { dst: dst_s, at, hops, reached, probes, dst_distance }
}

// ---------------------------------------------------------------------------------------------------------
// TraceNET
// ---------------------------------------------------------------------------------------------------------

enum Verdict {
    /// Echo Reply at TTL d and none at d−1: at distance d.
    On,
    /// Echo Reply at TTL d−1: closer. The first such address in the subnet is its router side.
    Contra,
    /// Time Exceeded at TTL d: beyond the subnet.
    Beyond,
    /// No answer: no evidence either way.
    Silent,
}

/// Test one address at distance `d`. `None` = the prober refused (exhausted).
fn tracenet_test(p: &mut dyn Prober, a: Ipv4Addr, d: u8) -> Option<Verdict> {
    if p.exhausted() {
        return None;
    }
    let r = p.probe(a, d);
    match r.map(|r| r.kind) {
        None => {
            if p.exhausted() {
                None
            } else {
                Some(Verdict::Silent)
            }
        }
        Some(ReplyKind::TimeExceeded) => Some(Verdict::Beyond),
        Some(ReplyKind::Unreachable) => Some(Verdict::Silent),
        Some(ReplyKind::EchoReply) => {
            if d <= 1 {
                return Some(Verdict::On);
            }
            if p.exhausted() {
                return None;
            }
            match p.probe(a, d - 1).map(|r| r.kind) {
                Some(ReplyKind::EchoReply) => Some(Verdict::Contra),
                None if p.exhausted() => None,
                _ => Some(Verdict::On),
            }
        }
    }
}

/// Deterministic sample of a ring: conventional gateway addresses (x.y.z.1) first, then evenly spaced
/// addresses. Returns at most `k + 4` addresses, never more than the ring holds.
fn ring_sample(ring: Ipv4Cidr, k: u64) -> Vec<Ipv4Addr> {
    let size = ring.size();
    let base = u64::from(u32::from(ring.base));
    let mut out: Vec<Ipv4Addr> = Vec::new();
    fn push(v: u64, out: &mut Vec<Ipv4Addr>) {
        let ip = Ipv4Addr::from(v as u32);
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    if size >= 256 {
        for b in 0..(size / 256).min(4) {
            push(base + b * 256 + 1, &mut out);
        }
        for b in 0..(size / 256).min(2) {
            push(base + b * 256 + 254, &mut out);
        }
    } else {
        for o in [1, 254] {
            let g = (base & !0xff) + o;
            if g >= base && g < base + size {
                push(g, &mut out);
            }
        }
    }
    let k = k.min(size).max(1);
    for i in 0..k {
        let off = (i * size + size / 2) / k;
        push(base + off.min(size - 1), &mut out);
    }
    out.truncate((k + 4).min(size) as usize);
    out
}

/// TraceNET-style subnet growth around `pivot`, an address seen at hop `distance` in some trace with
/// `ingress` as the hop before it. Addresses in the candidate prefix that answer at TTL `distance` and not at
/// `distance - 1` are on-subnet. Grow from /31 while the share stays ≥ `grow_threshold`.
///
/// Same as [`tracenet_with`] without known live addresses.
pub fn tracenet(p: &mut dyn Prober, pivot: Ipv4Addr, distance: u8, ingress: Option<Ipv4Addr>, cfg: &TraceNetConfig) -> Option<InferredSubnet> {
    tracenet_with(p, pivot, distance, ingress, cfg, &[])
}

/// How the outer boundary of a TraceNET subnet was established.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Boundary {
    /// The next ring held contrary evidence (a second router side, or addresses beyond).
    Contrary,
    /// Grown through silent rings up to the conventional prefix, with no contrary evidence.
    Convention,
    /// A /31 whose mate answers one hop closer.
    PointToPoint,
    /// Probe cap, prober exhaustion, `min_prefix`, or a silent ring beyond the conventional prefix.
    Limit,
}

/// TraceNET around `pivot` (see [`tracenet`]), testing `known` live addresses first. These come from the
/// liveness sweep: their distance is unknown until tested, but they answer, so each costs at most two
/// probes and gives real evidence where blind samples of a sparse LAN are mostly silent.
///
/// Rules:
/// - Each step tests the *ring* (the half of the next-larger prefix that is new): the known live addresses
///   inside it, conventional gateway addresses (x.y.z.1, x.y.z.254), then evenly spaced addresses.
/// - Echo Reply at d and none at d−1: on-subnet. Echo Reply at d−1: closer; the first such address is the
///   subnet's router side (TraceNET's contra-pivot) and becomes the gateway, and a second one means the
///   prefix spans two subnets, so growth stops there. Time Exceeded at d: beyond, off-subnet. Silence is no
///   evidence.
/// - Growth stops when a ring's on-subnet share is below `grow_threshold`, at a second router side, at
///   `min_prefix`, or at the probe cap. A /31 whose mate is the router side is a point-to-point link.
/// - With `conventional_prefix` (default /24), silent rings up to that prefix do not stop growth: the subnet
///   grows to the widest prefix without contrary evidence (and the evidence lines say the boundary rests on
///   convention). Rings beyond it must hold an on-subnet answer. Without it, growth stops after a few silent
///   rings and the answer is the tightest prefix covering the evidence.
/// - Never claims a network or broadcast address of a /30 or wider. `None` when nothing but the pivot answered.
pub fn tracenet_with(
    p: &mut dyn Prober,
    pivot: Ipv4Addr,
    distance: u8,
    ingress: Option<Ipv4Addr>,
    cfg: &TraceNetConfig,
    known: &[Ipv4Addr],
) -> Option<InferredSubnet> {
    if distance == 0 {
        return None;
    }
    let start = p.probes_sent();
    let cap = u64::from(cfg.max_probes_per_subnet.max(2));
    let used = |p: &dyn Prober| p.probes_sent().saturating_sub(start);
    let per_test = if distance > 1 { 2 } else { 1 };
    let d = distance;
    let mut evidence: Vec<String> = Vec::new();

    // The pivot itself must sit at `distance`.
    match tracenet_test(p, pivot, d)? {
        Verdict::Contra | Verdict::Beyond => return None,
        Verdict::On | Verdict::Silent => {}
    }

    let min_prefix = cfg.min_prefix.clamp(1, 31);
    let conv = cfg.conventional_prefix.map(|c| c.clamp(min_prefix, 31));
    let threshold = cfg.grow_threshold.clamp(0.0, 1.0);
    let mut known_sorted: Vec<u32> = known.iter().map(|a| u32::from(*a)).filter(|a| *a != u32::from(pivot)).collect();
    known_sorted.sort_unstable();
    known_sorted.dedup();
    let mut on: Vec<Ipv4Addr> = Vec::new();
    let mut gateway: Option<Ipv4Addr> = None;
    let mut accepted: Vec<u8> = Vec::new();
    let (mut on_total, mut off_total) = (0u32, 0u32);
    let mut empty_run = 0u32;
    let mut stop = format!("reached the /{min_prefix} limit");
    let mut boundary = Boundary::Limit;

    'grow: for prefix in (min_prefix..=31).rev() {
        let inner = Ipv4Cidr::of(pivot, prefix + 1);
        let ring_base = u32::from(inner.base) ^ (1u32 << (31 - u32::from(prefix)));
        let ring = Ipv4Cidr { base: Ipv4Addr::from(ring_base), prefix: prefix + 1 };
        let rings_left = u64::from(prefix - min_prefix + 1);
        let left = cap.saturating_sub(used(p));
        if left < per_test {
            stop = format!("probe cap ({cap}) reached before /{prefix}");
            break;
        }
        let k = (left / per_test / rings_left).clamp(2, TRACENET_RING_SAMPLE);
        // Known live addresses in the ring (evenly picked), then the ring sample.
        let lo = known_sorted.partition_point(|&a| a < u32::from(ring.first()));
        let hi = known_sorted.partition_point(|&a| a <= u32::from(ring.last()));
        let in_ring = &known_sorted[lo..hi];
        let mut cands: Vec<Ipv4Addr> = Vec::new();
        let kk = in_ring.len().min(TRACENET_KNOWN_PER_RING);
        for i in 0..kk {
            cands.push(Ipv4Addr::from(in_ring[i * in_ring.len() / kk]));
        }
        for a in ring_sample(ring, k) {
            if !cands.contains(&a) {
                cands.push(a);
            }
        }
        let (mut r_on, mut r_off, mut r_contra) = (Vec::new(), 0u32, Vec::new());
        let mut r_lines = Vec::new();
        for a in cands {
            if cap.saturating_sub(used(p)) < per_test {
                break;
            }
            let Some(v) = tracenet_test(p, a, d) else {
                stop = "prober exhausted".into();
                break 'grow;
            };
            match v {
                Verdict::On => {
                    r_lines.push(if d > 1 { format!("{a} replied at ttl {d} and not at ttl {}", d - 1) } else { format!("{a} replied at ttl 1") });
                    r_on.push(a);
                }
                Verdict::Contra => {
                    r_lines.push(format!("{a} replied at ttl {}: router side of the subnet (contra-pivot)", d - 1));
                    r_contra.push(a);
                }
                Verdict::Beyond => {
                    r_lines.push(format!("{a}: time exceeded at ttl {d}, lies beyond (off-subnet)"));
                    r_off += 1;
                }
                Verdict::Silent => {}
            }
        }
        // A second router-side address means the prefix spans two subnets.
        let contras = r_contra.len() + usize::from(gateway.is_some());
        if contras >= 2 {
            let extra = r_contra.iter().find(|a| Some(**a) != gateway).copied();
            if let Some(x) = extra {
                push_evidence(&mut evidence, format!("{x} replied at ttl {}: a second router side, so /{prefix} spans two subnets", d - 1));
            }
            stop = format!("second contra-pivot at /{prefix}");
            boundary = Boundary::Contrary;
            break;
        }
        if r_on.is_empty() && r_off == 0 && r_contra.is_empty() {
            match conv {
                Some(c) if prefix >= c => {
                    // Silence is no evidence: keep growing up to the conventional boundary.
                    accepted.push(prefix);
                    boundary = Boundary::Convention;
                    continue;
                }
                Some(_) => {
                    stop = format!("no answer beyond /{}", prefix + 1);
                    break;
                }
                None => {
                    empty_run += 1;
                    accepted.push(prefix);
                    if empty_run >= TRACENET_EMPTY_RINGS {
                        stop = format!("{TRACENET_EMPTY_RINGS} silent rings in a row (up to /{prefix})");
                        break;
                    }
                    continue;
                }
            }
        }
        empty_run = 0;
        let judged = r_on.len() as u32 + r_off;
        let share = if judged == 0 { 1.0 } else { f64::from(r_on.len() as u32) / f64::from(judged) };
        if share + 1e-12 < threshold {
            for l in r_lines.into_iter().filter(|l| l.contains("off-subnet")) {
                push_evidence(&mut evidence, l);
            }
            stop = format!("on-subnet share {share:.2} < {threshold:.2} at /{prefix}");
            boundary = Boundary::Contrary;
            break;
        }
        if conv.is_some_and(|c| prefix < c) && r_on.is_empty() {
            stop = format!("no on-subnet answer beyond /{}", prefix + 1);
            break;
        }
        accepted.push(prefix);
        on_total += r_on.len() as u32;
        off_total += r_off;
        on.extend(r_on);
        if let Some(c) = r_contra.first() {
            gateway = Some(*c);
        }
        for l in r_lines {
            push_evidence(&mut evidence, l);
        }
        if prefix == 31 && gateway.is_some_and(|g| u32::from(g) == u32::from(pivot) ^ 1) {
            stop = "point-to-point: the /31 mate answers one hop closer".into();
            boundary = Boundary::PointToPoint;
            break;
        }
        if conv.is_some_and(|c| prefix >= c) {
            boundary = Boundary::Convention;
        }
    }

    if on.is_empty() && gateway.is_none() {
        return None;
    }
    let mut must: Vec<Ipv4Addr> = on.clone();
    must.push(pivot);
    must.extend(gateway);
    let consistent = |c: &Ipv4Cidr| must.iter().all(|&a| c.contains(a) && !is_net_or_bcast(c, a));
    let chosen = if conv.is_some() && boundary != Boundary::PointToPoint {
        // Widest prefix grown without contrary evidence.
        accepted.iter().rev().map(|&pf| Ipv4Cidr::of(pivot, pf)).find(|c| consistent(c))?
    } else {
        accepted.iter().map(|&pf| Ipv4Cidr::of(pivot, pf)).find(|c| consistent(c))?
    };
    // How far the positive evidence alone reaches (for the evidence lines and the confidence).
    let tight = accepted.iter().map(|&pf| Ipv4Cidr::of(pivot, pf)).find(|c| consistent(c)).unwrap_or(chosen);

    let mut members: Vec<Ipv4Addr> = on.into_iter().filter(|a| chosen.contains(*a)).collect();
    members.push(pivot);
    members.sort_unstable();
    members.dedup();
    members.truncate(MAX_SUBNET_MEMBERS);
    let gw = gateway.or(ingress.filter(|i| chosen.contains(*i) && !is_net_or_bcast(&chosen, *i)));
    let probes = used(p);
    let share = if on_total + off_total == 0 { 1.0 } else { f64::from(on_total) / f64::from(on_total + off_total) };
    let support = f64::from(on_total + u32::from(gateway.is_some()));
    let by_convention = chosen.prefix < tight.prefix;
    let boundary_factor = match boundary {
        Boundary::Contrary | Boundary::PointToPoint => 1.0,
        Boundary::Convention if by_convention => 0.85,
        _ => 0.9,
    };
    let confidence = ((0.35 + 0.6 * (1.0 - (-support / 4.0).exp())) * share * boundary_factor).clamp(0.05, 0.95);

    let mut lines = vec![format!(
        "TraceNET around {pivot} (hop {d}{}): {on_total} on-subnet, {off_total} off-subnet, {probes} probes; stopped: {stop}",
        ingress.map(|i| format!(", after {i}")).unwrap_or_default()
    )];
    lines.push(match boundary {
        Boundary::PointToPoint => format!("boundary /{}: point-to-point mates", chosen.prefix),
        Boundary::Contrary => format!("boundary /{}: contrary evidence in the next larger prefix", chosen.prefix),
        Boundary::Convention if by_convention => format!(
            "boundary /{}: positive evidence spans /{}, grown through silent addresses to the conventional /{} (no contrary evidence)",
            chosen.prefix,
            tight.prefix,
            conv.unwrap_or(24)
        ),
        Boundary::Convention => format!("boundary /{}: conventional prefix, no contrary evidence", chosen.prefix),
        Boundary::Limit => format!("boundary /{}: growth limit ({stop})", chosen.prefix),
    });
    lines.extend(evidence);
    lines.truncate(MAX_EVIDENCE);
    let cidr = chosen.to_string();
    Some(InferredSubnet {
        id: format!("sn:{cidr}"),
        cidr,
        prefix_len: chosen.prefix,
        gateway: gw.map(|g| g.to_string()),
        distance: Some(d),
        responsive_hosts: members.len() as u32,
        members: members.iter().map(|m| m.to_string()).collect(),
        methods: vec![SubnetMethod::TraceNet],
        confidence,
        epistemic: Epistemic::Inferred,
        evidence: lines,
        site: None,
        role: None,
    })
}

// ---------------------------------------------------------------------------------------------------------
// Point-to-point subnets
// ---------------------------------------------------------------------------------------------------------

/// /31 and /30 point-to-point subnets from consecutive hops across traces. Zero probes.
///
/// For consecutive hops a (TTL k) and b (TTL k+1, Time Exceeded, so b is a transit router's ingress), the
/// /31 mate of b (or, for b at .1/.2 of its /30, the /30 partner) is the far end of the link, the egress of
/// a's router. If that mate shows up anywhere as a hop, the pair is reported as a point-to-point subnet whose
/// gateway is the mate.
pub fn point_to_point_subnets(traces: &[L3Trace]) -> Vec<InferredSubnet> {
    let seen: HashSet<u32> = traces.iter().flat_map(|t| t.hops.iter()).filter_map(|h| h.from.as_deref().and_then(parse_ip)).map(u32::from).collect();
    // cidr → (b, mate, distance, observations, first evidence)
    let mut found: BTreeMap<Ipv4Cidr, (u32, u32, u8, u32, String)> = BTreeMap::new();
    for t in traces {
        for w in t.hops.windows(2) {
            let (h0, h1) = (&w[0], &w[1]);
            if h1.ttl != h0.ttl.wrapping_add(1) || h1.kind != Some(ReplyKind::TimeExceeded) {
                continue;
            }
            let (Some(a), Some(b)) = (h0.from.as_deref().and_then(parse_ip), h1.from.as_deref().and_then(parse_ip)) else {
                continue;
            };
            let bv = u32::from(b);
            let mate31 = bv ^ 1;
            let (cidr, mate) = if seen.contains(&mate31) {
                (Ipv4Cidr::of(b, 31), mate31)
            } else if matches!(bv & 3, 1 | 2) && seen.contains(&(bv ^ 3)) {
                (Ipv4Cidr::of(b, 30), bv ^ 3)
            } else {
                continue;
            };
            let e = found.entry(cidr).or_insert_with(|| {
                let line = format!(
                    "{a} (ttl {}) then {b} (ttl {}); {} also seen as a hop: /{} link mates",
                    h0.ttl,
                    h1.ttl,
                    Ipv4Addr::from(mate),
                    cidr.prefix
                );
                (bv, mate, h1.ttl, 0, line)
            });
            e.3 += 1;
        }
    }
    found
        .into_iter()
        .map(|(cidr, (b, mate, dist, n, line))| {
            let base = if cidr.prefix == 31 { 0.55 } else { 0.45 };
            let confidence = (1.0 - (1.0 - base) * 0.8f64.powi(n.saturating_sub(1).min(8) as i32)).min(0.9);
            let mut members = [Ipv4Addr::from(mate), Ipv4Addr::from(b)];
            members.sort_unstable();
            let s = cidr.to_string();
            InferredSubnet {
                id: format!("sn:{s}"),
                cidr: s,
                prefix_len: cidr.prefix,
                gateway: Some(Ipv4Addr::from(mate).to_string()),
                distance: Some(dist),
                members: members.iter().map(|m| m.to_string()).collect(),
                responsive_hosts: 2,
                methods: vec![SubnetMethod::PointToPoint],
                confidence,
                epistemic: Epistemic::Inferred,
                evidence: vec![line, format!("seen in {n} trace adjacency(ies)")],
                site: None,
                role: None,
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------------------------------------
// Merging
// ---------------------------------------------------------------------------------------------------------

/// Fold `b` into `a` (same or nested CIDR; `a` keeps its CIDR).
fn absorb(a: &mut InferredSubnet, b: InferredSubnet) {
    for m in b.methods {
        if !a.methods.contains(&m) {
            a.methods.push(m);
        }
    }
    a.methods.sort_unstable();
    let mut seen: HashSet<String> = a.members.iter().cloned().collect();
    for m in b.members {
        if a.members.len() >= MAX_SUBNET_MEMBERS {
            break;
        }
        if seen.insert(m.clone()) {
            a.members.push(m);
        }
    }
    for e in b.evidence {
        push_evidence(&mut a.evidence, e);
    }
    a.confidence = 1.0 - (1.0 - a.confidence.clamp(0.0, 1.0)) * (1.0 - b.confidence.clamp(0.0, 1.0));
    if a.gateway.is_none() {
        a.gateway = b.gateway;
    }
    match (a.distance, b.distance) {
        (None, d) => a.distance = d,
        (Some(x), Some(y)) if x != y => push_evidence(&mut a.evidence, format!("distance disagreement between methods: {x} vs {y}")),
        _ => {}
    }
    a.responsive_hosts = a.responsive_hosts.max(b.responsive_hosts).max(a.members.len() as u32);
    if a.site.is_none() {
        a.site = b.site;
    }
    if a.role.is_none() {
        a.role = b.role;
    }
}

fn is_hint_only(s: &InferredSubnet) -> bool {
    !s.methods.is_empty() && s.methods.iter().all(|m| *m == SubnetMethod::NameHint)
}

/// Range hints indexed by prefix length → network base, for O(33) cover lookups.
struct RangeIndex<'a> {
    by_prefix: Vec<HashMap<u32, Vec<&'a NameHint>>>,
}

impl<'a> RangeIndex<'a> {
    fn new(hints: &'a [NameHint]) -> Self {
        let mut by_prefix: Vec<HashMap<u32, Vec<&NameHint>>> = (0..=32).map(|_| HashMap::new()).collect();
        for h in hints {
            if let Some(c) = h.cidr.as_deref().and_then(Ipv4Cidr::parse) {
                by_prefix[usize::from(c.prefix)].entry(u32::from(c.base)).or_default().push(h);
            }
        }
        Self { by_prefix }
    }
    /// Covering hints, most specific first.
    fn covering(&self, c: &Ipv4Cidr) -> impl Iterator<Item = &'a NameHint> + '_ {
        let c = *c;
        (0..=c.prefix).rev().flat_map(move |pf| {
            let base = u32::from(Ipv4Cidr::of(c.base, pf).base);
            self.by_prefix[usize::from(pf)].get(&base).into_iter().flatten().copied()
        })
    }
    fn site_role(&self, c: &Ipv4Cidr) -> (Option<String>, Option<String>) {
        let site = self.covering(c).find_map(|h| h.site.clone());
        let role = self.covering(c).find_map(|h| h.role.clone());
        (site, role)
    }
}

/// Merge subnet candidates from several methods. It dedupes by CIDR, keeps the tightest consistent prefix,
/// unions the evidence, and ties the confidence to the agreement between methods. It also applies
/// range hints (site and role).
///
/// Nested candidates: a broader candidate whose members all fall inside a single tighter one is folded into
/// it (tightest consistent). A broader candidate whose members are explained by several tighter ones is
/// dropped in their favour. A broader candidate with members no tighter one explains is kept and absorbs
/// the tighter ones. Confidence is `1 - Π(1 - c_i)`, capped at 0.99. A NameHint-only candidate is never
/// emitted on its own; it only reinforces a same-CIDR candidate.
pub fn merge_subnets(found: Vec<InferredSubnet>, hints: &[NameHint]) -> Vec<InferredSubnet> {
    // 1. Same-CIDR merge.
    let mut by_cidr: BTreeMap<Ipv4Cidr, InferredSubnet> = BTreeMap::new();
    for mut s in found {
        let Some(c) = Ipv4Cidr::parse(&s.cidr) else { continue };
        s.cidr = c.to_string();
        s.id = format!("sn:{}", s.cidr);
        s.prefix_len = c.prefix;
        match by_cidr.get_mut(&c) {
            Some(a) => absorb(a, s),
            None => {
                by_cidr.insert(c, s);
            }
        }
    }
    let cands: Vec<(Ipv4Cidr, InferredSubnet)> = by_cidr.into_iter().filter(|(_, s)| !is_hint_only(s)).collect();

    // 2. Containment forest via a sorted sweep (BTreeMap order = base asc, then prefix asc: parents first).
    let n = cands.len();
    let mut children: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut roots = Vec::new();
    let mut stack: Vec<usize> = Vec::new();
    for i in 0..n {
        while let Some(&top) = stack.last() {
            if cands[top].0.covers(&cands[i].0) {
                break;
            }
            stack.pop();
        }
        match stack.last() {
            Some(&top) => children[top].push(i),
            None => roots.push(i),
        }
        stack.push(i);
    }

    // 3. Resolve bottom-up.
    let mut slots: Vec<Option<InferredSubnet>> = cands.iter().map(|(_, s)| Some(s.clone())).collect();
    let cidrs: Vec<Ipv4Cidr> = cands.iter().map(|(c, _)| *c).collect();
    fn resolve(i: usize, children: &[Vec<usize>], cidrs: &[Ipv4Cidr], slots: &mut [Option<InferredSubnet>]) -> Vec<(Ipv4Cidr, InferredSubnet)> {
        let mut below: Vec<(Ipv4Cidr, InferredSubnet)> = Vec::new();
        for &c in &children[i] {
            below.extend(resolve(c, children, cidrs, slots));
        }
        let Some(mut me) = slots[i].take() else { return below };
        if below.is_empty() {
            return vec![(cidrs[i], me)];
        }
        below.sort_by_key(|(c, _)| *c);
        let find = |ip: Ipv4Addr| -> Option<usize> {
            let pos = below.partition_point(|(c, _)| c.base <= ip);
            (pos > 0 && below[pos - 1].0.contains(ip)).then(|| pos - 1)
        };
        let mut unexplained = 0usize;
        let mut hit: BTreeSet<usize> = BTreeSet::new();
        for m in me.members.iter().filter_map(|m| parse_ip(m)) {
            match find(m) {
                Some(k) => {
                    hit.insert(k);
                }
                None => unexplained += 1,
            }
        }
        if unexplained == 0 && hit.len() <= 1 {
            // Fold the broader candidate into the tightest one that explains it.
            let k = hit.first().copied().unwrap_or(0);
            let line = format!("broader candidate {} ({:?}) folded in", me.cidr, me.methods);
            let (_, child) = &mut below[k];
            me.members.clear();
            absorb(child, me);
            push_evidence(&mut child.evidence, line);
            below
        } else if unexplained == 0 {
            // Explained by several tighter subnets: drop the broader claim.
            for (_, child) in &mut below {
                push_evidence(&mut child.evidence, format!("broader candidate {} spans several subnets; kept the tighter ones", me.cidr));
            }
            below
        } else {
            for (c, child) in below {
                let line = format!("tighter candidate {c} ({:?}) absorbed: members outside it", child.methods);
                absorb(&mut me, child);
                push_evidence(&mut me.evidence, line);
            }
            vec![(cidrs[i], me)]
        }
    }
    let mut out: Vec<(Ipv4Cidr, InferredSubnet)> = Vec::new();
    for r in roots {
        out.extend(resolve(r, &children, &cidrs, &mut slots));
    }
    out.sort_by_key(|(c, _)| *c);

    // 4. Range hints, confidence cap, tidy.
    let idx = RangeIndex::new(hints);
    out.into_iter()
        .map(|(c, mut s)| {
            let (site, role) = idx.site_role(&c);
            if s.site.is_none() {
                s.site = site;
            }
            if s.role.is_none() {
                s.role = role;
            }
            s.confidence = s.confidence.clamp(0.0, MAX_MERGED_CONFIDENCE);
            s.epistemic = Epistemic::Inferred;
            s.members.sort_by_key(|m| parse_ip(m).map(u32::from).unwrap_or(u32::MAX));
            s.responsive_hosts = s.responsive_hosts.max(s.members.len() as u32);
            s
        })
        .collect()
}

// ---------------------------------------------------------------------------------------------------------
// L3 graph
// ---------------------------------------------------------------------------------------------------------

/// The observer node id.
pub const OBSERVER_ID: &str = "observer";

#[derive(Default)]
struct RouterInfo {
    addresses: BTreeSet<String>,
    name: Option<String>,
}

/// Per-address hints, best confidence first.
fn ip_hint_index(hints: &[NameHint]) -> HashMap<&str, &NameHint> {
    let mut m: HashMap<&str, &NameHint> = HashMap::new();
    for h in hints {
        if let Some(ip) = h.ip.as_deref() {
            match m.get(ip) {
                Some(prev) if prev.confidence >= h.confidence => {}
                _ => {
                    m.insert(ip, h);
                }
            }
        }
    }
    m
}

/// The L3 projection. It has:
/// - an observer node;
/// - one router node per alias set (lone hop addresses become single-address routers);
/// - anonymous nodes for "*" hops between known hops;
/// - one subnet node per inferred subnet.
///
/// Edges are NextHop between consecutive hops and Serves from a gateway router to its subnet. Betweenness is
/// exact up to `nc_model::EXACT_BETWEENNESS_MAX_NODES` nodes and sampled from pivots above it. It also marks
/// articulation points and bridges.
///
/// Ids: "observer", the alias-set id (or "rt:<ip>"), "anon:<prev ip>-<next ip>-<ttl>" (so repeated "*"
/// between the same known pair merge) and the subnet id. A trace's destination host is not a router unless
/// it also shows up as a transit hop or in an alias set. A subnet is served by the router seen just before
/// its farthest members; when its gateway belongs to a multi-address alias set, that router is used.
pub fn build_graph(traces: &[L3Trace], subnets: &[InferredSubnet], aliases: &[AliasSet], hints: &[NameHint], seed: u64) -> L3Graph {
    let ip_hints = ip_hint_index(hints);
    let mut addr_router: HashMap<String, String> = HashMap::new();
    let mut routers: BTreeMap<String, RouterInfo> = BTreeMap::new();
    let mut multi_alias: HashSet<String> = HashSet::new();
    for a in aliases {
        let info = routers.entry(a.id.clone()).or_default();
        if info.name.is_none() {
            info.name = a.name.clone();
        }
        for ad in &a.addresses {
            info.addresses.insert(ad.clone());
            addr_router.entry(ad.clone()).or_insert_with(|| a.id.clone());
        }
        if a.addresses.len() >= 2 {
            multi_alias.insert(a.id.clone());
        }
    }
    // Transit addresses: Time Exceeded anywhere, or Unreachable from a router.
    let mut transit: HashSet<&str> = HashSet::new();
    for t in traces {
        for h in &t.hops {
            if let Some(a) = h.from.as_deref() {
                let is_transit = match h.kind {
                    Some(ReplyKind::TimeExceeded) => true,
                    Some(ReplyKind::Unreachable) => a != t.dst,
                    Some(ReplyKind::EchoReply) => false,
                    None => true,
                };
                if is_transit {
                    transit.insert(a);
                }
            }
        }
    }
    for a in &transit {
        if !addr_router.contains_key(*a) {
            let id = format!("rt:{a}");
            routers.entry(id.clone()).or_default().addresses.insert((*a).to_string());
            addr_router.insert((*a).to_string(), id);
        }
    }

    // Walk traces: NextHop edges, anonymous nodes, and "who precedes this address" votes.
    let mut anon: BTreeSet<String> = BTreeSet::new();
    // unordered pair → (from, to, observations)
    let mut edges: HashMap<(String, String), (String, String, u32)> = HashMap::new();
    // address → router → (max ttl, count)
    let mut votes: HashMap<&str, BTreeMap<String, (u8, u32)>> = HashMap::new();
    for t in traces {
        let mut local: HashSet<(String, String)> = HashSet::new();
        let mut prev_id = OBSERVER_ID.to_string();
        let mut prev_addr = OBSERVER_ID.to_string();
        let mut pending: Vec<u8> = Vec::new();
        for h in &t.hops {
            let Some(a) = h.from.as_deref() else {
                pending.push(h.ttl);
                continue;
            };
            if pending.is_empty() {
                let v = votes.entry(a).or_default().entry(prev_id.clone()).or_insert((0, 0));
                v.0 = v.0.max(h.ttl);
                v.1 += 1;
            }
            if let Some(rid) = addr_router.get(a) {
                let mut cur = prev_id.clone();
                for ttl in pending.drain(..) {
                    let aid = format!("anon:{prev_addr}-{a}-{ttl}");
                    anon.insert(aid.clone());
                    local.insert((cur.clone(), aid.clone()));
                    cur = aid;
                }
                if &cur != rid {
                    local.insert((cur, rid.clone()));
                }
                prev_id = rid.clone();
                prev_addr = a.to_string();
            } else {
                // Destination host: ends the router chain; a gap before it is not placed.
                pending.clear();
            }
        }
        for (f, to) in local {
            let key = if f <= to { (f.clone(), to.clone()) } else { (to.clone(), f.clone()) };
            edges.entry(key).or_insert((f, to, 0)).2 += 1;
        }
    }

    // Subnet nodes and Serves edges.
    let mut sn_nodes: BTreeMap<String, &InferredSubnet> = BTreeMap::new();
    for s in subnets {
        sn_nodes.entry(s.id.clone()).or_insert(s);
    }
    for (sid, s) in &sn_nodes {
        let gw_router = s.gateway.as_deref().and_then(|g| addr_router.get(g));
        let server = match gw_router {
            Some(r) if multi_alias.contains(r) => Some(r.clone()),
            _ => {
                let mut tally: BTreeMap<&str, (u8, u32)> = BTreeMap::new();
                for m in &s.members {
                    if let Some(v) = votes.get(m.as_str()) {
                        for (r, (ttl, c)) in v {
                            let e = tally.entry(r.as_str()).or_insert((0, 0));
                            e.0 = e.0.max(*ttl);
                            e.1 += c;
                        }
                    }
                }
                let best = tally.iter().fold(None::<(&str, (u8, u32))>, |best, (r, v)| match best {
                    Some((_, bv)) if bv >= *v => best,
                    _ => Some((r, *v)),
                });
                best.map(|(r, _)| r.to_string()).or_else(|| gw_router.cloned())
            }
        };
        if let Some(r) = server {
            let key = if r.as_str() <= sid.as_str() { (r.clone(), sid.clone()) } else { (sid.clone(), r.clone()) };
            edges.entry(key).or_insert((r, sid.clone(), 1));
        }
    }

    // Nodes, in a deterministic order.
    let mut nodes: Vec<L3Node> = Vec::with_capacity(1 + routers.len() + anon.len() + sn_nodes.len());
    nodes.push(L3Node {
        id: OBSERVER_ID.into(),
        kind: L3NodeKind::Observer,
        label: "observer".into(),
        addresses: vec![],
        site: None,
        epistemic: Epistemic::Observed,
        betweenness: None,
        articulation: false,
        hosts: None,
    });
    for (id, info) in &routers {
        let hint_name = info.addresses.iter().find_map(|a| ip_hints.get(a.as_str()).and_then(|h| h.router_key.clone()));
        let site = info.addresses.iter().find_map(|a| ip_hints.get(a.as_str()).and_then(|h| h.site.clone()));
        let mut addresses: Vec<String> = info.addresses.iter().cloned().collect();
        addresses.sort_by_key(|a| parse_ip(a).map(u32::from).unwrap_or(u32::MAX));
        let label = info.name.clone().or(hint_name).or_else(|| addresses.first().cloned()).unwrap_or_else(|| id.clone());
        nodes.push(L3Node {
            id: id.clone(),
            kind: L3NodeKind::Router,
            label,
            addresses,
            site,
            epistemic: Epistemic::Inferred,
            betweenness: None,
            articulation: false,
            hosts: None,
        });
    }
    for id in &anon {
        let ttl = id.rsplit('-').next().unwrap_or("?");
        nodes.push(L3Node {
            id: id.clone(),
            kind: L3NodeKind::Anonymous,
            label: format!("* (ttl {ttl})"),
            addresses: vec![],
            site: None,
            epistemic: Epistemic::Inferred,
            betweenness: None,
            articulation: false,
            hosts: None,
        });
    }
    for (id, s) in &sn_nodes {
        nodes.push(L3Node {
            id: id.clone(),
            kind: L3NodeKind::Subnet,
            label: match &s.role {
                Some(r) => format!("{} ({r})", s.cidr),
                None => s.cidr.clone(),
            },
            addresses: s.members.clone(),
            site: s.site.clone(),
            epistemic: s.epistemic,
            betweenness: None,
            articulation: false,
            hosts: Some(s.responsive_hosts.max(s.members.len() as u32)),
        });
    }
    let index: HashMap<&str, usize> = nodes.iter().enumerate().map(|(i, n)| (n.id.as_str(), i)).collect();

    let mut edge_list: Vec<L3Edge> = edges
        .into_values()
        .filter(|(f, t, _)| index.contains_key(f.as_str()) && index.contains_key(t.as_str()))
        .map(|(from, to, observations)| {
            let kind = if to.starts_with("sn:") || from.starts_with("sn:") { L3EdgeKind::Serves } else { L3EdgeKind::NextHop };
            L3Edge { from, to, kind, observations, bridge: false, epistemic: Epistemic::Inferred }
        })
        .collect();
    edge_list.sort_by(|a, b| (&a.from, &a.to).cmp(&(&b.from, &b.to)));

    let n = nodes.len();
    let edge_pairs: Vec<(usize, usize)> = edge_list.iter().map(|e| (index[e.from.as_str()], index[e.to.as_str()])).collect();
    drop(index);
    let g = Graph::from_edges(n, false, edge_pairs.iter().map(|&(u, v)| (u, v, 1.0)));
    let (bc, sampled, pivots) = if n <= EXACT_BETWEENNESS_MAX_NODES {
        (nc_graph::betweenness_centrality(&g, true), false, None)
    } else {
        let k = n.min(BETWEENNESS_PIVOTS);
        (nc_graph::betweenness_sampled(&g, k, seed, true), true, Some(k as u32))
    };
    for (node, b) in nodes.iter_mut().zip(bc) {
        node.betweenness = Some(b);
    }
    for v in nc_graph::articulation_points(&g) {
        nodes[v].articulation = true;
    }
    let bridges: HashSet<(usize, usize)> = nc_graph::bridges(&g).into_iter().collect();
    for (e, &(u, v)) in edge_list.iter_mut().zip(&edge_pairs) {
        e.bridge = bridges.contains(&(u.min(v), u.max(v)));
    }
    L3Graph { nodes, edges: edge_list, betweenness_sampled: sampled, pivots }
}

// ---------------------------------------------------------------------------------------------------------
// What-if
// ---------------------------------------------------------------------------------------------------------

fn bfs_reach(adj: &[Vec<usize>], src: Option<usize>, skip_node: &dyn Fn(usize) -> bool, skip_edge: &dyn Fn(usize, usize) -> bool) -> Vec<bool> {
    let mut seen = vec![false; adj.len()];
    let Some(s) = src else { return seen };
    if skip_node(s) {
        return seen;
    }
    seen[s] = true;
    let mut q = VecDeque::from([s]);
    while let Some(u) = q.pop_front() {
        for &v in &adj[u] {
            if !seen[v] && !skip_node(v) && !skip_edge(u, v) {
                seen[v] = true;
                q.push_back(v);
            }
        }
    }
    seen
}

/// Node index by id, undirected adjacency lists, and the edge list as (min, max) index pairs.
type GraphIndex<'a> = (HashMap<&'a str, usize>, Vec<Vec<usize>>, Vec<(usize, usize)>);

fn graph_index(graph: &L3Graph) -> GraphIndex<'_> {
    let index: HashMap<&str, usize> = graph.nodes.iter().enumerate().map(|(i, n)| (n.id.as_str(), i)).collect();
    let mut adj = vec![Vec::new(); graph.nodes.len()];
    let mut pairs = Vec::with_capacity(graph.edges.len());
    for e in &graph.edges {
        if let (Some(&u), Some(&v)) = (index.get(e.from.as_str()), index.get(e.to.as_str()))
            && u != v
        {
            adj[u].push(v);
            adj[v].push(u);
            pairs.push((u.min(v), u.max(v)));
        }
    }
    (index, adj, pairs)
}

/// Remove the requested nodes and edges, then report what lost its path to the observer. Simulated.
///
/// `cut_off` lists nodes that were reachable from the observer before and are not now (removed nodes
/// themselves are not listed). Subnet and host counts include removed subnet nodes. `reachable_share` is
/// the share of hosts reachable before that are still reachable.
pub fn what_if(graph: &L3Graph, req: &WhatIfRequest) -> WhatIfResult {
    let (index, adj, pairs) = graph_index(graph);
    let n = graph.nodes.len();
    let mut notes = vec![
        "L3 projection only: L2 redundancy (parallel switch paths, LACP, first-hop redundancy) is invisible, so the real impact may be smaller."
            .to_string(),
    ];
    let mut removed = vec![false; n];
    for id in &req.remove_nodes {
        match index.get(id.as_str()) {
            Some(&i) => removed[i] = true,
            None => notes.push(format!("unknown node {id} ignored")),
        }
    }
    let mut cut_edges: HashSet<(usize, usize)> = HashSet::new();
    for (a, b) in &req.remove_edges {
        match (index.get(a.as_str()), index.get(b.as_str())) {
            (Some(&u), Some(&v)) => {
                cut_edges.insert((u.min(v), u.max(v)));
            }
            _ => notes.push(format!("unknown edge {a} - {b} ignored")),
        }
    }
    let obs = index.get(OBSERVER_ID).copied();
    if obs.is_none() {
        notes.push("the graph has no observer node; nothing is reachable".into());
    }
    let before = bfs_reach(&adj, obs, &|_| false, &|_, _| false);
    let after = bfs_reach(&adj, obs, &|v| removed[v], &|u, v| cut_edges.contains(&(u.min(v), u.max(v))));

    let mut cut_off: Vec<String> = Vec::new();
    let (mut cut_sn, mut cut_hosts, mut base_hosts, mut kept_hosts) = (0u32, 0u32, 0u64, 0u64);
    for (i, node) in graph.nodes.iter().enumerate() {
        if !before[i] {
            continue;
        }
        let lost = !after[i];
        if lost && !removed[i] {
            cut_off.push(node.id.clone());
        }
        if node.kind == L3NodeKind::Subnet {
            let h = node.hosts.unwrap_or(0);
            base_hosts += u64::from(h);
            if lost {
                cut_sn += 1;
                cut_hosts = cut_hosts.saturating_add(h);
            } else {
                kept_hosts += u64::from(h);
            }
        }
    }
    cut_off.sort();
    let reachable_share = if base_hosts == 0 { if cut_sn == 0 { 1.0 } else { 0.0 } } else { kept_hosts as f64 / base_hosts as f64 };

    // Articulation points before and after.
    let g_before = Graph::from_edges(n, false, pairs.iter().map(|&(u, v)| (u, v, 1.0)));
    let ap_before: HashSet<usize> = nc_graph::articulation_points(&g_before).into_iter().collect();
    let keep: Vec<usize> = (0..n).filter(|&i| !removed[i]).collect();
    let mut compact = vec![usize::MAX; n];
    for (k, &i) in keep.iter().enumerate() {
        compact[i] = k;
    }
    let g_after = Graph::from_edges(
        keep.len(),
        false,
        pairs.iter().filter(|&&(u, v)| !removed[u] && !removed[v] && !cut_edges.contains(&(u, v))).map(|&(u, v)| (compact[u], compact[v], 1.0)),
    );
    let mut new_articulation: Vec<String> = nc_graph::articulation_points(&g_after)
        .into_iter()
        .map(|k| keep[k])
        .filter(|i| !ap_before.contains(i))
        .map(|i| graph.nodes[i].id.clone())
        .collect();
    new_articulation.sort();
    if !new_articulation.is_empty() {
        notes.push(format!("{} new single point(s) of failure after the removal", new_articulation.len()));
    }
    WhatIfResult {
        request: req.clone(),
        cut_off,
        cut_off_subnets: cut_sn,
        cut_off_hosts: cut_hosts,
        reachable_share,
        new_articulation,
        epistemic: Epistemic::Simulated,
        notes,
    }
}

// ---------------------------------------------------------------------------------------------------------
// Aggregation tree
// ---------------------------------------------------------------------------------------------------------

/// The site → subnet → host tree. Sites come from hints first, then fall back to the distribution router a
/// subnet hangs off ("site:<router label>"); otherwise "site:unassigned". Host rows are included only when
/// `include_hosts`.
///
/// Hint order: the subnet's own site, then range hints covering it, then the majority site of per-address
/// hints for its members. The router fallback walks from the subnet towards the observer (BFS tree) and
/// takes the first router that serves at least two subnets.
pub fn aggregate(graph: &L3Graph, subnets: &[InferredSubnet], hints: &[NameHint], include_hosts: bool) -> Vec<AggregateEntry> {
    let (index, adj, _) = graph_index(graph);
    let ip_hints = ip_hint_index(hints);
    let ranges = RangeIndex::new(hints);
    let n = graph.nodes.len();

    // Serving router per subnet and served counts per router.
    let mut server_of: HashMap<usize, usize> = HashMap::new();
    let mut served: Vec<u32> = vec![0; n];
    for e in &graph.edges {
        if e.kind != L3EdgeKind::Serves {
            continue;
        }
        if let (Some(&u), Some(&v)) = (index.get(e.from.as_str()), index.get(e.to.as_str())) {
            let (r, s) = if graph.nodes[v].kind == L3NodeKind::Subnet { (u, v) } else { (v, u) };
            server_of.entry(s).or_insert(r);
            served[r] += 1;
        }
    }
    // BFS parents from the observer.
    let mut parent = vec![usize::MAX; n];
    if let Some(&o) = index.get(OBSERVER_ID) {
        let mut seen = vec![false; n];
        seen[o] = true;
        let mut q = VecDeque::from([o]);
        while let Some(u) = q.pop_front() {
            for &v in &adj[u] {
                if !seen[v] {
                    seen[v] = true;
                    parent[v] = u;
                    q.push_back(v);
                }
            }
        }
    }
    let router_site = |s_idx: usize| -> Option<(String, usize)> {
        let mut cur = server_of.get(&s_idx).copied().or_else(|| (parent[s_idx] != usize::MAX).then_some(parent[s_idx]))?;
        for _ in 0..256 {
            let node = &graph.nodes[cur];
            if node.kind == L3NodeKind::Observer {
                return None;
            }
            if node.kind == L3NodeKind::Router && served[cur] >= 2 {
                return Some((node.label.clone(), cur));
            }
            if parent[cur] == usize::MAX {
                return None;
            }
            cur = parent[cur];
        }
        None
    };

    struct SiteAcc<'a> {
        subnets: Vec<&'a InferredSubnet>,
        routers: BTreeSet<usize>,
    }
    let mut sites: BTreeMap<String, SiteAcc> = BTreeMap::new();
    let mut seen_ids: HashSet<&str> = HashSet::new();
    for s in subnets {
        if !seen_ids.insert(s.id.as_str()) {
            continue;
        }
        let cidr = Ipv4Cidr::parse(&s.cidr);
        let node_idx = index.get(s.id.as_str()).copied();
        let mut site = s.site.clone().or_else(|| cidr.as_ref().and_then(|c| ranges.site_role(c).0));
        if site.is_none() {
            let mut count: BTreeMap<&str, u32> = BTreeMap::new();
            for m in &s.members {
                if let Some(st) = ip_hints.get(m.as_str()).and_then(|h| h.site.as_deref()) {
                    *count.entry(st).or_default() += 1;
                }
            }
            site = count.iter().max_by(|a, b| a.1.cmp(b.1).then(b.0.cmp(a.0))).map(|(s, _)| s.to_string());
        }
        let mut via_router = None;
        if site.is_none()
            && let Some((label, r)) = node_idx.and_then(router_site)
        {
            site = Some(label);
            via_router = Some(r);
        }
        let key = site.unwrap_or_else(|| "unassigned".into());
        let acc = sites.entry(key).or_insert_with(|| SiteAcc { subnets: Vec::new(), routers: BTreeSet::new() });
        acc.subnets.push(s);
        if let Some(r) = node_idx.and_then(|i| server_of.get(&i)) {
            acc.routers.insert(*r);
        }
        acc.routers.extend(via_router);
    }

    let mut out = Vec::new();
    for (name, acc) in sites {
        let site_id = format!("site:{name}");
        let mut roles: BTreeMap<String, u32> = BTreeMap::new();
        let mut hosts = 0u32;
        let mut rows = Vec::new();
        let mut subs = acc.subnets;
        subs.sort_by_key(|s| Ipv4Cidr::parse(&s.cidr));
        for s in subs {
            let role = s.role.clone().or_else(|| Ipv4Cidr::parse(&s.cidr).and_then(|c| ranges.site_role(&c).1));
            let h = s.responsive_hosts.max(s.members.len() as u32);
            hosts = hosts.saturating_add(h);
            let mut sroles = BTreeMap::new();
            if let Some(r) = &role {
                *roles.entry(r.clone()).or_default() += 1;
                sroles.insert(r.clone(), 1);
            }
            let node_idx = index.get(s.id.as_str()).copied();
            rows.push(AggregateEntry {
                id: s.id.clone(),
                parent: Some(site_id.clone()),
                kind: AggregateKind::Subnet,
                label: match &role {
                    Some(r) => format!("{} ({r})", s.cidr),
                    None => s.cidr.clone(),
                },
                cidr: Some(s.cidr.clone()),
                subnets: 1,
                hosts: h,
                routers: u32::from(node_idx.is_some_and(|i| server_of.contains_key(&i))),
                roles: sroles,
                epistemic: s.epistemic,
            });
            if include_hosts {
                let mut members: Vec<&String> = s.members.iter().collect();
                members.sort_by_key(|m| parse_ip(m).map(u32::from).unwrap_or(u32::MAX));
                for m in members {
                    let hint = ip_hints.get(m.as_str());
                    let label = hint.map(|h| h.raw.clone()).filter(|r| !r.is_empty()).unwrap_or_else(|| m.clone());
                    let mut hroles = BTreeMap::new();
                    if let Some(dr) = hint.and_then(|h| h.device_role.clone()) {
                        hroles.insert(dr, 1);
                    }
                    rows.push(AggregateEntry {
                        id: format!("host:{m}"),
                        parent: Some(s.id.clone()),
                        kind: AggregateKind::Host,
                        label,
                        cidr: None,
                        subnets: 0,
                        hosts: 1,
                        routers: 0,
                        roles: hroles,
                        epistemic: Epistemic::Observed,
                    });
                }
            }
        }
        out.push(AggregateEntry {
            id: site_id,
            parent: None,
            kind: AggregateKind::Site,
            label: name,
            cidr: None,
            subnets: rows.iter().filter(|r| r.kind == AggregateKind::Subnet).count() as u32,
            hosts,
            routers: acc.routers.len() as u32,
            roles,
            epistemic: Epistemic::Inferred,
        });
        out.extend(rows);
    }
    out
}

// ---------------------------------------------------------------------------------------------------------
// Pipeline
// ---------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub struct PipelineConfig {
    pub trace: TraceConfig,
    pub tracenet: TraceNetConfig,
    pub sampler: SamplerConfig,
    pub alias: AliasConfig,
    /// Rounds of IP-ID sampling per alias candidate (0 = skip IP-ID).
    pub ipid_rounds: u32,
    /// Cap on candidate addresses for IP-ID alias tests.
    pub max_alias_candidates: usize,
    /// Share of the budget reserved for tracing (the rest goes to liveness sampling and TraceNET).
    pub trace_share: f64,
}

impl Default for PipelineConfig {
    fn default() -> Self {
        Self {
            trace: TraceConfig::default(),
            tracenet: TraceNetConfig::default(),
            sampler: SamplerConfig::default(),
            alias: AliasConfig::default(),
            ipid_rounds: 8,
            max_alias_candidates: 2000,
            trace_share: 0.5,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct PipelineInput {
    /// Authorized CIDRs to map (already checked by the caller).
    pub scope: Vec<String>,
    pub budget: SamplingBudget,
    /// PAC / AD range hints gathered up front (rDNS is fetched by the pipeline via `NameSource`).
    pub range_hints: Vec<NameHint>,
    pub seed: u64,
    pub at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PipelineOutput {
    pub traces: Vec<L3Trace>,
    pub subnets: Vec<InferredSubnet>,
    pub aliases: Vec<AliasSet>,
    pub graph: L3Graph,
    pub hints: Vec<NameHint>,
    pub tree: Vec<AggregateEntry>,
    pub sampling: SamplingStats,
    pub ipid_counters: std::collections::BTreeMap<String, IpIdCounter>,
    pub notes: Vec<String>,
}

/// Wraps a prober with a hard cap on probes sent through it (relative to when the wrapper was made).
struct Capped<'a> {
    inner: &'a mut dyn Prober,
    start: u64,
    cap: u64,
}

impl<'a> Capped<'a> {
    fn new(inner: &'a mut dyn Prober, cap: u64) -> Self {
        let start = inner.probes_sent();
        Self { inner, start, cap }
    }
    fn used(&self) -> u64 {
        self.inner.probes_sent().saturating_sub(self.start)
    }
}

impl Prober for Capped<'_> {
    fn probe(&mut self, dst: Ipv4Addr, ttl: u8) -> Option<ProbeReply> {
        if self.exhausted() {
            return None;
        }
        self.inner.probe(dst, ttl)
    }
    fn exhausted(&self) -> bool {
        self.inner.exhausted() || self.used() >= self.cap
    }
    fn probes_sent(&self) -> u64 {
        self.inner.probes_sent()
    }
}

struct Progress<'a> {
    f: &'a mut dyn FnMut(&str, u64),
    phase: String,
    last: u64,
}

impl Progress<'_> {
    fn phase(&mut self, phase: &str, sent: u64) {
        if self.phase != phase {
            self.phase = phase.to_string();
            self.last = sent;
            (self.f)(phase, sent);
        }
    }
    fn tick(&mut self, sent: u64) {
        if sent >= self.last + 100 {
            self.last = sent;
            (self.f)(&self.phase, sent);
        }
    }
}

/// Subnets found so far, for "is this address already inside one?" checks in O(33).
#[derive(Default)]
struct SubnetIndex {
    by_prefix: Vec<HashMap<u32, usize>>,
}

impl SubnetIndex {
    fn new() -> Self {
        Self { by_prefix: (0..=32).map(|_| HashMap::new()).collect() }
    }
    fn insert(&mut self, c: Ipv4Cidr, i: usize) {
        self.by_prefix[usize::from(c.prefix)].entry(u32::from(c.base)).or_insert(i);
    }
    /// The tightest indexed subnet containing `ip`.
    fn find(&self, ip: Ipv4Addr) -> Option<usize> {
        (0..=32u8).rev().find_map(|pf| self.by_prefix[usize::from(pf)].get(&u32::from(Ipv4Cidr::of(ip, pf).base)).copied())
    }
}

/// Scopes of at most this many /24 blocks are focused whole, without a route survey.
const FOCUS_ALL_MAX_BLOCKS: u64 = 4096;
/// Share of the budget the route survey may use.
const SURVEY_SHARE: f64 = 0.15;
/// Most /16s traced by the route survey (larger scopes are sampled with a stride).
const SURVEY_MAX_16: u64 = 4096;
/// Probe cap of TraceNET around a router interface (transit links are /31 or /30).
const TRANSIT_TRACENET_PROBES: u32 = 16;

/// A conventional gateway address (.1 or .254 of its /24): likely a router interface, a poor TraceNET pivot.
fn is_gateway_octet(ip: Ipv4Addr) -> bool {
    matches!(ip.octets()[3], 1 | 254)
}

/// Queue the new Time Exceeded hops of a trace for transit-mode TraceNET (`seen` = router interfaces).
fn queue_transit(t: &L3Trace, q: &mut VecDeque<(Ipv4Addr, u8, Option<Ipv4Addr>)>, seen: &mut HashSet<u32>) {
    for (i, h) in t.hops.iter().enumerate() {
        if h.kind != Some(ReplyKind::TimeExceeded) {
            continue;
        }
        let Some(a) = h.from.as_deref().and_then(parse_ip) else { continue };
        if seen.insert(u32::from(a)) {
            let ingress = i.checked_sub(1).map(|j| &t.hops[j]).filter(|ph| ph.ttl + 1 == h.ttl).and_then(|ph| ph.from.as_deref()).and_then(parse_ip);
            q.push_back((a, h.ttl, ingress));
        }
    }
}

/// One surveyed /16: the /16, whether its trace reached or drew an Unreachable, and its last responsive hop
/// (ttl, address).
type SurveySig = (Ipv4Cidr, bool, Option<(u8, String)>);

struct Survey {
    /// Regions to focus, observer's first.
    focus: Vec<Ipv4Cidr>,
    traces: Vec<L3Trace>,
    probes: u64,
    surveyed: usize,
    routed: usize,
}

/// Route survey of a large scope. Small scopes (≤ 4,096 /24s) and scope CIDRs of /16 or longer are focused
/// whole. Larger CIDRs are cut into /16s and one short trace (gap limit 2, no retries) goes to x.y.0.1 of
/// each:
/// - most unused /16s follow the default route and die at the same last responsive hop (often a firewall
///   that drops them), so that last hop and its depth form the *default signature*;
/// - a /16 whose trace reaches its target, draws an Unreachable, or ends at a different or deeper last hop
///   has a route of its own: it is focused;
/// - the /16s of first-hop addresses (the observer's own network) are focused first.
///
/// The traces with any answer are kept (they show the core of the routed graph).
fn route_survey(p: &mut dyn Prober, scope: &[Ipv4Cidr], at: DateTime<Utc>, max_ttl: u8) -> Survey {
    let blocks: u64 = scope.iter().map(|c| if c.prefix >= 24 { 1 } else { 1u64 << (24 - u32::from(c.prefix)) }).sum();
    let mut sv = Survey { focus: Vec::new(), traces: Vec::new(), probes: 0, surveyed: 0, routed: 0 };
    if blocks <= FOCUS_ALL_MAX_BLOCKS {
        sv.focus = scope.to_vec();
        return sv;
    }
    let mut direct = Vec::new();
    let mut sixteens: Vec<Ipv4Cidr> = Vec::new();
    let total16: u64 = scope.iter().filter(|c| c.prefix < 16).map(|c| 1u64 << (16 - u32::from(c.prefix))).sum();
    let stride = total16.div_ceil(SURVEY_MAX_16).max(1);
    let mut k = 0u64;
    for c in scope {
        if c.prefix >= 16 {
            direct.push(*c);
            continue;
        }
        for j in 0..(1u64 << (16 - u32::from(c.prefix))) {
            if k.is_multiple_of(stride) {
                sixteens.push(Ipv4Cidr { base: Ipv4Addr::from(u32::from(c.base) + ((j as u32) << 16)), prefix: 16 });
            }
            k += 1;
        }
    }
    let start = p.probes_sent();
    let tcfg = TraceConfig { max_ttl, gap_limit: 3, retries: 0, first_ttl: 1 };
    let mut sigs: Vec<SurveySig> = Vec::new();
    let mut first_hops: BTreeSet<Ipv4Cidr> = BTreeSet::new();
    for s in &sixteens {
        if p.exhausted() {
            break;
        }
        let t = trace(p, Ipv4Addr::from(u32::from(s.base) + 1), at, &tcfg);
        sv.surveyed += 1;
        let own = t.reached || t.hops.iter().any(|h| h.kind == Some(ReplyKind::Unreachable));
        let last = t.hops.iter().rev().find_map(|h| h.from.clone().map(|f| (h.ttl, f)));
        for h in &t.hops {
            if h.ttl == 1
                && let Some(a) = h.from.as_deref().and_then(parse_ip)
            {
                first_hops.insert(Ipv4Cidr::of(a, 16));
            }
        }
        sigs.push((*s, own, last));
        if t.hops.iter().any(|h| h.from.is_some()) {
            sv.traces.push(t);
        }
    }
    sv.probes = p.probes_sent().saturating_sub(start);
    // Default signature: the commonest depth of the last responsive hop among traces that did not reach, and
    // every last-hop address shared by several /16s (equal-cost paths split the default route over several
    // ingress addresses of the same router; a routed /16 ends at its own router).
    let mut depth: BTreeMap<u8, u32> = BTreeMap::new();
    let mut addr_n: HashMap<&str, u32> = HashMap::new();
    for (_, own, last) in &sigs {
        if let (false, Some((ttl, a))) = (own, last) {
            *depth.entry(*ttl).or_default() += 1;
            *addr_n.entry(a.as_str()).or_default() += 1;
        }
    }
    let default_depth = depth.iter().max_by(|a, b| a.1.cmp(b.1).then(b.0.cmp(a.0))).map(|(d, _)| *d);
    let common = (sigs.len() as u32 / 50).max(3);
    let silent_n = sigs.iter().filter(|(_, own, last)| !own && last.is_none()).count() as u32;
    let in_scope = |c: &Ipv4Cidr| scope.iter().any(|s| s.covers(c) || c.covers(s));
    for c in &first_hops {
        if in_scope(c) && !sv.focus.contains(c) {
            sv.focus.push(*c);
        }
    }
    for (c, own, last) in &sigs {
        let routed = *own
            || match (default_depth, last) {
                (Some(dd), Some((t, a))) => *t > dd || (*t == dd && addr_n.get(a.as_str()).copied().unwrap_or(0) < common),
                (None, Some(_)) => true,
                // Not one answer while unused space shows routers: the route ends at (anonymous) first hops,
                // as for the observer's own network behind an anonymous gateway.
                // Only when such traces are rare (rate limiting or loss would make them common).
                (Some(_), None) => silent_n <= common.max(2),
                (None, None) => false,
            };
        if routed {
            sv.routed += 1;
            if !sv.focus.contains(c) {
                sv.focus.push(*c);
            }
        }
    }
    sv.focus.extend(direct);
    sv
}

/// Traces per /24 at most (the second only when the first left live hosts outside every found subnet).
const MAX_TRACES_PER_BLOCK: u8 = 2;
/// Liveness batch size handed out by the sampler per round.
const LIVENESS_BATCH: usize = 256;
/// Share of the non-trace budget TraceNET may use (the rest stays with liveness sampling).
const TRACENET_SHARE_OF_REST: f64 = 0.5;
/// Share of the budget held back for IP-ID sampling when an IP-ID source is present.
const IPID_RESERVE_SHARE: f64 = 0.1;

/// The pipeline: sample the address space likeliest-first, then trace live targets, run TraceNET around
/// new hops, gather rDNS hints, resolve aliases, build the graph, and aggregate.
/// `progress(phase, probes_sent)` is called often. It never sends more than `input.budget.max_probes`.
///
/// Discovery is locality-first:
/// 1. a route survey (large scopes only, ≤ 15% of the budget) focuses the sampler on the /16s that have a
///    route of their own and on the observer's own network (see `route_survey`);
/// 2. liveness echoes come from the sampler (gateways of focused blocks, the site address-plan template,
///    sweeps of live blocks without a subnet first, a small blind exploration share);
/// 3. a live host that is neither a conventional gateway address nor a known router interface is traced
///    (one per /24, a second if the first left the block unmapped); LAN-mode TraceNET runs around it with
///    the live addresses found nearby, transit-mode TraceNET around new router hops;
/// 4. rDNS, IP-ID alias sampling, alias resolution, subnet merge (live hosts folded in), graph, tree.
///
/// Budget accounting: every call through the prober is counted against `max_probes` by a hard-capped
/// wrapper (counted from the prober's `probes_sent` at the start of the run). An IP-ID sample that does
/// not show in the prober's count (passive capture) is charged one probe. Traces (the survey included) may
/// use at most `trace_share` of the budget and TraceNET at most half of the rest; when an IP-ID source is
/// present, a small share is held back for it.
pub fn run_pipeline(
    p: &mut dyn Prober,
    ipid: Option<&mut dyn IpIdSource>,
    names: Option<&mut dyn NameSource>,
    input: &PipelineInput,
    cfg: &PipelineConfig,
    progress: &mut dyn FnMut(&str, u64),
) -> PipelineOutput {
    let max = input.budget.max_probes;
    let mut prog = Progress { f: progress, phase: String::new(), last: 0 };
    let mut notes: Vec<String> = Vec::new();
    let mut bp = Capped::new(p, max);
    prog.phase("planning", 0);

    let mut sampler = match Sampler::new(&input.scope, &input.range_hints, input.budget.clone(), cfg.sampler.clone(), input.seed) {
        Ok(s) => Some(s),
        Err(e) => {
            notes.push(format!("sampling not started: {e}"));
            None
        }
    };

    let use_ipid = ipid.is_some() && cfg.ipid_rounds > 0;
    let ipid_reserve = if use_ipid {
        ((max as f64 * IPID_RESERVE_SHARE) as u64).min((cfg.max_alias_candidates as u64).saturating_mul(u64::from(cfg.ipid_rounds)))
    } else {
        0
    };
    let discovery_cap = max - ipid_reserve;
    let trace_cap = ((max as f64) * cfg.trace_share.clamp(0.0, 1.0)).floor() as u64;
    let tracenet_cap = ((discovery_cap.saturating_sub(trace_cap)) as f64 * TRACENET_SHARE_OF_REST).floor() as u64;

    let mut traces: Vec<L3Trace> = Vec::new();
    let mut found: Vec<InferredSubnet> = Vec::new();
    let mut found_idx = SubnetIndex::new();
    let mut alive_hosts: Vec<Ipv4Addr> = Vec::new();
    let mut traced_blocks: HashMap<u32, u8> = HashMap::new();
    let mut seen_hops: HashSet<u32> = HashSet::new();
    let (mut liveness_used, mut trace_used, mut tracenet_used) = (0u64, 0u64, 0u64);
    let mut trace_share_hit = false;

    let mut alive_set: BTreeSet<u32> = BTreeSet::new();
    if let Some(sampler) = sampler.as_mut() {
        // Route survey: where in a large scope does anything live? Then focus the sampler there.
        let scope: Vec<Ipv4Cidr> = input.scope.iter().filter(|s| !s.contains(':')).filter_map(|s| Ipv4Cidr::parse(s)).collect();
        let survey_budget = ((max as f64 * SURVEY_SHARE) as u64).min(trace_cap).min(discovery_cap);
        let sv = {
            let mut sub = Capped::new(&mut bp, survey_budget);
            route_survey(&mut sub, &scope, input.at, cfg.trace.max_ttl)
        };
        trace_used += sv.probes;
        sampler.charge(sv.probes);
        // Router interfaces seen as transit hops (never TraceNET LAN pivots) and the transit TraceNET queue.
        let mut transit_q: VecDeque<(Ipv4Addr, u8, Option<Ipv4Addr>)> = VecDeque::new();
        for t in &sv.traces {
            queue_transit(t, &mut transit_q, &mut seen_hops);
        }
        traces.extend(sv.traces);
        let mut focused = 0u32;
        for c in &sv.focus {
            focused += sampler.focus(c);
        }
        if sv.surveyed > 0 {
            notes.push(format!(
                "route survey: {} /16(s) traced ({} probes); {} with a distinct route or the observer's own; {} block(s) focused",
                sv.surveyed, sv.probes, sv.routed, focused
            ));
        }
        let transit_cfg = TraceNetConfig {
            conventional_prefix: None,
            max_probes_per_subnet: cfg.tracenet.max_probes_per_subnet.min(TRANSIT_TRACENET_PROBES),
            ..cfg.tracenet.clone()
        };
        prog.phase("tracing", bp.used());
        'discovery: loop {
            // TraceNET around queued router hops (transit links).
            while let Some((a, ttl, ingress)) = transit_q.pop_front() {
                if found_idx.find(a).is_some() {
                    continue;
                }
                let tn_left = tracenet_cap.saturating_sub(tracenet_used).min(discovery_cap.saturating_sub(bp.used()));
                if tn_left < 2 {
                    transit_q.clear();
                    break;
                }
                let before = bp.used();
                let s = {
                    let mut sub = Capped::new(&mut bp, tn_left);
                    tracenet(&mut sub, a, ttl, ingress, &transit_cfg)
                };
                let spent = bp.used() - before;
                tracenet_used += spent;
                sampler.charge(spent);
                if let Some(s) = s {
                    if let Some(c) = Ipv4Cidr::parse(&s.cidr) {
                        found_idx.insert(c, found.len());
                    }
                    sampler.add_subnet(&s);
                    found.push(s);
                }
                prog.tick(bp.used());
            }
            if bp.exhausted() || bp.used() >= discovery_cap || sampler.done() {
                break;
            }
            let batch = sampler.next_batch(LIVENESS_BATCH);
            if batch.is_empty() {
                break;
            }
            let mut to_trace: Vec<Ipv4Addr> = Vec::new();
            for (ip, _) in batch {
                if bp.exhausted() || bp.used() >= discovery_cap {
                    break 'discovery;
                }
                let before = bp.used();
                let r = bp.probe(ip, cfg.trace.max_ttl);
                let spent = bp.used() - before;
                if spent == 0 && r.is_none() {
                    // Refused: nothing was sent.
                    break 'discovery;
                }
                liveness_used += spent;
                let alive = matches!(r.as_ref().map(|r| r.kind), Some(ReplyKind::EchoReply));
                sampler.record(ip, alive);
                if alive {
                    alive_hosts.push(ip);
                    alive_set.insert(u32::from(ip));
                    // Pivot choice: a live host that is not a conventional gateway address nor a known router
                    // interface (a gateway sits one hop closer than its hosts, so TraceNET around it finds
                    // nothing). One trace per /24, a second one if the first left the block unmapped.
                    if !is_gateway_octet(ip) && !seen_hops.contains(&u32::from(ip)) && found_idx.find(ip).is_none() {
                        let n = traced_blocks.entry(u32::from(ip) >> 8).or_insert(0);
                        if *n < MAX_TRACES_PER_BLOCK {
                            *n += 1;
                            to_trace.push(ip);
                        }
                    }
                }
                prog.tick(bp.used());
            }
            for dst in to_trace {
                if found_idx.find(dst).is_some() {
                    continue;
                }
                let budget_left = discovery_cap.saturating_sub(bp.used());
                let trace_left = trace_cap.saturating_sub(trace_used).min(budget_left);
                if trace_left == 0 {
                    trace_share_hit = true;
                    break;
                }
                let t = {
                    let mut sub = Capped::new(&mut bp, trace_left);
                    trace(&mut sub, dst, input.at, &cfg.trace)
                };
                let spent = u64::from(t.probes);
                trace_used += spent;
                sampler.charge(spent);
                prog.tick(bp.used());
                queue_transit(&t, &mut transit_q, &mut seen_hops);

                // LAN-mode TraceNET around the destination host, with the live addresses found nearby.
                let last = t.hops.last().filter(|h| t.reached && h.kind == Some(ReplyKind::EchoReply) && h.from.as_deref() == Some(t.dst.as_str()));
                if let Some(h) = last
                    && found_idx.find(dst).is_none()
                {
                    let tn_left = tracenet_cap.saturating_sub(tracenet_used).min(discovery_cap.saturating_sub(bp.used()));
                    if tn_left >= 2 {
                        let n = t.hops.len();
                        let ingress =
                            (n >= 2).then(|| &t.hops[n - 2]).filter(|ph| ph.ttl + 1 == h.ttl).and_then(|ph| ph.from.as_deref()).and_then(parse_ip);
                        let win = Ipv4Cidr::of(dst, cfg.tracenet.min_prefix.clamp(1, 31));
                        let known: Vec<Ipv4Addr> =
                            alive_set.range(u32::from(win.first())..=u32::from(win.last())).map(|&x| Ipv4Addr::from(x)).collect();
                        let before = bp.used();
                        let s = {
                            let mut sub = Capped::new(&mut bp, tn_left);
                            tracenet_with(&mut sub, dst, h.ttl, ingress, &cfg.tracenet, &known)
                        };
                        let spent = bp.used() - before;
                        tracenet_used += spent;
                        sampler.charge(spent);
                        if let Some(s) = s {
                            if let Some(c) = Ipv4Cidr::parse(&s.cidr) {
                                found_idx.insert(c, found.len());
                            }
                            sampler.add_subnet(&s);
                            found.push(s);
                        }
                        prog.tick(bp.used());
                    }
                }
                if found_idx.find(dst).is_none() && traced_blocks.get(&(u32::from(dst) >> 8)).is_some_and(|n| *n >= MAX_TRACES_PER_BLOCK) {
                    // Given up on this block: stop favouring its sweeps.
                    sampler.set_covered(dst);
                }
                traces.push(t);
            }
        }
    }
    if trace_share_hit {
        notes.push(format!("tracing stopped at its share of the budget ({:.0}%); some live /24s were not traced", cfg.trace_share * 100.0));
    }
    if bp.inner.exhausted() {
        notes.push("the prober stopped early (budget, scope or cancel); results are partial".into());
    }

    // rDNS hints for router and gateway addresses (no probe cost).
    prog.phase("hints", bp.used());
    let mut hints: Vec<NameHint> = input.range_hints.clone();
    {
        let mut addrs: BTreeSet<u32> = BTreeSet::new();
        for t in &traces {
            for h in &t.hops {
                if h.kind == Some(ReplyKind::TimeExceeded)
                    && let Some(a) = h.from.as_deref().and_then(parse_ip)
                {
                    addrs.insert(u32::from(a));
                }
            }
        }
        for s in &found {
            if let Some(g) = s.gateway.as_deref().and_then(parse_ip) {
                addrs.insert(u32::from(g));
            }
        }
        match names {
            Some(ns) => {
                if addrs.len() > MAX_RDNS_LOOKUPS {
                    notes.push(format!("rDNS capped at {MAX_RDNS_LOOKUPS} of {} router and gateway addresses", addrs.len()));
                }
                let mut named = 0usize;
                for a in addrs.into_iter().take(MAX_RDNS_LOOKUPS) {
                    let ip = Ipv4Addr::from(a);
                    if let Some(name) = ns.reverse(ip)
                        && let Some(h) = crate::hints::parse_rdns(ip, &name)
                    {
                        named += 1;
                        hints.push(h);
                    }
                }
                notes.push(format!("rDNS: {named} useful name(s)"));
            }
            None => notes.push("rDNS skipped: no name source".into()),
        }
    }

    // IP-ID sampling for alias candidates, interleaved across addresses.
    prog.phase("aliases", bp.used());
    let mut samples: Vec<IpIdSample> = Vec::new();
    // Probes charged for IP-ID samples on top of the prober's own count, and samples requested.
    let mut ipid_used = 0u64;
    let mut ipid_sampled = 0u64;
    let ipid_start = bp.used();
    match ipid {
        Some(src) if cfg.ipid_rounds > 0 => {
            let pairs = crate::alias::candidate_pairs(&traces, cfg.max_alias_candidates);
            let mut addrs: Vec<Ipv4Addr> = Vec::new();
            let mut seen: HashSet<Ipv4Addr> = HashSet::new();
            for (a, b) in pairs {
                for x in [a, b] {
                    if addrs.len() < cfg.max_alias_candidates && seen.insert(x) {
                        addrs.push(x);
                    }
                }
            }
            'rounds: for _ in 0..cfg.ipid_rounds {
                for &a in &addrs {
                    if bp.used() + ipid_used >= max || bp.inner.exhausted() {
                        notes.push("IP-ID sampling stopped at the probe budget".into());
                        break 'rounds;
                    }
                    // A sample that went through the same prober shows in `probes_sent`; one that did not
                    // (passive capture) is still charged one probe, conservatively.
                    let before = bp.used();
                    let s = src.sample(a);
                    if bp.used() == before {
                        ipid_used += 1;
                    }
                    ipid_sampled += 1;
                    if let Some(s) = s {
                        samples.push(s);
                    }
                    if ipid_sampled.is_multiple_of(100) {
                        prog.tick(bp.used() + ipid_used);
                    }
                }
            }
            if samples.is_empty() && !addrs.is_empty() {
                notes.push(
                    "IP-IDs unavailable: the IP-ID source returned no samples; aliases rely on point-to-point mates, common source and rDNS names"
                        .into(),
                );
            } else {
                notes.push(format!("IP-ID: {} sample(s) for {} candidate address(es)", samples.len(), addrs.len()));
            }
        }
        Some(_) => notes.push("IP-ID sampling disabled (ipid_rounds = 0)".into()),
        None => notes.push("IP-IDs unavailable: passive capture off; aliases rely on point-to-point mates, common source and rDNS names".into()),
    }
    let (aliases, ipid_counters) = crate::alias::resolve_with_subnets(&samples, &traces, &hints, &found, &cfg.alias);

    // Subnets: TraceNET + point-to-point, merged, then liveness hosts folded in.
    prog.phase("subnets", bp.used() + ipid_used);
    let mut all = found;
    all.extend(point_to_point_subnets(&traces));
    let mut subnets = merge_subnets(all, &hints);
    {
        let mut idx = SubnetIndex::new();
        for (i, s) in subnets.iter().enumerate() {
            if let Some(c) = Ipv4Cidr::parse(&s.cidr) {
                idx.insert(c, i);
            }
        }
        let mut sets: Vec<HashSet<String>> = subnets.iter().map(|s| s.members.iter().cloned().collect()).collect();
        let mut added = vec![0u32; subnets.len()];
        for h in &alive_hosts {
            if let Some(i) = idx.find(*h) {
                let c = Ipv4Cidr::parse(&subnets[i].cidr);
                if c.is_some_and(|c| is_net_or_bcast(&c, *h)) {
                    continue;
                }
                let hs = h.to_string();
                if sets[i].insert(hs.clone()) {
                    subnets[i].responsive_hosts += 1;
                    added[i] += 1;
                    if subnets[i].members.len() < MAX_SUBNET_MEMBERS {
                        subnets[i].members.push(hs);
                    }
                }
            }
        }
        for (s, n) in subnets.iter_mut().zip(added) {
            if n > 0 {
                s.members.sort_by_key(|m| parse_ip(m).map(u32::from).unwrap_or(u32::MAX));
                push_evidence(&mut s.evidence, format!("{n} more responsive host(s) from the liveness sweep fall inside"));
            }
        }
    }

    prog.phase("graph", bp.used() + ipid_used);
    let graph = build_graph(&traces, &subnets, &aliases, &hints, input.seed);
    let tree = aggregate(&graph, &subnets, &hints, false);

    let total = bp.used() + ipid_used;
    let mut sampling = match &sampler {
        Some(s) => s.stats(),
        None => SamplingStats {
            budget: input.budget.clone(),
            probes_sent: 0,
            blocks_total: 0,
            blocks_probed: 0,
            blocks_skipped: 0,
            hosts_found: 0,
            estimated_hosts: None,
            jobs: vec![],
            within_budget: true,
        },
    };
    sampling.probes_sent = total;
    sampling.within_budget = total <= max;
    let pct = if max == 0 { 0.0 } else { total as f64 * 100.0 / max as f64 };
    notes.push(format!(
        "budget: {total} of {max} probes ({pct:.1}%): liveness {liveness_used}, traces {trace_used}, TraceNET {tracenet_used}, IP-ID {} ({ipid_sampled} samples)", bp.used() - ipid_start + ipid_used
    ));
    notes.push(format!(
        "{} trace(s), {} subnet(s), {} alias set(s), {} graph node(s)",
        traces.len(),
        subnets.len(),
        aliases.len(),
        graph.nodes.len()
    ));
    if graph.betweenness_sampled {
        notes.push(format!("betweenness estimated from {} pivots", graph.pivots.unwrap_or(0)));
    }
    prog.phase("done", total);

    PipelineOutput { traces, subnets, aliases, graph, hints, tree, sampling, ipid_counters, notes }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use nc_model::{AliasMethod, HintSource};

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }
    fn at() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 1, 12, 0, 0).unwrap()
    }

    /// One subnet of the fake routed network. `path` lists the ingress addresses of the routers before it
    /// (hop 1 first); `gateway` is the last router's interface on the subnet (distance = path.len()); hosts
    /// sit at distance path.len() + 1.
    struct Lan {
        cidr: Ipv4Cidr,
        path: Vec<Ipv4Addr>,
        gateway: Option<Ipv4Addr>,
        hosts: HashSet<Ipv4Addr>,
    }

    #[derive(Default)]
    struct FakeNet {
        lans: Vec<Lan>,
        silent: HashSet<Ipv4Addr>,
        sent: u64,
        cap: Option<u64>,
        /// Drop the first probe for each (dst, ttl) to exercise retries.
        flaky: bool,
        tried: HashSet<(Ipv4Addr, u8)>,
    }

    impl FakeNet {
        fn lan(&mut self, cidr: &str, path: &[&str], gateway: Option<&str>, hosts: impl IntoIterator<Item = Ipv4Addr>) {
            self.lans.push(Lan {
                cidr: Ipv4Cidr::parse(cidr).unwrap(),
                path: path.iter().map(|p| ip(p)).collect(),
                gateway: gateway.map(ip),
                hosts: hosts.into_iter().collect(),
            });
        }
        fn range(prefix: &str, lo: u8, hi: u8) -> Vec<Ipv4Addr> {
            (lo..=hi).map(|i| ip(&format!("{prefix}.{i}"))).collect()
        }
        /// R1 (10.255.0.1) → R2 (10.0.12.1) → LANs A (10.1.1.0/24) and B (10.1.2.0/24);
        /// R1 → R3 (10.0.13.1) → LAN C (10.2.1.0/24) and R4 (10.0.34.1) → LAN D (10.3.0.0/24).
        fn enterprise() -> Self {
            let mut n = FakeNet::default();
            let (r1, r2, r3, r4) = ("10.255.0.1", "10.0.12.1", "10.0.13.1", "10.0.34.1");
            n.lan("10.255.0.0/30", &[], None, [ip(r1)]);
            n.lan("10.0.12.0/31", &[r1], Some("10.0.12.0"), [ip(r2)]);
            n.lan("10.0.13.0/31", &[r1], Some("10.0.13.0"), [ip(r3)]);
            n.lan("10.0.34.0/31", &[r1, r3], Some("10.0.34.0"), [ip(r4)]);
            n.lan("10.1.1.0/24", &[r1, r2], Some("10.1.1.1"), Self::range("10.1.1", 10, 40));
            n.lan("10.1.2.0/24", &[r1, r2], Some("10.1.2.1"), Self::range("10.1.2", 5, 20));
            n.lan("10.2.1.0/24", &[r1, r3], Some("10.2.1.1"), Self::range("10.2.1", 100, 120));
            n.lan("10.3.0.0/24", &[r1, r3, r4], Some("10.3.0.1"), Self::range("10.3.0", 2, 30));
            n
        }
        fn reply(kind: ReplyKind, from: Ipv4Addr, ttl: u8) -> ProbeReply {
            ProbeReply { kind, from: from.to_string(), rtt_ms: f64::from(ttl), reply_ttl: Some(64 - ttl), ip_id: None }
        }
    }

    impl Prober for FakeNet {
        fn probe(&mut self, dst: Ipv4Addr, ttl: u8) -> Option<ProbeReply> {
            if self.exhausted() || ttl == 0 {
                return None;
            }
            self.sent += 1;
            if self.flaky && self.tried.insert((dst, ttl)) {
                return None;
            }
            let lan = self.lans.iter().filter(|l| l.cidr.contains(dst)).max_by_key(|l| l.cidr.prefix)?;
            let l = lan.path.len();
            let (alive, dist) = if Some(dst) == lan.gateway { (true, l) } else { (lan.hosts.contains(&dst), l + 1) };
            let t = usize::from(ttl);
            if t < dist {
                let hop = lan.path[t - 1];
                return (!self.silent.contains(&hop)).then(|| Self::reply(ReplyKind::TimeExceeded, hop, ttl));
            }
            alive.then(|| Self::reply(ReplyKind::EchoReply, dst, ttl))
        }
        fn exhausted(&self) -> bool {
            self.cap.is_some_and(|c| self.sent >= c)
        }
        fn probes_sent(&self) -> u64 {
            self.sent
        }
    }

    // ----- trace -------------------------------------------------------------------------------------

    #[test]
    fn trace_reaches_destination() {
        let mut n = FakeNet::enterprise();
        let t = trace(&mut n, ip("10.3.0.7"), at(), &TraceConfig::default());
        assert!(t.reached);
        assert_eq!(t.dst_distance, Some(4));
        let froms: Vec<_> = t.hops.iter().map(|h| h.from.clone().unwrap()).collect();
        assert_eq!(froms, ["10.255.0.1", "10.0.13.1", "10.0.34.1", "10.3.0.7"]);
        assert_eq!(t.hops[3].kind, Some(ReplyKind::EchoReply));
        assert_eq!(t.probes, 4);
        assert_eq!(n.probes_sent(), 4);
    }

    #[test]
    fn trace_anonymous_hop_and_gap_limit() {
        let mut n = FakeNet::enterprise();
        n.silent.insert(ip("10.0.13.1"));
        let cfg = TraceConfig { retries: 1, ..TraceConfig::default() };
        let t = trace(&mut n, ip("10.3.0.7"), at(), &cfg);
        assert!(t.reached);
        assert!(t.hops[1].from.is_none());
        assert_eq!(t.hops[1].ttl, 2);
        // ttl 1, ttl 2 twice (retry), ttl 3, ttl 4.
        assert_eq!(t.probes, 5);

        // Dead destination: path known up to 3, then silence; gap limit 3 stops it.
        let mut n = FakeNet::enterprise();
        let t = trace(&mut n, ip("10.3.0.200"), at(), &TraceConfig { retries: 0, gap_limit: 3, ..TraceConfig::default() });
        assert!(!t.reached);
        assert_eq!(t.dst_distance, None);
        assert_eq!(t.hops.len(), 6);
        assert!(t.hops[3..].iter().all(|h| h.from.is_none()));
    }

    #[test]
    fn trace_retries_recover_drops() {
        let mut n = FakeNet::enterprise();
        n.flaky = true;
        let t = trace(&mut n, ip("10.1.1.20"), at(), &TraceConfig { retries: 1, ..TraceConfig::default() });
        assert!(t.reached);
        assert!(t.hops.iter().all(|h| h.from.is_some()));
        assert_eq!(t.probes, 6);
    }

    #[test]
    fn trace_stops_when_exhausted() {
        let mut n = FakeNet::enterprise();
        n.cap = Some(2);
        let t = trace(&mut n, ip("10.3.0.7"), at(), &TraceConfig::default());
        assert!(!t.reached);
        assert_eq!(t.hops.len(), 2);
        assert_eq!(n.probes_sent(), 2);
    }

    // ----- TraceNET ----------------------------------------------------------------------------------

    #[test]
    fn tracenet_grows_lan_and_stops_before_sibling() {
        let mut n = FakeNet::enterprise();
        let cfg = TraceNetConfig::default();
        let s = tracenet(&mut n, ip("10.1.1.10"), 3, Some(ip("10.0.12.1")), &cfg).expect("subnet");
        let c = Ipv4Cidr::parse(&s.cidr).unwrap();
        assert!(c.prefix >= 24, "overgrew into the sibling LAN: {}", s.cidr);
        assert!(c.contains(ip("10.1.1.1")) && c.contains(ip("10.1.1.10")));
        assert_eq!(s.gateway.as_deref(), Some("10.1.1.1"));
        assert_eq!(s.methods, vec![SubnetMethod::TraceNet]);
        assert_eq!(s.epistemic, Epistemic::Inferred);
        assert_eq!(s.distance, Some(3));
        assert!(s.members.len() >= 4, "{:?}", s.members);
        assert!(s.evidence.iter().any(|e| e.contains("replied at ttl 3 and not at ttl 2")));
        assert!(n.probes_sent() <= u64::from(cfg.max_probes_per_subnet));
        for m in &s.members {
            assert!(!is_net_or_bcast(&c, ip(m)), "claimed {m} in {}", s.cidr);
        }
    }

    #[test]
    fn tracenet_contra_pivot_stops_overgrowth() {
        // A generous probe cap and limit: the sibling's router side must still stop the growth.
        let mut n = FakeNet::enterprise();
        let cfg = TraceNetConfig { max_probes_per_subnet: 400, min_prefix: 20, ..TraceNetConfig::default() };
        let s = tracenet(&mut n, ip("10.1.2.10"), 3, None, &cfg).expect("subnet");
        let c = Ipv4Cidr::parse(&s.cidr).unwrap();
        assert!(!c.contains(ip("10.1.1.20")), "{}", s.cidr);
        assert_eq!(s.gateway.as_deref(), Some("10.1.2.1"));
    }

    #[test]
    fn tracenet_point_to_point_and_rejects_wrong_distance() {
        let mut n = FakeNet::enterprise();
        let s = tracenet(&mut n, ip("10.0.12.1"), 2, Some(ip("10.255.0.1")), &TraceNetConfig::default()).expect("p2p");
        assert_eq!(s.cidr, "10.0.12.0/31");
        assert_eq!(s.gateway.as_deref(), Some("10.0.12.0"));

        // Wrong distance: the pivot answers at d-1, so it is not at d.
        let mut n = FakeNet::enterprise();
        assert!(tracenet(&mut n, ip("10.1.1.10"), 4, None, &TraceNetConfig::default()).is_none());
        // Pivot alone (no neighbours, no router side) gives nothing.
        let mut n = FakeNet::default();
        n.lan("10.9.0.0/24", &["10.255.0.1"], None, [ip("10.9.0.77")]);
        assert!(tracenet(&mut n, ip("10.9.0.77"), 2, None, &TraceNetConfig::default()).is_none());
        // Distance 0 is meaningless.
        assert!(tracenet(&mut FakeNet::enterprise(), ip("10.1.1.10"), 0, None, &TraceNetConfig::default()).is_none());
    }

    #[test]
    fn tracenet_confidence_grows_with_members() {
        let mut dense = FakeNet::default();
        dense.lan("10.5.0.0/24", &["10.255.0.1"], Some("10.5.0.1"), FakeNet::range("10.5.0", 2, 250));
        let mut sparse = FakeNet::default();
        sparse.lan("10.5.0.0/24", &["10.255.0.1"], Some("10.5.0.1"), [ip("10.5.0.2"), ip("10.5.0.3")]);
        let cfg = TraceNetConfig::default();
        let d = tracenet(&mut dense, ip("10.5.0.2"), 2, None, &cfg).unwrap();
        let s = tracenet(&mut sparse, ip("10.5.0.2"), 2, None, &cfg).unwrap();
        assert!(d.confidence > s.confidence, "{} vs {}", d.confidence, s.confidence);
        assert!(d.members.len() > s.members.len());
        assert!(Ipv4Cidr::parse(&d.cidr).unwrap().prefix <= 25, "{}", d.cidr);
        let cap = u64::from(cfg.max_probes_per_subnet);
        assert!(dense.probes_sent() <= cap && sparse.probes_sent() <= cap);
    }

    #[test]
    fn tracenet_respects_exhaustion() {
        let mut n = FakeNet::enterprise();
        n.cap = Some(5);
        let _ = tracenet(&mut n, ip("10.1.1.10"), 3, None, &TraceNetConfig::default());
        assert!(n.probes_sent() <= 5);
    }

    // ----- point-to-point and merge ------------------------------------------------------------------

    fn hop(ttl: u8, from: Option<&str>, kind: ReplyKind) -> L3Hop {
        L3Hop { ttl, from: from.map(String::from), rtt_ms: None, reply_ttl: None, ip_id: None, kind: from.map(|_| kind) }
    }
    fn mk_trace(dst: &str, hops: &[Option<&str>], reached: bool) -> L3Trace {
        let n = hops.len();
        let hops: Vec<L3Hop> = hops
            .iter()
            .enumerate()
            .map(|(i, h)| hop(i as u8 + 1, *h, if reached && i + 1 == n { ReplyKind::EchoReply } else { ReplyKind::TimeExceeded }))
            .collect();
        L3Trace { dst: dst.into(), at: at(), hops, reached, probes: n as u32, dst_distance: reached.then_some(n as u8) }
    }

    #[test]
    fn p2p_from_mates() {
        let traces = vec![
            mk_trace("10.1.1.20", &[Some("10.255.0.1"), Some("10.0.12.1"), Some("10.1.1.20")], true),
            // The /31 mate 10.0.12.0 shows up elsewhere.
            mk_trace("10.0.12.0", &[Some("10.0.12.0")], true),
            // /30 style: 10.0.40.2 and its partner 10.0.40.1.
            mk_trace("10.6.0.9", &[Some("10.255.0.1"), Some("10.0.40.2"), Some("10.6.0.9")], true),
            mk_trace("10.7.0.9", &[Some("10.0.40.1"), Some("10.7.0.9")], true),
        ];
        let p = point_to_point_subnets(&traces);
        let cidrs: Vec<_> = p.iter().map(|s| s.cidr.as_str()).collect();
        assert_eq!(cidrs, ["10.0.12.0/31", "10.0.40.0/30"]);
        assert_eq!(p[0].gateway.as_deref(), Some("10.0.12.0"));
        assert_eq!(p[0].members, ["10.0.12.0", "10.0.12.1"]);
        assert_eq!(p[0].distance, Some(2));
        assert_eq!(p[0].methods, vec![SubnetMethod::PointToPoint]);
        assert_eq!(p[1].gateway.as_deref(), Some("10.0.40.1"));
        // Destination hosts (Echo Reply) are not treated as link ends.
        assert!(point_to_point_subnets(&[mk_trace("10.1.1.11", &[Some("10.1.1.10"), Some("10.1.1.11")], true)]).is_empty());
    }

    fn sn(cidr: &str, members: &[&str], method: SubnetMethod, conf: f64) -> InferredSubnet {
        InferredSubnet {
            id: format!("sn:{cidr}"),
            cidr: cidr.into(),
            prefix_len: cidr.rsplit('/').next().unwrap().parse().unwrap(),
            gateway: None,
            distance: Some(3),
            members: members.iter().map(|s| s.to_string()).collect(),
            responsive_hosts: members.len() as u32,
            methods: vec![method],
            confidence: conf,
            epistemic: Epistemic::Inferred,
            evidence: vec![format!("{method:?} evidence for {cidr}")],
            site: None,
            role: None,
        }
    }
    fn range_hint(cidr: &str, site: Option<&str>, role: Option<&str>) -> NameHint {
        NameHint {
            source: HintSource::ActiveDirectory,
            ip: None,
            cidr: Some(cidr.into()),
            raw: cidr.into(),
            site: site.map(String::from),
            role: role.map(String::from),
            device_role: None,
            router_key: None,
            confidence: 0.8,
        }
    }

    #[test]
    fn merge_dedupes_and_combines_confidence() {
        let out = merge_subnets(
            vec![
                sn("10.0.12.0/31", &["10.0.12.0", "10.0.12.1"], SubnetMethod::PointToPoint, 0.6),
                sn("10.0.12.0/31", &["10.0.12.1"], SubnetMethod::TraceNet, 0.5),
                sn("10.0.12.0/31", &[], SubnetMethod::NameHint, 0.5),
            ],
            &[],
        );
        assert_eq!(out.len(), 1);
        let s = &out[0];
        assert!((s.confidence - (1.0 - 0.4 * 0.5 * 0.5)).abs() < 1e-9);
        assert_eq!(s.methods, vec![SubnetMethod::TraceNet, SubnetMethod::PointToPoint, SubnetMethod::NameHint]);
        assert_eq!(s.members, ["10.0.12.0", "10.0.12.1"]);
        assert!(s.evidence.len() >= 2);
        // Cap.
        let out = merge_subnets(
            vec![sn("10.0.0.0/31", &["10.0.0.1"], SubnetMethod::TraceNet, 0.999), sn("10.0.0.0/31", &[], SubnetMethod::PointToPoint, 0.999)],
            &[],
        );
        assert!(out[0].confidence <= 0.99);
    }

    #[test]
    fn merge_hint_only_never_alone() {
        let out = merge_subnets(vec![sn("10.8.0.0/16", &[], SubnetMethod::NameHint, 0.9)], &[]);
        assert!(out.is_empty());
    }

    #[test]
    fn merge_nested_keeps_tightest_consistent() {
        // Broader /28 whose members all sit inside the /29: fold into the /29.
        let out = merge_subnets(
            vec![
                sn("10.1.1.8/29", &["10.1.1.10", "10.1.1.11"], SubnetMethod::TraceNet, 0.6),
                sn("10.1.1.0/28", &["10.1.1.10"], SubnetMethod::ContiguousHosts, 0.5),
            ],
            &[],
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].cidr, "10.1.1.8/29");
        assert!(out[0].methods.contains(&SubnetMethod::ContiguousHosts));
        assert!((out[0].confidence - 0.8).abs() < 1e-9);

        // Broader /24 with members outside the /31: the /24 wins and absorbs it.
        let out = merge_subnets(
            vec![
                sn("10.1.1.0/24", &["10.1.1.10", "10.1.1.40", "10.1.1.90"], SubnetMethod::TraceNet, 0.7),
                sn("10.1.1.10/31", &["10.1.1.10", "10.1.1.11"], SubnetMethod::PointToPoint, 0.5),
            ],
            &[],
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].cidr, "10.1.1.0/24");
        assert!(out[0].members.contains(&"10.1.1.11".to_string()));

        // Broader /23 explained by two /24s: keep the two /24s.
        let out = merge_subnets(
            vec![
                sn("10.1.0.0/23", &["10.1.0.5", "10.1.1.5"], SubnetMethod::TraceNet, 0.5),
                sn("10.1.0.0/24", &["10.1.0.5", "10.1.0.6"], SubnetMethod::TraceNet, 0.7),
                sn("10.1.1.0/24", &["10.1.1.5"], SubnetMethod::TraceNet, 0.7),
            ],
            &[],
        );
        let cidrs: Vec<_> = out.iter().map(|s| s.cidr.as_str()).collect();
        assert_eq!(cidrs, ["10.1.0.0/24", "10.1.1.0/24"]);
    }

    #[test]
    fn merge_applies_range_hints() {
        let hints = vec![range_hint("10.1.0.0/16", Some("NYC"), Some("staff")), range_hint("10.1.1.0/24", None, Some("voice"))];
        let out = merge_subnets(
            vec![sn("10.1.1.0/25", &["10.1.1.10"], SubnetMethod::TraceNet, 0.6), sn("10.2.0.0/24", &["10.2.0.9"], SubnetMethod::TraceNet, 0.6)],
            &hints,
        );
        assert_eq!(out[0].site.as_deref(), Some("NYC"));
        assert_eq!(out[0].role.as_deref(), Some("voice"));
        assert_eq!(out[1].site, None);
    }

    // ----- graph, what-if, aggregate -----------------------------------------------------------------

    fn sample_world() -> (Vec<L3Trace>, Vec<InferredSubnet>) {
        let traces = vec![
            mk_trace("10.1.1.20", &[Some("10.255.0.1"), Some("10.0.12.1"), Some("10.1.1.20")], true),
            mk_trace("10.1.2.7", &[Some("10.255.0.1"), Some("10.0.12.1"), Some("10.1.2.7")], true),
            // R3 is anonymous in the traces to LAN C and D.
            mk_trace("10.2.1.100", &[Some("10.255.0.1"), None, Some("10.2.1.100")], true),
            mk_trace("10.3.0.7", &[Some("10.255.0.1"), None, Some("10.0.34.1"), Some("10.3.0.7")], true),
            mk_trace("10.3.0.8", &[Some("10.255.0.1"), None, Some("10.0.34.1"), Some("10.3.0.8")], true),
        ];
        let mut a = sn("10.1.1.0/24", &["10.1.1.20", "10.1.1.21"], SubnetMethod::TraceNet, 0.8);
        a.gateway = Some("10.1.1.1".into());
        let b = sn("10.1.2.0/24", &["10.1.2.7"], SubnetMethod::TraceNet, 0.8);
        let c = sn("10.2.1.0/24", &["10.2.1.100"], SubnetMethod::TraceNet, 0.8);
        let mut d = sn("10.3.0.0/24", &["10.3.0.7", "10.3.0.8", "10.3.0.9"], SubnetMethod::TraceNet, 0.8);
        d.distance = Some(4);
        (traces, vec![a, b, c, d])
    }

    fn node<'a>(g: &'a L3Graph, id: &str) -> &'a L3Node {
        g.nodes.iter().find(|n| n.id == id).unwrap_or_else(|| panic!("no node {id}"))
    }
    fn edge<'a>(g: &'a L3Graph, a: &str, b: &str) -> Option<&'a L3Edge> {
        g.edges.iter().find(|e| (e.from == a && e.to == b) || (e.from == b && e.to == a))
    }

    #[test]
    fn graph_nodes_edges_and_structure() {
        let (traces, subnets) = sample_world();
        let hints = vec![
            NameHint {
                source: HintSource::ReverseDns,
                ip: Some("10.0.12.1".into()),
                cidr: None,
                raw: "ge-0-0-1.dist1.nyc.corp".into(),
                site: Some("nyc".into()),
                role: None,
                device_role: Some("router".into()),
                router_key: Some("dist1.nyc".into()),
                confidence: 0.8,
            },
            range_hint("10.0.0.0/8", Some("corp"), None),
        ];
        let g = build_graph(&traces, &subnets, &[], &hints, 7);
        assert_eq!(g.nodes[0].id, "observer");
        assert!(!g.betweenness_sampled);
        assert_eq!(g.pivots, None);
        // Destination hosts are not routers.
        assert!(g.nodes.iter().all(|n| n.id != "rt:10.1.1.20"));
        let r1 = node(&g, "rt:10.255.0.1");
        assert_eq!(r1.kind, L3NodeKind::Router);
        assert!(r1.articulation);
        let r2 = node(&g, "rt:10.0.12.1");
        assert_eq!(r2.label, "dist1.nyc");
        assert_eq!(r2.site.as_deref(), Some("nyc"));
        // Repeated "*" between the same known pair merge into one node.
        let anon: Vec<_> = g.nodes.iter().filter(|n| n.kind == L3NodeKind::Anonymous).collect();
        assert_eq!(anon.len(), 1, "{:?}", anon.iter().map(|n| &n.id).collect::<Vec<_>>());
        assert_eq!(anon[0].id, "anon:10.255.0.1-10.0.34.1-2");
        let e = edge(&g, "rt:10.255.0.1", "rt:10.0.12.1").unwrap();
        assert_eq!(e.kind, L3EdgeKind::NextHop);
        assert_eq!(e.observations, 2);
        assert!(e.bridge);
        assert_eq!(edge(&g, "rt:10.255.0.1", "anon:10.255.0.1-10.0.34.1-2").unwrap().observations, 2);
        // Serves edges.
        let s = edge(&g, "rt:10.0.12.1", "sn:10.1.1.0/24").unwrap();
        assert_eq!(s.kind, L3EdgeKind::Serves);
        assert_eq!(s.from, "rt:10.0.12.1");
        assert!(edge(&g, "rt:10.0.12.1", "sn:10.1.2.0/24").is_some());
        assert!(edge(&g, "rt:10.0.34.1", "sn:10.3.0.0/24").is_some());
        // LAN C sits behind a gap: no known serving router, so no Serves edge.
        assert!(g.edges.iter().all(|e| e.to != "sn:10.2.1.0/24" && e.from != "sn:10.2.1.0/24"));
        assert_eq!(node(&g, "sn:10.3.0.0/24").hosts, Some(3));
        // Betweenness: R1 carries every path.
        let b1 = r1.betweenness.unwrap();
        assert!(g.nodes.iter().filter(|n| n.id != r1.id).all(|n| n.betweenness.unwrap() <= b1));
    }

    #[test]
    fn graph_uses_alias_sets() {
        let (traces, subnets) = sample_world();
        let alias = AliasSet {
            id: "rt:10.0.12.1".into(),
            addresses: vec!["10.0.12.1".into(), "10.1.1.1".into()],
            methods: vec![AliasMethod::IpIdMonotonic],
            confidence: 0.9,
            epistemic: Epistemic::Inferred,
            evidence: vec![],
            name: Some("DIST-RTR-01".into()),
        };
        let g = build_graph(&traces, &subnets, &[alias], &[], 1);
        let r = node(&g, "rt:10.0.12.1");
        assert_eq!(r.label, "DIST-RTR-01");
        assert_eq!(r.addresses, ["10.0.12.1", "10.1.1.1"]);
        assert!(g.nodes.iter().all(|n| n.id != "rt:10.1.1.1"));
        assert_eq!(edge(&g, "rt:10.0.12.1", "sn:10.1.1.0/24").unwrap().kind, L3EdgeKind::Serves);
    }

    #[test]
    fn graph_large_uses_sampled_betweenness() {
        // 3,000 distribution routers with one subnet each: > EXACT_BETWEENNESS_MAX_NODES nodes.
        let mut traces = Vec::new();
        let mut subnets = Vec::new();
        for i in 0..3000u32 {
            let a = Ipv4Addr::from(0x0a00_0000 + i * 4 + 1).to_string();
            let h = Ipv4Addr::from(0x0b00_0000 + i * 256 + 10).to_string();
            traces.push(mk_trace(&h, &[Some("10.255.0.1"), Some(&a), Some(&h)], true));
            subnets.push(sn(&format!("{}/24", Ipv4Addr::from(0x0b00_0000 + i * 256)), &[&h], SubnetMethod::TraceNet, 0.6));
        }
        let g = build_graph(&traces, &subnets, &[], &[], 3);
        assert!(g.nodes.len() > EXACT_BETWEENNESS_MAX_NODES);
        assert!(g.betweenness_sampled);
        assert_eq!(g.pivots, Some(512));
        let r1 = node(&g, "rt:10.255.0.1");
        assert!(r1.articulation);
        assert!(r1.betweenness.unwrap() > 0.5, "{:?}", r1.betweenness);
        // Deterministic for a seed.
        assert_eq!(build_graph(&traces, &subnets, &[], &[], 3), g);
    }

    #[test]
    fn sampled_betweenness_matches_exact_with_all_pivots() {
        let g = Graph::from_edges(6, false, [(0, 1, 1.0), (1, 2, 1.0), (2, 3, 1.0), (1, 4, 1.0), (4, 5, 1.0), (5, 3, 1.0)]);
        let exact = nc_graph::betweenness_centrality(&g, true);
        let sampled = nc_graph::betweenness_sampled(&g, 6, 9, true);
        for (a, b) in exact.iter().zip(&sampled) {
            assert!((a - b).abs() < 1e-12);
        }
    }

    #[test]
    fn what_if_cuts_subtree() {
        let (traces, subnets) = sample_world();
        let g = build_graph(&traces, &subnets, &[], &[], 1);
        let r = what_if(&g, &WhatIfRequest { remove_nodes: vec!["rt:10.0.12.1".into()], remove_edges: vec![] });
        assert_eq!(r.epistemic, Epistemic::Simulated);
        assert_eq!(r.cut_off, ["sn:10.1.1.0/24", "sn:10.1.2.0/24"]);
        assert_eq!(r.cut_off_subnets, 2);
        assert_eq!(r.cut_off_hosts, 3);
        // Reachable before: A(2) + B(1) + D(3) = 6 hosts (C was isolated); 3 remain.
        assert!((r.reachable_share - 0.5).abs() < 1e-9);
        assert!(r.notes.iter().any(|n| n.contains("L2 redundancy")));

        let r =
            what_if(&g, &WhatIfRequest { remove_nodes: vec![], remove_edges: vec![("rt:10.0.34.1".into(), "anon:10.255.0.1-10.0.34.1-2".into())] });
        assert_eq!(r.cut_off, ["rt:10.0.34.1", "sn:10.3.0.0/24"]);
        assert_eq!(r.cut_off_hosts, 3);

        let r = what_if(&g, &WhatIfRequest { remove_nodes: vec!["nope".into()], remove_edges: vec![] });
        assert!(r.cut_off.is_empty());
        assert!((r.reachable_share - 1.0).abs() < 1e-12);
        assert!(r.notes.iter().any(|n| n.contains("unknown node")));
    }

    #[test]
    fn what_if_reports_new_articulation() {
        // Ring observer - a - b - c - observer with a tail c - d. Cutting a - b turns the ring into a path.
        let mk = |id: &str| L3Node {
            id: id.into(),
            kind: if id == "observer" { L3NodeKind::Observer } else { L3NodeKind::Router },
            label: id.into(),
            addresses: vec![],
            site: None,
            epistemic: Epistemic::Inferred,
            betweenness: None,
            articulation: false,
            hosts: None,
        };
        let e = |a: &str, b: &str| L3Edge {
            from: a.into(),
            to: b.into(),
            kind: L3EdgeKind::NextHop,
            observations: 1,
            bridge: false,
            epistemic: Epistemic::Inferred,
        };
        let g = L3Graph {
            nodes: ["observer", "rt:a", "rt:b", "rt:c", "rt:d"].iter().map(|s| mk(s)).collect(),
            edges: vec![e("observer", "rt:a"), e("rt:a", "rt:b"), e("rt:b", "rt:c"), e("rt:c", "observer"), e("rt:c", "rt:d")],
            betweenness_sampled: false,
            pivots: None,
        };
        let r = what_if(&g, &WhatIfRequest { remove_nodes: vec![], remove_edges: vec![("rt:a".into(), "rt:b".into())] });
        assert!(r.cut_off.is_empty());
        // observer now joins a to the rest: a new cut vertex (c already was one).
        assert_eq!(r.new_articulation, ["observer"]);
    }

    #[test]
    fn aggregate_sites_from_hints_router_and_unassigned() {
        let (traces, mut subnets) = sample_world();
        subnets[3].site = Some("Branch-7".into());
        subnets[3].role = Some("staff".into());
        let hints = vec![NameHint {
            source: HintSource::ReverseDns,
            ip: Some("10.0.12.1".into()),
            cidr: None,
            raw: "dist1.hq".into(),
            site: None,
            role: None,
            device_role: Some("router".into()),
            router_key: Some("dist1.hq".into()),
            confidence: 0.8,
        }];
        let g = build_graph(&traces, &subnets, &[], &hints, 1);
        let tree = aggregate(&g, &subnets, &hints, false);
        let sites: Vec<_> = tree.iter().filter(|r| r.kind == AggregateKind::Site).map(|r| r.id.as_str()).collect();
        assert_eq!(sites, ["site:Branch-7", "site:dist1.hq", "site:unassigned"]);
        let hq = tree.iter().find(|r| r.id == "site:dist1.hq").unwrap();
        assert_eq!(hq.subnets, 2);
        assert_eq!(hq.hosts, 3);
        assert_eq!(hq.routers, 1);
        let br = tree.iter().find(|r| r.id == "site:Branch-7").unwrap();
        assert_eq!(br.roles.get("staff"), Some(&1));
        let sub = tree.iter().find(|r| r.id == "sn:10.3.0.0/24").unwrap();
        assert_eq!(sub.parent.as_deref(), Some("site:Branch-7"));
        assert_eq!(sub.kind, AggregateKind::Subnet);
        assert!(tree.iter().all(|r| r.kind != AggregateKind::Host));
        // Unassigned: LAN C (behind a gap).
        assert_eq!(tree.iter().find(|r| r.id == "sn:10.2.1.0/24").unwrap().parent.as_deref(), Some("site:unassigned"));

        let with_hosts = aggregate(&g, &subnets, &hints, true);
        let hosts: Vec<_> = with_hosts.iter().filter(|r| r.kind == AggregateKind::Host).collect();
        assert_eq!(hosts.len(), 7);
        assert!(hosts.iter().any(|h| h.id == "host:10.3.0.9" && h.parent.as_deref() == Some("sn:10.3.0.0/24")));
    }

    // ----- pipeline ----------------------------------------------------------------------------------

    struct FakeNames;
    impl NameSource for FakeNames {
        fn reverse(&mut self, ip: Ipv4Addr) -> Option<String> {
            match ip.to_string().as_str() {
                "10.0.12.1" => Some("xe-0-0-1.dist1.nyc.corp.example".into()),
                "10.0.13.1" => Some("xe-0-0-2.dist2.bos.corp.example".into()),
                _ => None,
            }
        }
    }
    struct NoIpId;
    impl IpIdSource for NoIpId {
        fn sample(&mut self, _addr: Ipv4Addr) -> Option<IpIdSample> {
            None
        }
    }

    fn pipeline_input(max_probes: u64) -> PipelineInput {
        PipelineInput {
            scope: vec!["10.0.0.0/14".into()],
            budget: SamplingBudget { max_probes, pps: 100, max_targets_per_job: 4096 },
            range_hints: vec![range_hint("10.3.0.0/16", Some("Branch-7"), Some("staff"))],
            seed: 42,
            at: at(),
        }
    }

    #[test]
    fn pipeline_within_budget_and_deterministic() {
        for max in [0u64, 1, 50, 700, 5000] {
            let input = pipeline_input(max);
            let cfg = PipelineConfig::default();
            let mut net = FakeNet::enterprise();
            let mut phases: Vec<String> = Vec::new();
            let out = run_pipeline(&mut net, Some(&mut NoIpId), Some(&mut FakeNames), &input, &cfg, &mut |ph, _| phases.push(ph.to_string()));
            assert!(net.probes_sent() <= max, "sent {} > {max}", net.probes_sent());
            assert!(out.sampling.within_budget);
            assert!(out.sampling.probes_sent <= max);
            assert_eq!(phases.first().map(String::as_str), Some("planning"));
            assert_eq!(phases.last().map(String::as_str), Some("done"));
            assert!(out.notes.iter().any(|n| n.starts_with("budget:")));
            let trace_probes: u64 = out.traces.iter().map(|t| u64::from(t.probes)).sum();
            assert!(trace_probes as f64 <= max as f64 * cfg.trace_share + 1e-9);

            let mut net2 = FakeNet::enterprise();
            let out2 = run_pipeline(&mut net2, Some(&mut NoIpId), Some(&mut FakeNames), &input, &cfg, &mut |_, _| {});
            assert_eq!(out, out2, "not deterministic at budget {max}");
        }
    }

    #[test]
    fn pipeline_maps_the_fake_enterprise() {
        let input = pipeline_input(40_000);
        let mut net = FakeNet::enterprise();
        let out = run_pipeline(&mut net, None, Some(&mut FakeNames), &input, &PipelineConfig::default(), &mut |_, _| {});
        assert!(net.probes_sent() <= 40_000);
        assert!(out.notes.iter().any(|n| n.contains("IP-IDs unavailable")));
        assert!(!out.traces.is_empty());
        let cidrs: Vec<_> = out.subnets.iter().map(|s| s.cidr.clone()).collect();
        for lan in ["10.1.1.", "10.1.2.", "10.2.1.", "10.3.0."] {
            assert!(cidrs.iter().any(|c| c.starts_with(lan)), "no subnet for {lan}: {cidrs:?}\n{:#?}", out.notes);
        }
        assert!(out.graph.nodes.iter().any(|n| n.id == "rt:10.255.0.1" && n.articulation));
        assert!(out.hints.iter().any(|h| h.ip.as_deref() == Some("10.0.12.1")));
        assert!(out.tree.iter().any(|r| r.id == "site:Branch-7"));
        assert!(out.tree.iter().all(|r| r.kind != AggregateKind::Host));
    }

    // ----- boundary mode, route survey, large scopes ------------------------------------------------------

    /// The fake enterprise plus routing summaries: each site /16 routes to its distribution router, and
    /// everything else in 10/8 follows a default route through R1 and a core router that drops it.
    fn routed_enterprise() -> FakeNet {
        let mut n = FakeNet::enterprise();
        n.lan("10.0.0.0/8", &["10.255.0.1", "10.0.99.1"], None, []);
        n.lan("10.1.0.0/16", &["10.255.0.1", "10.0.12.1"], None, []);
        n.lan("10.2.0.0/16", &["10.255.0.1", "10.0.13.1"], None, []);
        n.lan("10.3.0.0/16", &["10.255.0.1", "10.0.13.1", "10.0.34.1"], None, []);
        n
    }

    #[test]
    fn tracenet_grows_sparse_lan_to_the_conventional_boundary() {
        // Five hosts spread over a /24, gateway .1, a sibling /24 behind the same router.
        let hosts = [ip("10.7.5.20"), ip("10.7.5.90"), ip("10.7.5.140"), ip("10.7.5.200"), ip("10.7.5.240")];
        let mk = || {
            let mut n = FakeNet::default();
            n.lan("10.7.5.0/24", &["10.255.0.1", "10.0.12.1"], Some("10.7.5.1"), hosts);
            n.lan("10.7.4.0/24", &["10.255.0.1", "10.0.12.1"], Some("10.7.4.1"), [ip("10.7.4.33")]);
            n
        };
        let cfg = TraceNetConfig::default();
        let mut n = mk();
        let s = tracenet_with(&mut n, ip("10.7.5.20"), 3, None, &cfg, &hosts[1..]).expect("subnet");
        assert_eq!(s.cidr, "10.7.5.0/24", "{:?}", s.evidence);
        assert_eq!(s.gateway.as_deref(), Some("10.7.5.1"));
        assert!(s.members.len() >= 4, "{:?}", s.members);
        assert!(s.evidence.iter().any(|e| e.starts_with("boundary /24")), "{:?}", s.evidence);
        assert!(n.probes_sent() <= u64::from(cfg.max_probes_per_subnet));

        // Without known live addresses and without the conventional boundary, the claim stays at the evidence.
        let mut n = mk();
        let strict = TraceNetConfig { conventional_prefix: None, ..TraceNetConfig::default() };
        if let Some(t) = tracenet(&mut n, ip("10.7.5.20"), 3, None, &strict) {
            assert!(t.prefix_len >= 24, "{}", t.cidr);
        }
        // A silent sibling never extends a claim past the conventional prefix.
        let mut n = mk();
        let s = tracenet_with(&mut n, ip("10.7.5.20"), 3, None, &TraceNetConfig { min_prefix: 20, ..cfg }, &hosts[1..]).unwrap();
        assert_eq!(s.prefix_len, 24);
    }

    #[test]
    fn tracenet_point_to_point_shortcut() {
        let mut n = FakeNet::enterprise();
        let s = tracenet(&mut n, ip("10.0.34.1"), 3, Some(ip("10.0.13.1")), &TraceNetConfig::default()).expect("p2p");
        assert_eq!(s.cidr, "10.0.34.0/31");
        assert!(s.evidence.iter().any(|e| e.contains("point-to-point")), "{:?}", s.evidence);
        // Pivot check (2) + mate (2): it stops right there.
        assert_eq!(n.probes_sent(), 4);
    }

    #[test]
    fn route_survey_focuses_routed_sixteens() {
        let mut n = routed_enterprise();
        let scope = vec![Ipv4Cidr::parse("10.0.0.0/8").unwrap()];
        let sv = route_survey(&mut n, &scope, at(), 30);
        assert_eq!(sv.surveyed, 256);
        assert_eq!(sv.probes, n.probes_sent());
        let focus: Vec<String> = sv.focus.iter().map(|c| c.to_string()).collect();
        for want in ["10.1.0.0/16", "10.2.0.0/16", "10.3.0.0/16", "10.255.0.0/16"] {
            assert!(focus.contains(&want.to_string()), "{want} not in {focus:?}");
        }
        // The first-hop /16 comes first; unused /16s stay out.
        assert_eq!(focus[0], "10.255.0.0/16");
        assert!(!focus.contains(&"10.77.0.0/16".to_string()));
        assert!(focus.len() <= 6, "{focus:?}");
        // Small scopes are focused whole, without probes.
        let mut m = routed_enterprise();
        let small = vec![Ipv4Cidr::parse("10.1.0.0/20").unwrap()];
        let sv = route_survey(&mut m, &small, at(), 30);
        assert_eq!((sv.surveyed, m.probes_sent()), (0, 0));
        assert_eq!(sv.focus, small);
    }

    #[test]
    fn pipeline_on_a_slash8_stays_local_and_within_budget() {
        let max = 12_000;
        let input = PipelineInput {
            scope: vec!["10.0.0.0/8".into()],
            budget: SamplingBudget { max_probes: max, pps: 100, max_targets_per_job: 4096 },
            range_hints: vec![],
            seed: 7,
            at: at(),
        };
        let mut net = routed_enterprise();
        let out = run_pipeline(&mut net, Some(&mut NoIpId), Some(&mut FakeNames), &input, &PipelineConfig::default(), &mut |_, _| {});
        assert!(net.probes_sent() <= max, "{}", net.probes_sent());
        assert!(out.sampling.within_budget && out.sampling.probes_sent <= max);
        assert!(out.notes.iter().any(|x| x.starts_with("route survey:")), "{:?}", out.notes);
        let cidrs: Vec<&str> = out.subnets.iter().map(|s| s.cidr.as_str()).collect();
        for want in ["10.1.1.0/24", "10.1.2.0/24", "10.2.1.0/24", "10.3.0.0/24"] {
            assert!(cidrs.contains(&want), "{want} not in {cidrs:?}\n{:#?}", out.notes);
        }
        // The live-host estimate is in the right order of magnitude (truth: 31 + 16 + 21 + 29 hosts plus a
        // few router interfaces), not the /8 prior.
        let (mean, lo, hi) = out.sampling.estimated_hosts.unwrap();
        assert!(lo <= 110.0 && mean < 5_000.0 && hi >= 97.0, "{mean} [{lo}, {hi}]");
        // Deterministic.
        let mut net2 = routed_enterprise();
        let out2 = run_pipeline(&mut net2, Some(&mut NoIpId), Some(&mut FakeNames), &input, &PipelineConfig::default(), &mut |_, _| {});
        assert_eq!(out, out2);
    }

    #[test]
    fn ipid_samples_through_the_prober_are_not_double_counted() {
        /// IP-ID source that probes through the same counter (like the lab simulator).
        struct Shared(std::rc::Rc<std::cell::RefCell<FakeNet>>);
        impl Prober for Shared {
            fn probe(&mut self, dst: Ipv4Addr, ttl: u8) -> Option<ProbeReply> {
                self.0.borrow_mut().probe(dst, ttl)
            }
            fn exhausted(&self) -> bool {
                self.0.borrow().exhausted()
            }
            fn probes_sent(&self) -> u64 {
                self.0.borrow().probes_sent()
            }
        }
        impl IpIdSource for Shared {
            fn sample(&mut self, addr: Ipv4Addr) -> Option<IpIdSample> {
                let r = self.0.borrow_mut().probe(addr, 30)?;
                Some(IpIdSample { addr, at_ms: self.0.borrow().probes_sent() as f64, ip_id: r.ip_id.unwrap_or(7) })
            }
        }
        let net = std::rc::Rc::new(std::cell::RefCell::new(FakeNet::enterprise()));
        let (mut p, mut s) = (Shared(net.clone()), Shared(net.clone()));
        let out = run_pipeline(&mut p, Some(&mut s), None, &pipeline_input(3_000), &PipelineConfig::default(), &mut |_, _| {});
        let sent = net.borrow().probes_sent();
        assert!(sent <= 3_000);
        assert_eq!(out.sampling.probes_sent, sent, "{:?}", out.notes);
    }
}
