//! Phase 11: enterprise scale (plan M5 Post, M6, §11).
//!
//! Covers:
//! - the multi-destination L3 routing graph;
//! - TraceNET-style subnet inference;
//! - IP-ID alias resolution;
//! - adaptive, budgeted sampling of the address space (likeliest-first, job chaining past 4,096 targets);
//! - naming hints from rDNS, AD and PAC files;
//! - the site → subnet → host aggregation tree;
//! - what-if analysis on the L3 projection.
//!
//! Labels: traces and probe replies are **Observed**. Subnets, routers (alias sets), sites and graph
//! edges derived from them are **Inferred**. What-if results are **Simulated**. Everything is limited to
//! the CIDRs of an active Probe-tier authorization, and the server enforces that.
use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::Epistemic;

pub mod enterprise_kinds {
    /// One multi-destination trace ([`super::L3Trace`]).
    pub const L3_TRACE: &str = "l3_trace";
    /// A finished enterprise mapping run ([`super::EnterpriseReport`]).
    pub const ENTERPRISE_REPORT: &str = "enterprise_report";
    /// Naming hints gathered for a network ([`super::NameHint`] list).
    pub const NAME_HINTS: &str = "name_hints";
}

/// Pure IPv4 CIDR helper shared by the engine, lab and server (no I/O).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ipv4Cidr {
    /// Network address (host bits cleared).
    pub base: std::net::Ipv4Addr,
    pub prefix: u8,
}

impl Ipv4Cidr {
    /// The prefix containing `ip`, with host bits cleared. `prefix` is clamped to 0..=32.
    pub fn of(ip: std::net::Ipv4Addr, prefix: u8) -> Self {
        let prefix = prefix.min(32);
        let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - u32::from(prefix)) };
        Self { base: std::net::Ipv4Addr::from(u32::from(ip) & mask), prefix }
    }
    /// Parses "a.b.c.d/n"; a bare address means /32. Host bits are cleared.
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        let (ip, p) = match s.split_once('/') {
            Some((a, b)) => (a.parse().ok()?, b.parse::<u8>().ok()?),
            None => (s.parse().ok()?, 32),
        };
        (p <= 32).then(|| Self::of(ip, p))
    }
    pub fn mask(&self) -> u32 {
        if self.prefix == 0 { 0 } else { u32::MAX << (32 - u32::from(self.prefix)) }
    }
    pub fn contains(&self, ip: std::net::Ipv4Addr) -> bool {
        u32::from(ip) & self.mask() == u32::from(self.base)
    }
    /// `other` lies entirely inside `self`.
    pub fn covers(&self, other: &Ipv4Cidr) -> bool {
        other.prefix >= self.prefix && self.contains(other.base)
    }
    pub fn size(&self) -> u64 {
        1u64 << (32 - u32::from(self.prefix))
    }
    pub fn first(&self) -> std::net::Ipv4Addr {
        self.base
    }
    pub fn last(&self) -> std::net::Ipv4Addr {
        std::net::Ipv4Addr::from(u32::from(self.base) | !self.mask())
    }
    /// All addresses, network and broadcast included (callers skip them where it matters).
    pub fn addresses(&self) -> impl Iterator<Item = std::net::Ipv4Addr> {
        let lo = u64::from(u32::from(self.base));
        (lo..lo + self.size()).map(|v| std::net::Ipv4Addr::from(v as u32))
    }
}

impl std::fmt::Display for Ipv4Cidr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.base, self.prefix)
    }
}

/// Default cap on targets in one discovery/probe job (the Phase 3 job cap). Larger plans are chained.
pub const MAX_TARGETS_PER_JOB: u32 = 4096;
/// Above this many L3 nodes, betweenness is estimated from sampled pivots instead of exact Brandes.
pub const EXACT_BETWEENNESS_MAX_NODES: usize = 5000;

// ---------------------------------------------------------------------------------------------------------
// Probing and traces (Observed)
// ---------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReplyKind {
    /// ICMP Time Exceeded from an intermediate router (TTL expired in transit).
    TimeExceeded,
    /// The destination answered (ICMP Echo Reply).
    EchoReply,
    /// ICMP Destination Unreachable (host/net/admin-prohibited).
    Unreachable,
}

/// One answer to one TTL-limited probe. `None` from a prober means no answer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct ProbeReply {
    pub kind: ReplyKind,
    /// Source address of the reply. For TimeExceeded this is usually the router's ingress interface.
    pub from: String,
    pub rtt_ms: f64,
    /// TTL of the reply packet as received. It helps estimate the return-path length (TTL geometry).
    /// `None` when the platform does not expose it, as with IcmpSendEcho2.
    pub reply_ttl: Option<u8>,
    /// IP-ID of the reply packet. It needs raw capture (Npcap); otherwise `None`.
    pub ip_id: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct L3Hop {
    pub ttl: u8,
    /// `None` = anonymous hop ("*").
    pub from: Option<String>,
    pub rtt_ms: Option<f64>,
    pub reply_ttl: Option<u8>,
    pub ip_id: Option<u16>,
    pub kind: Option<ReplyKind>,
}

/// One trace towards one destination. Uses one constant flow (Paris-style), so per-flow load balancing
/// does not mix paths.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct L3Trace {
    pub dst: String,
    pub at: DateTime<Utc>,
    pub hops: Vec<L3Hop>,
    /// The destination itself answered.
    pub reached: bool,
    /// Probes spent on this trace, retries included.
    pub probes: u32,
    /// Hop count at which the destination answered, if it did.
    pub dst_distance: Option<u8>,
}

/// One IP-ID observation (alias-resolution input). `at_ms` is a monotonic time in milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct IpIdSample {
    #[schema(value_type = String)]
    pub addr: std::net::Ipv4Addr,
    pub at_ms: f64,
    pub ip_id: u16,
}

// ---------------------------------------------------------------------------------------------------------
// Subnets and aliases (Inferred)
// ---------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SubnetMethod {
    /// TraceNET-style growth around a hop address, using TTL d / d−1 probes.
    TraceNet,
    /// Point-to-point mates (/31 or /30) seen on consecutive hops.
    PointToPoint,
    /// Responsive hosts at the same distance behind the same last hop, fitted to the tightest prefix.
    ContiguousHosts,
    /// Ranges named by rDNS, AD sites or a PAC file (hint only; never enough on its own).
    NameHint,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct InferredSubnet {
    /// Stable id: "sn:" + the CIDR.
    pub id: String,
    pub cidr: String,
    pub prefix_len: u8,
    /// Router-side address on this subnet (the hop just before its members), if known.
    pub gateway: Option<String>,
    /// Hop distance from the observer to the subnet's members.
    pub distance: Option<u8>,
    /// Addresses that answered from inside it (sample; at most 256).
    pub members: Vec<String>,
    pub responsive_hosts: u32,
    pub methods: Vec<SubnetMethod>,
    /// Calibrated in the lab (L3Topology experiment).
    pub confidence: f64,
    pub epistemic: Epistemic,
    /// Human-readable evidence lines, e.g. "10.3.20.7 replied at ttl 3 and not at ttl 2".
    pub evidence: Vec<String>,
    /// Site from hints or graph grouping, if any.
    pub site: Option<String>,
    /// Role from hints (staff, guest, servers, iot, mgmt, voice …), if any.
    pub role: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AliasMethod {
    /// Shared, monotonic IP-ID counter (MIDAR-style monotonic bounds test).
    IpIdMonotonic,
    /// Replies to probes for address A came from address B (common source address).
    CommonSource,
    /// /31 or /30 mate of a known router interface on the next hop (the other end of a point-to-point link).
    PointToPointMate,
    /// rDNS names that differ only in the interface part, such as ge-0-0-1.core1 and xe-1-0-0.core1.
    NameMatch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum IpIdCounter {
    /// One counter shared by all interfaces: alias resolution can work.
    SharedMonotonic,
    /// Monotonic, but per interface or per destination: not usable for aliasing.
    PerInterface,
    Random,
    /// Always zero (common for small packets with DF set).
    Zero,
    /// Too few samples.
    Unknown,
}

/// A set of interface addresses believed to belong to one router.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct AliasSet {
    /// Stable id: "rt:" + the lowest address.
    pub id: String,
    pub addresses: Vec<String>,
    pub methods: Vec<AliasMethod>,
    pub confidence: f64,
    pub epistemic: Epistemic,
    pub evidence: Vec<String>,
    /// From name hints, e.g. "CORE-RTR-01".
    pub name: Option<String>,
}

// ---------------------------------------------------------------------------------------------------------
// Naming hints (rDNS / AD / PAC)
// ---------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum HintSource {
    ReverseDns,
    /// AD Sites and Services subnets (only on a domain-joined computer).
    ActiveDirectory,
    /// Proxy auto-config file: isInNet / dnsDomainIs ranges, text-parsed and never executed.
    Pac,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct NameHint {
    pub source: HintSource,
    /// Set for per-address hints (rDNS).
    pub ip: Option<String>,
    /// Set for range hints (AD subnet, PAC isInNet).
    pub cidr: Option<String>,
    /// The raw name or rule text it came from.
    pub raw: String,
    pub site: Option<String>,
    /// Network role: staff, guest, servers, iot, mgmt, voice, dmz.
    pub role: Option<String>,
    /// Device role: router, switch, firewall, ap, server, printer, workstation.
    pub device_role: Option<String>,
    /// Router name with the interface part stripped (alias hint), e.g. "core1.nyc".
    pub router_key: Option<String>,
    pub confidence: f64,
}

// ---------------------------------------------------------------------------------------------------------
// Adaptive sampling and budgets
// ---------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct SamplingBudget {
    /// Hard cap on probes for the whole run (all methods).
    pub max_probes: u64,
    /// From the authorization (`rate_limit_pps`).
    pub pps: u32,
    pub max_targets_per_job: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum TargetReason {
    /// Conventional gateway addresses (.1, .254, .129 …) of a candidate /24.
    GatewayCandidate,
    /// A range named by rDNS, AD or PAC hints.
    Hinted,
    /// Next to blocks that turned out dense.
    DenseNeighbour,
    /// Expanding a subnet found by TraceNET.
    SubnetExpand,
    /// Uniform exploration share (keeps the density estimate honest).
    Explore,
}

/// A candidate block (normally a /24) with its estimated chance of holding live hosts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct TargetBlock {
    pub cidr: String,
    /// Posterior mean of "this block holds live hosts" (Beta prior, updated as probes land).
    pub p_live: f64,
    /// Expected live hosts in the block (posterior mean density × size).
    pub expected_hosts: f64,
    pub reason: TargetReason,
    pub probes_sent: u32,
    pub hosts_found: u32,
    /// Fully probed, sampled, or skipped (budget or low p_live).
    pub state: BlockState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum BlockState {
    Pending,
    Sampled,
    Exhausted,
    Skipped,
}

/// One chained job (≤ `max_targets_per_job` targets).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct JobSlice {
    pub index: u32,
    pub targets: u32,
    pub blocks: Vec<String>,
    pub state: BlockState,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct SamplingStats {
    pub budget: SamplingBudget,
    pub probes_sent: u64,
    pub blocks_total: u32,
    pub blocks_probed: u32,
    pub blocks_skipped: u32,
    pub hosts_found: u32,
    /// Estimated live hosts in scope (mean, 90% interval) from the block posteriors.
    pub estimated_hosts: Option<(f64, f64, f64)>,
    pub jobs: Vec<JobSlice>,
    /// The budget was respected (sent ≤ max_probes). Must always be true.
    pub within_budget: bool,
}

// ---------------------------------------------------------------------------------------------------------
// L3 graph, aggregation tree, what-if
// ---------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum L3NodeKind {
    Observer,
    /// An alias set, or a single interface not yet aliased.
    Router,
    /// A hop that never answered, placed between two known hops.
    Anonymous,
    Subnet,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct L3Node {
    /// "observer", "rt:…", "anon:…", "sn:…".
    pub id: String,
    pub kind: L3NodeKind,
    pub label: String,
    pub addresses: Vec<String>,
    pub site: Option<String>,
    pub epistemic: Epistemic,
    /// Normalised betweenness on the L3 projection (exact or sampled; see [`L3Graph`]).
    pub betweenness: Option<f64>,
    /// Removing it disconnects part of the graph.
    pub articulation: bool,
    /// Subnet nodes only: responsive hosts.
    pub hosts: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum L3EdgeKind {
    /// Consecutive responsive hops in a trace.
    NextHop,
    /// Router → a subnet it serves (gateway).
    Serves,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct L3Edge {
    pub from: String,
    pub to: String,
    pub kind: L3EdgeKind,
    /// Traces that showed this adjacency.
    pub observations: u32,
    /// Removing it disconnects part of the graph.
    pub bridge: bool,
    pub epistemic: Epistemic,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct L3Graph {
    pub nodes: Vec<L3Node>,
    pub edges: Vec<L3Edge>,
    /// True when betweenness came from sampled pivots (node count > EXACT_BETWEENNESS_MAX_NODES).
    pub betweenness_sampled: bool,
    pub pivots: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AggregateKind {
    Site,
    Subnet,
    Host,
}

/// One row of the site → subnet → host tree (flat; `parent` links rows). Hosts are listed for a subnet
/// only on request (see the API), so large networks stay light.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct AggregateEntry {
    /// "site:<name>" (or "site:unassigned"), "sn:<cidr>", "host:<ip>".
    pub id: String,
    pub parent: Option<String>,
    pub kind: AggregateKind,
    pub label: String,
    pub cidr: Option<String>,
    pub subnets: u32,
    pub hosts: u32,
    pub routers: u32,
    /// Roles seen below (from hints), with counts.
    pub roles: BTreeMap<String, u32>,
    pub epistemic: Epistemic,
}

/// Hypothetical failure: remove nodes/edges from the L3 projection and see what loses its path to the observer.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, ToSchema)]
pub struct WhatIfRequest {
    /// L3 node ids to remove.
    #[serde(default)]
    pub remove_nodes: Vec<String>,
    /// L3 edges to remove, as (from, to).
    #[serde(default)]
    pub remove_edges: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct WhatIfResult {
    pub request: WhatIfRequest,
    /// Nodes with no remaining path to the observer.
    pub cut_off: Vec<String>,
    pub cut_off_subnets: u32,
    pub cut_off_hosts: u32,
    /// Share of known hosts still reachable (0–1).
    pub reachable_share: f64,
    /// Articulation points of the remaining graph (new single points of failure).
    pub new_articulation: Vec<String>,
    /// Always Simulated.
    pub epistemic: Epistemic,
    pub notes: Vec<String>,
}

// ---------------------------------------------------------------------------------------------------------
// Run request and report
// ---------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, ToSchema)]
pub struct EnterpriseRunRequest {
    /// CIDRs to map. Each must lie inside the active Probe-tier authorization's scope; empty = the whole scope.
    #[serde(default)]
    pub targets: Vec<String>,
    /// Probe budget for the run. Default 20,000; never above 1,000,000.
    pub max_probes: Option<u64>,
    /// rDNS lookups for responsive addresses, plus PAC/AD hints. Default true.
    pub use_hints: Option<bool>,
    /// Extra IP-ID probing for alias resolution (needs passive capture for IP-IDs). Default true.
    pub alias_resolution: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct EnterpriseReport {
    pub id: String,
    pub network_id: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    /// The CIDRs actually mapped (inside the authorization).
    pub scope: Vec<String>,
    pub authorization_id: String,
    pub traces: u32,
    pub sampling: SamplingStats,
    pub subnets: Vec<InferredSubnet>,
    pub aliases: Vec<AliasSet>,
    pub graph: L3Graph,
    pub hints: Vec<NameHint>,
    pub tree: Vec<AggregateEntry>,
    /// IP-ID counter classes seen per address (alias-resolution diagnostics).
    pub ipid_counters: BTreeMap<String, IpIdCounter>,
    /// Limits and caveats, e.g. "IP-IDs unavailable: passive capture off".
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct EnterpriseStatus {
    pub running: bool,
    /// Phase name: "planning", "tracing", "subnets", "aliases", "hints", "graph", "done".
    pub phase: Option<String>,
    pub probes_sent: u64,
    pub max_probes: u64,
    pub last_report_id: Option<String>,
    pub error: Option<String>,
}
