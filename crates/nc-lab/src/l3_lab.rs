//! Phase 11: the L3Topology experiment. It runs the engine's enterprise pipeline against simulated
//! routed networks and scores it against truth:
//! - subnet match rate (plan gate ≥ 80% of sampled subnets);
//! - alias precision and recall;
//! - router and link recall;
//! - probe budget respected;
//! - probes per subnet found;
//! - sampled-betweenness rank agreement with exact.
//!
//! One replicate = one enterprise network (`generate::enterprise`) → routed truth (`l3_sim::l3_truth`) →
//! `nc_engine::l3::run_pipeline` over a [`SimProber`] with the manifest's probe budget → scores.
//!
//! Parameters (all optional):
//! - generator: `sites`, `vlans` (per site), `hosts` [lo, hi] per VLAN, `icmp_filtered_share`
//! - visibility: the [`L3SimConfig`] fields (`anonymous_router_share`, `icmp_rate_limit`, `ipid_mix` [shared,
//!   per-interface, random, zero], `ptr_share`, `ptr_stale_share`, `regions`, `dual_homed_share`, `loss`,
//!   `probe_interval_ms`, `unreachable_share`), plus `max_probes`, `hints` (AD-like range hints from the truth,
//!   default off), `use_ipid`, `use_names`, `ipid_rounds`, `max_alias_candidates`, `trace_share`,
//!   `subnet_sample` (default 50), `betweenness_pivots` (default 64), `betweenness_min_nodes` (default 150)
//!
//! Everything here is Simulated.
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::Ipv4Addr;

use nc_engine::l3::{self, IpIdSource, NameSource, PipelineConfig, PipelineInput, PipelineOutput};
use nc_model::{
    EXACT_BETWEENNESS_MAX_NODES, ExperimentManifest, HintSource, IpIdCounter, Ipv4Cidr, L3EdgeKind, L3NodeKind, MAX_TARGETS_PER_JOB, MetricValue,
    NameHint, ResultTable, SamplingBudget, WhatIfRequest,
};

use crate::experiments::{Outcome, Progress};
use crate::generate::{self, EnterpriseConfig};
use crate::l3_sim::{L3SimConfig, L3Truth, SimIpId, SimNames, SimProbe, SimProber, l3_truth};
use crate::metrics::intervals;
use crate::rng::Rng;

pub const ALGORITHM: (&str, &str) = ("l3-lab", "0.1.0");

#[derive(Debug, Clone)]
pub struct Config {
    pub net: EnterpriseConfig,
    pub sim: L3SimConfig,
    pub max_probes: u64,
    pub hints: bool,
    pub use_ipid: bool,
    pub use_names: bool,
    pub ipid_rounds: u32,
    pub max_alias_candidates: usize,
    pub trace_share: f64,
    pub subnet_sample: usize,
    pub betweenness_pivots: usize,
    pub betweenness_min_nodes: usize,
    /// Scope override (diagnostics); empty = the truth scope 10.0.0.0/8.
    pub scope: Vec<String>,
}

fn num(v: &serde_json::Value, k: &str, d: f64) -> f64 {
    v.get(k).and_then(serde_json::Value::as_f64).unwrap_or(d)
}

fn flag(v: &serde_json::Value, k: &str, d: bool) -> bool {
    v.get(k).and_then(serde_json::Value::as_bool).unwrap_or(d)
}

pub fn config(m: &ExperimentManifest) -> Config {
    let (g, v) = (&m.generator, &m.visibility);
    let p = |k: &str, d: f64| num(v, k, d).clamp(0.0, 1.0);
    let mut net = EnterpriseConfig { sites: 3, vlans_per_site: 6, hosts_per_vlan: (10, 40), guest_isolation: true, icmp_filtered_share: 0.3 };
    net.sites = num(g, "sites", f64::from(net.sites)).clamp(1.0, 250.0) as u32;
    net.vlans_per_site = num(g, "vlans", f64::from(net.vlans_per_site)).clamp(1.0, 25.0) as u32;
    if let Some(a) = g.get("hosts").and_then(|x| x.as_array())
        && a.len() == 2
    {
        let lo = a[0].as_u64().unwrap_or(10).min(240) as u32;
        let hi = a[1].as_u64().unwrap_or(40).min(240) as u32;
        net.hosts_per_vlan = (lo.min(hi), hi.max(lo));
    }
    net.icmp_filtered_share = num(g, "icmp_filtered_share", net.icmp_filtered_share).clamp(0.0, 1.0);
    let d = L3SimConfig::default();
    let mix = v.get("ipid_mix").and_then(|x| x.as_array()).filter(|a| a.len() == 4).map(|a| {
        let f = |i: usize| a[i].as_f64().unwrap_or(0.0).max(0.0);
        (f(0), f(1), f(2), f(3))
    });
    let sim = L3SimConfig {
        anonymous_router_share: p("anonymous_router_share", d.anonymous_router_share),
        icmp_rate_limit: num(v, "icmp_rate_limit", f64::from(d.icmp_rate_limit)).clamp(0.0, 100_000.0) as u32,
        ipid_mix: mix.unwrap_or(d.ipid_mix),
        ptr_share: p("ptr_share", d.ptr_share),
        ptr_stale_share: p("ptr_stale_share", d.ptr_stale_share),
        regions: num(v, "regions", f64::from(d.regions)).clamp(0.0, 200.0) as u32,
        dual_homed_share: p("dual_homed_share", d.dual_homed_share),
        loss: p("loss", d.loss),
        probe_interval_ms: num(v, "probe_interval_ms", d.probe_interval_ms).clamp(0.1, 10_000.0),
        unreachable_share: p("unreachable_share", d.unreachable_share),
    };
    Config {
        net,
        sim,
        max_probes: num(v, "max_probes", 20_000.0).clamp(10.0, 1_000_000.0) as u64,
        hints: flag(v, "hints", false),
        use_ipid: flag(v, "use_ipid", true),
        use_names: flag(v, "use_names", true),
        ipid_rounds: num(v, "ipid_rounds", 8.0).clamp(0.0, 100.0) as u32,
        max_alias_candidates: num(v, "max_alias_candidates", 2000.0).clamp(0.0, 1_000_000.0) as usize,
        trace_share: p("trace_share", 0.5),
        subnet_sample: num(v, "subnet_sample", 50.0).clamp(1.0, 100_000.0) as usize,
        betweenness_pivots: num(v, "betweenness_pivots", 64.0).clamp(1.0, 100_000.0) as usize,
        betweenness_min_nodes: num(v, "betweenness_min_nodes", 150.0).clamp(3.0, 1e9) as usize,
        scope: v
            .get("scope")
            .and_then(|x| x.as_array())
            .map(|a| a.iter().filter_map(|s| s.as_str()).filter(|s| Ipv4Cidr::parse(s).is_some()).map(str::to_string).collect())
            .unwrap_or_default(),
    }
}

/// AD Sites-and-Services-like range hints derived from the truth (the "hints" option).
pub fn ad_hints(t: &L3Truth) -> Vec<NameHint> {
    t.subnets
        .iter()
        .filter(|s| !s.transit)
        .map(|s| NameHint {
            source: HintSource::ActiveDirectory,
            ip: None,
            cidr: Some(s.cidr.clone()),
            raw: format!("AD subnet {} site {}", s.cidr, s.site.as_deref().unwrap_or("-")),
            site: s.site.clone(),
            role: Some(s.role.clone()),
            device_role: None,
            router_key: None,
            confidence: 0.9,
        })
        .collect()
}

// ---------------------------------------------------------------------------------------------------------
// Scoring
// ---------------------------------------------------------------------------------------------------------

/// Spearman rank correlation (average ranks for ties). NaN when either side is constant.
pub fn spearman(a: &[f64], b: &[f64]) -> f64 {
    fn ranks(x: &[f64]) -> Vec<f64> {
        let mut idx: Vec<usize> = (0..x.len()).collect();
        idx.sort_by(|i, j| x[*i].total_cmp(&x[*j]));
        let mut r = vec![0.0; x.len()];
        let mut i = 0;
        while i < idx.len() {
            let mut j = i;
            while j + 1 < idx.len() && x[idx[j + 1]] == x[idx[i]] {
                j += 1;
            }
            let avg = (i + j) as f64 / 2.0 + 1.0;
            for k in &idx[i..=j] {
                r[*k] = avg;
            }
            i = j + 1;
        }
        r
    }
    if a.len() != b.len() || a.len() < 2 {
        return f64::NAN;
    }
    let (ra, rb) = (ranks(a), ranks(b));
    let n = a.len() as f64;
    let (ma, mb) = (ra.iter().sum::<f64>() / n, rb.iter().sum::<f64>() / n);
    let (mut sab, mut saa, mut sbb) = (0.0, 0.0, 0.0);
    for (x, y) in ra.iter().zip(&rb) {
        sab += (x - ma) * (y - mb);
        saa += (x - ma).powi(2);
        sbb += (y - mb).powi(2);
    }
    if saa == 0.0 || sbb == 0.0 { f64::NAN } else { sab / (saa * sbb).sqrt() }
}

/// Pivot-sampled Brandes betweenness (undirected, normalised like `nc_graph::betweenness_centrality`):
/// k sources drawn uniformly without replacement, dependencies scaled by n/k.
///
/// Local stand-in: `nc_graph`'s `betweenness_sampled` lives in a private module and is not re-exported
/// yet. Swap this for `nc_graph::betweenness_sampled(g, k, seed, true)` once it is.
fn betweenness_sampled(g: &nc_graph::Graph, k: usize, rng: &mut Rng) -> Vec<f64> {
    let n = g.node_count();
    if n < 3 || k == 0 {
        return vec![0.0; n];
    }
    let mut ids: Vec<usize> = (0..n).collect();
    rng.shuffle(&mut ids);
    ids.truncate(k.min(n));
    ids.sort_unstable();
    let mut bc = vec![0.0f64; n];
    let (mut dist, mut sigma, mut delta) = (vec![usize::MAX; n], vec![0.0f64; n], vec![0.0f64; n]);
    let mut order = Vec::with_capacity(n);
    for &s in &ids {
        dist.fill(usize::MAX);
        sigma.fill(0.0);
        delta.fill(0.0);
        order.clear();
        dist[s] = 0;
        sigma[s] = 1.0;
        let mut q = VecDeque::from([s]);
        while let Some(v) = q.pop_front() {
            order.push(v);
            for &(w, _) in g.neighbors(v) {
                if dist[w] == usize::MAX {
                    dist[w] = dist[v] + 1;
                    q.push_back(w);
                }
                if dist[w] == dist[v] + 1 {
                    sigma[w] += sigma[v];
                }
            }
        }
        for &w in order.iter().rev() {
            for &(v, _) in g.neighbors(w) {
                if dist[v] != usize::MAX && dist[v] + 1 == dist[w] {
                    delta[v] += sigma[v] / sigma[w] * (1.0 + delta[w]);
                }
            }
            if w != s {
                bc[w] += delta[w];
            }
        }
    }
    let scale = n as f64 / ids.len() as f64 / ((n as f64 - 1.0) * (n as f64 - 2.0));
    bc.iter().map(|b| b * scale).collect()
}

fn ratio(k: usize, n: usize) -> f64 {
    if n == 0 { f64::NAN } else { k as f64 / n as f64 }
}

#[derive(Debug, Clone, Default)]
struct WhatIfCheck {
    site: String,
    removed: String,
    nodes: usize,
    cut_site: usize,
    cut_other: usize,
    expected: usize,
    pass: Option<bool>,
}

#[derive(Debug, Clone, Default)]
struct Score {
    routers: usize,
    subnets_truth: usize,
    subnets_inferred: usize,
    sampled: usize,
    exact: usize,
    lenient: usize,
    overlap: usize,
    sampled_resp: usize,
    exact_resp: usize,
    exact_all: usize,
    transit_total: usize,
    transit_found: usize,
    alias_tp: u64,
    alias_pred_pairs: u64,
    alias_truth_pairs: u64,
    alias_shared_tp: u64,
    alias_shared_pairs: u64,
    routers_found: usize,
    routers_responsive: usize,
    routers_responsive_found: usize,
    links_found: usize,
    links_total: usize,
    links_resp_found: usize,
    links_resp_total: usize,
    graph_router_edges: usize,
    graph_router_edges_true: usize,
    probes: u64,
    engine_probes: u64,
    within_budget: bool,
    est: Option<(f64, f64, f64)>,
    truth_live: usize,
    hosts_found: usize,
    hosts_resp: usize,
    graph_nodes: usize,
    graph_edges: usize,
    spearman: Option<f64>,
    single: Option<WhatIfCheck>,
    dual: Option<WhatIfCheck>,
    misses: Vec<Vec<String>>,
}

fn router_nodes(out: &PipelineOutput, routers: &[Ipv4Addr]) -> Vec<String> {
    let set: BTreeSet<String> = routers.iter().map(Ipv4Addr::to_string).collect();
    out.graph.nodes.iter().filter(|n| n.kind == L3NodeKind::Router && n.addresses.iter().any(|a| set.contains(a))).map(|n| n.id.clone()).collect()
}

/// Truth site of an inferred subnet node ("sn:<cidr>"): None for transit or unknown space.
fn subnet_site(t: &L3Truth, truth_nets: &[(Ipv4Cidr, usize)], cidr: &str) -> Option<String> {
    let c = Ipv4Cidr::parse(cidr)?;
    truth_nets.iter().find(|(tc, _)| tc.contains(c.base) || c.covers(tc)).and_then(|(_, i)| t.subnets[*i].site.clone())
}

fn connected_without(t: &L3Truth, removed: &str, from: &str, to: &str) -> bool {
    let mut adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (a, b) in &t.links {
        if a != removed && b != removed {
            adj.entry(a).or_default().push(b);
            adj.entry(b).or_default().push(a);
        }
    }
    let mut seen = BTreeSet::from([from]);
    let mut q = VecDeque::from([from]);
    while let Some(u) = q.pop_front() {
        if u == to {
            return true;
        }
        for v in adj.get(u).into_iter().flatten() {
            if seen.insert(v) {
                q.push_back(v);
            }
        }
    }
    false
}

fn whatif_check(t: &L3Truth, out: &PipelineOutput, truth_nets: &[(Ipv4Cidr, usize)], site: &str, removed: &str) -> WhatIfCheck {
    let nodes = router_nodes(out, t.routers.get(removed).map(Vec::as_slice).unwrap_or(&[]));
    let mut c = WhatIfCheck { site: site.into(), removed: removed.into(), nodes: nodes.len(), ..WhatIfCheck::default() };
    let site_subnets: BTreeSet<String> = out
        .graph
        .nodes
        .iter()
        .filter(|n| n.kind == L3NodeKind::Subnet)
        .filter(|n| subnet_site(t, truth_nets, n.id.trim_start_matches("sn:")).as_deref() == Some(site))
        .map(|n| n.id.clone())
        .collect();
    c.expected = site_subnets.len();
    if nodes.is_empty() {
        return c;
    }
    let res = l3::what_if(&out.graph, &WhatIfRequest { remove_nodes: nodes, remove_edges: vec![] });
    let kinds: BTreeMap<&str, L3NodeKind> = out.graph.nodes.iter().map(|n| (n.id.as_str(), n.kind)).collect();
    for id in &res.cut_off {
        if kinds.get(id.as_str()) != Some(&L3NodeKind::Subnet) {
            continue;
        }
        match subnet_site(t, truth_nets, id.trim_start_matches("sn:")) {
            Some(s) if s == site => c.cut_site += 1,
            Some(_) => c.cut_other += 1,
            None => {}
        }
    }
    // Vacuous when none of the site's subnets made it into the graph: not scored.
    c.pass = (c.expected > 0).then_some(true);
    c
}

fn score(t: &L3Truth, out: &PipelineOutput, cfg: &Config, probes: u64, rng: &mut Rng, rep: u32) -> Score {
    let mut s = Score { routers: t.routers.len(), probes, engine_probes: out.sampling.probes_sent, ..Score::default() };
    s.within_budget = probes <= cfg.max_probes && out.sampling.within_budget;
    let owners = t.iface_owners();
    let inferred: BTreeSet<Ipv4Cidr> = out.subnets.iter().filter_map(|x| Ipv4Cidr::parse(&x.cidr)).collect();
    s.subnets_inferred = inferred.len();
    let truth_nets: Vec<(Ipv4Cidr, usize)> =
        t.subnets.iter().enumerate().filter(|(_, x)| !x.transit).filter_map(|(i, x)| Ipv4Cidr::parse(&x.cidr).map(|c| (c, i))).collect();
    s.subnets_truth = truth_nets.len();
    let responsive: BTreeSet<Ipv4Cidr> = t.hosts.iter().filter(|(_, (_, e))| *e).filter_map(|(_, (c, _))| Ipv4Cidr::parse(c)).collect();

    // Subnets: exact and ±1-bit matches over a sample.
    let mut order: Vec<usize> = (0..truth_nets.len()).collect();
    if order.len() > cfg.subnet_sample {
        rng.shuffle(&mut order);
        order.truncate(cfg.subnet_sample);
        order.sort_unstable();
    }
    s.exact_all = truth_nets.iter().filter(|(c, _)| inferred.contains(c)).count();
    for &k in &order {
        let (c, i) = truth_nets[k];
        let exact = inferred.contains(&c);
        let overlapping: Vec<&Ipv4Cidr> = inferred.iter().filter(|x| x.covers(&c) || c.covers(x)).collect();
        let lenient = exact || overlapping.iter().any(|x| x.prefix.abs_diff(c.prefix) <= 1);
        s.sampled += 1;
        s.exact += usize::from(exact);
        s.lenient += usize::from(lenient);
        s.overlap += usize::from(exact || !overlapping.is_empty());
        if responsive.contains(&c) {
            s.sampled_resp += 1;
            s.exact_resp += usize::from(exact);
        }
        if !exact && s.misses.len() < 12 {
            let ts = &t.subnets[i];
            let hosts = t.hosts.values().filter(|(cc, e)| *e && cc == &ts.cidr).count();
            let inf: Vec<String> = overlapping.iter().take(4).map(|x| x.to_string()).collect();
            s.misses.push(vec![
                rep.to_string(),
                ts.cidr.clone(),
                ts.site.clone().unwrap_or_default(),
                ts.role.clone(),
                hosts.to_string(),
                if inf.is_empty() { "none".into() } else { inf.join(" ") },
            ]);
        }
    }
    let transit: Vec<Ipv4Cidr> = t.subnets.iter().filter(|x| x.transit).filter_map(|x| Ipv4Cidr::parse(&x.cidr)).collect();
    s.transit_total = transit.len();
    s.transit_found = transit.iter().filter(|c| inferred.contains(c)).count();

    // Aliases: pairwise over router interfaces seen in the output.
    let mut seen: BTreeSet<Ipv4Addr> = BTreeSet::new();
    for tr in &out.traces {
        for h in &tr.hops {
            if let Some(ip) = h.from.as_deref().and_then(|x| x.parse::<Ipv4Addr>().ok())
                && owners.contains_key(&ip)
            {
                seen.insert(ip);
            }
        }
    }
    let mut pred: BTreeMap<Ipv4Addr, String> = BTreeMap::new();
    for a in &out.aliases {
        for ip in a.addresses.iter().filter_map(|x| x.parse::<Ipv4Addr>().ok()) {
            if owners.contains_key(&ip) {
                seen.insert(ip);
                pred.insert(ip, a.id.clone());
            }
        }
    }
    if std::env::var("NC_ALIAS_DIAG").is_ok() {
        // DIAG-TMP
        for a in &out.aliases {
            let own: BTreeSet<&String> = a.addresses.iter().filter_map(|x| x.parse::<Ipv4Addr>().ok()).filter_map(|ip| owners.get(&ip)).collect();
            if own.len() > 1 {
                eprintln!("BAD rep{rep} {:?} owners={:?} methods={:?}", a.addresses, own, a.methods);
                for e in &a.evidence {
                    eprintln!("    {e}");
                }
                for x in &a.addresses {
                    let mut ap = vec![];
                    for tr in &out.traces {
                        for (i, h) in tr.hops.iter().enumerate() {
                            if h.from.as_deref() == Some(x.as_str()) {
                                let prev = if i > 0 { tr.hops[i - 1].from.clone().unwrap_or("*".into()) } else { "-".into() };
                                ap.push(format!("{}@{}<{}", tr.dst, h.ttl, prev));
                            }
                        }
                    }
                    ap.truncate(6);
                    eprintln!("    addr {x} owner {:?}: {}", x.parse::<Ipv4Addr>().ok().and_then(|ip| owners.get(&ip)), ap.join(" "));
                }
            }
        }
    }
    let items: Vec<Ipv4Addr> = seen.iter().copied().collect();
    for (i, a) in items.iter().enumerate() {
        for b in &items[i + 1..] {
            let same_t = owners[a] == owners[b];
            let same_p = matches!((pred.get(a), pred.get(b)), (Some(x), Some(y)) if x == y);
            s.alias_truth_pairs += u64::from(same_t);
            s.alias_pred_pairs += u64::from(same_p);
            s.alias_tp += u64::from(same_t && same_p);
            if same_t && t.counters.get(a) == Some(&IpIdCounter::SharedMonotonic) {
                s.alias_shared_pairs += 1;
                s.alias_shared_tp += u64::from(same_p);
            }
        }
    }

    // Routers and links on the graph.
    let mut node_routers: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for n in out.graph.nodes.iter().filter(|n| n.kind == L3NodeKind::Router) {
        for a in n.addresses.iter().filter_map(|x| x.parse::<Ipv4Addr>().ok()) {
            if let Some(o) = owners.get(&a) {
                node_routers.entry(n.id.as_str()).or_default().insert(o.as_str());
            }
        }
    }
    let found: BTreeSet<&str> = node_routers.values().flatten().copied().collect();
    s.routers_found = found.len();
    let resp: Vec<&String> = t.routers.keys().filter(|r| !t.anonymous.contains(*r)).collect();
    s.routers_responsive = resp.len();
    s.routers_responsive_found = resp.iter().filter(|r| found.contains(r.as_str())).count();
    let mut adj_found: BTreeSet<(&str, &str)> = BTreeSet::new();
    for e in out.graph.edges.iter().filter(|e| e.kind == L3EdgeKind::NextHop) {
        let (Some(a), Some(b)) = (node_routers.get(e.from.as_str()), node_routers.get(e.to.as_str())) else { continue };
        s.graph_router_edges += 1;
        let mut ok = false;
        for x in a {
            for y in b {
                if x != y {
                    adj_found.insert(((*x).min(*y), (*x).max(*y)));
                }
                ok |= x == y || t.links.iter().any(|(p, q)| (p == x && q == y) || (p == y && q == x));
            }
        }
        s.graph_router_edges_true += usize::from(ok);
    }
    for (a, b) in &t.links {
        let hit = adj_found.contains(&(a.as_str().min(b.as_str()), a.as_str().max(b.as_str())));
        s.links_total += 1;
        s.links_found += usize::from(hit);
        if !t.anonymous.contains(a) && !t.anonymous.contains(b) {
            s.links_resp_total += 1;
            s.links_resp_found += usize::from(hit);
        }
    }

    // Hosts and the live-host estimate.
    let mut found_hosts: BTreeSet<Ipv4Addr> = out.subnets.iter().flat_map(|x| x.members.iter()).filter_map(|x| x.parse().ok()).collect();
    found_hosts.extend(out.traces.iter().filter(|x| x.reached).filter_map(|x| x.dst.parse::<Ipv4Addr>().ok()));
    let resp_hosts: Vec<&Ipv4Addr> = t.hosts.iter().filter(|(_, (_, e))| *e).map(|(ip, _)| ip).collect();
    s.hosts_resp = resp_hosts.len();
    s.hosts_found = resp_hosts.iter().filter(|ip| found_hosts.contains(ip)).count();
    s.truth_live = s.hosts_resp + t.routers.iter().filter(|(r, _)| !t.anonymous.contains(*r)).map(|(_, a)| a.len()).sum::<usize>();
    s.est = out.sampling.estimated_hosts;

    // Betweenness: sampled vs exact on the produced graph.
    let g = &out.graph;
    s.graph_nodes = g.nodes.len();
    s.graph_edges = g.edges.len();
    if g.nodes.len() >= cfg.betweenness_min_nodes {
        let ix: BTreeMap<&str, usize> = g.nodes.iter().enumerate().map(|(i, n)| (n.id.as_str(), i)).collect();
        let edges = g.edges.iter().filter_map(|e| Some((*ix.get(e.from.as_str())?, *ix.get(e.to.as_str())?, 1.0)));
        let gg = nc_graph::Graph::from_edges(g.nodes.len(), false, edges);
        let exact = nc_graph::betweenness_centrality(&gg, true);
        let sampled = betweenness_sampled(&gg, cfg.betweenness_pivots, rng);
        s.spearman = Some(spearman(&exact, &sampled));
    }

    // What-if sanity checks on the L3 projection.
    let obs_site = t.site_routers.iter().find(|(_, r)| **r == t.observer_router).map(|(k, _)| k.clone());
    let single = t
        .site_routers
        .iter()
        .find(|(site, r)| Some(*site) != obs_site.as_ref() && t.parents.get(*r).is_some_and(|p| p.len() == 1) && !t.anonymous.contains(*r));
    if let Some((site, r)) = single {
        let mut c = whatif_check(t, out, &truth_nets, site, r);
        if c.pass.is_some() {
            c.pass = Some(c.expected > 0 && c.cut_site == c.expected && c.cut_other == 0);
        }
        s.single = Some(c);
    }
    let dual = t
        .site_routers
        .iter()
        .filter(|(site, r)| Some(*site) != obs_site.as_ref() && t.parents.get(*r).is_some_and(|p| p.len() == 2) && !t.anonymous.contains(*r))
        .find_map(|(site, r)| {
            t.parents[r].iter().find(|p| p.as_str() != t.observer_router && connected_without(t, p, &t.observer_router, r)).map(|p| (site, p))
        });
    if let Some((site, p)) = dual {
        let mut c = whatif_check(t, out, &truth_nets, site, p);
        if c.pass.is_some() {
            c.pass = Some(c.cut_site == 0);
        }
        s.dual = Some(c);
    }
    s
}

// ---------------------------------------------------------------------------------------------------------
// Experiment
// ---------------------------------------------------------------------------------------------------------

fn r6(x: f64) -> f64 {
    (x * 1e6).round() / 1e6
}

fn mean(v: &[f64]) -> f64 {
    if v.is_empty() { f64::NAN } else { v.iter().sum::<f64>() / v.len() as f64 }
}

/// Mean over replicates (NaN replicates skipped) with a 95% percentile-bootstrap CI.
fn agg(name: &str, values: &[f64], rng: &mut Rng) -> MetricValue {
    let v: Vec<f64> = values.iter().copied().filter(|x| x.is_finite()).collect();
    let m = mean(&v);
    let ci = if v.len() >= 2 { Some(intervals::bootstrap_ci(&v, mean, 1000, rng)) } else { None };
    MetricValue {
        name: name.into(),
        value: r6(m),
        ci_low: ci.map(|c| r6(c.0)),
        ci_high: ci.map(|c| r6(c.1)),
        n: v.len() as u64,
        params: BTreeMap::new(),
    }
}

const SALT_NET: u64 = 0x13_0001;
const SALT_SIM: u64 = 0x13_0002;
const SALT_PIPE: u64 = 0x13_0003;
const SALT_SCORE: u64 = 0x13_0004;
const SALT_CI: u64 = 0x13_0005;

pub fn run(m: &ExperimentManifest, progress: Progress<'_>) -> Result<Outcome, String> {
    let cfg = config(m);
    let root = Rng::new(m.seed);
    let reps = m.replicates.max(1);
    let budget = cfg.max_probes;
    let total = u64::from(reps) * budget;
    let mut scores: Vec<Score> = vec![];
    let mut notes_extra: Vec<String> = vec![];
    for r in 0..reps {
        progress("network", u64::from(r) * budget, total);
        let rr = root.fork(u64::from(r));
        let net_seed = rr.fork(SALT_NET).next_u64();
        let net = generate::enterprise(net_seed, m.start, &cfg.net);
        let truth = l3_truth(&net, &cfg.sim, net_seed);
        let shared = SimProber::new(&truth, &cfg.sim, budget, rr.fork(SALT_SIM).next_u64()).shared();
        let mut prober = SimProbe(shared.clone());
        let mut ipid = SimIpId(shared.clone());
        let mut names = SimNames(shared.clone());
        let input = PipelineInput {
            scope: if cfg.scope.is_empty() { truth.scope.clone() } else { cfg.scope.clone() },
            budget: SamplingBudget {
                max_probes: budget,
                pps: (1000.0 / cfg.sim.probe_interval_ms).round().max(1.0) as u32,
                max_targets_per_job: MAX_TARGETS_PER_JOB,
            },
            range_hints: if cfg.hints { ad_hints(&truth) } else { vec![] },
            seed: rr.fork(SALT_PIPE).next_u64(),
            at: m.start,
        };
        let pcfg = PipelineConfig {
            ipid_rounds: cfg.ipid_rounds,
            max_alias_candidates: cfg.max_alias_candidates,
            trace_share: cfg.trace_share,
            ..PipelineConfig::default()
        };
        let base = u64::from(r) * budget;
        let out = l3::run_pipeline(
            &mut prober,
            if cfg.use_ipid { Some(&mut ipid as &mut dyn IpIdSource) } else { None },
            if cfg.use_names { Some(&mut names as &mut dyn NameSource) } else { None },
            &input,
            &pcfg,
            &mut |phase, sent| progress(phase, base + sent.min(budget), total),
        );
        let probes = shared.borrow().probes_sent();
        let sc = score(&truth, &out, &cfg, probes, &mut rr.fork(SALT_SCORE), r);
        if r == 0 {
            notes_extra.extend(out.notes.iter().take(5).map(|n| format!("Engine note (replicate 0): {n}")));
        }
        scores.push(sc);
    }
    progress("score", total, total);

    let mut ci_rng = root.fork(SALT_CI);
    let col = |f: &dyn Fn(&Score) -> f64| scores.iter().map(f).collect::<Vec<f64>>();
    let mut metrics = vec![];
    let defs: Vec<(&str, Vec<f64>)> = vec![
        ("subnet_match_rate", col(&|s| ratio(s.exact, s.sampled))),
        ("subnet_match_rate_lenient", col(&|s| ratio(s.lenient, s.sampled))),
        ("subnet_detected_rate_any_overlap", col(&|s| ratio(s.overlap, s.sampled))),
        ("subnet_match_rate_responsive", col(&|s| ratio(s.exact_resp, s.sampled_resp))),
        ("subnet_match_rate_all", col(&|s| ratio(s.exact_all, s.subnets_truth))),
        ("transit_subnet_recall", col(&|s| ratio(s.transit_found, s.transit_total))),
        ("alias_precision", col(&|s| if s.alias_pred_pairs == 0 { f64::NAN } else { s.alias_tp as f64 / s.alias_pred_pairs as f64 })),
        ("alias_recall", col(&|s| if s.alias_truth_pairs == 0 { f64::NAN } else { s.alias_tp as f64 / s.alias_truth_pairs as f64 })),
        (
            "alias_recall_shared_counter",
            col(&|s| if s.alias_shared_pairs == 0 { f64::NAN } else { s.alias_shared_tp as f64 / s.alias_shared_pairs as f64 }),
        ),
        ("router_recall", col(&|s| ratio(s.routers_found, s.routers))),
        ("router_recall_responsive", col(&|s| ratio(s.routers_responsive_found, s.routers_responsive))),
        ("link_recall", col(&|s| ratio(s.links_found, s.links_total))),
        ("link_recall_responsive", col(&|s| ratio(s.links_resp_found, s.links_resp_total))),
        ("link_precision", col(&|s| ratio(s.graph_router_edges_true, s.graph_router_edges))),
        ("within_budget", col(&|s| f64::from(u8::from(s.within_budget)))),
        ("probes_used", col(&|s| s.probes as f64)),
        ("probes_per_subnet_found", col(&|s| if s.exact_all == 0 { f64::NAN } else { s.probes as f64 / s.exact_all as f64 })),
        (
            "live_host_estimate_coverage",
            col(&|s| s.est.map_or(f64::NAN, |(_, lo, hi)| f64::from(u8::from(lo <= s.truth_live as f64 && s.truth_live as f64 <= hi)))),
        ),
        ("live_host_estimate_rel_error", col(&|s| s.est.map_or(f64::NAN, |(mu, _, _)| (mu - s.truth_live as f64) / (s.truth_live as f64).max(1.0)))),
        ("host_recall", col(&|s| ratio(s.hosts_found, s.hosts_resp))),
        ("betweenness_spearman_sampled_vs_exact", col(&|s| s.spearman.unwrap_or(f64::NAN))),
        ("whatif_single_homed_exact", col(&|s| s.single.as_ref().and_then(|c| c.pass).map_or(f64::NAN, |p| f64::from(u8::from(p))))),
        ("whatif_dual_homed_nothing_cut", col(&|s| s.dual.as_ref().and_then(|c| c.pass).map_or(f64::NAN, |p| f64::from(u8::from(p))))),
        ("graph_nodes", col(&|s| s.graph_nodes as f64)),
    ];
    let mut by_name = BTreeMap::new();
    for (name, values) in &defs {
        let mv = agg(name, values, &mut ci_rng);
        by_name.insert(*name, mv.clone());
        metrics.push(mv);
    }

    let f = |x: f64| if x.is_finite() { format!("{x:.3}") } else { "–".into() };
    let rows: Vec<Vec<String>> = scores
        .iter()
        .enumerate()
        .map(|(i, s)| {
            vec![
                i.to_string(),
                s.routers.to_string(),
                format!("{}/{}", s.subnets_inferred, s.subnets_truth),
                format!("{}/{} ({})", s.exact, s.sampled, f(ratio(s.exact, s.sampled))),
                f(ratio(s.lenient, s.sampled)),
                format!("{}/{}", s.transit_found, s.transit_total),
                format!(
                    "{} / {}",
                    f(if s.alias_pred_pairs == 0 { f64::NAN } else { s.alias_tp as f64 / s.alias_pred_pairs as f64 }),
                    f(if s.alias_truth_pairs == 0 { f64::NAN } else { s.alias_tp as f64 / s.alias_truth_pairs as f64 })
                ),
                format!("{}/{}", s.routers_found, s.routers),
                format!("{}/{}", s.links_found, s.links_total),
                format!("{} ({}){}", s.probes, s.engine_probes, if s.within_budget { "" } else { " OVER" }),
                s.est.map_or("–".into(), |(m, lo, hi)| format!("{m:.0} [{lo:.0}, {hi:.0}] vs {}", s.truth_live)),
                format!("{}/{}", s.hosts_found, s.hosts_resp),
                format!("{}n/{}e", s.graph_nodes, s.graph_edges),
                s.spearman.map_or("–".into(), f),
            ]
        })
        .collect();
    let mut tables = vec![ResultTable {
        title: "Per replicate".into(),
        columns: [
            "rep",
            "routers",
            "subnets inferred/truth",
            "exact (sampled)",
            "lenient ±1",
            "transit /31",
            "alias P / R",
            "routers found",
            "links found",
            "probes (engine)",
            "live estimate [90%] vs truth",
            "hosts found",
            "graph",
            "Spearman BC",
        ]
        .map(String::from)
        .to_vec(),
        rows,
    }];
    let wi_rows: Vec<Vec<String>> = scores
        .iter()
        .enumerate()
        .flat_map(|(i, s)| {
            [("remove single-homed distribution router", &s.single), ("remove one parent of a dual-homed site", &s.dual)].into_iter().filter_map(
                move |(what, c)| {
                    c.as_ref().map(|c| {
                        vec![
                            i.to_string(),
                            what.to_string(),
                            format!("{} ({})", c.removed, c.site),
                            c.nodes.to_string(),
                            format!("{}/{}", c.cut_site, c.expected),
                            c.cut_other.to_string(),
                            match c.pass {
                                Some(true) => "pass".into(),
                                Some(false) => "FAIL".into(),
                                None if c.nodes == 0 => "not scored: router not in graph".into(),
                                None => "not scored: no site subnets in graph".into(),
                            },
                        ]
                    })
                },
            )
        })
        .collect();
    tables.push(ResultTable {
        title: "What-if sanity checks on the L3 projection".into(),
        columns: ["rep", "check", "removed (site)", "graph nodes removed", "site subnets cut / in graph", "other subnets cut", "result"]
            .map(String::from)
            .to_vec(),
        rows: wi_rows,
    });
    tables.push(ResultTable {
        title: "Sampled truth subnets without an exact match (first 12 per replicate)".into(),
        columns: ["rep", "truth subnet", "site", "role", "echo hosts", "overlapping inferred"].map(String::from).to_vec(),
        rows: scores.iter().flat_map(|s| s.misses.clone()).collect(),
    });

    let v = |k: &str| by_name.get(k).map_or(f64::NAN, |m| m.value);
    let gate = |ok: bool| if ok { "PASS" } else { "FAIL" };
    let smr = v("subnet_match_rate");
    let wb = v("within_budget");
    let mut notes = vec![
        format!(
            "{reps} simulated enterprise networks: {} sites × {} VLANs, {}–{} hosts per VLAN, {} regions, {:.0}% dual-homed sites; scope {}; budget {} probes at {:.0} pps (simulated); range hints {}.",
            cfg.net.sites,
            cfg.net.vlans_per_site,
            cfg.net.hosts_per_vlan.0,
            cfg.net.hosts_per_vlan.1,
            cfg.sim.regions,
            100.0 * cfg.sim.dual_homed_share,
            if cfg.scope.is_empty() { "10.0.0.0/8".to_string() } else { cfg.scope.join(", ") },
            budget,
            1000.0 / cfg.sim.probe_interval_ms,
            if cfg.hints { "on (AD-like, from the truth)" } else { "off" }
        ),
        format!(
            "Imperfections: {:.0}% anonymous routers (plus the ICMP-filtered firewall), ICMP rate limit {} per router per second, IP-ID mix shared/per-interface/random/zero = {:?}, PTR coverage {:.0}% with {:.0}% stale, loss {:.1}%, {:.0}% of hosts drop echo.",
            100.0 * cfg.sim.anonymous_router_share,
            if cfg.sim.icmp_rate_limit == 0 { "none".to_string() } else { cfg.sim.icmp_rate_limit.to_string() },
            cfg.sim.ipid_mix,
            100.0 * cfg.sim.ptr_share,
            100.0 * cfg.sim.ptr_stale_share,
            100.0 * cfg.sim.loss,
            100.0 * cfg.net.icmp_filtered_share
        ),
        format!(
            "Plan gate (Phase 11): ≥ 80% of sampled subnets match → subnet_match_rate = {} → {}. Sample = all non-transit truth subnets, or {} drawn per replicate when there are more; exact CIDR required (lenient ±1 prefix bit = {}).",
            f(smr),
            gate(smr >= 0.8),
            cfg.subnet_sample,
            f(v("subnet_match_rate_lenient"))
        ),
        format!("Budget gate: within_budget = {} → {} (simulator probe counter ≤ max_probes and the engine's own flag; IP-ID samples cost one probe each).", f(wb), gate(wb >= 1.0)),
        format!(
            "Aliases (pairwise over router interfaces seen in traces or alias sets): precision {}, recall {} (recall among routers with a shared IP-ID counter {}). Routers found {}, links found {} (link precision {}).",
            f(v("alias_precision")),
            f(v("alias_recall")),
            f(v("alias_recall_shared_counter")),
            f(v("router_recall")),
            f(v("link_recall")),
            f(v("link_precision"))
        ),
        format!(
            "What-if: removing a single-homed site's distribution router cut off exactly that site's subnets in {} of replicates; removing one parent of a dual-homed site cut off none of its subnets in {}.",
            f(v("whatif_single_homed_exact")),
            f(v("whatif_dual_homed_nothing_cut"))
        ),
        format!(
            "Betweenness: Spearman rank agreement of sampled ({} pivots) vs exact Brandes on the produced L3 graph = {} (computed when the graph has ≥ {} nodes; the engine itself samples only above {} nodes).",
            cfg.betweenness_pivots,
            f(v("betweenness_spearman_sampled_vs_exact")),
            cfg.betweenness_min_nodes,
            EXACT_BETWEENNESS_MAX_NODES
        ),
        "Live-host truth = echo-answering end hosts + interfaces of non-anonymous routers (sleeping hosts included, so the estimate is expected to fall a little short). Simulated: no claim about real networks without the IT-documentation comparison the plan requires.".into(),
    ];
    notes.extend(notes_extra);
    let mut algorithms = BTreeMap::new();
    algorithms.insert(ALGORITHM.0.to_string(), ALGORITHM.1.to_string());
    algorithms.insert("l3-sim".into(), "0.1.0".into());
    Ok(Outcome { metrics, calibration: vec![], tables, notes, algorithms })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(name: &str, reps: u32, seed: u64) -> ExperimentManifest {
        let mut m = crate::experiments::presets().into_iter().find(|p| p.name.starts_with(name)).expect("preset");
        m.replicates = reps;
        m.seed = seed;
        m
    }

    #[test]
    fn l3_presets_parse() {
        for name in ["l3-enterprise-small", "l3-enterprise-large", "l3-hostile"] {
            let m = manifest(name, 1, 1);
            assert_eq!(m.kind, nc_model::ExperimentKind::L3Topology);
            let c = config(&m);
            assert!(c.max_probes >= 1000);
        }
        let large = config(&manifest("l3-enterprise-large", 1, 1));
        assert!(large.net.sites >= 25 && large.sim.regions > 0 && large.sim.dual_homed_share > 0.0);
        // > 4,096 addresses in live subnets (job chaining exercised).
        assert!(u64::from(large.net.sites) * u64::from(large.net.vlans_per_site) * 256 > 4096);
    }

    #[test]
    fn spearman_basics() {
        assert!((spearman(&[1.0, 2.0, 3.0], &[10.0, 20.0, 30.0]) - 1.0).abs() < 1e-12);
        assert!((spearman(&[1.0, 2.0, 3.0], &[3.0, 2.0, 1.0]) + 1.0).abs() < 1e-12);
        assert!(spearman(&[1.0, 1.0], &[1.0, 2.0]).is_nan());
        let s = spearman(&[1.0, 2.0, 2.0, 4.0], &[1.0, 3.0, 2.0, 4.0]);
        assert!(s > 0.9 && s < 1.0);
    }

    #[test]
    fn sampled_betweenness_matches_exact_with_all_pivots() {
        let edges = [(0, 1), (1, 2), (2, 3), (1, 4), (4, 5), (5, 3), (3, 6)].map(|(a, b)| (a, b, 1.0));
        let g = nc_graph::Graph::from_edges(7, false, edges);
        let exact = nc_graph::betweenness_centrality(&g, true);
        let all = betweenness_sampled(&g, 7, &mut Rng::new(1));
        for (a, b) in exact.iter().zip(&all) {
            assert!((a - b).abs() < 1e-12, "{exact:?} vs {all:?}");
        }
        let some = betweenness_sampled(&g, 4, &mut Rng::new(1));
        assert!(spearman(&exact, &some) > 0.5);
    }

    #[test]
    fn ad_hints_cover_truth_subnets() {
        let net = generate::enterprise(3, chrono::Utc::now(), &EnterpriseConfig { sites: 2, ..EnterpriseConfig::default() });
        let t = l3_truth(&net, &L3SimConfig::default(), 3);
        let h = ad_hints(&t);
        assert_eq!(h.len(), t.subnets.iter().filter(|s| !s.transit).count());
        assert!(h.iter().all(|x| x.cidr.is_some() && x.site.is_some()));
    }

    #[test]
    #[ignore = "diagnostic dump"]
    fn debug_dump() {
        let m = manifest("l3-enterprise-small", 1, 1);
        let cfg = config(&m);
        let net = generate::enterprise(5, m.start, &cfg.net);
        let truth = l3_truth(&net, &cfg.sim, 5);
        let shared = SimProber::new(&truth, &cfg.sim, cfg.max_probes, 5).shared();
        let input = PipelineInput {
            scope: vec![std::env::var("L3_SCOPE").unwrap_or("10.0.0.0/8".into())],
            budget: SamplingBudget { max_probes: cfg.max_probes, pps: 100, max_targets_per_job: MAX_TARGETS_PER_JOB },
            range_hints: ad_hints(&truth),
            seed: 1,
            at: m.start,
        };
        let out = l3::run_pipeline(
            &mut SimProbe(shared.clone()),
            Some(&mut SimIpId(shared.clone())),
            Some(&mut SimNames(shared.clone())),
            &input,
            &PipelineConfig::default(),
            &mut |_, _| {},
        );
        for t in out.traces.iter().take(15) {
            let hops: Vec<String> = t.hops.iter().map(|h| format!("{}:{}", h.ttl, h.from.clone().unwrap_or("*".into()))).collect();
            println!("trace {} reached={} {}", t.dst, t.reached, hops.join(" "));
        }
        for s in out.subnets.iter().take(30) {
            println!("subnet {} gw={:?} d={:?} n={} {:?}", s.cidr, s.gateway, s.distance, s.responsive_hosts, s.evidence.first());
        }
        println!("{:?}", out.notes);
        println!(
            "sampling: sent {} probed {} skipped {} hosts {} est {:?}",
            out.sampling.probes_sent, out.sampling.blocks_probed, out.sampling.blocks_skipped, out.sampling.hosts_found, out.sampling.estimated_hosts
        );
    }

    #[test]
    fn small_preset_end_to_end_and_reproducible() {
        let m = manifest("l3-enterprise-small", 2, 1);
        let a = run(&m, &mut |_, _, _| {}).unwrap();
        let b = run(&m, &mut |_, _, _| {}).unwrap();
        assert_eq!(crate::experiments::output_hash(&a), crate::experiments::output_hash(&b));
        let get = |k: &str| a.metrics.iter().find(|x| x.name == k).unwrap().value;
        assert_eq!(get("within_budget"), 1.0);
        let c = run(&manifest("l3-enterprise-small", 2, 2), &mut |_, _, _| {}).unwrap();
        assert_ne!(crate::experiments::output_hash(&a), crate::experiments::output_hash(&c));
    }
}
