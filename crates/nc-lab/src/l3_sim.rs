//! Phase 11: simulated routed enterprise network for L3 mapping. It derives router interfaces and routes
//! from an enterprise [`LabNetwork`]:
//! - core and per-site distribution routers;
//! - point-to-point transit /31s;
//! - one gateway interface per site VLAN;
//! - the edge firewall;
//! - optional extra routing tiers and redundant (ECMP) paths.
//!
//! It implements the engine's `Prober`, `IpIdSource` and `NameSource` with realistic imperfections:
//! - routers answer TimeExceeded from their ingress interface;
//! - some routers are anonymous;
//! - ICMP rate limiting;
//! - IP-ID counter kinds (shared, per-interface, random, zero);
//! - end hosts filtering echo;
//! - incomplete or stale PTR records.
//!
//! Topology (all Simulated):
//! - `core-01` (loopback 10.0.0.1) and the edge firewall `fw-01` (10.0.0.2, ICMP-filtered: always anonymous);
//! - with `regions > 0`, regional routers `rgn-NN` (10.0.0.(10+N)) between the core and the sites;
//! - one distribution router per site (`sN-dist01`, loopback 10.0.1.N) that owns every VLAN gateway 10.N.V.1;
//! - dual-homed sites get a second uplink: to the next region (regions ≥ 2), to the core (regions = 1), or to a
//!   second core router `core-02` (regions = 0; the observer's site is then dual-homed too, so both cores sit
//!   on equal-cost paths and per-flow ECMP shows both);
//! - each router-to-router link is a /31 from 10.255.0.0/16 (even address on the upper side).
//!
//! Routing: shortest router path from the observer's gateway, ECMP ties broken by a hash of the destination
//! (constant per flow, Paris-style). Site /16 summaries route to the site's distribution router; anything else
//! follows the default route to the firewall, which drops it.
//!
//! IP-ID samples cost one echo probe each and count against the same budget as `send`.
//!
//! Everything is Simulated and deterministic for a seed.
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::Ipv4Addr;
use std::rc::Rc;

use nc_engine::l3::{IpIdSource, NameSource, Prober};
use nc_model::{DeviceClass, IpIdCounter, IpIdSample, Ipv4Cidr, ProbeReply, ReplyKind};

use crate::rng::Rng;
use crate::truth::LabNetwork;

#[derive(Debug, Clone, PartialEq)]
pub struct L3SimConfig {
    /// Share of routers that never send TimeExceeded.
    pub anonymous_router_share: f64,
    /// Per-router ICMP rate limit (replies per simulated second; 0 = unlimited).
    pub icmp_rate_limit: u32,
    /// Counter kinds: shares for shared / per-interface / random / zero (normalised).
    pub ipid_mix: (f64, f64, f64, f64),
    /// Share of interfaces with a PTR record; share of PTRs that are stale or wrong.
    pub ptr_share: f64,
    pub ptr_stale_share: f64,
    /// Extra routing tier: sites hang off regional routers (0 = none).
    pub regions: u32,
    /// Share of sites dual-homed to two distribution routers (redundancy for what-if checks).
    pub dual_homed_share: f64,
    /// Per-probe loss.
    pub loss: f64,
    /// Simulated time between two probes (ms): 10 ms = 100 pps.
    pub probe_interval_ms: f64,
    /// Probability that the last router answers Unreachable for an address that does not exist.
    pub unreachable_share: f64,
}

impl Default for L3SimConfig {
    fn default() -> Self {
        Self {
            anonymous_router_share: 0.05,
            icmp_rate_limit: 0,
            ipid_mix: (0.6, 0.15, 0.1, 0.15),
            ptr_share: 0.7,
            ptr_stale_share: 0.05,
            regions: 0,
            dual_homed_share: 0.0,
            loss: 0.01,
            probe_interval_ms: 10.0,
            unreachable_share: 0.05,
        }
    }
}

/// Ground truth for L3 mapping.
#[derive(Debug, Clone)]
pub struct L3Truth {
    /// Router id → its interface addresses.
    pub routers: BTreeMap<String, Vec<Ipv4Addr>>,
    /// Every subnet a router serves or transits: (cidr, gateway interface, router id, site, role).
    pub subnets: Vec<TruthL3Subnet>,
    /// Router adjacency (undirected).
    pub links: Vec<(String, String)>,
    pub counters: BTreeMap<Ipv4Addr, IpIdCounter>,
    /// Live end hosts: ip → (subnet cidr, answers echo).
    pub hosts: BTreeMap<Ipv4Addr, (String, bool)>,
    /// Authorized scope for the simulated run (e.g. ["10.0.0.0/8"]).
    pub scope: Vec<String>,
    /// Routers that never answer (no TimeExceeded, no echo).
    pub anonymous: BTreeSet<String>,
    /// The observer's address and its gateway (first-hop) router.
    pub observer: Ipv4Addr,
    pub observer_router: String,
    /// Per link (aligned with `links`): (address on links[i].0, address on links[i].1) and one-way latency (ms).
    pub link_ends: Vec<(Ipv4Addr, Ipv4Addr)>,
    pub link_latency_ms: Vec<f64>,
    /// Site ("s03") → its distribution router id.
    pub site_routers: BTreeMap<String, String>,
    /// Distribution router id → its upstream parents (two for dual-homed sites).
    pub parents: BTreeMap<String, Vec<String>>,
    /// Router id → DNS label without the domain, e.g. "dist-sw-03-01.s03" or "core-rtr-01".
    pub router_dns: BTreeMap<String, String>,
    /// Interface address → interface label ("vlan20", "ge-0-0-3", "xe-0-0-1", "lo0").
    pub iface_label: BTreeMap<Ipv4Addr, String>,
    /// Host details the simulator needs.
    pub host_meta: BTreeMap<Ipv4Addr, HostMeta>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HostMeta {
    /// Initial TTL of its replies (64/128/255).
    pub ttl: u8,
    /// Probability of being asleep in a given simulated minute.
    pub sleep_prob: f64,
    pub hostname: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct TruthL3Subnet {
    pub cidr: String,
    pub gateway: Ipv4Addr,
    pub router: String,
    pub site: Option<String>,
    pub role: String,
    /// Point-to-point transit link (/31 or /30).
    pub transit: bool,
}

impl L3Truth {
    /// Router owning an interface address.
    pub fn owner_of(&self, ip: Ipv4Addr) -> Option<&str> {
        self.routers.iter().find(|(_, a)| a.contains(&ip)).map(|(k, _)| k.as_str())
    }
    /// Interface address → router id, for every router interface.
    pub fn iface_owners(&self) -> BTreeMap<Ipv4Addr, String> {
        self.routers.iter().flat_map(|(k, a)| a.iter().map(move |ip| (*ip, k.clone()))).collect()
    }
}

fn site_key(s: u32) -> String {
    format!("s{s:02}")
}

struct Builder {
    routers: BTreeMap<String, Vec<Ipv4Addr>>,
    links: Vec<(String, String)>,
    ends: Vec<(Ipv4Addr, Ipv4Addr)>,
    latency: Vec<f64>,
    subnets: Vec<TruthL3Subnet>,
    labels: BTreeMap<Ipv4Addr, String>,
    port_seq: BTreeMap<String, u32>,
    router_site: BTreeMap<String, String>,
    next_transit: u32,
}

impl Builder {
    fn router(&mut self, id: &str, loopback: Ipv4Addr) {
        self.routers.entry(id.to_string()).or_default().push(loopback);
        self.labels.insert(loopback, "lo0".into());
    }

    fn port(&mut self, id: &str) -> String {
        let n = self.port_seq.entry(id.to_string()).or_insert(0);
        *n += 1;
        let kind = if id.starts_with("core") || id.starts_with("rgn") { "xe" } else { "ge" };
        format!("{kind}-0-0-{n}")
    }

    /// Link `upper` (parent side, even address) to `lower`.
    fn link(&mut self, upper: &str, lower: &str, latency: f64) {
        let base = u32::from(Ipv4Addr::new(10, 255, 0, 0)) + 2 * self.next_transit;
        self.next_transit += 1;
        let (a, b) = (Ipv4Addr::from(base), Ipv4Addr::from(base + 1));
        self.routers.entry(upper.to_string()).or_default().push(a);
        self.routers.entry(lower.to_string()).or_default().push(b);
        let (pa, pb) = (self.port(upper), self.port(lower));
        self.labels.insert(a, pa);
        self.labels.insert(b, pb);
        self.links.push((upper.to_string(), lower.to_string()));
        self.ends.push((a, b));
        self.latency.push((latency * 1000.0).round() / 1000.0);
        self.subnets.push(TruthL3Subnet {
            cidr: format!("{a}/31"),
            gateway: a,
            router: upper.to_string(),
            site: self.router_site.get(lower).cloned(),
            role: "transit".into(),
            transit: true,
        });
    }
}

/// Build the routed truth from an enterprise network.
pub fn l3_truth(net: &LabNetwork, cfg: &L3SimConfig, seed: u64) -> L3Truth {
    let mut r = Rng::new(seed).fork(0x13_7001);
    let mut b = Builder {
        routers: BTreeMap::new(),
        links: vec![],
        ends: vec![],
        latency: vec![],
        subnets: vec![],
        labels: BTreeMap::new(),
        port_seq: BTreeMap::new(),
        router_site: BTreeMap::new(),
        next_transit: 0,
    };
    let mut router_dns: BTreeMap<String, String> = BTreeMap::new();

    // Sites from the VLAN subnets 10.<s>.<v>.0/24.
    let mut sites: BTreeSet<u32> = BTreeSet::new();
    for s in &net.subnets {
        if s.vlan.is_some()
            && let Some(c) = Ipv4Cidr::parse(&s.cidr)
        {
            sites.insert(u32::from(c.base.octets()[1]));
        }
    }
    let obs_ip: Ipv4Addr = net.observer.ip.parse().unwrap_or(Ipv4Addr::new(10, 1, 10, 9));
    let obs_site = u32::from(obs_ip.octets()[1]);

    b.router("core-01", Ipv4Addr::new(10, 0, 0, 1));
    router_dns.insert("core-01".into(), "core-rtr-01".into());
    b.router("fw-01", Ipv4Addr::new(10, 0, 0, 2));
    router_dns.insert("fw-01".into(), "fw-edge-01".into());
    b.link("core-01", "fw-01", 0.1);

    let regions = cfg.regions.min(200).min(sites.len() as u32);
    let region_id = |k: u32| format!("rgn-{k:02}");
    for k in 1..=regions {
        let id = region_id(k);
        b.router(&id, Ipv4Addr::new(10, 0, 0, (10 + k) as u8));
        router_dns.insert(id.clone(), format!("rgn-rtr-{k:02}"));
        let lat = 0.5 + 2.5 * r.f64();
        b.link("core-01", &id, lat);
    }

    // Dual-homed sites.
    let mut dual: BTreeSet<u32> = sites.iter().copied().filter(|_| r.bool(cfg.dual_homed_share)).collect();
    if regions == 0 && !dual.is_empty() {
        b.router("core-02", Ipv4Addr::new(10, 0, 0, 3));
        router_dns.insert("core-02".into(), "core-rtr-02".into());
        b.link("core-01", "core-02", 0.1);
        dual.insert(obs_site);
    }

    let mut site_routers = BTreeMap::new();
    let mut parents: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for &s in &sites {
        let dist = format!("s{s}-dist01");
        let key = site_key(s);
        b.router_site.insert(dist.clone(), key.clone());
        b.router(&dist, Ipv4Addr::new(10, 0, 1, s.min(255) as u8));
        router_dns.insert(dist.clone(), format!("dist-sw-{s:02}-01.{key}"));
        site_routers.insert(key.clone(), dist.clone());
        let home = if regions > 0 { region_id((s - 1) % regions + 1) } else { "core-01".to_string() };
        let wan = |r: &mut Rng| if s == obs_site { 0.2 + 0.2 * r.f64() } else { 1.0 + 14.0 * r.f64() };
        let lat = wan(&mut r);
        b.link(&home, &dist, lat);
        let mut ps = vec![home.clone()];
        if dual.contains(&s) {
            let second = match regions {
                0 => "core-02".to_string(),
                1 => "core-01".to_string(),
                _ => region_id(s % regions + 1),
            };
            if second != home {
                let lat2 = lat * (0.9 + 0.2 * r.f64());
                b.link(&second, &dist, lat2);
                ps.push(second);
            }
        }
        parents.insert(dist.clone(), ps);
        // VLAN gateways.
        for sn in &net.subnets {
            let Some(c) = Ipv4Cidr::parse(&sn.cidr) else { continue };
            if sn.vlan.is_none() || u32::from(c.base.octets()[1]) != s {
                continue;
            }
            let gw: Ipv4Addr = sn.gateway_ip.parse().unwrap_or(Ipv4Addr::from(u32::from(c.base) + 1));
            b.routers.entry(dist.clone()).or_default().push(gw);
            b.labels.insert(gw, format!("vlan{}", sn.vlan.unwrap_or(0)));
            b.subnets.push(TruthL3Subnet {
                cidr: c.to_string(),
                gateway: gw,
                router: dist.clone(),
                site: Some(key.clone()),
                role: sn.role.clone(),
                transit: false,
            });
        }
    }

    // Infrastructure in the generator's "core" subnet (sites without a mgmt VLAN): 10.0.(1+s).x/24 per site.
    let router_device = |id: &str| id == "core-01" || id == "fw-01" || id.ends_with("-dist01") || id.ends_with("-gw");
    for d in &net.devices {
        if d.subnet != "core" || router_device(&d.id) {
            continue;
        }
        let Ok(ip) = d.ip.parse::<Ipv4Addr>() else { continue };
        let o = ip.octets();
        let s = u32::from(o[2]).saturating_sub(1);
        if o[1] != 0 || !sites.contains(&s) {
            continue;
        }
        let c = Ipv4Cidr::of(ip, 24);
        if b.subnets.iter().any(|x| x.cidr == c.to_string()) {
            continue;
        }
        let gw = Ipv4Addr::from(u32::from(c.base) + 1);
        let dist = format!("s{s}-dist01");
        b.routers.entry(dist.clone()).or_default().push(gw);
        b.labels.insert(gw, "vlan999".into());
        b.subnets.push(TruthL3Subnet {
            cidr: c.to_string(),
            gateway: gw,
            router: dist,
            site: Some(site_key(s)),
            role: "mgmt".into(),
            transit: false,
        });
    }

    // End hosts.
    let parsed: Vec<(Ipv4Cidr, usize)> =
        b.subnets.iter().enumerate().filter(|(_, s)| !s.transit).filter_map(|(i, s)| Ipv4Cidr::parse(&s.cidr).map(|c| (c, i))).collect();
    let mut hosts = BTreeMap::new();
    let mut host_meta = BTreeMap::new();
    for d in &net.devices {
        if (d.class == DeviceClass::Router && router_device(&d.id)) || d.id == "observer" {
            continue;
        }
        let Ok(ip) = d.ip.parse::<Ipv4Addr>() else { continue };
        let Some((c, _)) = parsed.iter().find(|(c, _)| c.contains(ip)) else { continue };
        hosts.insert(ip, (c.to_string(), d.icmp));
        host_meta.insert(ip, HostMeta { ttl: d.ttl, sleep_prob: d.sleep_prob.clamp(0.0, 1.0), hostname: d.hostname.clone() });
    }

    // Anonymous routers and IP-ID counter kinds.
    let mut anonymous = BTreeSet::new();
    anonymous.insert("fw-01".to_string());
    let (a, p, q, z) = cfg.ipid_mix;
    let mix = [
        (IpIdCounter::SharedMonotonic, a.max(0.0)),
        (IpIdCounter::PerInterface, p.max(0.0)),
        (IpIdCounter::Random, q.max(0.0)),
        (IpIdCounter::Zero, z.max(0.0)),
    ];
    let mix_ok = mix.iter().map(|x| x.1).sum::<f64>() > 0.0;
    let mut counters = BTreeMap::new();
    for (id, addrs) in &b.routers {
        if id != "fw-01" && r.bool(cfg.anonymous_router_share) {
            anonymous.insert(id.clone());
        }
        let kind = if mix_ok { *r.weighted(&mix) } else { IpIdCounter::SharedMonotonic };
        for ip in addrs {
            counters.insert(*ip, kind);
        }
    }

    let obs_cidr = parsed.iter().find(|(c, _)| c.contains(obs_ip));
    let observer_router = obs_cidr.map(|(_, i)| b.subnets[*i].router.clone()).unwrap_or_else(|| "core-01".into());

    L3Truth {
        routers: b.routers,
        subnets: b.subnets,
        links: b.links,
        counters,
        hosts,
        scope: vec!["10.0.0.0/8".into()],
        anonymous,
        observer: obs_ip,
        observer_router,
        link_ends: b.ends,
        link_latency_ms: b.latency,
        site_routers,
        parents,
        router_dns,
        iface_label: b.labels,
        host_meta,
    }
}

// ---------------------------------------------------------------------------------------------------------
// Simulator
// ---------------------------------------------------------------------------------------------------------

const DOMAIN: &str = "corp.example";

fn mix64(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[derive(Debug, Clone)]
struct Counter {
    base: f64,
    velocity: f64,
    sent: u64,
}

impl Counter {
    fn next(&mut self, t_ms: f64) -> u16 {
        let v = self.base + self.velocity * t_ms / 1000.0 + self.sent as f64;
        self.sent += 1;
        (v.floor() as u64 % 65536) as u16
    }
}

#[derive(Debug, Clone)]
struct RouterSim {
    anonymous: bool,
    kind: IpIdCounter,
    shared: Counter,
    per_iface: BTreeMap<Ipv4Addr, Counter>,
    tokens: f64,
    last_ms: f64,
}

#[derive(Debug, Clone)]
struct HostSim {
    echo: bool,
    ttl: u8,
    sleep_prob: f64,
    counter: Counter,
}

#[derive(Debug, Clone, Copy)]
enum Target {
    Host,
    Router(usize),
    /// Nothing at this address; `Some(gw)` = the subnet's gateway (host unreachable), `None` = net unreachable.
    Missing(Option<Ipv4Addr>),
    /// Default route to the firewall, which drops it.
    Drop,
    /// On the observer's own subnet and absent.
    Nothing,
}

struct Route {
    path: Vec<usize>,
    ingress: Vec<Ipv4Addr>,
    lat_cum: Vec<f64>,
    target: Target,
}

/// Simulated prober over [`L3Truth`]. Counts probes and stops at its budget.
pub struct SimProber {
    ids: Vec<String>,
    routers: Vec<RouterSim>,
    adj: Vec<Vec<(usize, usize)>>,
    link_ends: Vec<(Ipv4Addr, Ipv4Addr)>,
    link_lat: Vec<f64>,
    owner: BTreeMap<Ipv4Addr, usize>,
    /// (prefix, base) → (router, gateway).
    nets: BTreeMap<(u8, u32), (usize, Ipv4Addr)>,
    prefixes: Vec<u8>,
    summaries: BTreeMap<u8, usize>,
    fw: Option<usize>,
    hosts: BTreeMap<Ipv4Addr, HostSim>,
    observer: Ipv4Addr,
    obs_net: Option<Ipv4Cidr>,
    gw_router: usize,
    gw_iface: Ipv4Addr,
    dist_cache: BTreeMap<usize, Vec<u32>>,
    ptr: BTreeMap<Ipv4Addr, String>,
    rng: Rng,
    flow_salt: u64,
    clock_ms: f64,
    probes: u64,
    budget: u64,
    rate_limit: u32,
    loss: f64,
    interval_ms: f64,
    unreachable: f64,
    ptr_lookups: u64,
    ipid_samples: u64,
}

impl SimProber {
    pub fn new(truth: &L3Truth, cfg: &L3SimConfig, budget: u64, seed: u64) -> Self {
        let root = Rng::new(seed).fork(0x13_7002);
        let mut r = root.fork(1);
        let ids: Vec<String> = truth.routers.keys().cloned().collect();
        let idx: BTreeMap<&str, usize> = ids.iter().enumerate().map(|(i, s)| (s.as_str(), i)).collect();
        let mut owner = BTreeMap::new();
        let mut routers = vec![];
        for (i, (id, addrs)) in truth.routers.iter().enumerate() {
            let kind = addrs.first().and_then(|a| truth.counters.get(a)).copied().unwrap_or(IpIdCounter::SharedMonotonic);
            let vel = |r: &mut Rng| r.lognormal_median_p95(50.0, 1500.0).min(5000.0);
            let shared = Counter { base: r.range(0, 65535) as f64, velocity: vel(&mut r), sent: 0 };
            let per_iface = addrs.iter().map(|a| (*a, Counter { base: r.range(0, 65535) as f64, velocity: vel(&mut r), sent: 0 })).collect();
            for a in addrs {
                owner.insert(*a, i);
            }
            routers.push(RouterSim {
                anonymous: truth.anonymous.contains(id),
                kind,
                shared,
                per_iface,
                tokens: f64::from(cfg.icmp_rate_limit),
                last_ms: 0.0,
            });
        }
        let mut adj = vec![vec![]; ids.len()];
        for (k, (a, b)) in truth.links.iter().enumerate() {
            let (Some(&ia), Some(&ib)) = (idx.get(a.as_str()), idx.get(b.as_str())) else { continue };
            adj[ia].push((ib, k));
            adj[ib].push((ia, k));
        }
        for a in &mut adj {
            a.sort_unstable();
        }
        let mut nets = BTreeMap::new();
        let mut summaries = BTreeMap::new();
        for s in &truth.subnets {
            let (Some(c), Some(&ri)) = (Ipv4Cidr::parse(&s.cidr), idx.get(s.router.as_str())) else { continue };
            nets.insert((c.prefix, u32::from(c.base)), (ri, s.gateway));
            let o = c.base.octets();
            if !s.transit && o[0] == 10 && o[1] != 0 && o[1] != 255 {
                summaries.entry(o[1]).or_insert(ri);
            }
        }
        let mut prefixes: Vec<u8> = nets.keys().map(|k| k.0).collect::<BTreeSet<_>>().into_iter().collect();
        prefixes.reverse();
        let mut hosts = BTreeMap::new();
        for (ip, (_, echo)) in &truth.hosts {
            let m = truth.host_meta.get(ip);
            hosts.insert(
                *ip,
                HostSim {
                    echo: *echo,
                    ttl: m.map_or(64, |m| m.ttl),
                    sleep_prob: m.map_or(0.0, |m| m.sleep_prob),
                    counter: Counter { base: r.range(0, 65535) as f64, velocity: 2.0 + 60.0 * r.f64(), sent: 0 },
                },
            );
        }
        let obs_net = truth.subnets.iter().filter(|s| !s.transit).filter_map(|s| Ipv4Cidr::parse(&s.cidr)).find(|c| c.contains(truth.observer));
        let gw_router = idx.get(truth.observer_router.as_str()).copied().unwrap_or(0);
        let gw_iface = obs_net.and_then(|c| nets.get(&(c.prefix, u32::from(c.base))).map(|x| x.1)).unwrap_or(Ipv4Addr::new(10, 0, 0, 1));

        // PTR records.
        let mut pr = root.fork(2);
        let mut ptr = BTreeMap::new();
        let names: Vec<(String, String)> =
            ids.iter().map(|id| (id.clone(), truth.router_dns.get(id).cloned().unwrap_or_else(|| id.clone()))).collect();
        for (id, addrs) in &truth.routers {
            let own = truth.router_dns.get(id).cloned().unwrap_or_else(|| id.clone());
            for a in addrs {
                if !pr.bool(cfg.ptr_share) {
                    continue;
                }
                let label = truth.iface_label.get(a).cloned().unwrap_or_else(|| "ge-0-0-0".into());
                let dns = if pr.bool(cfg.ptr_stale_share) && names.len() > 1 {
                    // Stale: a decommissioned or renumbered interface still named after another router.
                    let mut other = pr.pick(&names).1.clone();
                    if other == own {
                        other = format!("old-{own}");
                    }
                    format!("{}-0-0-{}.{other}", if pr.bool(0.5) { "ge" } else { "te" }, pr.range(1, 48))
                } else {
                    format!("{label}.{own}")
                };
                ptr.insert(*a, format!("{dns}.{DOMAIN}").to_lowercase());
            }
        }
        let hostnames: Vec<String> = truth.host_meta.values().filter_map(|m| m.hostname.clone()).collect();
        for (ip, m) in &truth.host_meta {
            let Some(h) = &m.hostname else { continue };
            if !pr.bool(cfg.ptr_share) {
                continue;
            }
            let name = if pr.bool(cfg.ptr_stale_share) { format!("old-{}", pr.pick(&hostnames)) } else { h.clone() };
            ptr.insert(*ip, format!("{name}.{DOMAIN}").to_lowercase());
        }

        Self {
            fw: idx.get("fw-01").copied(),
            ids,
            routers,
            adj,
            link_ends: truth.link_ends.clone(),
            link_lat: truth.link_latency_ms.clone(),
            owner,
            nets,
            prefixes,
            summaries,
            hosts,
            observer: truth.observer,
            obs_net,
            gw_router,
            gw_iface,
            dist_cache: BTreeMap::new(),
            ptr,
            flow_salt: root.fork(3).next_u64(),
            rng: root.fork(4),
            clock_ms: 0.0,
            probes: 0,
            budget,
            rate_limit: cfg.icmp_rate_limit,
            loss: cfg.loss.clamp(0.0, 1.0),
            interval_ms: cfg.probe_interval_ms.max(0.0),
            unreachable: cfg.unreachable_share.clamp(0.0, 1.0),
            ptr_lookups: 0,
            ipid_samples: 0,
        }
    }

    pub fn probes_sent(&self) -> u64 {
        self.probes
    }
    pub fn budget(&self) -> u64 {
        self.budget
    }
    pub fn exhausted(&self) -> bool {
        self.probes >= self.budget
    }
    /// Simulated clock (ms since the start of the run).
    pub fn clock_ms(&self) -> f64 {
        self.clock_ms
    }
    pub fn ptr_lookups(&self) -> u64 {
        self.ptr_lookups
    }
    pub fn ipid_samples(&self) -> u64 {
        self.ipid_samples
    }
    /// Wrap for the engine: one shared simulator behind the three trait adapters.
    pub fn shared(self) -> Rc<RefCell<SimProber>> {
        Rc::new(RefCell::new(self))
    }

    /// Simulated IP-ID sample for `addr` (advances the simulated clock and the counters). Costs one echo probe.
    pub fn ipid(&mut self, addr: Ipv4Addr) -> Option<IpIdSample> {
        let reply = self.send(addr, 64)?;
        self.ipid_samples += 1;
        if reply.kind != ReplyKind::EchoReply || reply.from != addr.to_string() {
            return None;
        }
        Some(IpIdSample { addr, at_ms: self.clock_ms, ip_id: reply.ip_id? })
    }

    /// Simulated PTR.
    pub fn ptr(&mut self, ip: Ipv4Addr) -> Option<String> {
        self.ptr_lookups += 1;
        self.ptr.get(&ip).cloned()
    }

    /// One probe (also used by the engine `Prober` impl).
    pub fn send(&mut self, dst: Ipv4Addr, ttl: u8) -> Option<ProbeReply> {
        if self.exhausted() {
            return None;
        }
        self.probes += 1;
        self.clock_ms += self.interval_ms;
        if ttl == 0 || dst == self.observer {
            return None;
        }
        let route = self.route(dst);
        if self.rng.bool(self.loss) {
            return None;
        }
        let m = route.path.len();
        let t = usize::from(ttl);
        let reply = match route.target {
            Target::Router(_) if t < m => self.time_exceeded(&route, t - 1),
            Target::Router(d) => self.router_reply(&route, m - 1, d, dst, ReplyKind::EchoReply),
            Target::Host | Target::Missing(_) | Target::Drop if t <= m => self.time_exceeded(&route, t - 1),
            Target::Host => self.host_reply(&route, dst),
            Target::Missing(gw) => {
                if m == 0 || !self.rng.bool(self.unreachable) {
                    None
                } else {
                    let from = gw.unwrap_or(route.ingress[m - 1]);
                    let d = route.path[m - 1];
                    self.router_reply(&route, m - 1, d, from, ReplyKind::Unreachable)
                }
            }
            Target::Drop | Target::Nothing => None,
        };
        if reply.is_some() && self.rng.bool(self.loss) {
            return None;
        }
        reply
    }

    fn time_exceeded(&mut self, route: &Route, i: usize) -> Option<ProbeReply> {
        let d = route.path[i];
        let from = route.ingress[i];
        self.router_reply(route, i, d, from, ReplyKind::TimeExceeded)
    }

    fn router_reply(&mut self, route: &Route, i: usize, d: usize, from: Ipv4Addr, kind: ReplyKind) -> Option<ProbeReply> {
        let now = self.clock_ms;
        let limit = f64::from(self.rate_limit);
        let rs = &mut self.routers[d];
        if rs.anonymous {
            return None;
        }
        if self.rate_limit > 0 {
            rs.tokens = (rs.tokens + (now - rs.last_ms) * limit / 1000.0).min(limit);
            rs.last_ms = now;
            if rs.tokens < 1.0 {
                return None;
            }
            rs.tokens -= 1.0;
        }
        let ip_id = match rs.kind {
            IpIdCounter::SharedMonotonic | IpIdCounter::Unknown => rs.shared.next(now),
            IpIdCounter::PerInterface => match rs.per_iface.get_mut(&from) {
                Some(c) => c.next(now),
                None => rs.shared.next(now),
            },
            IpIdCounter::Random => (self.rng.next_u64() & 0xFFFF) as u16,
            IpIdCounter::Zero => 0,
        };
        // ICMP generation is slow-path on routers.
        let proc = self.rng.lognormal_median_p95(0.4, 3.0);
        let rtt = 2.0 * route.lat_cum[i] + 0.05 * (i as f64 + 1.0) + proc + self.jitter();
        Some(ProbeReply {
            kind,
            from: from.to_string(),
            rtt_ms: (rtt * 1000.0).round() / 1000.0,
            reply_ttl: Some(255u8.saturating_sub(i as u8)),
            ip_id: Some(ip_id),
        })
    }

    fn host_reply(&mut self, route: &Route, dst: Ipv4Addr) -> Option<ProbeReply> {
        let now = self.clock_ms;
        let epoch = (now / 60_000.0).floor() as u64;
        let h = self.hosts.get_mut(&dst)?;
        let asleep = (mix64((u64::from(u32::from(dst)) << 24) ^ epoch ^ self.flow_salt) >> 11) as f64 / (1u64 << 53) as f64 <= h.sleep_prob;
        if !h.echo || asleep {
            return None;
        }
        let ip_id = h.counter.next(now);
        let ttl = h.ttl;
        let m = route.path.len();
        let lat = route.lat_cum.last().copied().unwrap_or(0.0) + 0.05;
        let proc = self.rng.lognormal_median_p95(0.15, 1.0);
        let rtt = 2.0 * lat + 0.05 * (m as f64 + 1.0) + proc + self.jitter();
        Some(ProbeReply {
            kind: ReplyKind::EchoReply,
            from: dst.to_string(),
            rtt_ms: (rtt * 1000.0).round() / 1000.0,
            reply_ttl: Some(ttl.saturating_sub(m as u8)),
            ip_id: Some(ip_id),
        })
    }

    /// The observer's own Wi-Fi hop.
    fn jitter(&mut self) -> f64 {
        self.rng.lognormal_median_p95(1.5, 6.0)
    }

    fn route(&mut self, dst: Ipv4Addr) -> Route {
        let flow = u64::from(u32::from(dst));
        if let Some(&d) = self.owner.get(&dst) {
            return self.path_to(d, flow, Target::Router(d));
        }
        if self.obs_net.is_some_and(|c| c.contains(dst)) {
            let target = if self.hosts.contains_key(&dst) { Target::Host } else { Target::Nothing };
            return Route { path: vec![], ingress: vec![], lat_cum: vec![], target };
        }
        for &p in &self.prefixes {
            let c = Ipv4Cidr::of(dst, p);
            if let Some(&(ri, gw)) = self.nets.get(&(p, u32::from(c.base))) {
                let target = if self.hosts.contains_key(&dst) { Target::Host } else { Target::Missing(Some(gw)) };
                return self.path_to(ri, flow, target);
            }
        }
        let o = dst.octets();
        if o[0] == 10
            && let Some(&ri) = self.summaries.get(&o[1])
        {
            return self.path_to(ri, flow, Target::Missing(None));
        }
        match self.fw {
            Some(fw) => self.path_to(fw, flow, Target::Drop),
            None => Route { path: vec![], ingress: vec![], lat_cum: vec![], target: Target::Nothing },
        }
    }

    fn distances(&mut self, target: usize) -> &Vec<u32> {
        let adj = &self.adj;
        self.dist_cache.entry(target).or_insert_with(|| {
            let mut d = vec![u32::MAX; adj.len()];
            d[target] = 0;
            let mut q = VecDeque::from([target]);
            while let Some(u) = q.pop_front() {
                for &(v, _) in &adj[u] {
                    if d[v] == u32::MAX {
                        d[v] = d[u] + 1;
                        q.push_back(v);
                    }
                }
            }
            d
        })
    }

    /// Shortest router path from the observer's gateway to `target`; ECMP ties broken per flow.
    fn path_to(&mut self, target: usize, flow: u64, kind: Target) -> Route {
        let start = self.gw_router;
        let salt = self.flow_salt;
        let d = self.distances(target).clone();
        let mut path = vec![start];
        let mut ingress = vec![self.gw_iface];
        let mut lat_cum = vec![0.0];
        let mut cur = start;
        if d[start] == u32::MAX {
            return Route { path, ingress, lat_cum, target: Target::Nothing };
        }
        while cur != target {
            let cands: Vec<(usize, usize)> = self.adj[cur].iter().copied().filter(|(v, _)| d[*v] + 1 == d[cur]).collect();
            let (next, link) = cands[(mix64(flow ^ salt ^ ((cur as u64) << 40)) % cands.len() as u64) as usize];
            let (a, b) = self.link_ends[link];
            let ing = if self.owner.get(&a) == Some(&next) { a } else { b };
            ingress.push(ing);
            lat_cum.push(lat_cum.last().copied().unwrap_or(0.0) + self.link_lat.get(link).copied().unwrap_or(0.5));
            path.push(next);
            cur = next;
        }
        Route { path, ingress, lat_cum, target: kind }
    }

    /// Router id by index (diagnostics).
    pub fn router_ids(&self) -> &[String] {
        &self.ids
    }
}

impl Prober for SimProber {
    fn probe(&mut self, dst: Ipv4Addr, ttl: u8) -> Option<ProbeReply> {
        self.send(dst, ttl)
    }
    fn exhausted(&self) -> bool {
        SimProber::exhausted(self)
    }
    fn probes_sent(&self) -> u64 {
        self.probes
    }
}

impl IpIdSource for SimProber {
    fn sample(&mut self, addr: Ipv4Addr) -> Option<IpIdSample> {
        self.ipid(addr)
    }
}

impl NameSource for SimProber {
    fn reverse(&mut self, ip: Ipv4Addr) -> Option<String> {
        self.ptr(ip)
    }
}

/// Engine adapters over one shared simulator (the pipeline borrows prober, IP-ID source and name source at once).
pub struct SimProbe(pub Rc<RefCell<SimProber>>);
pub struct SimIpId(pub Rc<RefCell<SimProber>>);
pub struct SimNames(pub Rc<RefCell<SimProber>>);

impl Prober for SimProbe {
    fn probe(&mut self, dst: Ipv4Addr, ttl: u8) -> Option<ProbeReply> {
        self.0.borrow_mut().send(dst, ttl)
    }
    fn exhausted(&self) -> bool {
        self.0.borrow().exhausted()
    }
    fn probes_sent(&self) -> u64 {
        self.0.borrow().probes_sent()
    }
}

impl IpIdSource for SimIpId {
    fn sample(&mut self, addr: Ipv4Addr) -> Option<IpIdSample> {
        self.0.borrow_mut().ipid(addr)
    }
}

impl NameSource for SimNames {
    fn reverse(&mut self, ip: Ipv4Addr) -> Option<String> {
        self.0.borrow_mut().ptr(ip)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::generate::{EnterpriseConfig, enterprise};
    use chrono::{DateTime, Utc};

    fn t0() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-12-01T08:00:00Z").unwrap().with_timezone(&Utc)
    }

    fn clean() -> L3SimConfig {
        L3SimConfig { anonymous_router_share: 0.0, loss: 0.0, unreachable_share: 0.0, ..L3SimConfig::default() }
    }

    fn setup(sites: u32, cfg: &L3SimConfig) -> (LabNetwork, L3Truth) {
        let net = enterprise(7, t0(), &EnterpriseConfig { sites, vlans_per_site: 6, hosts_per_vlan: (5, 20), ..EnterpriseConfig::default() });
        let t = l3_truth(&net, cfg, 7);
        (net, t)
    }

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    /// TTL 1.. until the destination answers: (ttl, reply).
    fn trace(p: &mut SimProber, dst: Ipv4Addr) -> Vec<Option<ProbeReply>> {
        let mut out = vec![];
        for ttl in 1..=12u8 {
            let r = p.send(dst, ttl);
            let done = r.as_ref().is_some_and(|r| r.kind != ReplyKind::TimeExceeded);
            out.push(r);
            if done {
                break;
            }
        }
        out
    }

    #[test]
    fn truth_structure() {
        let (net, t) = setup(4, &L3SimConfig { regions: 2, dual_homed_share: 0.5, ..clean() });
        assert!(t.routers.contains_key("core-01") && t.routers.contains_key("fw-01"));
        assert!(t.routers.contains_key("rgn-01") && t.routers.contains_key("rgn-02"));
        assert_eq!(t.site_routers.len(), 4);
        assert_eq!(t.links.len(), t.link_ends.len());
        assert_eq!(t.observer_router, "s1-dist01");
        // Every VLAN gateway belongs to its site's distribution router.
        for s in net.subnets.iter().filter(|s| s.vlan.is_some()) {
            let site = s.cidr.split('.').nth(1).unwrap();
            assert_eq!(t.owner_of(ip(&s.gateway_ip)), Some(format!("s{site}-dist01").as_str()));
        }
        // Transit /31s: unique, in 10.255/16, one per link, both ends on the linked routers.
        let transit: Vec<&TruthL3Subnet> = t.subnets.iter().filter(|s| s.transit).collect();
        assert_eq!(transit.len(), t.links.len());
        let space = Ipv4Cidr::parse("10.255.0.0/16").unwrap();
        for ((a, b), (ea, eb)) in t.links.iter().zip(&t.link_ends) {
            assert!(space.contains(*ea) && space.contains(*eb));
            assert_eq!(t.owner_of(*ea), Some(a.as_str()));
            assert_eq!(t.owner_of(*eb), Some(b.as_str()));
            assert_eq!(Ipv4Cidr::of(*ea, 31), Ipv4Cidr::of(*eb, 31));
        }
        let all: Vec<Ipv4Addr> = t.routers.values().flatten().copied().collect();
        assert_eq!(all.iter().collect::<BTreeSet<_>>().len(), all.len(), "duplicate interface");
        // Hosts sit in non-transit subnets; the observer is not a target.
        assert!(!t.hosts.is_empty() && !t.hosts.contains_key(&t.observer));
        for (h, (cidr, _)) in &t.hosts {
            assert!(Ipv4Cidr::parse(cidr).unwrap().contains(*h));
            assert!(t.subnets.iter().any(|s| &s.cidr == cidr && !s.transit));
        }
        assert!(t.anonymous.contains("fw-01"));
        assert_eq!(t.scope, vec!["10.0.0.0/8".to_string()]);
        // Dual-homed sites have two parents.
        assert!(t.parents.values().any(|p| p.len() == 2));
        assert!(t.parents.values().all(|p| !p.is_empty() && p.len() <= 2));
        // Deterministic.
        let again = l3_truth(&net, &L3SimConfig { regions: 2, dual_homed_share: 0.5, ..clean() }, 7);
        assert_eq!(format!("{:?}", again.routers), format!("{:?}", t.routers));
        assert_eq!(again.subnets, t.subnets);
    }

    #[test]
    fn trace_to_remote_host_sees_ingress_interfaces() {
        let (_, t) = setup(3, &clean());
        let mut p = SimProber::new(&t, &clean(), 10_000, 1);
        // A responsive host at site 3.
        let (dst, _) = t.hosts.iter().find(|(h, (_, echo))| *echo && h.octets()[1] == 3 && t.host_meta[h].sleep_prob == 0.0).expect("host");
        let hops = trace(&mut p, *dst);
        assert_eq!(hops.len(), 4, "{hops:?}");
        let from: Vec<String> = hops.iter().map(|h| h.as_ref().unwrap().from.clone()).collect();
        // Hop 1: observer's gateway interface on its own VLAN.
        assert_eq!(t.owner_of(ip(&from[0])), Some("s1-dist01"));
        assert!(Ipv4Cidr::parse("10.1.0.0/16").unwrap().contains(ip(&from[0])));
        // Hop 2: core, on its /31 towards site 1; hop 3: site 3's uplink /31.
        assert_eq!(t.owner_of(ip(&from[1])), Some("core-01"));
        assert!(from[1].starts_with("10.255."));
        assert_eq!(t.owner_of(ip(&from[2])), Some("s3-dist01"));
        assert_eq!(from[3], dst.to_string());
        let last = hops[3].as_ref().unwrap();
        assert_eq!(last.kind, ReplyKind::EchoReply);
        assert_eq!(last.reply_ttl, Some(t.host_meta[dst].ttl - 3));
        assert_eq!(hops[1].as_ref().unwrap().reply_ttl, Some(254));
        assert!(hops.iter().all(|h| h.as_ref().unwrap().ip_id.is_some()));
        assert!(hops.iter().all(|h| h.as_ref().unwrap().rtt_ms > 0.0));
    }

    #[test]
    fn router_interface_answers_at_its_distance() {
        let (_, t) = setup(3, &clean());
        let mut p = SimProber::new(&t, &clean(), 10_000, 1);
        let gw = ip("10.3.20.1");
        assert_eq!(p.send(gw, 2).unwrap().kind, ReplyKind::TimeExceeded);
        let r = p.send(gw, 3).unwrap();
        assert_eq!((r.kind, r.from.as_str()), (ReplyKind::EchoReply, "10.3.20.1"));
        // A host in that VLAN is one hop further; an unused address in it never answers (unreachable off).
        let unused = (2..=254u8).map(|x| Ipv4Addr::new(10, 3, 20, x)).find(|a| !t.hosts.contains_key(a)).unwrap();
        assert_eq!(p.send(unused, 3).unwrap().kind, ReplyKind::TimeExceeded);
        assert!(p.send(unused, 4).is_none());
        // The observer's own gateway answers at TTL 1.
        let own = t.subnets.iter().find(|s| Ipv4Cidr::parse(&s.cidr).unwrap().contains(t.observer)).unwrap().gateway;
        assert_eq!(p.send(own, 1).unwrap().kind, ReplyKind::EchoReply);
        // Unrouted space dies at the (anonymous) firewall.
        let hops = trace(&mut p, ip("10.200.1.1"));
        assert!(hops[0].is_some() && hops[1].is_some());
        assert!(hops[2..].iter().all(Option::is_none));
        // Unreachable from the gateway when enabled.
        let mut q = SimProber::new(&t, &L3SimConfig { unreachable_share: 1.0, ..clean() }, 100, 1);
        let u = q.send(unused, 5).unwrap();
        assert_eq!((u.kind, u.from.as_str()), (ReplyKind::Unreachable, "10.3.20.1"));
    }

    #[test]
    fn budget_is_hard() {
        let (_, t) = setup(2, &clean());
        let mut p = SimProber::new(&t, &clean(), 25, 1);
        for i in 0..40u8 {
            let _ = p.send(Ipv4Addr::new(10, 2, 10, i), 3);
            let _ = p.ipid(ip("10.2.10.1"));
        }
        assert_eq!(p.probes_sent(), 25);
        assert!(p.exhausted());
        assert!(p.send(ip("10.2.10.1"), 9).is_none());
        assert!(p.ipid(ip("10.2.10.1")).is_none());
        assert_eq!(p.probes_sent(), 25);
    }

    #[test]
    fn anonymous_routers_and_rate_limits() {
        let (_, t0) = setup(3, &clean());
        let mut t = t0.clone();
        t.anonymous.insert("core-01".into());
        let mut p = SimProber::new(&t, &clean(), 10_000, 1);
        assert!(p.send(ip("10.3.20.1"), 2).is_none());
        assert!(p.send(ip("10.3.20.1"), 3).is_some());
        assert!(p.send(ip("10.0.0.1"), 9).is_none());
        // 10 replies/s at 100 pps: about one probe in ten answered once the bucket is empty.
        let rl = L3SimConfig { icmp_rate_limit: 10, ..clean() };
        let mut q = SimProber::new(&t0, &rl, 10_000, 1);
        let answered = (0..1000).filter(|_| q.send(ip("10.3.20.1"), 1).is_some()).count();
        assert!((90..=130).contains(&answered), "{answered}");
    }

    #[test]
    fn ipid_counters_by_kind() {
        let base = clean();
        let (_, t0) = setup(3, &base);
        let mut t = t0.clone();
        let dist3: Vec<Ipv4Addr> = t.routers["s3-dist01"].clone();
        for a in &dist3 {
            t.counters.insert(*a, IpIdCounter::SharedMonotonic);
        }
        let mut p = SimProber::new(&t, &base, 10_000, 3);
        // Alternate across interfaces of one router: one monotonic series with small steps.
        let mut prev: Option<u16> = None;
        for k in 0..30 {
            let a = dist3[k % dist3.len()];
            let s = p.ipid(a).expect("sample");
            if let Some(v) = prev {
                let step = s.ip_id.wrapping_sub(v);
                assert!(step > 0 && step < 2000, "step {step}");
            }
            prev = Some(s.ip_id);
        }
        for a in &dist3 {
            t.counters.insert(*a, IpIdCounter::Zero);
        }
        let mut z = SimProber::new(&t, &base, 100, 3);
        assert_eq!(z.ipid(dist3[0]).unwrap().ip_id, 0);
        // Hosts are not alias candidates but still give samples with time.
        let s1 = z.ipid(dist3[1]).unwrap();
        let s2 = z.ipid(dist3[1]).unwrap();
        assert!(s2.at_ms > s1.at_ms);
    }

    #[test]
    fn ptr_names_and_coverage() {
        let cfg = L3SimConfig { ptr_share: 1.0, ptr_stale_share: 0.0, ..clean() };
        let (_, t) = setup(3, &cfg);
        let mut p = SimProber::new(&t, &cfg, 10, 1);
        let core = p.ptr(t.link_ends[0].0).unwrap();
        assert!(core.starts_with("xe-0-0-") && core.ends_with(".core-rtr-01.corp.example"), "{core}");
        let up = t.links.iter().position(|(_, b)| b == "s3-dist01").unwrap();
        let d = p.ptr(t.link_ends[up].1).unwrap();
        assert!(d.starts_with("ge-0-0-") && d.ends_with(".dist-sw-03-01.s03.corp.example"), "{d}");
        assert_eq!(p.ptr(ip("10.3.20.1")).unwrap(), "vlan20.dist-sw-03-01.s03.corp.example");
        let (h, m) = t.host_meta.iter().find(|(_, m)| m.hostname.is_some()).unwrap();
        assert_eq!(p.ptr(*h).unwrap(), format!("{}.corp.example", m.hostname.as_ref().unwrap().to_lowercase()));
        assert_eq!(p.probes_sent(), 0, "PTR lookups are not probes");
        // Partial coverage.
        let half = L3SimConfig { ptr_share: 0.5, ..clean() };
        let mut q = SimProber::new(&t, &half, 10, 1);
        let addrs: Vec<Ipv4Addr> = t.iface_owners().keys().copied().chain(t.host_meta.keys().copied()).collect();
        let named = addrs.iter().filter(|a| q.ptr(**a).is_some()).count() as f64;
        let named_max = addrs.iter().filter(|a| t.iface_owners().contains_key(a) || t.host_meta[a].hostname.is_some()).count() as f64;
        assert!((named / named_max - 0.5).abs() < 0.12, "{named}/{named_max}");
    }

    #[test]
    fn dual_homed_sites_show_both_parents_across_flows() {
        let cfg = L3SimConfig { dual_homed_share: 1.0, ..clean() };
        let (_, t) = setup(3, &cfg);
        assert!(t.routers.contains_key("core-02"));
        assert_eq!(t.parents["s3-dist01"].len(), 2);
        let mut p = SimProber::new(&t, &cfg, 100_000, 1);
        let mut seen = BTreeSet::new();
        for x in 2..60u8 {
            if let Some(r) = p.send(Ipv4Addr::new(10, 3, 20, x), 2) {
                seen.insert(t.owner_of(ip(&r.from)).unwrap().to_string());
            }
        }
        assert!(seen.contains("core-01") && seen.contains("core-02"), "{seen:?}");
        // Constant per flow (Paris-style).
        let a: Vec<_> = (0..5).map(|_| p.send(ip("10.3.20.77"), 2).map(|r| r.from)).collect();
        assert!(a.windows(2).all(|w| w[0] == w[1]));
    }

    #[test]
    fn deterministic_probe_sequences() {
        let cfg = L3SimConfig::default();
        let (_, t) = setup(3, &cfg);
        let run = || {
            let mut p = SimProber::new(&t, &cfg, 5000, 9);
            (0..400u32)
                .map(|k| p.send(Ipv4Addr::new(10, 1 + (k % 3) as u8, 10 * (1 + (k % 6) as u8), (k % 250) as u8), 1 + (k % 5) as u8))
                .collect::<Vec<_>>()
        };
        assert_eq!(run(), run());
    }

    #[test]
    fn engine_adapters_share_one_budget() {
        let (_, t) = setup(2, &clean());
        let shared = SimProber::new(&t, &clean(), 10, 1).shared();
        let (mut pr, mut ip_src, mut names) = (SimProbe(shared.clone()), SimIpId(shared.clone()), SimNames(shared.clone()));
        for _ in 0..6 {
            let _ = pr.probe(ip("10.2.10.1"), 2);
            let _ = ip_src.sample(ip("10.2.10.1"));
        }
        let _ = names.reverse(ip("10.2.10.1"));
        assert_eq!(pr.probes_sent(), 10);
        assert!(Prober::exhausted(&pr));
    }
}
