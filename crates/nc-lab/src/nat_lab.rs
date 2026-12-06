//! NAT calibration experiment (plan v1.1 item 5: "confidence tiers must be calibrated").
//!
//! Generates upstream paths for six NAT scenarios with realistic variation, simulates what this laptop would
//! observe (traceroute with Wi-Fi jitter, UPnP WAN address, STUN mappings from two servers), runs the real
//! `nc_engine::nat::assess` and scores its verdicts against the ground truth. The question answered: does a
//! stated confidence of 0.6 mean ≈60 % correct?
//!
//! Scoring: "inconclusive" is an abstention (neither right nor wrong); accuracy and the tier table are computed on
//! committed verdicts only, and coverage = 1 − abstention rate is reported next to them.
//!
//! Latency convention: `TruthHop::added_ms` is one-way, so a hop adds `2·added_ms` to the round-trip time. The
//! ranges below (ISP access 2–12 ms, second home box 0.3–1.5 ms) are stated as RTT increments, which is what a
//! traceroute (and the NAT rule's 1.5 / 3 ms thresholds) sees.
//!
//! All results are **Simulated**: they calibrate the rules against this generator's assumptions, not reality.
use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use chrono::{DateTime, Utc};
use nc_engine::nat::{self, NatInputs};
use nc_model::{
    CalibrationBin, ExperimentManifest, Hop, MappingBehaviour, MetricValue, NatAssessment, NatMappingTest, NatVerdict, ResultTable, StunMapping,
    Traceroute, classify_ipv4,
};

use crate::metrics::{calibration, intervals};
use crate::rng::Rng;
use crate::truth::{TruthHop, TruthUpstream};

/// nc-engine's nat.rs does not expose an algorithm version constant; this names the rule set evaluated.
pub const NAT_TIERS_VERSION: &str = nc_engine::nat::ALGORITHM.1;
/// The stated tiers of nc-engine, highest first.
pub const TIERS: [f64; 4] = [nat::VERY_HIGH, nat::HIGH, nat::MEDIUM, nat::LOW];
pub const DEFAULT_UPNP_P: f64 = 0.3;
pub const DEFAULT_REPLICATES: u32 = 200;

const SALT_TRUTH: u64 = 0x7A07_0000;
const SALT_OBS: u64 = 0x0B5E_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NatScenario {
    /// Router has a public WAN address; the ISP numbers its access/aggregation routers from private space
    /// (no NAT beyond the router) — the classic look-alike of CGNAT in a traceroute.
    SingleNat,
    /// A second NAT box at home (ISP modem/router in router mode) in front of the user's router.
    HomeDoubleNat,
    /// Carrier-grade NAT whose inside uses RFC 1918 space (router WAN 10.x / 172.16/12).
    CgnatRfc1918,
    /// Carrier-grade NAT with the RFC 6598 shared space 100.64.0.0/10.
    Cgnat100_64,
    /// Carrier-grade NAT with carrier-internal 198.18.0.0/15 numbering (the Phase 0 home network's shape).
    CgnatBenchmark198_18,
    /// Router has a public WAN address and the first ISP hop is public.
    SingleNatPublicIsp,
}

impl NatScenario {
    pub const ALL: [NatScenario; 6] = [
        NatScenario::SingleNat,
        NatScenario::HomeDoubleNat,
        NatScenario::CgnatRfc1918,
        NatScenario::Cgnat100_64,
        NatScenario::CgnatBenchmark198_18,
        NatScenario::SingleNatPublicIsp,
    ];

    pub fn name(self) -> &'static str {
        match self {
            NatScenario::SingleNat => "single_nat",
            NatScenario::HomeDoubleNat => "home_double_nat",
            NatScenario::CgnatRfc1918 => "cgnat_rfc1918",
            NatScenario::Cgnat100_64 => "cgnat_100_64",
            NatScenario::CgnatBenchmark198_18 => "cgnat_benchmark_198_18",
            NatScenario::SingleNatPublicIsp => "single_nat_public_isp",
        }
    }

    pub fn from_name(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|x| x.name() == s)
    }

    /// The verdict a perfect observer would give.
    pub fn truth_verdict(self) -> NatVerdict {
        match self {
            NatScenario::SingleNat | NatScenario::SingleNatPublicIsp => NatVerdict::SingleNat,
            NatScenario::HomeDoubleNat => NatVerdict::DoubleNat,
            NatScenario::CgnatRfc1918 | NatScenario::Cgnat100_64 | NatScenario::CgnatBenchmark198_18 => NatVerdict::Cgnat,
        }
    }

    pub fn is_cgnat(self) -> bool {
        self.truth_verdict() == NatVerdict::Cgnat
    }

    /// Stable salt (position in `ALL`), independent of which scenarios a manifest selects.
    fn salt(self) -> u64 {
        Self::ALL.iter().position(|x| *x == self).unwrap_or(0) as u64
    }
}

/// Extra delay on the observer's own link (log-normal with this median and 95th percentile).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct JitterProfile {
    pub name: &'static str,
    pub median_ms: f64,
    pub p95_ms: f64,
}

pub const JITTER_PROFILES: [JitterProfile; 4] = [
    JitterProfile { name: "wired", median_ms: 0.2, p95_ms: 0.5 },
    JitterProfile { name: "wifi_quiet", median_ms: 1.0, p95_ms: 3.0 },
    JitterProfile { name: "wifi_busy", median_ms: 3.0, p95_ms: 15.0 },
    JitterProfile { name: "wifi_bad", median_ms: 8.0, p95_ms: 40.0 },
];

pub fn jitter_profile(name: &str) -> Option<JitterProfile> {
    JITTER_PROFILES.into_iter().find(|p| p.name == name)
}

// ---------------------------------------------------------------------------------------------
// Scenario generator
// ---------------------------------------------------------------------------------------------

fn uniform(rng: &mut Rng, lo: f64, hi: f64) -> f64 {
    lo + (hi - lo) * rng.f64()
}

fn octet(rng: &mut Rng, lo: u8, hi: u8) -> u8 {
    rng.range(u64::from(lo), u64::from(hi)) as u8
}

/// A public unicast address (first octets of real ISP/cloud allocations; no special-purpose ranges).
fn rand_public(rng: &mut Rng) -> Ipv4Addr {
    let first = *rng.pick(&[49u8, 59, 103, 106, 117, 122, 152, 157, 182]);
    Ipv4Addr::new(first, octet(rng, 1, 254), octet(rng, 0, 255), octet(rng, 1, 254))
}

/// One or two private /16 blocks the ISP numbers its access network from ("private /16 diversity").
fn isp_private_blocks(rng: &mut Rng) -> Vec<[u8; 2]> {
    let first = [10, octet(rng, 0, 255)];
    if rng.bool(0.5) {
        let second = if rng.bool(0.7) {
            let mut b = octet(rng, 0, 255);
            if b == first[1] {
                b = b.wrapping_add(1);
            }
            [10, b]
        } else {
            [172, octet(rng, 16, 31)]
        };
        vec![first, second]
    } else {
        vec![first]
    }
}

fn in_block(rng: &mut Rng, b: [u8; 2]) -> Ipv4Addr {
    Ipv4Addr::new(b[0], b[1], octet(rng, 0, 255), octet(rng, 1, 254))
}

fn rand_100_64(rng: &mut Rng) -> Ipv4Addr {
    Ipv4Addr::new(100, octet(rng, 64, 127), octet(rng, 0, 255), octet(rng, 1, 254))
}

fn rand_198_18(rng: &mut Rng) -> Ipv4Addr {
    Ipv4Addr::new(198, octet(rng, 18, 19), octet(rng, 0, 255), octet(rng, 1, 254))
}

/// `rtt_delta` is the round-trip increment over the previous hop; stored one-way.
fn thop(ip: Ipv4Addr, responds: bool, rtt_delta: f64, nat: bool, role: &str) -> TruthHop {
    TruthHop { ip: ip.to_string(), responds, added_ms: rtt_delta / 2.0, nat, role: role.into() }
}

fn access_ms(rng: &mut Rng) -> f64 {
    uniform(rng, 2.0, 12.0)
}

fn core_ms(rng: &mut Rng) -> f64 {
    uniform(rng, 0.2, 2.0)
}

/// `count` private ISP hops over `blocks` (first hop in block 0, later hops may move to block 1).
fn private_isp_hops(rng: &mut Rng, count: u64, blocks: &[[u8; 2]], anon_p: f64, hops: &mut Vec<TruthHop>) {
    for i in 0..count as usize {
        let b = blocks[i.min(blocks.len() - 1)];
        let ip = in_block(rng, b);
        let first = hops.iter().all(|h| h.role == "cpe");
        let delta = if first { access_ms(rng) } else { core_ms(rng) };
        let responds = !rng.bool(anon_p);
        hops.push(thop(ip, responds, delta, false, if first { "isp_access" } else { "isp_core" }));
    }
}

/// Public transit hops and the traceroute target (8.8.8.8).
fn transit_and_target(rng: &mut Rng, anon_p: f64, hops: &mut Vec<TruthHop>) {
    for _ in 0..rng.range(1, 3) {
        let ip = rand_public(rng);
        let responds = !rng.bool(anon_p / 2.0);
        let d = uniform(rng, 1.0, 8.0);
        hops.push(thop(ip, responds, d, false, "transit"));
    }
    let d = uniform(rng, 0.5, 3.0);
    hops.push(thop(Ipv4Addr::new(8, 8, 8, 8), true, d, false, "target"));
}

/// Mapping truth: home routers mostly endpoint-independent; CGNAT EIM 0.5 / EDM 0.3 / pooled 0.2.
fn draw_mapping(rng: &mut Rng, cgnat: bool) -> (MappingBehaviour, bool) {
    if cgnat {
        *rng.weighted(&[
            ((MappingBehaviour::EndpointIndependent, false), 0.5),
            ((MappingBehaviour::EndpointDependent, false), 0.3),
            ((MappingBehaviour::EndpointDependent, true), 0.2),
        ])
    } else {
        *rng.weighted(&[((MappingBehaviour::EndpointIndependent, false), 0.95), ((MappingBehaviour::EndpointDependent, false), 0.05)])
    }
}

/// Ground truth for one scenario with the default UPnP availability (0.3).
pub fn scenario_upstream(s: NatScenario, rng: &mut Rng) -> TruthUpstream {
    scenario_upstream_with(s, DEFAULT_UPNP_P, rng)
}

/// Ground truth for one scenario; `upnp_p` = probability that the home router answers UPnP IGD.
pub fn scenario_upstream_with(s: NatScenario, upnp_p: f64, rng: &mut Rng) -> TruthUpstream {
    let anon_p = uniform(rng, 0.0, 0.25);
    let upnp = rng.bool(upnp_p);
    let public_ip = rand_public(rng);
    let mut hops: Vec<TruthHop> = vec![];
    let router_wan: Ipv4Addr = match s {
        NatScenario::SingleNat => {
            let blocks = isp_private_blocks(rng);
            let n = rng.range(1, 3);
            private_isp_hops(rng, n, &blocks, anon_p, &mut hops);
            public_ip
        }
        NatScenario::SingleNatPublicIsp => {
            let first = Ipv4Addr::new(public_ip.octets()[0], public_ip.octets()[1], octet(rng, 0, 255), 1);
            let d = access_ms(rng);
            hops.push(thop(first, !rng.bool(anon_p), d, false, "isp_access"));
            // Later ISP core hops may be private; they come after a public hop.
            if rng.bool(0.3) {
                let blocks = isp_private_blocks(rng);
                let n = rng.range(1, 2);
                private_isp_hops(rng, n, &blocks, anon_p, &mut hops);
            }
            public_ip
        }
        NatScenario::HomeDoubleNat => {
            let lan = *rng.weighted(&[([192u8, 168, 0], 0.5), ([192, 168, 100], 0.2), ([10, 0, 0], 0.2), ([172, 16, 0], 0.1)]);
            let outer = Ipv4Addr::new(lan[0], lan[1], lan[2], 1);
            let d = uniform(rng, 0.3, 1.5);
            hops.push(thop(outer, !rng.bool(0.05), d, true, "cpe"));
            if rng.bool(0.7) {
                let d = access_ms(rng);
                let ip = Ipv4Addr::new(public_ip.octets()[0], public_ip.octets()[1], octet(rng, 0, 255), 1);
                hops.push(thop(ip, !rng.bool(anon_p), d, false, "isp_access"));
            } else {
                let blocks = isp_private_blocks(rng);
                let n = rng.range(1, 2);
                private_isp_hops(rng, n, &blocks, anon_p, &mut hops);
            }
            Ipv4Addr::new(lan[0], lan[1], lan[2], octet(rng, 2, 254))
        }
        NatScenario::CgnatRfc1918 => {
            let blocks = isp_private_blocks(rng);
            let n = rng.range(1, 3);
            private_isp_hops(rng, n, &blocks, anon_p, &mut hops);
            if let Some(last) = hops.last_mut() {
                last.nat = true;
                last.role = "cgnat".into();
            }
            if rng.bool(0.3) {
                let ip = rand_198_18(rng);
                let d = core_ms(rng);
                hops.push(thop(ip, !rng.bool(anon_p), d, false, "isp_core"));
            }
            // Subscriber address: from the access block (10.x) or, sometimes, 172.16/12.
            if rng.bool(0.8) { in_block(rng, blocks[0]) } else { Ipv4Addr::new(172, octet(rng, 16, 31), octet(rng, 0, 255), octet(rng, 2, 254)) }
        }
        NatScenario::Cgnat100_64 => {
            let gw = rand_100_64(rng);
            let d = access_ms(rng);
            hops.push(thop(gw, !rng.bool(anon_p), d, false, "isp_access"));
            for _ in 0..rng.range(0, 2) {
                let ip = if rng.bool(0.5) { rand_100_64(rng) } else { Ipv4Addr::new(10, octet(rng, 0, 255), octet(rng, 0, 255), octet(rng, 1, 254)) };
                let d = core_ms(rng);
                hops.push(thop(ip, !rng.bool(anon_p), d, false, "isp_core"));
            }
            if let Some(last) = hops.last_mut() {
                last.nat = true;
                if last.role != "isp_access" {
                    last.role = "cgnat".into();
                }
            }
            Ipv4Addr::new(100, gw.octets()[1], gw.octets()[2], octet(rng, 2, 254))
        }
        NatScenario::CgnatBenchmark198_18 => {
            let blocks = isp_private_blocks(rng);
            let n_priv = rng.range(0, 2);
            private_isp_hops(rng, n_priv, &blocks, anon_p, &mut hops);
            if rng.bool(0.5) {
                // The anonymous hop of the Phase 0 trace.
                let ip = in_block(rng, blocks[blocks.len() - 1]);
                let d = core_ms(rng);
                hops.push(thop(ip, false, d, false, "isp_core"));
            }
            for i in 0..rng.range(1, 2) {
                let ip = rand_198_18(rng);
                let d = if hops.is_empty() { access_ms(rng) } else { core_ms(rng) * 2.0 };
                hops.push(thop(ip, !rng.bool(anon_p), d, i == 0, if i == 0 { "cgnat" } else { "isp_core" }));
            }
            if n_priv > 0 { in_block(rng, blocks[0]) } else { rand_198_18(rng) }
        }
    };
    transit_and_target(rng, anon_p, &mut hops);
    let (mapping, pooled) = draw_mapping(rng, s.is_cgnat());
    TruthUpstream { verdict: s.truth_verdict(), hops, upnp, router_wan_ip: router_wan.to_string(), public_ip: public_ip.to_string(), mapping, pooled }
}

// ---------------------------------------------------------------------------------------------
// Observation simulator (self-contained: does not use crate::sim)
// ---------------------------------------------------------------------------------------------

/// What the laptop observes, ready for `nat::assess`.
#[derive(Debug, Clone, PartialEq)]
pub struct SimulatedInputs {
    pub observer_ip: Ipv4Addr,
    pub gateway_ip: Ipv4Addr,
    pub upnp_wan_ip: Option<Ipv4Addr>,
    pub public_ip: Option<Ipv4Addr>,
    pub trace: Traceroute,
    pub mapping: NatMappingTest,
}

pub const PROBES_PER_HOP: usize = 2;
const STUN_FAIL_P: f64 = 0.03;

/// Simulate the observations of one upstream path under one jitter profile.
pub fn simulate_inputs(truth: &TruthUpstream, jitter: JitterProfile, at: DateTime<Utc>, rng: &mut Rng) -> SimulatedInputs {
    let observer_ip = Ipv4Addr::new(192, 168, 1, octet(rng, 2, 254));
    let gateway_ip = Ipv4Addr::new(192, 168, 1, 1);
    // Every probe: base RTT + observer-link jitter + small per-hop (control-plane) noise.
    let probe = |rng: &mut Rng, base: f64| -> Vec<f64> {
        (0..PROBES_PER_HOP).map(|_| base + rng.lognormal_median_p95(jitter.median_ms, jitter.p95_ms) + rng.lognormal_median_p95(0.05, 0.4)).collect()
    };
    let gw_base = uniform(rng, 0.3, 1.0);
    let mut hops = vec![Hop {
        ttl: 1,
        responder: Some(gateway_ip.to_string()),
        rtt_ms: probe(rng, gw_base),
        class: Some(classify_ipv4(gateway_ip)),
        asn: None,
        reverse_dns: None,
    }];
    let mut base = gw_base;
    for (i, h) in truth.hops.iter().enumerate() {
        base += 2.0 * h.added_ms;
        let ttl = u8::try_from(i + 2).unwrap_or(u8::MAX);
        let ip: Option<Ipv4Addr> = h.ip.parse().ok();
        if h.responds {
            hops.push(Hop {
                ttl,
                responder: Some(h.ip.clone()),
                rtt_ms: probe(rng, base),
                class: ip.map(classify_ipv4),
                asn: None,
                reverse_dns: None,
            });
        } else {
            hops.push(Hop { ttl, responder: None, rtt_ms: vec![], class: None, asn: None, reverse_dns: None });
        }
    }
    let trace = Traceroute { target: "8.8.8.8".into(), at, hops, reached: true, method: "icmp_echo_ttl".into() };

    // STUN: one local UDP port, two servers.
    let public: Ipv4Addr = truth.public_ip.parse().unwrap_or(Ipv4Addr::UNSPECIFIED);
    let local_port = rng.range(49_152, 65_535) as u16;
    let eim = truth.mapping == MappingBehaviour::EndpointIndependent;
    let preserve_p = match (eim, truth.verdict == NatVerdict::Cgnat) {
        (true, false) => 0.9,
        (true, true) => 0.1,
        _ => 0.0,
    };
    let p1 = if rng.bool(preserve_p) { local_port } else { rng.range(1024, 65_535) as u16 };
    let p2 = if eim { p1 } else { 1024 + ((u32::from(p1) - 1024 + rng.range(1, 64) as u32) % (65_536 - 1024)) as u16 };
    let ip2 = if truth.pooled {
        let o = public.octets();
        let mut last = octet(rng, 1, 254);
        if last == o[3] {
            last = if last == 254 { 1 } else { last + 1 };
        }
        Ipv4Addr::new(o[0], o[1], o[2], last)
    } else {
        public
    };
    let mut answers = vec![];
    if !rng.bool(STUN_FAIL_P) {
        answers.push(StunMapping { server: "stun-a.example".into(), mapped: format!("{public}:{p1}") });
    }
    if !rng.bool(STUN_FAIL_P) {
        answers.push(StunMapping { server: "stun-b.example".into(), mapped: format!("{ip2}:{p2}") });
    }
    let public_ip = answers.first().and_then(|m| m.mapped.split(':').next()).and_then(|x| x.parse().ok());
    let mapping = nat::interpret_mapping(local_port, answers);
    let upnp_wan_ip = if truth.upnp { truth.router_wan_ip.parse().ok() } else { None };
    SimulatedInputs { observer_ip, gateway_ip, upnp_wan_ip, public_ip, trace, mapping }
}

/// Run the real engine rule on simulated inputs.
pub fn assess_simulated(s: &SimulatedInputs) -> NatAssessment {
    nat::assess(&NatInputs {
        observer_ip: Some(s.observer_ip),
        gateway_ip: Some(s.gateway_ip),
        upnp_wan_ip: s.upnp_wan_ip,
        public_ip: s.public_ip,
        trace: Some(&s.trace),
        mapping: Some(&s.mapping),
    })
}

// ---------------------------------------------------------------------------------------------
// Experiment
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub struct NatLabOutput {
    pub metrics: Vec<MetricValue>,
    pub calibration: Vec<CalibrationBin>,
    pub tables: Vec<ResultTable>,
    pub notes: Vec<String>,
    pub algorithms: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
struct Config {
    scenarios: Vec<NatScenario>,
    profiles: Vec<JitterProfile>,
    upnp_p: f64,
    replicates: u32,
    notes: Vec<String>,
}

fn str_list(v: &serde_json::Value, key: &str) -> Option<Vec<String>> {
    v.get(key).and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_owned)).collect())
}

fn config(m: &ExperimentManifest) -> Config {
    let mut notes = vec![];
    let mut scenarios: Vec<NatScenario> = match str_list(&m.generator, "scenarios") {
        Some(names) => names
            .iter()
            .filter_map(|n| {
                let s = NatScenario::from_name(n);
                if s.is_none() {
                    notes.push(format!("Unknown scenario '{n}' ignored."));
                }
                s
            })
            .collect(),
        None => NatScenario::ALL.to_vec(),
    };
    scenarios.dedup();
    if scenarios.is_empty() {
        notes.push("No valid scenario selected; all scenarios were run.".into());
        scenarios = NatScenario::ALL.to_vec();
    }
    let mut profiles: Vec<JitterProfile> = match str_list(&m.visibility, "jitter_profiles") {
        Some(names) => names
            .iter()
            .filter_map(|n| {
                let p = jitter_profile(n);
                if p.is_none() {
                    notes.push(format!("Unknown jitter profile '{n}' ignored."));
                }
                p
            })
            .collect(),
        None => JITTER_PROFILES.to_vec(),
    };
    profiles.dedup();
    if profiles.is_empty() {
        notes.push("No valid jitter profile selected; all profiles were run.".into());
        profiles = JITTER_PROFILES.to_vec();
    }
    let upnp_p = m.visibility.get("upnp_p").and_then(serde_json::Value::as_f64).unwrap_or(DEFAULT_UPNP_P).clamp(0.0, 1.0);
    let replicates = if m.replicates == 0 { DEFAULT_REPLICATES } else { m.replicates };
    Config { scenarios, profiles, upnp_p, replicates, notes }
}

#[derive(Debug, Clone)]
struct Record {
    scenario: NatScenario,
    jitter: &'static str,
    upnp: bool,
    truth: NatVerdict,
    verdict: NatVerdict,
    confidence: f64,
}

impl Record {
    fn committed(&self) -> bool {
        self.verdict != NatVerdict::Inconclusive
    }
    fn correct(&self) -> bool {
        self.verdict == self.truth
    }
}

/// Run the NAT calibration experiment described by `manifest`. Deterministic: same manifest ⇒ same output.
pub fn run(manifest: &ExperimentManifest, progress: &mut dyn FnMut(u64, u64)) -> NatLabOutput {
    let cfg = config(manifest);
    let root = Rng::new(manifest.seed);
    let total = (cfg.scenarios.len() * cfg.profiles.len()) as u64 * u64::from(cfg.replicates);
    let mut done = 0u64;
    progress(0, total);
    let mut recs = Vec::with_capacity(usize::try_from(total).unwrap_or(0));
    for &s in &cfg.scenarios {
        // Truth depends only on (scenario, replicate): every jitter profile observes the same networks.
        let truth_root = root.fork(SALT_TRUTH + s.salt());
        for p in &cfg.profiles {
            let j = JITTER_PROFILES.iter().position(|x| x.name == p.name).unwrap_or(0) as u64;
            let obs_root = root.fork(SALT_OBS + s.salt() * 16 + j);
            for r in 0..cfg.replicates {
                let truth = scenario_upstream_with(s, cfg.upnp_p, &mut truth_root.fork(u64::from(r)));
                let sim = simulate_inputs(&truth, *p, manifest.start, &mut obs_root.fork(u64::from(r)));
                let a = assess_simulated(&sim);
                recs.push(Record {
                    scenario: s,
                    jitter: p.name,
                    upnp: truth.upnp,
                    truth: truth.verdict,
                    verdict: a.verdict,
                    confidence: a.confidence,
                });
                done += 1;
                progress(done, total);
            }
        }
    }
    summarize(&cfg, &recs)
}

fn r6(x: f64) -> f64 {
    (x * 1e6).round() / 1e6
}

fn metric(name: &str, value: f64, n: u64, ci: Option<(f64, f64)>, params: &[(&str, String)]) -> MetricValue {
    MetricValue {
        name: name.into(),
        value: r6(value),
        ci_low: ci.map(|c| r6(c.0)),
        ci_high: ci.map(|c| r6(c.1)),
        n,
        params: params.iter().map(|(k, v)| ((*k).to_string(), v.clone())).collect(),
    }
}

fn verdict_name(v: NatVerdict) -> &'static str {
    match v {
        NatVerdict::NoNat => "no_nat",
        NatVerdict::SingleNat => "single_nat",
        NatVerdict::DoubleNat => "double_nat",
        NatVerdict::Cgnat => "cgnat",
        NatVerdict::Inconclusive => "inconclusive",
    }
}

const VERDICTS: [NatVerdict; 5] = [NatVerdict::SingleNat, NatVerdict::DoubleNat, NatVerdict::Cgnat, NatVerdict::NoNat, NatVerdict::Inconclusive];

fn tier_label(t: f64) -> &'static str {
    if t == nat::VERY_HIGH {
        "very high"
    } else if t == nat::HIGH {
        "high"
    } else if t == nat::MEDIUM {
        "medium"
    } else if t == nat::LOW {
        "low"
    } else {
        "other"
    }
}

fn f3(x: f64) -> String {
    format!("{x:.3}")
}

/// Committed-verdict accuracy (None when nothing was committed), committed count, total count.
fn score(rs: &[&Record]) -> (Option<f64>, u64, u64, u64) {
    let committed: Vec<&&Record> = rs.iter().filter(|r| r.committed()).collect();
    let ok = committed.iter().filter(|r| r.correct()).count() as u64;
    let k = committed.len() as u64;
    (if k > 0 { Some(ok as f64 / k as f64) } else { None }, ok, k, rs.len() as u64)
}

fn summarize(cfg: &Config, recs: &[Record]) -> NatLabOutput {
    let mut metrics = vec![];
    let mut tables = vec![];
    let mut notes = cfg.notes.clone();

    let all: Vec<&Record> = recs.iter().collect();
    let (acc, ok, k, n) = score(&all);
    let committed: Vec<&Record> = recs.iter().filter(|r| r.committed()).collect();
    let conf: Vec<f64> = committed.iter().map(|r| r.confidence).collect();
    let correct: Vec<bool> = committed.iter().map(|r| r.correct()).collect();
    let calibration_bins = calibration::reliability(&conf, &correct, 10);
    let coverage = if n > 0 { k as f64 / n as f64 } else { 0.0 };
    if let Some(a) = acc {
        metrics.push(metric("accuracy_committed", a, k, Some(intervals::wilson(ok, k, 1.96)), &[]));
        metrics.push(metric("ece", calibration::ece(&conf, &correct, 10), k, None, &[]));
    }
    if n > 0 {
        let all_ok = recs.iter().filter(|r| r.correct()).count() as u64;
        metrics.push(metric("accuracy_all", all_ok as f64 / n as f64, n, Some(intervals::wilson(all_ok, n, 1.96)), &[]));
        metrics.push(metric("coverage", coverage, n, None, &[]));
        metrics.push(metric("abstention_rate", 1.0 - coverage, n, None, &[]));
    }

    // --- Tier calibration table -------------------------------------------------------------
    let tiers = calibration::tier_table(&conf, &correct);
    let mut tier_rows = vec![];
    let mut suggest_rows = vec![];
    let mut tier_values: Vec<f64> = TIERS.to_vec();
    for t in &tiers {
        if !tier_values.iter().any(|x| x.total_cmp(&t.confidence).is_eq()) {
            tier_values.push(t.confidence);
        }
    }
    for tv in tier_values {
        let row = tiers.iter().find(|t| t.confidence.total_cmp(&tv).is_eq());
        let label = tier_label(tv);
        match row {
            Some(t) => {
                let assessment = if t.ci_low > tv {
                    "under-confident"
                } else if t.ci_high < tv {
                    "over-confident"
                } else {
                    "consistent"
                };
                metrics.push(metric("tier_accuracy", t.accuracy, t.n, Some((t.ci_low, t.ci_high)), &[("tier", format!("{tv}"))]));
                tier_rows.push(vec![
                    format!("{tv}"),
                    label.into(),
                    t.n.to_string(),
                    t.correct.to_string(),
                    f3(t.accuracy),
                    f3(t.ci_low),
                    f3(t.ci_high),
                    assessment.into(),
                ]);
                let sentence = match assessment {
                    "under-confident" => format!(
                        "Tier {tv} ({label}) is under-confident: {:.2} observed accuracy (95% CI {:.2}–{:.2}, n = {}) is above the stated {tv}.",
                        t.accuracy, t.ci_low, t.ci_high, t.n
                    ),
                    "over-confident" => format!(
                        "Tier {tv} ({label}) is over-confident: {:.2} observed accuracy (95% CI {:.2}–{:.2}, n = {}) is below the stated {tv}.",
                        t.accuracy, t.ci_low, t.ci_high, t.n
                    ),
                    _ => format!(
                        "Tier {tv} ({label}) is consistent with its stated value: {:.2} observed accuracy (95% CI {:.2}–{:.2}, n = {}).",
                        t.accuracy, t.ci_low, t.ci_high, t.n
                    ),
                };
                notes.push(sentence);
                let suggested = t.accuracy.clamp(nat::LOW, nat::VERY_HIGH);
                suggest_rows.push(vec![
                    format!("{tv}"),
                    label.into(),
                    t.n.to_string(),
                    f3(t.accuracy),
                    format!("{suggested:.2}"),
                    format!("{:+.2}", suggested - tv),
                ]);
            }
            None => {
                tier_rows.push(vec![format!("{tv}"), label.into(), "0".into(), "0".into(), "–".into(), "–".into(), "–".into(), "not used".into()]);
                notes.push(format!(
                    "Tier {tv} ({label}) was never used for a committed verdict in this sweep (low-confidence results were all 'inconclusive', i.e. abstentions); there is no calibration evidence for it."
                ));
                suggest_rows.push(vec![format!("{tv}"), label.into(), "0".into(), "–".into(), format!("{tv:.2}"), "keep (no data)".into()]);
            }
        }
    }
    tables.push(ResultTable {
        title: "NAT confidence tiers: stated vs observed accuracy (committed verdicts)".into(),
        columns: ["tier", "label", "n", "correct", "observed accuracy", "Wilson 95% low", "Wilson 95% high", "assessment"].map(String::from).to_vec(),
        rows: tier_rows,
    });
    tables.push(ResultTable {
        title: "Suggested recalibrated tier values (observed accuracy clamped to [0.3, 0.95]; nc-engine unchanged)".into(),
        columns: ["tier", "label", "n", "observed accuracy", "suggested", "change"].map(String::from).to_vec(),
        rows: suggest_rows,
    });

    // --- Per cell ------------------------------------------------------------------------------
    let mut cell_rows = vec![];
    let mut conf_rows = vec![];
    for &s in &cfg.scenarios {
        for p in &cfg.profiles {
            let rs: Vec<&Record> = recs.iter().filter(|r| r.scenario == s && r.jitter == p.name).collect();
            let (acc, ok, k, n) = score(&rs);
            let params = [("scenario", s.name().to_string()), ("jitter", p.name.to_string())];
            let abst = if n > 0 { 1.0 - k as f64 / n as f64 } else { 0.0 };
            metrics.push(metric("abstention_rate", abst, n, None, &params));
            let (lo, hi) = intervals::wilson(ok, k, 1.96);
            if let Some(a) = acc {
                metrics.push(metric("accuracy_committed", a, k, Some((lo, hi)), &params));
            }
            cell_rows.push(vec![
                s.name().into(),
                p.name.into(),
                verdict_name(s.truth_verdict()).into(),
                n.to_string(),
                k.to_string(),
                f3(abst),
                acc.map_or_else(|| "–".into(), f3),
                if k > 0 { f3(lo) } else { "–".into() },
                if k > 0 { f3(hi) } else { "–".into() },
            ]);
            let mut row = vec![s.name().to_string(), p.name.to_string(), verdict_name(s.truth_verdict()).to_string()];
            row.extend(VERDICTS.iter().map(|v| rs.iter().filter(|r| r.verdict == *v).count().to_string()));
            conf_rows.push(row);
        }
    }
    tables.push(ResultTable {
        title: "Accuracy (committed verdicts) and abstention by scenario × jitter".into(),
        columns: ["scenario", "jitter", "truth", "n", "committed", "abstention rate", "accuracy", "Wilson 95% low", "Wilson 95% high"]
            .map(String::from)
            .to_vec(),
        rows: cell_rows,
    });
    let mut cols = vec!["scenario".to_string(), "jitter".into(), "truth".into()];
    cols.extend(VERDICTS.iter().map(|v| format!("→ {}", verdict_name(*v))));
    tables.push(ResultTable { title: "Confusion counts by scenario × jitter (truth → predicted verdict)".into(), columns: cols, rows: conf_rows });

    // --- Rule branches: scenario × UPnP × verdict × tier (over all jitter profiles) ----------
    let mut branches: BTreeMap<(usize, bool, i64, &'static str), (u64, u64)> = BTreeMap::new();
    for r in recs {
        let si = cfg.scenarios.iter().position(|x| *x == r.scenario).unwrap_or(0);
        let e = branches.entry((si, !r.upnp, -(r.confidence * 1000.0).round() as i64, verdict_name(r.verdict))).or_insert((0, 0));
        e.0 += 1;
        e.1 += u64::from(r.correct());
    }
    let branch_rows = branches
        .iter()
        .map(|((si, no_upnp, c, v), (n, ok))| {
            let is_abst = *v == "inconclusive";
            vec![
                cfg.scenarios[*si].name().to_string(),
                if *no_upnp { "no" } else { "yes" }.to_string(),
                (*v).to_string(),
                format!("{}", -*c as f64 / 1000.0),
                n.to_string(),
                if is_abst { "abstain".into() } else { f3(*ok as f64 / *n as f64) },
            ]
        })
        .collect();
    tables.push(ResultTable {
        title: "Outcomes by scenario, UPnP availability, verdict and tier (all jitter profiles)".into(),
        columns: ["scenario", "UPnP WAN seen", "verdict", "confidence", "n", "share correct"].map(String::from).to_vec(),
        rows: branch_rows,
    });

    // --- Plain-language scenario notes --------------------------------------------------------
    for &s in &cfg.scenarios {
        let rs: Vec<&Record> = recs.iter().filter(|r| r.scenario == s).collect();
        let (acc, _, k, n) = score(&rs);
        let abst = if n > 0 { 1.0 - k as f64 / n as f64 } else { 0.0 };
        if let Some(a) = acc
            && a < 0.8
        {
            let mut wrong: BTreeMap<(&str, i64), u64> = BTreeMap::new();
            for r in rs.iter().filter(|r| r.committed() && !r.correct()) {
                *wrong.entry((verdict_name(r.verdict), (r.confidence * 1000.0).round() as i64)).or_insert(0) += 1;
            }
            let top =
                wrong.iter().max_by_key(|(_, c)| **c).map(|((v, c), cnt)| format!("{v} at {} ({cnt} cases)", *c as f64 / 1000.0)).unwrap_or_default();
            notes.push(format!(
                "Scenario {}: committed verdicts are right only {:.0}% of the time (abstains on {:.0}%); the most common wrong verdict is {top}.",
                s.name(),
                a * 100.0,
                abst * 100.0
            ));
        }
    }
    notes.push(format!(
        "Correctness: the verdict equals the scenario truth (CGNAT with 100.64/RFC 1918/198.18 numbering → cgnat; home double NAT → double_nat; single NAT → single_nat). 'Inconclusive' is an abstention: excluded from accuracy and the tier table, reported as abstention rate. Overall coverage {:.2}.",
        coverage
    ));
    notes.push(format!(
        "Sweep: {} scenarios × {} jitter profiles × {} replicates; UPnP IGD available with p = {}; STUN: two servers, each fails with p = {STUN_FAIL_P}; {PROBES_PER_HOP} traceroute probes per hop.",
        cfg.scenarios.len(),
        cfg.profiles.len(),
        cfg.replicates,
        cfg.upnp_p
    ));
    notes.push(nc_model::LAB_DISCLAIMER.into());

    let mut algorithms = BTreeMap::new();
    algorithms.insert("nat-tiers".to_string(), NAT_TIERS_VERSION.to_string());
    NatLabOutput { metrics, calibration: calibration_bins, tables, notes, algorithms }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use nc_model::{AddrClass, ExperimentKind};

    fn manifest(replicates: u32, generator: serde_json::Value, visibility: serde_json::Value) -> ExperimentManifest {
        ExperimentManifest {
            name: "nat test".into(),
            kind: ExperimentKind::NatCalibration,
            seed: 1,
            start: DateTime::parse_from_rfc3339("2026-01-05T09:00:00Z").unwrap().with_timezone(&Utc),
            replicates,
            generator,
            visibility,
        }
    }

    fn class(ip: &str) -> AddrClass {
        classify_ipv4(ip.parse().unwrap())
    }

    #[test]
    fn deterministic_and_seed_sensitive() {
        let m = manifest(5, serde_json::json!({}), serde_json::json!({}));
        let a = run(&m, &mut |_, _| {});
        let b = run(&m, &mut |_, _| {});
        assert_eq!(a, b);
        let mut m2 = m.clone();
        m2.seed = 2;
        assert_ne!(a, run(&m2, &mut |_, _| {}));
    }

    #[test]
    fn scenario_generator_invariants() {
        let root = Rng::new(11);
        for s in NatScenario::ALL {
            let mut pooled = 0;
            let mut upnp = 0;
            let draws = 400;
            for r in 0..draws {
                let t = scenario_upstream(s, &mut root.fork(s.salt() * 1000 + r));
                assert_eq!(t.verdict, s.truth_verdict());
                assert_eq!(class(&t.public_ip), AddrClass::Public);
                let last = t.hops.last().unwrap();
                assert!(last.ip == "8.8.8.8" && last.responds && last.role == "target");
                assert!(t.hops.iter().all(|h| h.added_ms > 0.0));
                let first = &t.hops[0];
                let wan = class(&t.router_wan_ip);
                pooled += usize::from(t.pooled);
                upnp += usize::from(t.upnp);
                match s {
                    NatScenario::SingleNat => {
                        assert_eq!(t.router_wan_ip, t.public_ip);
                        assert_eq!(class(&first.ip), AddrClass::Private);
                        assert!((2.0..=12.0).contains(&(2.0 * first.added_ms)));
                        assert!(t.hops.iter().all(|h| !h.nat));
                    }
                    NatScenario::SingleNatPublicIsp => {
                        assert_eq!(t.router_wan_ip, t.public_ip);
                        assert_eq!(class(&first.ip), AddrClass::Public);
                        assert!(t.hops.iter().all(|h| !h.nat));
                    }
                    NatScenario::HomeDoubleNat => {
                        // Second NAT box: private, fast (+0.3–1.5 ms RTT), and the router's WAN is in its LAN.
                        assert_eq!(class(&first.ip), AddrClass::Private);
                        assert!(first.nat && first.role == "cpe");
                        assert!((0.3..=1.5).contains(&(2.0 * first.added_ms)), "{}", first.added_ms);
                        assert_eq!(wan, AddrClass::Private);
                        assert_eq!(t.router_wan_ip.rsplit_once('.').unwrap().0, first.ip.rsplit_once('.').unwrap().0);
                        assert!((2.0..=12.0).contains(&(2.0 * t.hops[1].added_ms)));
                    }
                    NatScenario::CgnatRfc1918 => {
                        assert_eq!(wan, AddrClass::Private);
                        assert_eq!(class(&first.ip), AddrClass::Private);
                        assert!(t.hops.iter().any(|h| h.nat && h.role == "cgnat" && class(&h.ip) == AddrClass::Private));
                    }
                    NatScenario::Cgnat100_64 => {
                        // The 100.64/10 access hop is always on the path (it may be anonymous).
                        assert_eq!(class(&first.ip), AddrClass::Cgnat);
                        assert_eq!(wan, AddrClass::Cgnat);
                        assert!(t.hops.iter().any(|h| h.nat));
                    }
                    NatScenario::CgnatBenchmark198_18 => {
                        assert!(t.hops.iter().any(|h| class(&h.ip) == AddrClass::Benchmark && h.nat));
                        assert!(matches!(wan, AddrClass::Private | AddrClass::Benchmark));
                    }
                }
            }
            if s.is_cgnat() {
                let share = pooled as f64 / draws as f64;
                assert!((0.13..0.27).contains(&share), "{s:?} pooled {share}");
            } else {
                assert_eq!(pooled, 0);
            }
            let u = upnp as f64 / draws as f64;
            assert!((0.22..0.38).contains(&u), "{s:?} upnp {u}");
        }
    }

    #[test]
    fn simulated_observations_match_truth() {
        let root = Rng::new(5);
        let at = manifest(1, serde_json::json!({}), serde_json::json!({})).start;
        for s in NatScenario::ALL {
            for r in 0..200 {
                let t = scenario_upstream_with(s, 0.5, &mut root.fork(r));
                let sim = simulate_inputs(&t, JITTER_PROFILES[2], at, &mut root.fork(10_000 + r));
                assert_eq!(sim.trace.hops.len(), t.hops.len() + 1);
                assert_eq!(sim.trace.hops[0].responder.as_deref(), Some("192.168.1.1"));
                for (h, th) in sim.trace.hops[1..].iter().zip(&t.hops) {
                    assert_eq!(h.responder.is_some(), th.responds);
                    assert_eq!(h.rtt_ms.len(), if th.responds { PROBES_PER_HOP } else { 0 });
                }
                assert_eq!(sim.upnp_wan_ip.is_some(), t.upnp);
                if sim.mapping.mappings.len() == 2 {
                    assert_eq!(sim.public_ip.map(|x| x.to_string()), Some(t.public_ip.clone()));
                    assert_eq!(sim.mapping.behaviour, t.mapping, "{s:?}");
                    let ips: BTreeSet<&str> = sim.mapping.mappings.iter().map(|m| m.mapped.split(':').next().unwrap()).collect();
                    assert_eq!(ips.len() == 2, t.pooled);
                }
            }
        }
    }

    #[test]
    fn smoke_run_produces_all_tables_quickly() {
        let started = std::time::Instant::now();
        let m = manifest(10, serde_json::json!({}), serde_json::json!({}));
        let mut last = (0, 0);
        let out = run(&m, &mut |d, t| last = (d, t));
        assert_eq!(last, (240, 240));
        assert_eq!(out.tables.len(), 5);
        assert!(out.tables.iter().all(|t| !t.rows.is_empty()));
        assert_eq!(out.tables[0].rows.len(), 4, "one row per stated tier");
        assert_eq!(out.tables[2].rows.len(), 24);
        assert!(!out.calibration.is_empty());
        assert!(out.metrics.iter().any(|x| x.name == "ece"));
        assert!(out.metrics.iter().any(|x| x.name == "coverage"));
        assert_eq!(out.algorithms.get("nat-tiers").map(String::as_str), Some(NAT_TIERS_VERSION));
        assert!(out.notes.iter().any(|n| n.starts_with("Tier 0.95")));
        assert!(started.elapsed().as_secs() < 30);
    }

    #[test]
    fn config_parsing_and_defaults() {
        let m = manifest(
            0,
            serde_json::json!({ "scenarios": ["cgnat_100_64", "bogus"] }),
            serde_json::json!({ "jitter_profiles": ["wired", "nope"], "upnp_p": 2.0 }),
        );
        let c = config(&m);
        assert_eq!(c.scenarios, vec![NatScenario::Cgnat100_64]);
        assert_eq!(c.profiles.len(), 1);
        assert_eq!(c.upnp_p, 1.0);
        assert_eq!(c.replicates, DEFAULT_REPLICATES);
        assert_eq!(c.notes.len(), 2);
        let d = config(&manifest(3, serde_json::json!({}), serde_json::json!({})));
        assert_eq!((d.scenarios.len(), d.profiles.len(), d.upnp_p, d.replicates), (6, 4, DEFAULT_UPNP_P, 3));
    }

    #[test]
    fn wired_upnp_single_nat_is_at_least_95_percent_correct() {
        let m = manifest(200, serde_json::json!({ "scenarios": ["single_nat"] }), serde_json::json!({ "jitter_profiles": ["wired"], "upnp_p": 1.0 }));
        let acc = run(&m, &mut |_, _| {}).metrics.into_iter().find(|x| x.name == "accuracy_all" && x.params.is_empty()).unwrap();
        assert_eq!(acc.n, 200);
        assert!(acc.value >= 0.95, "{}", acc.value);
    }

    /// Full calibration: `cargo test -p nc-lab --lib nat_lab::tests::full_calibration -- --ignored --nocapture`
    #[test]
    #[ignore = "full calibration run; prints the tables"]
    fn full_calibration() {
        let m = manifest(200, serde_json::json!({}), serde_json::json!({}));
        let out = run(&m, &mut |_, _| {});
        for t in &out.tables {
            println!("\n## {}\n{}", t.title, t.columns.join(" | "));
            for r in &t.rows {
                println!("{}", r.join(" | "));
            }
        }
        println!("\n## Overall");
        for x in out.metrics.iter().filter(|x| x.params.is_empty()) {
            println!("{} = {:.4} (n {}, CI {:?}–{:?})", x.name, x.value, x.n, x.ci_low, x.ci_high);
        }
        println!("\n## Reliability bins");
        for b in &out.calibration {
            println!("[{:.1}, {:.1}) n {} conf {:.3} acc {:.3}", b.lower, b.upper, b.count, b.mean_confidence, b.accuracy);
        }
        println!("\n## Notes");
        for n in &out.notes {
            println!("- {n}");
        }
    }
}
