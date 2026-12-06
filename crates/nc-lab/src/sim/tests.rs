use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use nc_model::{
    InterfaceSnapshot, MappingBehaviour, NatVerdict, ProbeMethod, ProbeOutcome, ProbeResult, PublicIp, ServiceAnnouncement, Tier, Traceroute,
    WifiSurvey, discovery_kinds, kinds, upstream_kinds, wifi_kinds,
};

use super::*;
use crate::generate::{self, EnterpriseConfig, HomeConfig};
use crate::truth::Visibility;

fn t0() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-12-01T08:00:00Z").unwrap().with_timezone(&Utc)
}

fn home(seed: u64) -> LabNetwork {
    generate::home(seed, t0(), &HomeConfig { devices: (12, 30), ..HomeConfig::default() })
}

fn run(net: &LabNetwork, vis: &Visibility, plan: &ScanPlan, seed: u64) -> SimOutput {
    simulate(net, vis, plan, &mut Rng::new(seed))
}

fn probes(out: &SimOutput) -> Vec<ProbeResult> {
    out.envelopes.iter().filter(|e| e.kind == discovery_kinds::PROBE_RESULT).map(|e| serde_json::from_value(e.payload.clone()).unwrap()).collect()
}

fn count_kind(out: &SimOutput, kind: &str) -> usize {
    out.envelopes.iter().filter(|e| e.kind == kind).count()
}

#[test]
fn deterministic_and_seed_sensitive() {
    let net = home(1);
    let plan = ScanPlan { rounds: 2, ..ScanPlan::default() };
    let a = serde_json::to_string(&run(&net, &Visibility::default(), &plan, 5)).unwrap();
    let b = serde_json::to_string(&run(&net, &Visibility::default(), &plan, 5)).unwrap();
    let c = serde_json::to_string(&run(&net, &Visibility::default(), &plan, 6)).unwrap();
    assert_eq!(a, b);
    assert_ne!(a, c);
}

#[test]
fn envelopes_sorted_synthetic_and_roundtrip() {
    for seed in 0..10 {
        let net = home(seed);
        let out = run(&net, &Visibility::default(), &ScanPlan::default(), seed);
        assert!(out.envelopes.windows(2).all(|w| (w[0].observed_at, w[0].observation_id) <= (w[1].observed_at, w[1].observation_id)));
        let ids: BTreeSet<_> = out.envelopes.iter().map(|e| e.observation_id).collect();
        assert_eq!(ids.len(), out.envelopes.len());
        let mut seen = BTreeSet::new();
        for e in &out.envelopes {
            assert_eq!(e.method, Method::Synthetic);
            assert_eq!(e.source.collector, COLLECTOR);
            assert_eq!(e.observer_id, out.observer_id);
            assert!(e.observed_at >= net.start);
            // Envelope itself round-trips.
            let back: ObservationEnvelope = serde_json::from_str(&serde_json::to_string(e).unwrap()).unwrap();
            assert_eq!(&back, e);
            let p = e.payload.clone();
            match e.kind.as_str() {
                k if k == kinds::INTERFACE_SNAPSHOT => drop(serde_json::from_value::<InterfaceSnapshot>(p).unwrap()),
                k if k == discovery_kinds::PROBE_RESULT => drop(serde_json::from_value::<ProbeResult>(p).unwrap()),
                k if k == discovery_kinds::SERVICE_ANNOUNCEMENT => drop(serde_json::from_value::<ServiceAnnouncement>(p).unwrap()),
                k if k == upstream_kinds::TRACEROUTE => drop(serde_json::from_value::<Traceroute>(p).unwrap()),
                k if k == upstream_kinds::PUBLIC_IP => drop(serde_json::from_value::<PublicIp>(p).unwrap()),
                k if k == wifi_kinds::WIFI_SURVEY => drop(serde_json::from_value::<WifiSurvey>(p).unwrap()),
                other => panic!("unexpected kind {other}"),
            }
            seen.insert(e.kind.clone());
        }
        for k in
            [kinds::INTERFACE_SNAPSHOT, discovery_kinds::PROBE_RESULT, upstream_kinds::TRACEROUTE, upstream_kinds::PUBLIC_IP, wifi_kinds::WIFI_SURVEY]
        {
            assert!(seen.contains(k), "missing {k}");
        }
        assert_eq!(count_kind(&out, upstream_kinds::TRACEROUTE), 2);
    }
}

#[test]
fn snapshot_reports_bss_load_and_profile() {
    let net = home(3);
    let vis = Visibility { public_firewall_profile: true, ..Visibility::default() };
    let out = run(&net, &vis, &ScanPlan::default(), 1);
    let e = out.envelopes.iter().find(|e| e.kind == kinds::INTERFACE_SNAPSHOT).unwrap();
    let s: InterfaceSnapshot = serde_json::from_value(e.payload.clone()).unwrap();
    assert_eq!(s.category, nc_model::FirewallProfile::Public);
    assert_eq!(s.gateways, vec![net.subnets[0].gateway_ip.clone()]);
    assert_eq!(s.dns, s.gateways);
    let w = s.wlan.unwrap();
    let cb = net.observer.attributes["connected_bssid"].clone();
    assert_eq!(w.bssid.as_deref(), Some(cb.as_str()));
    let truth = net.aps.iter().flat_map(|a| &a.bss).find(|b| b.bssid == cb).unwrap();
    assert_eq!(w.bss_load.unwrap().stations, truth.stations.unwrap());
    // Survey: every BSS present, exactly one connected.
    let sv: WifiSurvey = serde_json::from_value(out.envelopes.iter().find(|e| e.kind == wifi_kinds::WIFI_SURVEY).unwrap().payload.clone()).unwrap();
    let total = net.aps.iter().map(|a| a.bss.len()).sum::<usize>() + net.foreign_bss.len();
    assert_eq!(sv.entries.len(), total);
    assert_eq!(sv.entries.iter().filter(|b| b.connected).count(), 1);
}

#[test]
fn probe_results_are_positive_and_attributed() {
    for seed in 0..8 {
        let net = home(seed);
        let out = run(&net, &Visibility::default(), &ScanPlan { rounds: 2, ..ScanPlan::default() }, seed);
        let by_ip: BTreeMap<&str, &str> = net.devices.iter().map(|d| (d.ip.as_str(), d.id.as_str())).collect();
        for e in out.envelopes.iter().filter(|e| e.kind == discovery_kinds::PROBE_RESULT) {
            let p: ProbeResult = serde_json::from_value(e.payload.clone()).unwrap();
            assert!(matches!(p.outcome, ProbeOutcome::Reply | ProbeOutcome::Refused));
            assert_eq!(p.at, e.observed_at);
            assert_ne!(p.target, net.observer.ip);
            assert_eq!(out.truth_of_observation.get(&e.observation_id).map(String::as_str), by_ip.get(p.target.as_str()).copied());
            if p.method == ProbeMethod::Arp {
                let owner = &out.ground_truth_mac_owner[p.mac.as_ref().unwrap()];
                assert_eq!(Some(owner.as_str()), by_ip.get(p.target.as_str()).copied());
            }
            if p.method == ProbeMethod::Icmp {
                let d = net.devices.iter().find(|d| d.ip == p.target).unwrap();
                assert!(d.icmp);
                assert_eq!(p.ttl, Some(d.ttl));
            }
            if p.method == ProbeMethod::Tcp && p.outcome == ProbeOutcome::Reply {
                let d = net.devices.iter().find(|d| d.ip == p.target).unwrap();
                assert!(d.open_ports.contains(&p.port.unwrap()));
            }
        }
        // The gateway is always in the neighbour cache.
        let gw = &net.subnets[0].gateway_ip;
        assert!(probes(&out).iter().any(|p| p.method == ProbeMethod::NeighborCache && &p.target == gw));
    }
}

#[test]
fn isolation_shows_only_the_gateway() {
    for seed in 0..6 {
        let mut net = home(seed);
        net.subnets[0].client_isolation = true;
        let out = run(&net, &Visibility::default(), &ScanPlan { rounds: 3, ..ScanPlan::default() }, seed);
        let gw = net.subnets[0].gateway_ip.clone();
        let ps = probes(&out);
        assert!(ps.iter().any(|p| p.method == ProbeMethod::Arp));
        assert!(ps.iter().all(|p| p.target == gw), "non-gateway host visible under isolation");
        assert!(out.envelopes.iter().filter(|e| e.kind == discovery_kinds::SERVICE_ANNOUNCEMENT).all(|e| e.payload["ip"] == gw.as_str()));
    }
}

#[test]
fn multicast_filtering_and_public_profile() {
    let plan = ScanPlan { rounds: 3, ..ScanPlan::default() };
    let (mut base, mut public) = (0, 0);
    for seed in 0..12 {
        let net = home(seed);
        base += count_kind(&run(&net, &Visibility::default(), &plan, seed), discovery_kinds::SERVICE_ANNOUNCEMENT);
        let filt = run(&net, &Visibility { multicast_filtered: true, ..Visibility::default() }, &plan, seed);
        assert_eq!(count_kind(&filt, discovery_kinds::SERVICE_ANNOUNCEMENT), 0);
        let pubo = run(&net, &Visibility { public_firewall_profile: true, ..Visibility::default() }, &plan, seed);
        public += count_kind(&pubo, discovery_kinds::SERVICE_ANNOUNCEMENT);
        for e in pubo.envelopes.iter().filter(|e| e.kind == discovery_kinds::SERVICE_ANNOUNCEMENT) {
            let a: ServiceAnnouncement = serde_json::from_value(e.payload.clone()).unwrap();
            assert!(matches!(a.method, Some(ProbeMethod::Mdns | ProbeMethod::Nbns)), "only unicast replies pass the Public profile");
        }
    }
    assert!(base > 0, "some devices announce");
    assert!(public < base, "public profile drops replies ({public} vs {base})");
}

#[test]
fn tier_gating() {
    let net = home(2);
    let out = run(&net, &Visibility::default(), &ScanPlan { tier: Tier::Discover, rounds: 2, ..ScanPlan::default() }, 2);
    let ps = probes(&out);
    assert!(ps.iter().any(|p| p.method == ProbeMethod::Arp));
    assert!(ps.iter().all(|p| !matches!(p.method, ProbeMethod::Icmp | ProbeMethod::Tcp)));
    let obs = run(&net, &Visibility::default(), &ScanPlan { tier: Tier::Observe, ..ScanPlan::default() }, 2);
    assert!(probes(&obs).iter().all(|p| p.method == ProbeMethod::NeighborCache));
    assert_eq!(count_kind(&obs, discovery_kinds::SERVICE_ANNOUNCEMENT), 0);
}

#[test]
fn traceroute_anonymous_hops_and_reach() {
    let mut net = home(4);
    for (i, h) in net.upstream.hops.iter_mut().enumerate() {
        h.responds = i != 1;
    }
    let vis = Visibility { loss: 0.0, ..Visibility::default() };
    let out = run(&net, &vis, &ScanPlan::default(), 4);
    let trs: Vec<Traceroute> =
        out.envelopes.iter().filter(|e| e.kind == upstream_kinds::TRACEROUTE).map(|e| serde_json::from_value(e.payload.clone()).unwrap()).collect();
    assert_eq!(trs.iter().map(|t| t.target.as_str()).collect::<Vec<_>>(), vec!["8.8.8.8", "1.1.1.1"]);
    for t in &trs {
        assert!(t.reached);
        assert_eq!(t.hops[0].responder.as_deref(), Some(net.subnets[0].gateway_ip.as_str()));
        assert_eq!(t.hops[0].rtt_ms.len(), 2);
        // Truth hop index 1 → TTL 3.
        assert!(t.hops[2].responder.is_none() && t.hops[2].rtt_ms.is_empty() && t.hops[2].class.is_none());
        assert_eq!(t.hops[1].responder.as_deref(), Some(net.upstream.hops[0].ip.as_str()));
        assert_eq!(t.hops.last().unwrap().responder.as_deref(), Some(t.target.as_str()));
        assert!(t.hops.iter().enumerate().all(|(i, h)| usize::from(h.ttl) == i + 1));
    }
    let n_truth = net.upstream.hops.len();
    assert_eq!(trs[0].hops.len(), n_truth + 2);
    assert!(trs[1].hops.len() <= trs[0].hops.len());
    let pip: PublicIp = serde_json::from_value(out.envelopes.iter().find(|e| e.kind == upstream_kinds::PUBLIC_IP).unwrap().payload.clone()).unwrap();
    assert_eq!(pip.ip, net.upstream.public_ip);
    assert_eq!(pip.source, "stun");
}

#[test]
fn double_nat_second_hop_delta_is_small() {
    let net = generate::home(8, t0(), &HomeConfig { nat: Some(NatVerdict::DoubleNat), ..HomeConfig::default() });
    let vis = Visibility { loss: 0.0, jitter_median_ms: 0.01, jitter_p95_ms: 0.02, ..Visibility::default() };
    let out = run(&net, &vis, &ScanPlan::default(), 1);
    let t: Traceroute = serde_json::from_value(out.envelopes.iter().find(|e| e.kind == upstream_kinds::TRACEROUTE).unwrap().payload.clone()).unwrap();
    if net.upstream.hops[0].responds {
        let d = t.hops[1].rtt_ms[0] - t.hops[0].rtt_ms[0];
        assert!((0.3..=1.7).contains(&d), "delta {d}");
    }
}

#[test]
fn jitter_matches_median_and_p95() {
    let vis = Visibility::default();
    let mut r = Rng::new(17);
    let base = link_base_ms(&vis);
    let mut xs: Vec<f64> = (0..20_000).map(|_| link_rtt_ms(&vis, &mut r) - base).collect();
    xs.sort_by(f64::total_cmp);
    assert!((xs[10_000] - vis.jitter_median_ms).abs() < 0.15, "median {}", xs[10_000]);
    assert!((xs[19_000] - vis.jitter_p95_ms).abs() < 0.8, "p95 {}", xs[19_000]);
    // Gateway ICMP RTTs from the simulator follow the same law (gateway has no power-save delay).
    let net = home(5);
    let gw = net.subnets[0].gateway_ip.clone();
    let out = run(&net, &Visibility { loss: 0.0, ..vis }, &ScanPlan { rounds: 400, ports: vec![], ..ScanPlan::default() }, 9);
    let mut rtts: Vec<f64> =
        probes(&out).iter().filter(|p| p.method == ProbeMethod::Icmp && p.target == gw).map(|p| p.rtt_us.unwrap() as f64 / 1000.0 - base).collect();
    rtts.sort_by(f64::total_cmp);
    let n = rtts.len();
    assert_eq!(n, 400);
    assert!((rtts[n / 2] - 2.0).abs() < 0.4, "sim median {}", rtts[n / 2]);
    assert!((rtts[n * 95 / 100] - 8.0).abs() < 2.5, "sim p95 {}", rtts[n * 95 / 100]);
}

#[test]
fn mac_rotation_only_across_days() {
    // Find a network with a daily-rotating device.
    let (net, dev) = (0..200)
        .find_map(|s| {
            let n = generate::home(s, t0(), &HomeConfig { devices: (30, 40), randomized_mac_share: 1.0, ..HomeConfig::default() });
            let d = n.devices.iter().find(|d| d.macs.len() > 1 && d.sleep_prob < 0.6)?.clone();
            Some((n, d))
        })
        .expect("a rotating device");
    let vis = Visibility { loss: 0.0, sleep_scale: 0.0, ..Visibility::default() };
    let macs_seen = |out: &SimOutput| -> BTreeSet<String> {
        probes(out).iter().filter(|p| p.target == dev.ip && p.method == ProbeMethod::Arp).filter_map(|p| p.mac.clone()).collect()
    };
    let same_day = run(&net, &vis, &ScanPlan { rounds: 12, round_interval_s: 600, ..ScanPlan::default() }, 1);
    assert_eq!(macs_seen(&same_day), BTreeSet::from([dev.macs[0].1.clone()]));
    let days = run(&net, &vis, &ScanPlan { rounds: 4, round_interval_s: 86_400, ..ScanPlan::default() }, 1);
    let seen = macs_seen(&days);
    assert!(seen.len() >= 3, "{seen:?}");
    for m in &seen {
        assert_eq!(days.ground_truth_mac_owner[m], dev.id);
    }
}

#[test]
fn proxy_arp_answers_with_gateway_mac() {
    let net = home(6);
    let out = run(&net, &Visibility { proxy_arp: true, loss: 0.0, ..Visibility::default() }, &ScanPlan::default(), 2);
    let gw = net.devices.iter().find(|d| d.ip == net.subnets[0].gateway_ip).unwrap();
    let arp: Vec<ProbeResult> = probes(&out).into_iter().filter(|p| p.method == ProbeMethod::Arp).collect();
    let by_gw = arp.iter().filter(|p| p.mac.as_deref() == Some(gw.hw_mac.as_str())).count();
    assert!(by_gw > 3 && by_gw == arp.len());
}

#[test]
fn stun_mappings_follow_truth() {
    for seed in 0..40 {
        let net = home(seed);
        let (local, m) = stun_mappings(&net, &mut Rng::new(seed));
        assert!(local >= 49152);
        assert_eq!(m.len(), 2);
        let (ip1, p1) = m[0].1.rsplit_once(':').unwrap();
        let (ip2, p2) = m[1].1.rsplit_once(':').unwrap();
        assert_eq!(ip1, net.upstream.public_ip);
        assert_eq!(ip1 == ip2, !net.upstream.pooled);
        match net.upstream.mapping {
            MappingBehaviour::EndpointDependent => assert_ne!(p1, p2),
            _ => assert_eq!(p1, p2),
        }
    }
}

#[test]
fn enterprise_observer_sees_only_its_vlan() {
    let net = generate::enterprise(5, t0(), &EnterpriseConfig::default());
    let out = run(&net, &Visibility::default(), &ScanPlan { rounds: 2, ..ScanPlan::default() }, 3);
    let staff: BTreeSet<&str> = net.devices.iter().filter(|d| d.subnet == net.observer.subnet).map(|d| d.ip.as_str()).collect();
    let ps = probes(&out);
    assert!(ps.len() > 10);
    assert!(ps.iter().all(|p| staff.contains(p.target.as_str())));
    let filtered: BTreeSet<&str> = net.devices.iter().filter(|d| !d.icmp).map(|d| d.ip.as_str()).collect();
    assert!(ps.iter().filter(|p| p.method == ProbeMethod::Icmp).all(|p| !filtered.contains(p.target.as_str())));
    assert!(ps.iter().filter(|p| p.outcome == ProbeOutcome::Refused).all(|p| !filtered.contains(p.target.as_str())));
}
