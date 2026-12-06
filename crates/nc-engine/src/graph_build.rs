//! Build typed graph projections from evidence (plan M6, Phase 4).
//!
//! Projections:
//! - `l3_connectivity`: internet ← gateway ← subnet ∋ {observer, devices}; observer → access point; observer → DNS.
//! - `service`: devices → announced/open services.
//! Every edge carries the observations that support it. Graph metrics are computed on the projection
//! with `nc-graph` (undirected view) and labelled as properties of the *logical* model, not of cabling.
use std::collections::BTreeMap;

use chrono::Utc;
use nc_model::{DeviceSummary, EdgeKind, Epistemic, GraphEdge, GraphNode, GraphStats, GraphView, InterfaceSnapshot, NodeKind, NodeMetrics};
use nc_store::graph::ObsRef;
use nc_store::{Store, StoreError};
use ulid::Ulid;

pub const ALGORITHM: (&str, &str) = ("graph-builder", "0.1.0");
pub const PROJECTIONS: &[&str] = &["l3_connectivity", "service"];

/// Plain inputs for the pure builder (loaded from the store, or hand-made in tests).
#[derive(Debug, Clone, Default)]
pub struct BuildInput {
    pub network_id: String,
    pub snapshot: Option<(ObsRef, InterfaceSnapshot)>,
    pub devices: Vec<DeviceSummary>,
    /// ip → supporting probe observations
    pub probe_evidence: BTreeMap<String, Vec<ObsRef>>,
    /// Latest traceroute towards the internet (Phase 5), with its observation.
    pub trace: Option<(ObsRef, nc_model::Traceroute)>,
}

pub type EvidenceMap = BTreeMap<String, Vec<ObsRef>>;

struct Builder {
    nodes: Vec<GraphNode>,
    edges: Vec<GraphEdge>,
    evidence: EvidenceMap,
}

impl Builder {
    fn node(
        &mut self,
        id: &str,
        kind: NodeKind,
        label: String,
        parent: Option<String>,
        epistemic: Epistemic,
        confidence: f64,
        ref_id: Option<String>,
        attrs: BTreeMap<String, String>,
    ) {
        if self.nodes.iter().any(|n| n.id == id) {
            return;
        }
        self.nodes.push(GraphNode { id: id.into(), kind, label, parent, epistemic, confidence, ref_id, attrs, metrics: None });
    }
    fn edge(&mut self, source: &str, target: &str, kind: EdgeKind, epistemic: Epistemic, confidence: f64, label: Option<String>, ev: Vec<ObsRef>) {
        let kind_s = serde_json::to_value(kind).ok().and_then(|v| v.as_str().map(str::to_owned)).unwrap_or_default();
        let id = format!("{kind_s}:{source}->{target}");
        if self.edges.iter().any(|e| e.id == id) {
            return;
        }
        let directed = !matches!(kind, EdgeKind::MemberOfSubnet);
        self.edges.push(GraphEdge {
            id: id.clone(),
            source: source.into(),
            target: target.into(),
            kind,
            directed,
            epistemic,
            confidence,
            evidence_count: ev.len(),
            label,
        });
        self.evidence.insert(id, ev);
    }
}

fn subnet_of(cidr: &str) -> Option<String> {
    let (ip, len) = cidr.split_once('/')?;
    let ip: std::net::Ipv4Addr = ip.parse().ok()?;
    let len: u32 = len.parse().ok()?;
    let mask = if len == 0 { 0 } else { u32::MAX << (32 - len.min(32)) };
    Some(format!("{}/{len}", std::net::Ipv4Addr::from(u32::from(ip) & mask)))
}

/// Pure construction of a projection. Returns the view (without metrics) and the evidence map.
pub fn build(input: &BuildInput, projection: &str) -> (GraphView, EvidenceMap) {
    let mut b = Builder { nodes: vec![], edges: vec![], evidence: BTreeMap::new() };
    let mut notes = vec![];
    let snap = input.snapshot.as_ref();
    let snap_ev: Vec<ObsRef> = snap.map(|(r, _)| vec![*r]).unwrap_or_default();
    let gateway_ip: Option<String> = snap.and_then(|(_, s)| s.gateways.iter().find(|g| !g.contains(':')).cloned());
    let subnet: Option<String> = snap.and_then(|(_, s)| s.ipv4.first()).and_then(|a| subnet_of(a));
    let observer_ip: Option<String> = snap.and_then(|(_, s)| s.ipv4.first()).and_then(|a| a.split('/').next().map(str::to_owned));
    let gw_device = gateway_ip.as_ref().and_then(|g| input.devices.iter().find(|d| d.current_ip.as_deref() == Some(g)));
    let subnet_id = subnet.as_ref().map(|s| format!("subnet:{s}"));
    let gw_id = gateway_ip.as_ref().map(|g| format!("gw:{g}"));

    match projection {
        "service" => {
            for d in &input.devices {
                let dev_id = format!("dev:{}", d.id);
                if d.services.is_empty() {
                    continue;
                }
                b.node(&dev_id, NodeKind::Device, d.display_name.clone(), None, Epistemic::Observed, 1.0, Some(d.id.clone()), BTreeMap::new());
                for svc in &d.services {
                    let sid = format!("svc:{}:{svc}", d.id);
                    b.node(&sid, NodeKind::Service, svc.clone(), None, Epistemic::Observed, 1.0, None, BTreeMap::new());
                    let ev = d.current_ip.as_ref().and_then(|ip| input.probe_evidence.get(ip)).cloned().unwrap_or_default();
                    b.edge(&dev_id, &sid, EdgeKind::Advertises, Epistemic::Observed, 1.0, None, ev);
                }
            }
            if b.nodes.is_empty() {
                notes.push("No device announced any service yet (run discovery with mDNS/SSDP/WS-Discovery, or probe tier for open ports).".into());
            }
        }
        _ => {
            // Internet: reached through our default route; what lies upstream is mapped in Phase 5.
            b.node(
                "internet",
                NodeKind::Internet,
                "Internet".into(),
                None,
                Epistemic::Inferred,
                0.9,
                None,
                BTreeMap::from([("note".into(), "Upstream path not yet mapped (traceroute arrives in Phase 5)".into())]),
            );
            if let Some(sid) = &subnet_id {
                b.node(sid, NodeKind::Subnet, subnet.clone().unwrap_or_default(), None, Epistemic::Observed, 1.0, None, BTreeMap::new());
            }
            if let (Some(gid), Some(gip)) = (&gw_id, &gateway_ip) {
                let mut attrs = BTreeMap::from([("ip".to_string(), gip.clone())]);
                if let Some(d) = gw_device {
                    if let Some(m) = &d.mac {
                        attrs.insert("mac".into(), m.clone());
                    }
                }
                b.node(
                    gid,
                    NodeKind::Gateway,
                    format!("Gateway {gip}"),
                    subnet_id.clone(),
                    Epistemic::Observed,
                    1.0,
                    gw_device.map(|d| d.id.clone()),
                    attrs,
                );
                b.edge(gid, "internet", EdgeKind::DefaultRoute, Epistemic::Observed, 1.0, Some("default route".into()), snap_ev.clone());
                // Upstream interface-level path from traceroute: gateway → hop2 → … → internet.
                if let Some((tref, t)) = &input.trace {
                    let tev = vec![*tref];
                    let mut prev = gid.clone();
                    // The trace target itself is represented by the Internet node (plan v1.1), not as a hop.
                    for h in
                        t.hops.iter().filter(|h| h.responder.as_deref() != Some(gip.as_str()) && h.responder.as_deref() != Some(t.target.as_str()))
                    {
                        let (id, label, epi, conf) = match &h.responder {
                            Some(r) => (format!("hop:{r}"), r.clone(), Epistemic::Observed, 1.0),
                            None => (format!("hop:anon:{}", h.ttl), "*".to_string(), Epistemic::Unknown, 0.5),
                        };
                        let mut attrs =
                            BTreeMap::from([("ttl".to_string(), h.ttl.to_string()), ("anonymous".to_string(), h.responder.is_none().to_string())]);
                        if let Some(c) = h.class {
                            attrs
                                .insert("class".into(), serde_json::to_value(c).ok().and_then(|v| v.as_str().map(str::to_owned)).unwrap_or_default());
                        }
                        if let Some(rtt) = h.rtt_ms.iter().copied().reduce(f64::min) {
                            attrs.insert("min_rtt_ms".into(), format!("{rtt:.1}"));
                        }
                        if let Some(a) = &h.asn {
                            attrs.insert("asn".into(), format!("AS{} {}", a.asn, a.name));
                        }
                        if h.responder.is_none() {
                            attrs.insert("note".into(), "No reply: one or more routers that don't answer traceroute".into());
                        }
                        b.node(&id, NodeKind::Hop, label, None, epi, conf, None, attrs);
                        b.edge(
                            &prev,
                            &id,
                            EdgeKind::NextHopObserved,
                            if h.responder.is_some() { Epistemic::Observed } else { Epistemic::Inferred },
                            if h.responder.is_some() { 1.0 } else { 0.6 },
                            None,
                            tev.clone(),
                        );
                        prev = id;
                    }
                    if prev != *gid {
                        let label = if t.reached { format!("reached {}", t.target) } else { format!("towards {} (not reached)", t.target) };
                        b.edge(
                            &prev,
                            "internet",
                            EdgeKind::NextHopObserved,
                            if t.reached { Epistemic::Observed } else { Epistemic::Inferred },
                            if t.reached { 1.0 } else { 0.6 },
                            Some(label),
                            tev,
                        );
                    }
                    if t.reached {
                        if let Some(n) = b.nodes.iter_mut().find(|n| n.id == "internet") {
                            n.epistemic = Epistemic::Observed;
                            n.confidence = 1.0;
                            n.attrs.insert("note".into(), format!("Reached {} by traceroute", t.target));
                        }
                    }
                }
                if let Some(sid) = &subnet_id {
                    b.edge(sid, gid, EdgeKind::RoutesVia, Epistemic::Observed, 1.0, None, snap_ev.clone());
                    let ev = input.probe_evidence.get(gip).cloned().unwrap_or_default();
                    b.edge(gid, sid, EdgeKind::MemberOfSubnet, Epistemic::Observed, 1.0, None, if ev.is_empty() { snap_ev.clone() } else { ev });
                }
            }
            if let Some((_, s)) = snap {
                let mut attrs = BTreeMap::from([("interface".to_string(), s.interface.clone())]);
                if let Some(ip) = &observer_ip {
                    attrs.insert("ip".into(), ip.clone());
                }
                b.node(
                    "observer",
                    NodeKind::Observer,
                    format!("You ({})", observer_ip.clone().unwrap_or_default()),
                    subnet_id.clone(),
                    Epistemic::Observed,
                    1.0,
                    None,
                    attrs,
                );
                if let Some(sid) = &subnet_id {
                    b.edge("observer", sid, EdgeKind::MemberOfSubnet, Epistemic::Observed, 1.0, None, snap_ev.clone());
                }
                if let Some(w) = &s.wlan {
                    if let Some(bssid) = &w.bssid {
                        let ap = format!("ap:{bssid}");
                        let mut attrs = BTreeMap::from([("bssid".to_string(), bssid.clone())]);
                        if let Some(ch) = w.channel {
                            attrs.insert("channel".into(), ch.to_string());
                        }
                        if let Some(l) = &w.bss_load {
                            attrs.insert("stations_reported".into(), l.stations.to_string());
                            attrs.insert("channel_utilization_pct".into(), format!("{:.1}", l.utilization_pct));
                        }
                        b.node(
                            &ap,
                            NodeKind::AccessPoint,
                            w.ssid.clone().unwrap_or_else(|| "Wi-Fi AP".into()),
                            None,
                            Epistemic::Observed,
                            1.0,
                            None,
                            attrs,
                        );
                        b.edge(
                            "observer",
                            &ap,
                            EdgeKind::AssociatedWith,
                            Epistemic::Observed,
                            1.0,
                            w.rssi_dbm.map(|r| format!("{r} dBm")),
                            snap_ev.clone(),
                        );
                        // The AP bridges Wi-Fi clients into the subnet; whether it is the same box as the gateway is not known yet.
                        if let Some(sid) = &subnet_id {
                            b.edge(
                                &ap,
                                sid,
                                EdgeKind::MemberOfSubnet,
                                Epistemic::Inferred,
                                0.8,
                                Some("bridges Wi-Fi into the LAN".into()),
                                snap_ev.clone(),
                            );
                        }
                    }
                }
                for dns in &s.dns {
                    if Some(dns) == gateway_ip.as_ref() {
                        if let Some(gid) = &gw_id {
                            b.edge("observer", gid, EdgeKind::ResolvesVia, Epistemic::Observed, 1.0, Some("DNS".into()), snap_ev.clone());
                        }
                    } else {
                        let id = format!("dns:{dns}");
                        b.node(&id, NodeKind::DnsResolver, format!("DNS {dns}"), None, Epistemic::Observed, 1.0, None, BTreeMap::new());
                        b.edge("observer", &id, EdgeKind::ResolvesVia, Epistemic::Observed, 1.0, None, snap_ev.clone());
                    }
                }
            } else {
                notes.push("No interface snapshot for this network yet: start an observation session.".into());
            }
            let mut on_link = 0;
            for d in &input.devices {
                if Some(&d.current_ip) == Some(&gateway_ip) && gateway_ip.is_some() {
                    continue; // represented by the gateway node
                }
                let id = format!("dev:{}", d.id);
                let mut attrs = BTreeMap::new();
                if let Some(ip) = &d.current_ip {
                    attrs.insert("ip".into(), ip.clone());
                }
                if let Some(m) = &d.mac {
                    attrs.insert("mac".into(), m.clone());
                    attrs.insert("mac_randomized".into(), d.mac_randomized.to_string());
                }
                if !d.names.is_empty() {
                    attrs.insert("names".into(), d.names.join(", "));
                }
                b.node(&id, NodeKind::Device, d.display_name.clone(), subnet_id.clone(), Epistemic::Observed, 1.0, Some(d.id.clone()), attrs);
                if let Some(sid) = &subnet_id {
                    let ev = d.current_ip.as_ref().and_then(|ip| input.probe_evidence.get(ip)).cloned().unwrap_or_default();
                    b.edge(&id, sid, EdgeKind::MemberOfSubnet, Epistemic::Observed, 1.0, None, ev);
                    on_link += 1;
                }
            }
            if input.devices.is_empty() {
                notes.push("No devices discovered yet: run discovery from a session (Discover tier needs an authorization).".into());
            } else {
                notes.push(format!(
                    "{on_link} device(s) on the local subnet. Physical attachment (which switch/AP each device uses) is not observable from here; links show logical membership only."
                ));
            }
        }
    }

    let stats = GraphStats { node_count: b.nodes.len(), edge_count: b.edges.len(), components: 0, articulation_points: vec![], bridges: vec![] };
    let view = GraphView {
        snapshot_id: Ulid::generate().to_string(),
        network_id: input.network_id.clone(),
        projection: projection.to_string(),
        as_of: Utc::now(),
        algorithm_version: format!("{} {}", ALGORITHM.0, ALGORITHM.1),
        nodes: b.nodes,
        edges: b.edges,
        stats,
        notes,
    };
    (view, b.evidence)
}

/// Compute metrics on the undirected view of the projection (logical model) using `nc-graph`.
pub fn add_metrics(view: &mut GraphView) {
    let index: BTreeMap<&str, usize> = view.nodes.iter().enumerate().map(|(i, n)| (n.id.as_str(), i)).collect();
    let mut g = nc_graph::Graph::new(view.nodes.len(), false);
    for e in &view.edges {
        if let (Some(&u), Some(&v)) = (index.get(e.source.as_str()), index.get(e.target.as_str())) {
            g.add_edge(u, v, 1.0);
        }
    }
    let degree = nc_graph::degree(&g);
    let betweenness = nc_graph::betweenness_centrality(&g, true);
    let arts = nc_graph::articulation_points(&g);
    let bridges = nc_graph::bridges(&g);
    let components = nc_graph::connected_components(&g).len();
    for (i, n) in view.nodes.iter_mut().enumerate() {
        n.metrics = Some(NodeMetrics { degree: degree[i], betweenness: betweenness[i], articulation: arts.contains(&i) });
    }
    view.stats = GraphStats {
        node_count: view.nodes.len(),
        edge_count: view.edges.len(),
        components,
        articulation_points: arts.iter().map(|i| view.nodes[*i].id.clone()).collect(),
        bridges: bridges.iter().map(|(a, b)| (view.nodes[*a].id.clone(), view.nodes[*b].id.clone())).collect(),
    };
}

/// Load inputs from the store, build, compute metrics and persist a snapshot.
pub async fn build_and_store(store: &Store, network: Ulid, projection: &str) -> Result<GraphView, StoreError> {
    let session = store.latest_session_for_network(network).await?;
    let snapshot = match session {
        Some(s) => store
            .latest_observation(s, nc_model::kinds::INTERFACE_SNAPSHOT)
            .await?
            .and_then(|(r, v)| serde_json::from_value::<InterfaceSnapshot>(v).ok().map(|s| (r, s))),
        None => None,
    };
    let devices = store.list_devices(Some(network), None).await?;
    let mut ips: Vec<String> = devices.iter().filter_map(|d| d.current_ip.clone()).collect();
    ips.sort();
    let probe_evidence = store.probe_evidence(network, &ips, 5).await?;
    let trace = match session {
        Some(s) => store
            .latest_observation(s, nc_model::upstream_kinds::TRACEROUTE)
            .await?
            .and_then(|(r, v)| serde_json::from_value::<nc_model::Traceroute>(v).ok().map(|t| (r, t))),
        None => None,
    };
    let input = BuildInput { network_id: network.to_string(), snapshot, devices, probe_evidence, trace };
    let (mut view, evidence) = build(&input, projection);
    add_metrics(&mut view);
    let spec = serde_json::json!({ "network": network.to_string(), "session": session.map(|s| s.to_string()), "devices": input.devices.len() });
    let snap = store.save_graph(&view, ALGORITHM, spec, &evidence).await?;
    view.snapshot_id = snap.to_string();
    Ok(view)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use nc_model::{FirewallProfile, WlanInfo};

    fn obs(id: i64) -> ObsRef {
        ObsRef { id, at: Utc::now() }
    }

    fn device(id: &str, ip: &str) -> DeviceSummary {
        DeviceSummary {
            id: id.into(),
            network_id: "n".into(),
            label: None,
            display_name: ip.into(),
            current_ip: Some(ip.into()),
            mac: Some("a6:00:00:00:00:01".into()),
            mac_randomized: true,
            vendor: None,
            names: vec![],
            services: vec![],
            first_seen: Utc::now(),
            last_seen: Utc::now(),
            seen_by: vec![],
            status: "active".into(),
            fingerprint: None,
        }
    }

    fn input() -> BuildInput {
        let snap = InterfaceSnapshot {
            observed_at: Utc::now(),
            interface: "Wi-Fi".into(),
            description: "x".into(),
            if_type: 71,
            mac: None,
            mac_randomized: false,
            ipv4: vec!["192.168.1.34/24".into()],
            ipv6: vec![],
            gateways: vec!["192.168.1.1".into()],
            dns: vec!["192.168.1.1".into()],
            category: FirewallProfile::Public,
            wlan: Some(WlanInfo {
                ssid: Some("home".into()),
                bssid: Some("20:0c:86:00:00:00".into()),
                rssi_dbm: Some(-45),
                signal_quality: None,
                channel: Some(153),
                rx_rate_kbps: None,
                tx_rate_kbps: None,
                phy: None,
                bss_load: None,
            }),
        };
        BuildInput {
            network_id: "n".into(),
            snapshot: Some((obs(1), snap)),
            devices: vec![device("gwdev", "192.168.1.1"), device("d1", "192.168.1.39"), device("d2", "192.168.1.43")],
            probe_evidence: BTreeMap::from([("192.168.1.39".to_string(), vec![obs(10), obs(11)])]),
            trace: None,
        }
    }

    #[test]
    fn traceroute_adds_hop_chain_and_marks_internet_observed() {
        use nc_model::{Hop, Traceroute};
        let hop =
            |ttl: u8, r: Option<&str>| Hop { ttl, responder: r.map(str::to_owned), rtt_ms: vec![5.0], class: None, asn: None, reverse_dns: None };
        let mut inp = input();
        inp.trace = Some((
            obs(99),
            Traceroute {
                target: "8.8.8.8".into(),
                at: Utc::now(),
                hops: vec![hop(1, Some("192.168.1.1")), hop(2, Some("10.174.0.1")), hop(3, None), hop(4, Some("8.8.8.8"))],
                reached: true,
                method: "icmp_echo_ttl".into(),
            },
        ));
        let (mut v, ev) = build(&inp, "l3_connectivity");
        add_metrics(&mut v);
        let hops: Vec<&str> = v.nodes.iter().filter(|n| n.kind == NodeKind::Hop).map(|n| n.label.as_str()).collect();
        // The target (8.8.8.8) is the Internet node, not a hop.
        assert_eq!(hops, vec!["10.174.0.1", "*"]);
        assert!(v.edges.iter().any(|e| e.source == "gw:192.168.1.1" && e.target == "hop:10.174.0.1"));
        assert!(v.edges.iter().any(|e| e.source == "hop:anon:3" && e.target == "internet" && e.label.as_deref() == Some("reached 8.8.8.8")));
        assert_eq!(v.nodes.iter().find(|n| n.id == "internet").unwrap().epistemic, Epistemic::Observed);
        let anon = v.nodes.iter().find(|n| n.id == "hop:anon:3").unwrap();
        assert_eq!(anon.epistemic, Epistemic::Unknown);
        assert_eq!(anon.attrs.get("anonymous").map(String::as_str), Some("true"));
        assert_eq!(v.nodes.iter().find(|n| n.id == "hop:10.174.0.1").unwrap().attrs.get("anonymous").map(String::as_str), Some("false"));
        for e in v.edges.iter().filter(|e| e.kind == EdgeKind::NextHopObserved) {
            assert_eq!(ev[&e.id].iter().map(|r| r.id).collect::<Vec<_>>(), vec![99]);
        }
        assert_eq!(v.stats.components, 1);
    }

    #[test]
    fn l3_projection_structure_and_evidence() {
        let (v, ev) = build(&input(), "l3_connectivity");
        let ids: Vec<&str> = v.nodes.iter().map(|n| n.id.as_str()).collect();
        assert!(ids.contains(&"internet") && ids.contains(&"gw:192.168.1.1") && ids.contains(&"subnet:192.168.1.0/24") && ids.contains(&"observer"));
        assert!(ids.contains(&"ap:20:0c:86:00:00:00"));
        // gateway device not duplicated as a plain device
        assert!(!ids.contains(&"dev:gwdev"));
        assert_eq!(v.nodes.iter().filter(|n| n.kind == NodeKind::Device).count(), 2);
        // every edge has an evidence entry; observed edges have at least one observation
        for e in &v.edges {
            let list = ev.get(&e.id).expect("evidence entry");
            if e.epistemic == Epistemic::Observed && e.kind != EdgeKind::MemberOfSubnet {
                assert!(!list.is_empty(), "observed edge {} lacks evidence", e.id);
            }
        }
        // device with probes carries its probe evidence
        let d1 = v.edges.iter().find(|e| e.source == "dev:d1").unwrap();
        assert_eq!(d1.evidence_count, 2);
        // DNS = gateway → resolves_via to gateway, no separate DNS node
        assert!(v.edges.iter().any(|e| e.kind == EdgeKind::ResolvesVia && e.target == "gw:192.168.1.1"));
        assert!(v.nodes.iter().all(|n| n.kind != NodeKind::DnsResolver));
    }

    #[test]
    fn metrics_mark_gateway_as_cut_vertex() {
        let (mut v, _) = build(&input(), "l3_connectivity");
        add_metrics(&mut v);
        assert_eq!(v.stats.components, 1);
        assert!(v.stats.articulation_points.contains(&"gw:192.168.1.1".to_string()));
        let gw = v.nodes.iter().find(|n| n.id == "gw:192.168.1.1").unwrap();
        assert!(gw.metrics.as_ref().unwrap().articulation);
    }

    #[test]
    fn empty_inputs_produce_explanatory_notes() {
        let (v, _) = build(&BuildInput { network_id: "n".into(), ..Default::default() }, "l3_connectivity");
        assert!(v.notes.iter().any(|n| n.contains("No interface snapshot")));
        let (s, _) = build(&input(), "service");
        assert!(s.nodes.is_empty() && !s.notes.is_empty());
    }
}
