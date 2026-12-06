//! Passive detections from captured ARP / DHCP / Router Advertisements (Phase 7): ARP spoofing suspicion,
//! IPv4 address conflicts, rogue DHCP servers and rogue IPv6 routers. Pure functions; Inferred findings with
//! evidence and alternative explanations, never verdicts.
use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use nc_model::{ArpObservation, DhcpObservation, Epistemic, Finding, FindingCategory, RouterAdvert, Severity};

pub const ALGORITHM: (&str, &str) = ("passive-detect", "0.1.0");

/// Lowercase, colon-separated MAC.
fn norm_mac(m: &str) -> String {
    m.trim().to_ascii_lowercase().replace('-', ":")
}

fn is_claim(o: &ArpObservation) -> bool {
    matches!(o.kind.as_str(), "reply" | "gratuitous")
}

/// Run every passive rule. `gateway_macs` are the MACs previously known for the gateway (e.g. neighbour cache).
pub fn passive_findings(
    gateway_ip: Option<&str>,
    gateway_macs: &[String],
    arp: &[ArpObservation],
    dhcp: &[DhcpObservation],
    ra: &[RouterAdvert],
    at: DateTime<Utc>,
) -> Vec<Finding> {
    let gateway_macs: BTreeSet<String> = gateway_macs.iter().map(|m| norm_mac(m)).filter(|m| !m.is_empty()).collect();
    let mut out = arp_spoof(gateway_ip, &gateway_macs, arp, at);
    let spoof_covered = !out.is_empty();
    out.extend(arp_conflicts(gateway_ip, spoof_covered, arp, at));
    out.extend(rogue_dhcp(gateway_ip, dhcp, at));
    out.extend(rogue_ra(&gateway_macs, ra, at));
    out
}

fn arp_spoof(gateway_ip: Option<&str>, known: &BTreeSet<String>, arp: &[ArpObservation], at: DateTime<Utc>) -> Vec<Finding> {
    let Some(gw) = gateway_ip else { return vec![] };
    if known.is_empty() {
        return vec![];
    }
    // mac -> (count, kinds, last seen)
    let mut claims: BTreeMap<String, (u64, BTreeSet<&str>, DateTime<Utc>)> = BTreeMap::new();
    for o in arp.iter().filter(|o| is_claim(o) && o.ip == gw) {
        let mac = norm_mac(&o.mac);
        if known.contains(&mac) {
            continue;
        }
        let e = claims.entry(mac).or_insert((0, BTreeSet::new(), o.at));
        e.0 += o.count;
        e.1.insert(o.kind.as_str());
        e.2 = e.2.max(o.at);
    }
    let known_list = known.iter().cloned().collect::<Vec<_>>().join(", ");
    claims
        .into_iter()
        .map(|(mac, (count, kinds, last))| {
            let kinds = kinds.into_iter().collect::<Vec<_>>().join("/");
            let evidence = vec![
                format!("Observed {count} ARP {kinds} packet(s) claiming {gw} is-at {mac} (last at {last})."),
                format!("The gateway {gw} was previously known at {known_list}."),
                "Alternative explanation: the router was replaced or its MAC changed.".into(),
                "Alternative explanation: a mesh/extender answering for the gateway (proxy ARP).".into(),
                "Alternative explanation: a failover pair (VRRP).".into(),
            ];
            Finding::new(
                format!("arp-spoof:{gw}:{mac}"),
                FindingCategory::ArpSpoof,
                Severity::High,
                format!("Another device claims to be the router ({gw})"),
                gw,
                Epistemic::Inferred,
                0.7,
                evidence,
                format!(
                    "Check the router's MAC address on its label or admin page. If it is {known_list} and you have no mesh \
                     or failover router, find the device with MAC {mac} (router client list) and disconnect it; \
                     treat traffic from this network as untrusted until resolved."
                ),
                at,
            )
        })
        .collect()
}

fn arp_conflicts(gateway_ip: Option<&str>, spoof_covered: bool, arp: &[ArpObservation], at: DateTime<Utc>) -> Vec<Finding> {
    let mut by_ip: BTreeMap<&str, BTreeMap<String, u64>> = BTreeMap::new();
    for o in arp.iter().filter(|o| is_claim(o) && o.ip != "0.0.0.0") {
        *by_ip.entry(o.ip.as_str()).or_default().entry(norm_mac(&o.mac)).or_insert(0) += o.count;
    }
    by_ip
        .into_iter()
        .filter(|(ip, macs)| macs.len() >= 2 && !(spoof_covered && Some(*ip) == gateway_ip))
        .map(|(ip, macs)| {
            let claims = macs.iter().map(|(m, c)| format!("{m} ({c}x)")).collect::<Vec<_>>().join(", ");
            let evidence = vec![
                format!("ARP replies/announcements claimed {ip} for {} different MACs: {claims}.", macs.len()),
                "Alternative explanation: a device with two interfaces (Wi-Fi and Ethernet) using the same address.".into(),
                "Alternative explanation: the address was reassigned by DHCP to another device during the capture.".into(),
                "Alternative explanation: a mesh/extender answering on behalf of a client (proxy ARP).".into(),
            ];
            Finding::new(
                format!("arp-conflict:{ip}"),
                FindingCategory::ArpSpoof,
                Severity::Medium,
                format!("IP address conflict on {ip}"),
                ip,
                Epistemic::Inferred,
                0.6,
                evidence,
                "Find the devices with these MACs (router client list). Give static devices addresses outside the DHCP \
                 pool, or use DHCP reservations.",
                at,
            )
        })
        .collect()
}

struct DhcpServer {
    key: String,
    server_id: Option<String>,
    src_mac: String,
    src_ip: Option<String>,
    first: DateTime<Utc>,
    count: u64,
    offered: BTreeSet<String>,
    routers: BTreeSet<String>,
    dns: BTreeSet<String>,
}

fn rogue_dhcp(gateway_ip: Option<&str>, dhcp: &[DhcpObservation], at: DateTime<Utc>) -> Vec<Finding> {
    let mut servers: BTreeMap<String, DhcpServer> = BTreeMap::new();
    for d in dhcp.iter().filter(|d| matches!(d.message_type.as_str(), "offer" | "ack")) {
        let key = d.server_id.clone().unwrap_or_else(|| norm_mac(&d.src_mac));
        let s = servers.entry(key.clone()).or_insert_with(|| DhcpServer {
            key,
            server_id: d.server_id.clone(),
            src_mac: norm_mac(&d.src_mac),
            src_ip: d.src_ip.clone(),
            first: d.at,
            count: 0,
            offered: BTreeSet::new(),
            routers: BTreeSet::new(),
            dns: BTreeSet::new(),
        });
        s.first = s.first.min(d.at);
        s.count += 1;
        s.offered.extend(d.your_ip.iter().cloned());
        s.routers.extend(d.routers.iter().take(8).cloned());
        s.dns.extend(d.dns_servers.iter().take(8).cloned());
    }
    let is_gateway = |s: &DhcpServer| gateway_ip.is_some_and(|gw| s.server_id.as_deref().or(s.src_ip.as_deref()) == Some(gw));
    let mut list: Vec<DhcpServer> = servers.into_values().collect();
    list.sort_by_key(|s| s.first);
    let reference_note;
    let rogue: Vec<&DhcpServer> = if gateway_ip.is_some() {
        reference_note = None;
        list.iter().filter(|s| !is_gateway(s)).collect()
    } else if list.len() >= 2 {
        reference_note = Some(format!("The default gateway is unknown; the first server seen ({}) is taken as the reference.", list[0].key));
        list.iter().skip(1).collect()
    } else {
        return vec![];
    };
    let all = list.iter().map(|s| s.key.as_str()).collect::<Vec<_>>().join(", ");
    rogue
        .into_iter()
        .map(|s| {
            let join = |v: &BTreeSet<String>| if v.is_empty() { "-".to_string() } else { v.iter().cloned().collect::<Vec<_>>().join(", ") };
            let mut evidence = vec![format!(
                "Observed {} DHCP offer/ack message(s) from server {} (frame source {}{}), offering {}, router {}, DNS {}.",
                s.count,
                s.server_id.as_deref().unwrap_or("without server identifier"),
                s.src_mac,
                s.src_ip.as_deref().map(|i| format!(", {i}")).unwrap_or_default(),
                join(&s.offered),
                join(&s.routers),
                join(&s.dns),
            )];
            match gateway_ip {
                Some(gw) => evidence.push(format!("The default gateway is {gw}; DHCP servers seen: {all}.")),
                None => evidence.push(format!("DHCP servers seen: {all}.")),
            }
            if let Some(n) = &reference_note {
                evidence.push(n.clone());
            }
            evidence.push("Alternative explanation: a second router or mesh base station running its own DHCP.".into());
            evidence.push("Alternative explanation: an ISP modem in router mode.".into());
            Finding::new(
                format!("rogue-dhcp:{}", s.key),
                FindingCategory::RogueDhcp,
                Severity::High,
                format!("Unexpected DHCP server {}", s.key),
                s.key.clone(),
                Epistemic::Inferred,
                0.8,
                evidence,
                format!(
                    "Find and disable the extra DHCP server (MAC {}): switch a second router to access-point/bridge mode, \
                     or set the ISP modem to bridge mode. A rogue DHCP server can redirect clients' gateway and DNS.",
                    s.src_mac
                ),
                at,
            )
        })
        .collect()
}

fn rogue_ra(gateway_macs: &BTreeSet<String>, ra: &[RouterAdvert], at: DateTime<Utc>) -> Vec<Finding> {
    struct Src {
        first: DateTime<Utc>,
        count: u64,
        ips: BTreeSet<String>,
        prefixes: BTreeSet<String>,
        dns: BTreeSet<String>,
        max_lifetime: u16,
    }
    let mut by_mac: BTreeMap<String, Src> = BTreeMap::new();
    for r in ra {
        let s = by_mac.entry(norm_mac(&r.src_mac)).or_insert(Src {
            first: r.at,
            count: 0,
            ips: BTreeSet::new(),
            prefixes: BTreeSet::new(),
            dns: BTreeSet::new(),
            max_lifetime: 0,
        });
        s.first = s.first.min(r.at);
        s.count += 1;
        s.ips.insert(r.src_ip.clone());
        s.prefixes.extend(r.prefixes.iter().take(8).cloned());
        s.dns.extend(r.dns_servers.iter().take(8).cloned());
        s.max_lifetime = s.max_lifetime.max(r.router_lifetime_s);
    }
    if by_mac.len() < 2 {
        return vec![];
    }
    let (reference, note): (BTreeSet<String>, String) = if gateway_macs.is_empty() {
        let first = by_mac.iter().min_by_key(|(m, s)| (s.first, (*m).clone())).map(|(m, _)| m.clone()).unwrap_or_default();
        (
            BTreeSet::from([first.clone()]),
            format!("The gateway's MAC is unknown; the first Router Advertisement source seen ({first}) is taken as the reference."),
        )
    } else {
        let known = gateway_macs.iter().cloned().collect::<Vec<_>>().join(", ");
        (gateway_macs.clone(), format!("The gateway is known at {known}."))
    };
    let sources = by_mac.keys().cloned().collect::<Vec<_>>().join(", ");
    by_mac
        .iter()
        .filter(|(mac, _)| !reference.contains(*mac))
        .map(|(mac, s)| {
            let join = |v: &BTreeSet<String>| if v.is_empty() { "-".to_string() } else { v.iter().cloned().collect::<Vec<_>>().join(", ") };
            let mut evidence = vec![
                format!(
                    "Observed {} Router Advertisement(s) from {mac} ({}), prefixes {}, DNS {}, router lifetime up to {} s.",
                    s.count,
                    join(&s.ips),
                    join(&s.prefixes),
                    join(&s.dns),
                    s.max_lifetime
                ),
                format!("Router Advertisement sources seen: {sources}."),
                note.clone(),
            ];
            if s.max_lifetime == 0 {
                evidence.push("Its router lifetime is 0: it does not offer itself as a default router (prefix/DNS only).".into());
            }
            evidence.push("Alternative explanation: a second router or mesh node also advertising IPv6.".into());
            evidence.push(
                "Alternative explanation: a smart-home hub or Thread border router (e.g. a smart speaker or TV box) \
                 advertising its own prefix."
                    .into(),
            );
            Finding::new(
                format!("rogue-ra:{mac}"),
                FindingCategory::RogueRouterAdvert,
                Severity::Medium,
                format!("Second IPv6 router advertising on this network ({mac})"),
                mac.clone(),
                Epistemic::Inferred,
                0.6,
                evidence,
                format!(
                    "Identify the device with MAC {mac}. If it is not a router, hub or border router you own, disconnect \
                     it; enable RA Guard on managed switches/APs if available."
                ),
                at,
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use chrono::TimeDelta;

    use super::*;

    const GW: &str = "192.168.1.1";
    const GW_MAC: &str = "a0:b1:c2:d3:e4:f5";
    const EVIL: &str = "de:ad:be:ef:00:01";

    fn t(s: i64) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-12-05T10:00:00Z").unwrap().with_timezone(&Utc) + TimeDelta::seconds(s)
    }

    fn arp(ip: &str, mac: &str, kind: &str, count: u64) -> ArpObservation {
        ArpObservation { at: t(1), ip: ip.into(), mac: mac.into(), kind: kind.into(), count }
    }

    fn dhcp(kind: &str, server: Option<&str>, src_mac: &str, src_ip: Option<&str>, s: i64) -> DhcpObservation {
        DhcpObservation {
            at: t(s),
            message_type: kind.into(),
            client_mac: "3c:22:fb:01:02:03".into(),
            src_mac: src_mac.into(),
            src_ip: src_ip.map(Into::into),
            server_id: server.map(Into::into),
            your_ip: Some("192.168.1.20".into()),
            hostname: None,
            vendor_class: None,
            param_request_list: vec![],
            routers: server.map(|s| vec![s.to_string()]).unwrap_or_default(),
            dns_servers: vec!["8.8.8.8".into()],
        }
    }

    fn ra(mac: &str, s: i64, lifetime: u16) -> RouterAdvert {
        RouterAdvert {
            at: t(s),
            src_mac: mac.into(),
            src_ip: "fe80::1".into(),
            router_lifetime_s: lifetime,
            prefixes: vec!["2001:db8:1::/64".into()],
            dns_servers: vec![],
        }
    }

    fn run(gw: Option<&str>, macs: &[&str], a: &[ArpObservation], d: &[DhcpObservation], r: &[RouterAdvert]) -> Vec<Finding> {
        let macs: Vec<String> = macs.iter().map(|m| m.to_string()).collect();
        passive_findings(gw, &macs, a, d, r, t(100))
    }

    #[test]
    fn normal_home_has_no_findings() {
        let a = [
            arp(GW, GW_MAC, "reply", 5),
            arp(GW, "A0-B1-C2-D3-E4-F5", "gratuitous", 1),
            arp("192.168.1.20", "3c:22:fb:01:02:03", "gratuitous", 1),
            arp("192.168.1.20", "3c:22:fb:01:02:03", "request", 9),
        ];
        let d = [
            dhcp("offer", Some(GW), GW_MAC, Some(GW), 1),
            dhcp("ack", Some(GW), GW_MAC, Some(GW), 2),
            dhcp("discover", None, "3c:22:fb:01:02:03", None, 0),
        ];
        let r = [ra(GW_MAC, 1, 1800), ra(GW_MAC, 200, 1800)];
        assert!(run(Some(GW), &[GW_MAC], &a, &d, &r).is_empty());
        // Unknown gateway with a single DHCP server and RA source: still nothing.
        assert!(run(None, &[], &a, &d, &r).is_empty());
        assert_eq!(ALGORITHM, ("passive-detect", "0.1.0"));
    }

    #[test]
    fn arp_spoof_of_gateway() {
        let a = [arp(GW, GW_MAC, "reply", 3), arp(GW, EVIL, "reply", 40), arp(GW, EVIL, "gratuitous", 2)];
        let f = run(Some(GW), &[GW_MAC], &a, &[], &[]);
        assert_eq!(f.len(), 1, "{f:?}"); // the conflict on the gateway is covered by the spoof finding
        let x = &f[0];
        assert_eq!(x.key, format!("arp-spoof:{GW}:{EVIL}"));
        assert_eq!((x.category, x.severity, x.epistemic, x.confidence), (FindingCategory::ArpSpoof, Severity::High, Epistemic::Inferred, 0.7));
        assert!(x.evidence[0].contains("42") && x.evidence[0].contains(EVIL));
        assert!(x.evidence[1].contains(GW_MAC));
        assert!(x.evidence.iter().any(|e| e.contains("proxy ARP")));
        assert!(x.evidence.iter().any(|e| e.contains("VRRP")));
        assert!(x.evidence.iter().any(|e| e.contains("replaced")));
        // Requests are not claims.
        assert!(run(Some(GW), &[GW_MAC], &[arp(GW, EVIL, "request", 4)], &[], &[]).is_empty());
        // Without a known gateway MAC there is no reference: no spoof finding, but the conflict rule still fires.
        let f = run(Some(GW), &[], &a, &[], &[]);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].key, format!("arp-conflict:{GW}"));
    }

    #[test]
    fn address_conflict() {
        let a = [arp("192.168.1.50", "11:11:11:11:11:11", "reply", 2), arp("192.168.1.50", "22:22:22:22:22:22", "gratuitous", 1)];
        let f = run(Some(GW), &[GW_MAC], &a, &[], &[]);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].key, "arp-conflict:192.168.1.50");
        assert_eq!((f[0].severity, f[0].confidence), (Severity::Medium, 0.6));
        assert!(f[0].evidence[0].contains("11:11:11:11:11:11 (2x)"));
        // Same MAC in two spellings is not a conflict.
        let a = [arp("192.168.1.50", "11:11:11:11:11:11", "reply", 2), arp("192.168.1.50", "11-11-11-11-11-11", "reply", 1)];
        assert!(run(Some(GW), &[GW_MAC], &a, &[], &[]).is_empty());
    }

    #[test]
    fn rogue_dhcp_second_server() {
        let d = [
            dhcp("offer", Some(GW), GW_MAC, Some(GW), 1),
            dhcp("offer", Some("192.168.0.1"), EVIL, Some("192.168.0.1"), 2),
            dhcp("ack", Some("192.168.0.1"), EVIL, Some("192.168.0.1"), 3),
        ];
        let f = run(Some(GW), &[GW_MAC], &[], &d, &[]);
        assert_eq!(f.len(), 1);
        let x = &f[0];
        assert_eq!(x.key, "rogue-dhcp:192.168.0.1");
        assert_eq!((x.category, x.severity, x.confidence), (FindingCategory::RogueDhcp, Severity::High, 0.8));
        assert!(x.evidence[0].contains("2 DHCP") && x.evidence[0].contains(EVIL));
        assert!(x.evidence.iter().any(|e| e.contains("mesh base station")));
        assert!(x.evidence.iter().any(|e| e.contains("ISP modem")));
        assert!(x.remediation.contains("disable the extra DHCP server"));
    }

    #[test]
    fn rogue_dhcp_single_non_gateway_and_unknown_gateway() {
        // One server that is not the gateway.
        let d = [dhcp("ack", Some("10.0.0.1"), EVIL, Some("10.0.0.1"), 1)];
        let f = run(Some(GW), &[], &[], &d, &[]);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].key, "rogue-dhcp:10.0.0.1");
        // Server without option 54: keyed by source MAC; matched to the gateway by source IP.
        let d = [dhcp("offer", None, GW_MAC, Some(GW), 1)];
        assert!(run(Some(GW), &[], &[], &d, &[]).is_empty());
        let d = [dhcp("offer", None, EVIL, Some("10.0.0.9"), 1)];
        assert_eq!(run(Some(GW), &[], &[], &d, &[])[0].key, format!("rogue-dhcp:{EVIL}"));
        // Unknown gateway: two servers → the later one is flagged, with the reference noted.
        let d = [dhcp("offer", Some(GW), GW_MAC, Some(GW), 1), dhcp("offer", Some("10.0.0.1"), EVIL, Some("10.0.0.1"), 2)];
        let f = run(None, &[], &[], &d, &[]);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].key, "rogue-dhcp:10.0.0.1");
        assert!(f[0].evidence.iter().any(|e| e.contains("reference")));
    }

    #[test]
    fn rogue_router_advert() {
        let r = [ra(GW_MAC, 1, 1800), ra(EVIL, 2, 0), ra(EVIL, 3, 0)];
        let f = run(Some(GW), &[GW_MAC], &[], &[], &r);
        assert_eq!(f.len(), 1);
        let x = &f[0];
        assert_eq!(x.key, format!("rogue-ra:{EVIL}"));
        assert_eq!((x.category, x.severity, x.confidence), (FindingCategory::RogueRouterAdvert, Severity::Medium, 0.6));
        assert!(x.evidence.iter().any(|e| e.contains("lifetime is 0")));

        // No known gateway MAC: the first-seen source is the reference.
        let r = [ra(EVIL, 5, 1800), ra(GW_MAC, 1, 1800)];
        let f = run(None, &[], &[], &[], &r);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].key, format!("rogue-ra:{EVIL}"));
        assert!(f[0].evidence.iter().any(|e| e.contains("first Router Advertisement source")));

        // A single RA source is never flagged.
        assert!(run(Some(GW), &[GW_MAC], &[], &[], &[ra(EVIL, 1, 1800)]).is_empty());
    }
}
