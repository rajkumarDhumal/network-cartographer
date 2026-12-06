//! One discovery round, mirroring nc-server's discovery engine order: neighbour cache → ARP sweep →
//! announcements → ICMP → TCP connect on found hosts. Only positive results are stored.
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use chrono::{DateTime, Duration, Utc};
use nc_model::{PrivacyClass, ProbeMethod, ProbeOutcome, ProbeResult, ServiceAnnouncement, discovery_kinds};

use super::{Ctx, ScanPlan, ip_key, link_rtt_ms, mac_at};
use crate::rng::Rng;
use crate::truth::{LabNetwork, TruthDevice, TruthSubnet, Visibility};

/// Hosts of an IPv4 CIDR (network and broadcast excluded), at most 1022.
pub(crate) fn cidr_hosts(cidr: &str) -> Vec<Ipv4Addr> {
    let Some((net, len)) = cidr.split_once('/') else { return vec![] };
    let (Ok(net), Ok(len)) = (net.parse::<Ipv4Addr>(), len.parse::<u32>()) else { return vec![] };
    if !(22..=30).contains(&len) {
        return vec![];
    }
    let base = u32::from(net) & (u32::MAX << (32 - len));
    let size = 1u32 << (32 - len);
    (1..size - 1).map(|i| Ipv4Addr::from(base + i)).collect()
}

fn us(ms: f64) -> Option<u64> {
    Some((ms * 1000.0).round().max(1.0) as u64)
}

/// RTT to an on-link host: own link + (for sleeping Wi-Fi clients) power-save delay quantized to beacons.
fn host_rtt_ms(d: &TruthDevice, is_gw: bool, vis: &Visibility, r: &mut Rng) -> f64 {
    let mut ms = link_rtt_ms(vis, r);
    if !is_gw && !d.wired && r.bool(0.25) {
        ms += 102.4 * r.range(1, 3) as f64;
    }
    ms
}

fn fnv(s: &str) -> u64 {
    s.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3))
}

fn uuid_of(d: &TruthDevice) -> String {
    let a = fnv(&d.id);
    let b = fnv(&d.hw_mac);
    format!("{:08x}-{:04x}-{:04x}-{:04x}-{:012x}", a >> 32, (a >> 16) & 0xffff, a & 0xffff, b >> 48, b & 0xffff_ffff_ffff)
}

/// What the device would answer to each discovery protocol (same shapes as nc-observe's parsers produce).
pub(crate) fn announcements(d: &TruthDevice, mac: &str) -> Vec<ServiceAnnouncement> {
    let mut out = vec![];
    let base: BTreeMap<String, String> =
        d.attributes.iter().filter(|(k, _)| !matches!(k.as_str(), "workgroup" | "connected_bssid")).map(|(k, v)| (k.clone(), v.clone())).collect();
    let friendly = d.attributes.get("friendly_name").cloned();
    let pick = |f: &dyn Fn(&str) -> bool| -> Vec<String> { d.services.iter().filter(|s| f(s)).cloned().collect() };
    let mdns = pick(&|s| s.starts_with('_'));
    let ssdp = pick(&|s| s.starts_with("urn:schemas-upnp") || s.starts_with("urn:dial") || s.starts_with("urn:lge") || s.starts_with("roku:"));
    let wsd = pick(&|s| ["wsdp:", "pub:", "dn:", "wprt:"].iter().any(|p| s.starts_with(p)));
    if !mdns.is_empty() {
        let mut names: Vec<String> = friendly.iter().cloned().collect();
        if let Some(h) = &d.hostname {
            names.push(format!("{h}.local"));
        }
        let attributes = base.iter().filter(|(k, _)| k.as_str() != "server").map(|(k, v)| (k.clone(), v.clone())).collect();
        out.push(ServiceAnnouncement { ip: d.ip.clone(), method: Some(ProbeMethod::Mdns), names, services: mdns, attributes });
    }
    if !ssdp.is_empty() {
        let mut attributes = base.clone();
        attributes.insert("usn".into(), format!("uuid:{}", uuid_of(d)));
        out.push(ServiceAnnouncement {
            ip: d.ip.clone(),
            method: Some(ProbeMethod::Ssdp),
            names: friendly.iter().cloned().collect(),
            services: ssdp,
            attributes,
        });
    }
    if !wsd.is_empty() {
        let attributes =
            [("endpoint".to_string(), format!("urn:uuid:{}", uuid_of(d))), ("xaddrs".to_string(), format!("http://{}:5357/{}", d.ip, uuid_of(d)))]
                .into_iter()
                .collect();
        out.push(ServiceAnnouncement { ip: d.ip.clone(), method: Some(ProbeMethod::Wsd), names: vec![], services: wsd, attributes });
    }
    let smb = d.ttl == 128 || d.services.iter().any(|s| s == "_smb._tcp");
    if smb && let Some(h) = &d.hostname {
        let name: String = h.to_uppercase().chars().take(15).collect();
        let wg = d.attributes.get("workgroup").cloned().unwrap_or_else(|| "WORKGROUP".into());
        let attributes = [("workgroup".to_string(), wg), ("nbns_mac".to_string(), mac.to_string())].into_iter().collect();
        out.push(ServiceAnnouncement { ip: d.ip.clone(), method: Some(ProbeMethod::Nbns), names: vec![name], services: vec![], attributes });
    }
    out
}

#[allow(clippy::too_many_arguments)]
pub(super) fn round(
    ctx: &mut Ctx,
    r: &mut Rng,
    net: &LabNetwork,
    vis: &Visibility,
    plan: &ScanPlan,
    subnet: &TruthSubnet,
    gw: Option<&TruthDevice>,
    hosts: &[&TruthDevice],
    rs: DateTime<Utc>,
) {
    let tier = plan.tier;
    let gw_ip = subnet.gateway_ip.as_str();
    let is_gw = |d: &TruthDevice| d.ip == gw_ip;
    // Client isolation: the AP forwards nothing between clients; only the gateway is reachable.
    let reachable = |d: &TruthDevice| !subnet.client_isolation || is_gw(d);
    let awake: Vec<bool> = hosts.iter().map(|d| is_gw(d) || !r.bool((d.sleep_prob * vis.sleep_scale).clamp(0.0, 1.0))).collect();
    let by_ip: BTreeMap<u32, usize> = hosts.iter().enumerate().map(|(i, d)| (ip_key(&d.ip), i)).collect();
    let mut found: BTreeSet<u32> = BTreeSet::new();
    let mut macs: BTreeMap<u32, String> = BTreeMap::new();
    let probe = |target: &str, method, outcome, mac: Option<String>, rtt_us, ttl, port, at| ProbeResult {
        target: target.into(),
        method,
        outcome,
        mac,
        rtt_us,
        ttl,
        port,
        at,
    };

    // 1. Neighbour cache (observe tier): the gateway, plus recently active hosts.
    if tier.allows(ProbeMethod::NeighborCache) {
        for (i, d) in hosts.iter().enumerate() {
            let listed = if is_gw(d) { true } else { awake[i] && reachable(d) && r.bool(0.3) };
            if listed {
                let mac = mac_at(d, rs);
                found.insert(ip_key(&d.ip));
                macs.insert(ip_key(&d.ip), mac.clone());
                let p = probe(&d.ip, ProbeMethod::NeighborCache, ProbeOutcome::Reply, Some(mac), None, None, None, rs);
                ctx.emit(rs, discovery_kinds::PROBE_RESULT, &p, PrivacyClass::ThirdPartyIdentifier, Some(&d.id));
            }
        }
    }

    // 2. ARP sweep of the connected subnet.
    if tier.allows(ProbeMethod::Arp) {
        let gw_mac = gw.map(|g| mac_at(g, rs));
        for (k, ip) in cidr_hosts(&subnet.cidr).into_iter().enumerate() {
            let ip_s = ip.to_string();
            if ip_s == net.observer.ip {
                continue;
            }
            let at = rs + Duration::seconds(1) + Duration::milliseconds(15 * k as i64);
            let key = u32::from(ip);
            let dev = by_ip.get(&key).map(|&i| (i, hosts[i]));
            let answer: Option<(String, Option<&str>)> = match dev {
                Some((_, d)) if vis.proxy_arp && !is_gw(d) => gw_mac.clone().map(|m| (m, Some(d.id.as_str()))),
                Some((i, d)) if awake[i] && reachable(d) => Some((mac_at(d, at), Some(d.id.as_str()))),
                None if vis.proxy_arp && r.bool(0.05) => gw_mac.clone().map(|m| (m, None)),
                _ => None,
            };
            let Some((mac, about)) = answer else { continue };
            if r.bool(vis.loss) {
                continue;
            }
            let rtt = link_rtt_ms(vis, r);
            found.insert(key);
            macs.insert(key, mac.clone());
            let p = probe(&ip_s, ProbeMethod::Arp, ProbeOutcome::Reply, Some(mac), us(rtt), None, None, at);
            ctx.emit(at, discovery_kinds::PROBE_RESULT, &p, PrivacyClass::ThirdPartyIdentifier, about);
        }
    }

    // 3. Announcements (discover tier). Multicast filtering drops them all; the Windows Public profile drops
    //    replies to multicast queries, but unicast queries (mDNS/NBNS to found hosts) pass ~30% of the time.
    if tier.allows(ProbeMethod::Mdns) && !vis.multicast_filtered {
        let mut k = 0i64;
        for (i, d) in hosts.iter().enumerate() {
            if !(d.announces && awake[i] && reachable(d)) {
                continue;
            }
            let key = ip_key(&d.ip);
            for a in announcements(d, &mac_at(d, rs)) {
                let unicast = matches!(a.method, Some(ProbeMethod::Mdns | ProbeMethod::Nbns)) && found.contains(&key);
                if vis.public_firewall_profile && !(unicast && r.bool(0.3)) {
                    continue;
                }
                if r.bool(vis.loss) {
                    continue;
                }
                let at = rs + Duration::seconds(8) + Duration::milliseconds(10 * k);
                k += 1;
                found.insert(key);
                ctx.emit(at, discovery_kinds::SERVICE_ANNOUNCEMENT, &a, PrivacyClass::ThirdPartyIdentifier, Some(&d.id));
            }
        }
    }

    // 4a. ICMP echo over the subnet (probe tier). On-link: reply TTL = initial TTL.
    if tier.allows(ProbeMethod::Icmp) {
        for (i, d) in hosts.iter().enumerate() {
            if !(awake[i] && reachable(d) && d.icmp) || r.bool(vis.loss) {
                continue;
            }
            let at = rs + Duration::seconds(12) + Duration::milliseconds(15 * i as i64);
            let key = ip_key(&d.ip);
            let rtt = host_rtt_ms(d, is_gw(d), vis, r);
            found.insert(key);
            let p = probe(&d.ip, ProbeMethod::Icmp, ProbeOutcome::Reply, macs.get(&key).cloned(), us(rtt), Some(d.ttl), None, at);
            ctx.emit(at, discovery_kinds::PROBE_RESULT, &p, PrivacyClass::ThirdPartyIdentifier, Some(&d.id));
        }
    }

    // 4b. TCP connect to the curated ports of every found host. Open → Reply; closed → Refused (RST) unless the
    //     host firewall drops (ICMP-filtering hosts): Filtered/Timeout, which the engine does not store.
    if tier.allows(ProbeMethod::Tcp) {
        let mut k = 0i64;
        for key in found.clone() {
            let Some(&i) = by_ip.get(&key) else { continue };
            let d = hosts[i];
            if !(awake[i] && reachable(d)) {
                continue;
            }
            for &port in &plan.ports {
                let outcome = if d.open_ports.contains(&port) {
                    ProbeOutcome::Reply
                } else if d.icmp {
                    ProbeOutcome::Refused
                } else {
                    continue;
                };
                if r.bool(vis.loss) {
                    continue;
                }
                let at = rs + Duration::seconds(20) + Duration::milliseconds(5 * k);
                k += 1;
                let rtt = host_rtt_ms(d, is_gw(d), vis, r);
                let p = probe(&d.ip, ProbeMethod::Tcp, outcome, macs.get(&key).cloned(), us(rtt), None, Some(port), at);
                ctx.emit(at, discovery_kinds::PROBE_RESULT, &p, PrivacyClass::ThirdPartyIdentifier, Some(&d.id));
            }
        }
    }
}
