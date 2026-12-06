//! Traffic summaries over stored capture windows (plan M4, Phase 7). Pure.
use std::collections::{BTreeMap, BTreeSet, HashMap};

use chrono::{DateTime, Utc};
use nc_model::{AppUsage, Counter, DnsObservation, FlowRecord, FlowWindow, Reconciliation, RemoteUsage, TrafficSummary, TrafficTotals};

pub const ALGORITHM: (&str, &str) = ("traffic-summary", "0.1.0");

pub const UNKNOWN_BAND_NOTE: &str = "Other devices' private (unicast) traffic is not delivered to this computer over Wi-Fi, so its volume and destinations are unknown, not zero. Only a wired mirror port or the router itself could show it.";

/// ASN lookup supplied by the caller: ip → ("AS15169 GOOGLE - Google LLC", country).
pub type AsnLookup<'a> = &'a dyn Fn(&str) -> Option<(String, Option<String>)>;

fn add(c: &mut Counter, o: &Counter) {
    c.packets += o.packets;
    c.bytes += o.bytes;
}

fn add_totals(t: &mut TrafficTotals, o: &TrafficTotals) {
    add(&mut t.all, &o.all);
    add(&mut t.own_unicast, &o.own_unicast);
    add(&mut t.broadcast_multicast, &o.broadcast_multicast);
    add(&mut t.other_unicast, &o.other_unicast);
    for (k, v) in &o.by_protocol {
        add(t.by_protocol.entry(k.clone()).or_default(), v);
    }
}

/// Strip the port from "ip:port" / "[v6]:port".
pub fn host_of(endpoint: &str) -> String {
    if let Some(rest) = endpoint.strip_prefix('[') {
        return rest.split(']').next().unwrap_or_default().to_string();
    }
    endpoint.rsplit_once(':').map_or(endpoint, |(h, _)| h).to_string()
}

/// Merge windows into one summary: flows merged by (proto, local, remote) across windows.
pub fn summarize(
    network_id: &str,
    windows: &[FlowWindow],
    dns: &[DnsObservation],
    asn: AsnLookup<'_>,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
) -> TrafficSummary {
    let mut totals = TrafficTotals::default();
    let mut merged: HashMap<(String, String, String), FlowRecord> = HashMap::new();
    for w in windows {
        add_totals(&mut totals, &w.totals);
        for f in &w.flows {
            let k = (f.proto.clone(), f.local.clone(), f.remote.clone());
            match merged.get_mut(&k) {
                None => {
                    merged.insert(k, f.clone());
                }
                Some(m) => {
                    m.first = m.first.min(f.first);
                    m.last = m.last.max(f.last);
                    m.packets_out += f.packets_out;
                    m.packets_in += f.packets_in;
                    m.bytes_out += f.bytes_out;
                    m.bytes_in += f.bytes_in;
                    m.syn_seen |= f.syn_seen;
                    m.fin_or_rst_seen |= f.fin_or_rst_seen;
                    if m.process.is_none() {
                        m.process = f.process.clone();
                        m.pid = f.pid;
                    }
                    if m.app.is_none() {
                        m.app = f.app.clone();
                    }
                }
            }
        }
    }
    let mut flows: Vec<FlowRecord> = merged.into_values().collect();
    flows.sort_by(|a, b| (b.bytes_in + b.bytes_out).cmp(&(a.bytes_in + a.bytes_out)).then_with(|| a.remote.cmp(&b.remote)));

    // Names this computer resolved, per answer address.
    let mut names: HashMap<String, BTreeSet<String>> = HashMap::new();
    for d in dns {
        for a in &d.answers {
            if a.parse::<std::net::IpAddr>().is_ok() {
                names.entry(a.clone()).or_default().insert(d.qname.trim_end_matches('.').to_string());
            }
        }
    }

    // Per-app.
    let mut apps: BTreeMap<String, (BTreeSet<u32>, u32, u64, u64, HashMap<String, u64>)> = BTreeMap::new();
    for f in &flows {
        let e = apps.entry(f.process.clone().unwrap_or_else(|| "(unknown)".into())).or_default();
        e.0.extend(f.pid);
        e.1 += 1;
        e.2 += f.bytes_out;
        e.3 += f.bytes_in;
        *e.4.entry(host_of(&f.remote)).or_default() += f.bytes_in + f.bytes_out;
    }
    let mut apps: Vec<AppUsage> = apps
        .into_iter()
        .map(|(process, (pids, flows, out, inn, remotes))| {
            let mut r: Vec<(String, u64)> = remotes.into_iter().collect();
            r.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            AppUsage {
                process,
                pids: pids.into_iter().collect(),
                flows,
                bytes_out: out,
                bytes_in: inn,
                top_remotes: r.into_iter().take(5).map(|x| x.0).collect(),
            }
        })
        .collect();
    apps.sort_by(|a, b| (b.bytes_in + b.bytes_out).cmp(&(a.bytes_in + a.bytes_out)));

    // Per-remote.
    let mut rem: HashMap<String, (u64, u64, u32)> = HashMap::new();
    for f in &flows {
        let e = rem.entry(host_of(&f.remote)).or_default();
        e.0 += f.bytes_out;
        e.1 += f.bytes_in;
        e.2 += 1;
    }
    let mut remotes: Vec<RemoteUsage> = rem
        .into_iter()
        .map(|(ip, (out, inn, n))| {
            let (asn, country) = asn(&ip).map_or((None, None), |(a, c)| (Some(a), c));
            RemoteUsage {
                names: names.get(&ip).map(|s| s.iter().take(5).cloned().collect()).unwrap_or_default(),
                ip,
                bytes_out: out,
                bytes_in: inn,
                flows: n,
                asn,
                country,
            }
        })
        .collect();
    remotes.sort_by(|a, b| (b.bytes_in + b.bytes_out).cmp(&(a.bytes_in + a.bytes_out)).then_with(|| a.ip.cmp(&b.ip)));
    remotes.truncate(200);
    flows.truncate(200);

    TrafficSummary {
        network_id: network_id.into(),
        start,
        end,
        windows: windows.len() as u32,
        totals,
        apps,
        remotes,
        flows,
        unknown_band_note: UNKNOWN_BAND_NOTE.into(),
    }
}

/// Merge broadcast censuses of several windows (senders by MAC, ARP intents by sender/target).
pub fn merge_census(items: &[nc_model::BroadcastCensus], start: DateTime<Utc>, end: DateTime<Utc>) -> nc_model::BroadcastCensus {
    let mut senders: BTreeMap<String, nc_model::BroadcastSender> = BTreeMap::new();
    let mut intents: BTreeMap<(String, String, String), u64> = BTreeMap::new();
    for c in items {
        for s in &c.senders {
            match senders.get_mut(&s.mac) {
                None => {
                    senders.insert(s.mac.clone(), s.clone());
                }
                Some(m) => {
                    m.packets += s.packets;
                    m.first = m.first.min(s.first);
                    if s.last >= m.last && s.ip.is_some() {
                        m.ip = s.ip.clone();
                    }
                    m.last = m.last.max(s.last);
                    for p in &s.protocols {
                        if !m.protocols.contains(p) {
                            m.protocols.push(p.clone());
                        }
                    }
                    for n in &s.names {
                        if !m.names.contains(n) && m.names.len() < 20 {
                            m.names.push(n.clone());
                        }
                    }
                }
            }
        }
        for a in &c.arp_intents {
            *intents.entry((a.sender_ip.clone(), a.sender_mac.clone(), a.target_ip.clone())).or_default() += a.count;
        }
    }
    let mut senders: Vec<_> = senders.into_values().collect();
    senders.sort_by(|a, b| b.packets.cmp(&a.packets));
    let mut arp_intents: Vec<nc_model::ArpIntent> = intents
        .into_iter()
        .map(|((sender_ip, sender_mac, target_ip), count)| nc_model::ArpIntent { sender_ip, sender_mac, target_ip, count })
        .collect();
    arp_intents.sort_by(|a, b| b.count.cmp(&a.count));
    arp_intents.truncate(500);
    nc_model::BroadcastCensus { start, end, senders, arp_intents }
}

/// Compare established OS TCP connections ("local", "remote" endpoint strings) with captured TCP flows.
pub fn reconcile(os_tcp: &[(String, String)], flows: &[FlowRecord], at: DateTime<Utc>) -> Reconciliation {
    let captured: BTreeSet<(String, String)> = flows.iter().filter(|f| f.proto == "tcp").map(|f| (f.local.clone(), f.remote.clone())).collect();
    let mut matched = 0u32;
    let mut unmatched = vec![];
    for (l, r) in os_tcp {
        if captured.contains(&(l.clone(), r.clone())) {
            matched += 1;
        } else if unmatched.len() < 10 {
            unmatched.push(format!("{l} → {r}"));
        }
    }
    let total = os_tcp.len() as u32;
    let pct = if total == 0 { 100.0 } else { f64::from(matched) * 100.0 / f64::from(total) };
    Reconciliation {
        at,
        os_connections: total,
        matched,
        coverage_pct: (pct * 10.0).round() / 10.0,
        unmatched_examples: unmatched,
        note: "Idle connections that exchanged no packets during the compared windows can't appear in the capture; long-lived quiet sockets (e.g. push notifications) are the usual misses.".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flow(local: &str, remote: &str, out: u64, inn: u64, process: Option<&str>) -> FlowRecord {
        FlowRecord {
            proto: "tcp".into(),
            local: local.into(),
            remote: remote.into(),
            first: Utc::now(),
            last: Utc::now(),
            packets_out: 1,
            packets_in: 1,
            bytes_out: out,
            bytes_in: inn,
            syn_seen: false,
            fin_or_rst_seen: false,
            app: Some("https".into()),
            pid: process.map(|_| 42),
            process: process.map(str::to_owned),
        }
    }
    fn window(flows: Vec<FlowRecord>) -> FlowWindow {
        let mut t = TrafficTotals::default();
        t.all = Counter { packets: 10, bytes: 1000 };
        t.own_unicast = Counter { packets: 8, bytes: 900 };
        t.by_protocol.insert("ipv4/tcp".into(), Counter { packets: 8, bytes: 900 });
        FlowWindow { start: Utc::now(), end: Utc::now(), interface: "Wi-Fi".into(), flows, totals: t, dropped: 0 }
    }

    #[test]
    fn merges_windows_apps_and_remotes() {
        let w1 = window(vec![flow("192.168.1.34:5000", "142.250.1.1:443", 100, 1000, Some("chrome.exe"))]);
        let w2 =
            window(vec![flow("192.168.1.34:5000", "142.250.1.1:443", 50, 500, None), flow("192.168.1.34:5001", "[2606:4700::1]:443", 5, 5, None)]);
        let dns = vec![DnsObservation {
            at: Utc::now(),
            client: "192.168.1.34".into(),
            server: "192.168.1.1".into(),
            qname: "www.google.com.".into(),
            qtype: "A".into(),
            rcode: Some("NOERROR".into()),
            answers: vec!["142.250.1.1".into()],
            latency_ms: Some(4.0),
        }];
        let lookup = |ip: &str| (ip == "142.250.1.1").then(|| ("AS15169 GOOGLE".to_string(), Some("US".to_string())));
        let s = summarize("n", &[w1, w2], &dns, &lookup, Utc::now(), Utc::now());
        assert_eq!(s.windows, 2);
        assert_eq!(s.totals.all.bytes, 2000);
        assert_eq!(s.totals.by_protocol["ipv4/tcp"].packets, 16);
        assert_eq!(s.flows.len(), 2);
        assert_eq!(s.flows[0].bytes_in, 1500);
        assert_eq!(s.flows[0].process.as_deref(), Some("chrome.exe"));
        assert_eq!(s.apps[0].process, "chrome.exe");
        assert_eq!(s.remotes[0].names, vec!["www.google.com".to_string()]);
        assert_eq!(s.remotes[0].asn.as_deref(), Some("AS15169 GOOGLE"));
        assert!(s.remotes.iter().any(|r| r.ip == "2606:4700::1"));
        assert!(s.unknown_band_note.contains("unknown"));
    }

    #[test]
    fn reconcile_counts_matches() {
        let flows = vec![flow("192.168.1.34:5000", "1.1.1.1:443", 1, 1, None)];
        let os = vec![("192.168.1.34:5000".to_string(), "1.1.1.1:443".to_string()), ("192.168.1.34:5002".to_string(), "8.8.8.8:443".to_string())];
        let r = reconcile(&os, &flows, Utc::now());
        assert_eq!((r.os_connections, r.matched), (2, 1));
        assert_eq!(r.coverage_pct, 50.0);
        assert_eq!(r.unmatched_examples.len(), 1);
    }

    #[test]
    fn host_of_handles_v4_and_v6() {
        assert_eq!(host_of("1.2.3.4:80"), "1.2.3.4");
        assert_eq!(host_of("[2001:db8::1]:443"), "2001:db8::1");
    }
}
