//! S5: active multicast discovery from an EPHEMERAL port (mDNS QU, SSDP M-SEARCH, WS-Discovery Probe).
//! Tests whether unicast replies get through the firewall's ~3 s window on this profile.
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::time::{Duration, Instant};

use nc_spikes::*;
use socket2::{Domain, Protocol, Socket, Type};

fn make_socket(local: Ipv4Addr) -> UdpSocket {
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).expect("socket");
    s.set_multicast_if_v4(&local).ok();
    s.set_multicast_ttl_v4(1).ok();
    s.bind(&SocketAddr::V4(SocketAddrV4::new(local, 0)).into()).expect("bind");
    let u: UdpSocket = s.into();
    u.set_read_timeout(Some(Duration::from_millis(200))).ok();
    u
}

/// Collect datagrams for `secs`; returns (arrival_ms, src, bytes).
fn collect(sock: &UdpSocket, secs: f64) -> Vec<(u128, SocketAddr, Vec<u8>)> {
    let t0 = Instant::now();
    let mut out = vec![];
    let mut buf = vec![0u8; 9000];
    while t0.elapsed().as_secs_f64() < secs {
        if let Ok((n, from)) = sock.recv_from(&mut buf) {
            out.push((t0.elapsed().as_millis(), from, buf[..n].to_vec()));
        }
    }
    out
}

// ---------- minimal DNS encode/decode (enough for mDNS) ----------
fn dns_query(name: &str, qtype: u16, unicast_response: bool) -> Vec<u8> {
    let mut p = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]; // id 0, flags 0, qd=1
    for label in name.trim_end_matches('.').split('.') {
        p.push(label.len() as u8);
        p.extend_from_slice(label.as_bytes());
    }
    p.push(0);
    p.extend_from_slice(&qtype.to_be_bytes());
    let class: u16 = if unicast_response { 0x8001 } else { 0x0001 };
    p.extend_from_slice(&class.to_be_bytes());
    p
}

fn read_name(msg: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut labels = vec![];
    let mut jumped = false;
    let mut end = 0;
    for _ in 0..64 {
        let len = *msg.get(pos)? as usize;
        if len == 0 {
            if !jumped {
                end = pos + 1;
            }
            return Some((labels.join("."), end));
        }
        if len & 0xC0 == 0xC0 {
            let ptr = ((len & 0x3F) << 8) | *msg.get(pos + 1)? as usize;
            if !jumped {
                end = pos + 2;
            }
            jumped = true;
            pos = ptr;
            continue;
        }
        labels.push(String::from_utf8_lossy(msg.get(pos + 1..pos + 1 + len)?).into_owned());
        pos += 1 + len;
    }
    None
}

#[derive(Default, Debug)]
struct DnsInfo {
    ptrs: Vec<(String, String)>,
    txts: Vec<(String, Vec<String>)>,
    a: Vec<(String, Ipv4Addr)>,
}

fn parse_dns(msg: &[u8]) -> Option<DnsInfo> {
    if msg.len() < 12 {
        return None;
    }
    let qd = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let rr = (u16::from_be_bytes([msg[6], msg[7]]) + u16::from_be_bytes([msg[8], msg[9]]) + u16::from_be_bytes([msg[10], msg[11]])) as usize;
    let mut pos = 12;
    for _ in 0..qd {
        let (_, p) = read_name(msg, pos)?;
        pos = p + 4;
    }
    let mut info = DnsInfo::default();
    for _ in 0..rr {
        let (name, p) = read_name(msg, pos)?;
        let rtype = u16::from_be_bytes([*msg.get(p)?, *msg.get(p + 1)?]);
        let rdlen = u16::from_be_bytes([*msg.get(p + 8)?, *msg.get(p + 9)?]) as usize;
        let rd = p + 10;
        match rtype {
            12 => {
                let (target, _) = read_name(msg, rd)?;
                info.ptrs.push((name.clone(), target));
            }
            16 => {
                let mut strs = vec![];
                let mut i = rd;
                while i < rd + rdlen {
                    let l = *msg.get(i)? as usize;
                    strs.push(String::from_utf8_lossy(msg.get(i + 1..i + 1 + l)?).into_owned());
                    i += 1 + l;
                }
                info.txts.push((name.clone(), strs));
            }
            1 if rdlen == 4 => info.a.push((name.clone(), Ipv4Addr::new(msg[rd], msg[rd + 1], msg[rd + 2], msg[rd + 3]))),
            _ => {}
        }
        pos = rd + rdlen;
    }
    Some(info)
}

fn report_timing(label: &str, replies: &[(u128, SocketAddr, Vec<u8>)]) {
    let ips: BTreeSet<IpAddr> = replies.iter().map(|r| r.1.ip()).collect();
    let late = replies.iter().filter(|r| r.0 > 3000).count();
    verdict(
        &format!("{label} replies via ephemeral port"),
        !replies.is_empty(),
        &format!("{} datagrams from {} hosts; {} arrived after 3 s", replies.len(), ips.len(), late),
    );
}

fn main() {
    banner("S5 active multicast discovery (mDNS / SSDP / WS-Discovery) from ephemeral ports");
    let Some(ctx) = egress_context() else { return };
    let Some(local) = ctx.ipv4 else { return };
    println!("local {local}");

    // ---- mDNS: service enumeration ----
    println!("\n-- mDNS _services._dns-sd._udp.local (QU) --");
    let s = make_socket(local);
    let mdns: SocketAddr = "224.0.0.251:5353".parse().unwrap();
    s.send_to(&dns_query("_services._dns-sd._udp.local", 12, true), mdns).ok();
    let replies = collect(&s, 5.0);
    report_timing("mDNS", &replies);
    let mut types = BTreeSet::new();
    for (_, _, m) in &replies {
        if let Some(info) = parse_dns(m) {
            for (_, t) in info.ptrs {
                types.insert(t);
            }
        }
    }
    println!("service types: {types:?}");

    // second round: instances + TXT per type
    let mut by_host: BTreeMap<IpAddr, BTreeSet<String>> = BTreeMap::new();
    for t in types.iter().take(20) {
        let s2 = make_socket(local);
        s2.send_to(&dns_query(t, 12, true), mdns).ok();
        for (_, from, m) in collect(&s2, 1.5) {
            if let Some(info) = parse_dns(&m) {
                for (_, inst) in info.ptrs {
                    by_host.entry(from.ip()).or_default().insert(inst);
                }
                for (n, txt) in info.txts {
                    let interesting: Vec<&String> = txt.iter().filter(|x| x.starts_with("md=") || x.starts_with("model=") || x.starts_with("ty=") || x.starts_with("fn=") || x.starts_with("product=")).collect();
                    if !interesting.is_empty() {
                        by_host.entry(from.ip()).or_default().insert(format!("{n} TXT {interesting:?}"));
                    }
                }
            }
        }
    }
    for (ip, items) in &by_host {
        println!("  {ip}:");
        for i in items.iter().take(6) {
            println!("     {i}");
        }
    }

    // ---- SSDP ----
    println!("\n-- SSDP M-SEARCH ssdp:all --");
    let s = make_socket(local);
    let msearch = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n";
    s.send_to(msearch.as_bytes(), "239.255.255.250:1900").ok();
    let replies = collect(&s, 5.0);
    report_timing("SSDP", &replies);
    let mut ssdp: BTreeMap<IpAddr, (String, String)> = BTreeMap::new();
    for (_, from, m) in &replies {
        let text = String::from_utf8_lossy(m);
        let hdr = |h: &str| text.lines().find(|l| l.to_ascii_lowercase().starts_with(&format!("{h}:"))).map(|l| l[h.len() + 1..].trim().to_string()).unwrap_or_default();
        ssdp.entry(from.ip()).or_insert((hdr("server"), hdr("location")));
    }
    for (ip, (server, loc)) in &ssdp {
        println!("  {ip:<15} SERVER='{server}' LOCATION={loc}");
    }

    // ---- WS-Discovery ----
    println!("\n-- WS-Discovery Probe --");
    let s = make_socket(local);
    let probe = r#"<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope" xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery"><soap:Header><wsa:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To><wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</wsa:Action><wsa:MessageID>urn:uuid:0f5d604c-81ac-4abc-8010-51dbffad55f2</wsa:MessageID></soap:Header><soap:Body><wsd:Probe/></soap:Body></soap:Envelope>"#;
    s.send_to(probe.as_bytes(), "239.255.255.250:3702").ok();
    let replies = collect(&s, 5.0);
    report_timing("WS-Discovery", &replies);
    for (_, from, m) in replies.iter().take(10) {
        let text = String::from_utf8_lossy(m);
        let types = text.split("Types>").nth(1).map(|t| t.split('<').next().unwrap_or("").to_string()).unwrap_or_default();
        println!("  {} types='{}'", from.ip(), types);
    }
}
