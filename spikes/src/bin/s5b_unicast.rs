//! S5b: unicast discovery queries to known neighbours (mDNS legacy-unicast, SSDP unicast M-SEARCH, NBNS NBSTAT).
//! Separates "devices don't answer" from "multicast replies blocked".
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use nc_spikes::*;

fn mdns_query() -> Vec<u8> {
    let mut p = vec![0x12, 0x34, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for l in ["_services", "_dns-sd", "_udp", "local"] {
        p.push(l.len() as u8);
        p.extend_from_slice(l.as_bytes());
    }
    p.extend_from_slice(&[0, 0, 12, 0, 1]);
    p
}

fn nbstat_query() -> Vec<u8> {
    let mut p = vec![0x43, 0x21, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x20];
    // encoded "*" padded with NULs (first-level encoding)
    let mut name = [0u8; 16];
    name[0] = b'*';
    for b in name {
        p.push(b'A' + (b >> 4));
        p.push(b'A' + (b & 0x0F));
    }
    p.extend_from_slice(&[0, 0x00, 0x21, 0x00, 0x01]); // NBSTAT, IN
    p
}

fn ask(local: Ipv4Addr, dst: SocketAddr, payload: &[u8], wait: f64) -> Vec<(u128, Vec<u8>)> {
    let s = UdpSocket::bind(SocketAddr::new(local.into(), 0)).unwrap();
    s.set_read_timeout(Some(Duration::from_millis(200))).ok();
    s.send_to(payload, dst).ok();
    let t0 = Instant::now();
    let mut out = vec![];
    let mut buf = [0u8; 9000];
    while t0.elapsed().as_secs_f64() < wait {
        if let Ok((n, from)) = s.recv_from(&mut buf) {
            if from.ip() == dst.ip() {
                out.push((t0.elapsed().as_millis(), buf[..n].to_vec()));
            }
        }
    }
    out
}

fn main() {
    banner("S5b unicast discovery queries to neighbours");
    let Some(ctx) = egress_context() else { return };
    let local = ctx.ipv4.unwrap();
    let targets: Vec<Ipv4Addr> = std::env::args().skip(1).filter_map(|a| a.parse().ok()).collect();
    let targets = if targets.is_empty() { vec![ctx.ipv4_gateway().unwrap()] } else { targets };
    for ip in targets {
        println!("\n{ip}");
        let r = ask(local, SocketAddr::new(ip.into(), 5353), &mdns_query(), 2.0);
        println!("  mDNS legacy-unicast: {} replies{}", r.len(), r.first().map(|x| format!(" ({} B after {} ms)", x.1.len(), x.0)).unwrap_or_default());
        let ms = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n";
        let r = ask(local, SocketAddr::new(ip.into(), 1900), ms.as_bytes(), 2.5);
        print!("  SSDP unicast M-SEARCH: {} replies", r.len());
        if let Some((_, b)) = r.first() {
            let t = String::from_utf8_lossy(b);
            let server = t.lines().find(|l| l.to_ascii_lowercase().starts_with("server:")).unwrap_or("");
            print!(" [{server}]");
        }
        println!();
        let r = ask(local, SocketAddr::new(ip.into(), 137), &nbstat_query(), 1.5);
        print!("  NBNS NBSTAT: {} replies", r.len());
        if let Some((_, b)) = r.first() {
            // names start at offset 57: count byte then 18-byte entries
            if b.len() > 57 {
                let n = b[56] as usize;
                let names: Vec<String> = (0..n)
                    .filter_map(|i| b.get(57 + i * 18..57 + i * 18 + 15))
                    .map(|s| String::from_utf8_lossy(s).trim().to_string())
                    .collect();
                print!(" names={names:?}");
            }
        }
        println!();
    }
}
