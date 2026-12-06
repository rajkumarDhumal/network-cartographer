//! S6: passive capture via Npcap (managed-mode Wi-Fi): what broadcast/multicast is visible?
//! Counts frames by class and distinct foreign source MACs. Stores NO payloads.
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use etherparse::{NetSlice, SlicedPacket, TransportSlice};
use nc_spikes::*;

fn main() {
    banner("S6 passive capture (Npcap) — broadcast/multicast census");
    let secs: u64 = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(60);
    let Some(ctx) = egress_context() else { return };
    let my_mac = ctx.mac.unwrap_or_default();

    let devices = match pcap::Device::list() {
        Ok(d) => d,
        Err(e) => {
            verdict("Npcap available", false, &format!("{e}"));
            return;
        }
    };
    // Npcap device names look like \Device\NPF_{GUID}; AdapterName is the {GUID}
    let Some(dev) = devices.into_iter().find(|d| d.name.contains(&ctx.adapter_name)) else {
        verdict("Npcap device for egress adapter", false, &format!("no device matching {}", ctx.adapter_name));
        return;
    };
    println!("capturing on {} ({:?}) for {secs}s, promiscuous=OFF", dev.name, dev.desc);
    let mut cap = match pcap::Capture::from_device(dev).and_then(|c| c.promisc(false).snaplen(256).timeout(500).immediate_mode(true).open()) {
        Ok(c) => c,
        Err(e) => {
            verdict("open capture (non-admin)", false, &format!("{e}"));
            return;
        }
    };
    verdict("open capture (non-admin)", true, "ok");

    let mut classes: BTreeMap<&'static str, u64> = BTreeMap::new();
    let mut foreign_macs: BTreeSet<[u8; 6]> = BTreeSet::new();
    let mut arp_requesters: BTreeSet<[u8; 6]> = BTreeSet::new();
    let mut total = 0u64;
    let t0 = Instant::now();
    while t0.elapsed() < Duration::from_secs(secs) {
        let pkt = match cap.next_packet() {
            Ok(p) => p,
            Err(pcap::Error::TimeoutExpired) => continue,
            Err(e) => {
                println!("capture error: {e}");
                break;
            }
        };
        total += 1;
        let data = pkt.data;
        if data.len() < 14 {
            continue;
        }
        let dst = &data[0..6];
        let mut src = [0u8; 6];
        src.copy_from_slice(&data[6..12]);
        let to_me = dst == my_mac;
        let from_me = src == my_mac;
        let group = dst[0] & 1 == 1;
        if !from_me {
            foreign_macs.insert(src);
        }
        let class: &'static str = match SlicedPacket::from_ethernet(data) {
            Ok(p) => match (&p.net, &p.transport) {
                (None, _) if u16::from_be_bytes([data[12], data[13]]) == 0x0806 => {
                    if !from_me {
                        arp_requesters.insert(src);
                    }
                    "ARP"
                }
                (Some(NetSlice::Ipv6(_)), Some(TransportSlice::Icmpv6(_))) => "ICMPv6 (ND/RA/MLD)",
                (_, Some(TransportSlice::Udp(u))) => match (u.source_port(), u.destination_port()) {
                    (_, 5353) | (5353, _) => "mDNS",
                    (_, 1900) | (1900, _) => "SSDP",
                    (67, _) | (68, _) | (_, 67) | (_, 68) => "DHCP",
                    (_, 5355) | (5355, _) => "LLMNR",
                    (_, 137) | (137, _) | (_, 138) => "NetBIOS",
                    (_, 3702) | (3702, _) => "WS-Discovery",
                    (_, 53) | (53, _) => "DNS",
                    _ if group => "other UDP multicast/broadcast",
                    _ => "UDP unicast",
                },
                (_, Some(TransportSlice::Tcp(_))) => "TCP",
                (_, Some(TransportSlice::Icmpv4(_))) => "ICMPv4",
                _ => "other",
            },
            Err(_) => "unparsed",
        };
        let key: &'static str = if !group && !to_me && !from_me { "!! foreign UNICAST (should not happen)" } else { class };
        *classes.entry(key).or_default() += 1;
    }
    println!("\nframes: {total}");
    for (k, v) in &classes {
        println!("  {k:<34} {v}");
    }
    let foreign_random = foreign_macs.iter().filter(|m| mac_is_local(*m)).count();
    println!("distinct foreign source MACs: {} (randomized {})", foreign_macs.len(), foreign_random);
    println!("distinct hosts seen sending ARP: {}", arp_requesters.len());
    verdict("passive visibility of other devices", foreign_macs.len() > 1, &format!("{} foreign MACs seen in {secs}s", foreign_macs.len()));
}
