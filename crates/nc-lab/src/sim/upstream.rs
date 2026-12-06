//! Upstream observations: ICMP traceroutes (gateway + ISP path + target), STUN public IP, STUN mappings.
use chrono::{DateTime, Utc};
use nc_model::{Hop, MappingBehaviour, NatVerdict, PublicIp, Traceroute, classify_ipv4};

use super::link_rtt_ms;
use crate::rng::Rng;
use crate::truth::{LabNetwork, TruthHop, Visibility};

pub(crate) const STUN_SERVERS: [&str; 2] = ["stun.l.google.com:19302", "stun.cloudflare.com:3478"];

fn hop_of(ttl: u8, ip: Option<&str>, cum_ms: f64, vis: &Visibility, r: &mut Rng) -> Hop {
    let mut rtts = vec![];
    if ip.is_some() {
        for _ in 0..2 {
            if !r.bool(vis.loss) {
                // Same rounding as nc-observe's tracer (0.1 ms).
                rtts.push(((cum_ms + link_rtt_ms(vis, r)) * 10.0).round() / 10.0);
            }
        }
    }
    let responder = if rtts.is_empty() { None } else { ip.map(str::to_string) };
    Hop { ttl, class: responder.as_deref().and_then(|s| s.parse().ok()).map(classify_ipv4), responder, rtt_ms: rtts, asn: None, reverse_dns: None }
}

/// Traceroute to `target`: gateway, then the truth path (anonymous where `!responds`), then the target.
/// RTT per probe = cumulative path latency + the observer's link RTT sample. 1.1.1.1 is reached after the first
/// transit hop (anycast close to the ISP); 8.8.8.8 traverses all transit hops.
pub(crate) fn traceroute(net: &LabNetwork, vis: &Visibility, gw_ip: &str, target: &str, at: DateTime<Utc>, r: &mut Rng) -> Traceroute {
    let mut hops = vec![hop_of(1, Some(gw_ip), 0.0, vis, r)];
    let mut path: Vec<&TruthHop> = vec![];
    let mut transit = 0;
    for h in &net.upstream.hops {
        if h.role == "transit" {
            transit += 1;
            if target == "1.1.1.1" && transit > 1 {
                continue;
            }
        }
        path.push(h);
    }
    let mut cum = 0.0;
    for h in path {
        cum += h.added_ms;
        let ttl = hops.len() as u8 + 1;
        hops.push(hop_of(ttl, h.responds.then_some(h.ip.as_str()), cum, vis, r));
    }
    cum += 1.0 + 4.0 * r.f64();
    let ttl = hops.len() as u8 + 1;
    let mut last = hop_of(ttl, Some(target), cum, vis, r);
    if last.responder.is_none() {
        // The destination answers echo; retry once like a third probe.
        last = hop_of(ttl, Some(target), cum, vis, r);
    }
    let reached = last.responder.is_some();
    hops.push(last);
    Traceroute { target: target.into(), at, hops, reached, method: "icmp_echo_ttl".into() }
}

pub(crate) fn public_ip(net: &LabNetwork, at: DateTime<Utc>) -> PublicIp {
    PublicIp { ip: net.upstream.public_ip.clone(), source: "stun".into(), server: Some(STUN_SERVERS[0].into()), at }
}

/// STUN mapping test from one local UDP socket to two servers, consistent with the truth: endpoint-independent
/// mapping gives the same ip:port (port preserved ~40% of the time on single NAT), endpoint-dependent gives
/// different ports, and pooled CGNAT gives a different public IP for the second server.
/// Returns (local port, [(server, "ip:port")]).
pub fn stun_mappings(net: &LabNetwork, rng: &mut Rng) -> (u16, Vec<(String, String)>) {
    let up = &net.upstream;
    let local = rng.range(49152, 65535) as u16;
    let ip1 = up.public_ip.clone();
    let ip2 = if up.pooled {
        let (head, last) = ip1.rsplit_once('.').unwrap_or((ip1.as_str(), "1"));
        let l: u64 = last.parse().unwrap_or(1);
        format!("{head}.{}", (l + rng.range(1, 50)) % 254 + 1)
    } else {
        ip1.clone()
    };
    let preserve = matches!(up.verdict, NatVerdict::SingleNat | NatVerdict::NoNat) && (up.verdict == NatVerdict::NoNat || rng.bool(0.4));
    let p1 = if preserve { local } else { rng.range(1024, 65535) as u16 };
    let p2 = match up.mapping {
        MappingBehaviour::EndpointDependent => loop {
            let p = rng.range(1024, 65535) as u16;
            if p != p1 {
                break p;
            }
        },
        _ => p1,
    };
    (local, vec![(STUN_SERVERS[0].into(), format!("{ip1}:{p1}")), (STUN_SERVERS[1].into(), format!("{ip2}:{p2}"))])
}
