//! NAT / CGNAT / double-NAT inference with explicit confidence tiers (research note 12.4).
//!
//! Tiers: 0.95 very high · 0.85 high · 0.6 medium · 0.3 low. Evidence and alternatives are always listed;
//! the result is an *inference* about the logical path, never a statement about physical devices.
use std::net::Ipv4Addr;

use nc_model::{
    AddrClass, MappingBehaviour, NatAssessment, NatMappingTest, NatVerdict, PortAllocation, PortBlock, StunMapping, Traceroute, classify_ipv4,
};

/// Rule-set version. 0.2.0 (Phase 8 calibration): the UPnP-private-WAN branch checks the path for carrier
/// signs instead of always answering "double NAT, high"; the STUN mapping (port preservation / endpoint
/// dependence / pooling) separates CGNAT from an ISP that merely numbers its routers privately.
pub const ALGORITHM: (&str, &str) = ("nat-tiers", "0.2.1");

pub const VERY_HIGH: f64 = 0.95;
pub const HIGH: f64 = 0.85;
pub const MEDIUM: f64 = 0.6;
pub const LOW: f64 = 0.3;

#[derive(Debug, Default, Clone)]
pub struct NatInputs<'a> {
    pub observer_ip: Option<Ipv4Addr>,
    pub gateway_ip: Option<Ipv4Addr>,
    pub upnp_wan_ip: Option<Ipv4Addr>,
    pub public_ip: Option<Ipv4Addr>,
    /// A traceroute towards a public destination (first hop = gateway).
    pub trace: Option<&'a Traceroute>,
    /// STUN mapping-behaviour test (plan v1.1).
    pub mapping: Option<&'a NatMappingTest>,
}

/// Interpret a STUN mapping test (pure). Same public ip:port from both servers ⇒ endpoint-independent mapping.
pub fn interpret_mapping(local_port: u16, mappings: Vec<StunMapping>) -> NatMappingTest {
    let parsed: Vec<std::net::SocketAddrV4> = mappings.iter().filter_map(|m| m.mapped.parse().ok()).collect();
    let mut evidence = vec![];
    let behaviour = if parsed.len() < 2 {
        evidence.push(format!("Only {} STUN server(s) answered; mapping behaviour needs two.", parsed.len()));
        MappingBehaviour::Unknown
    } else if parsed.iter().all(|a| *a == parsed[0]) {
        evidence.push(format!("Both STUN servers saw the same public address {} for local UDP port {local_port}: the NAT keeps one mapping for all destinations (endpoint-independent).", parsed[0]));
        MappingBehaviour::EndpointIndependent
    } else {
        let ips_differ = parsed.iter().any(|a| a.ip() != parsed[0].ip());
        let list = mappings.iter().map(|m| format!("{} saw {}", m.server, m.mapped)).collect::<Vec<_>>().join("; ");
        if ips_differ {
            evidence.push(format!(
                "Different public IP addresses per destination ({list}): the NAT draws from an address pool, typical of carrier-grade NAT."
            ));
        } else {
            evidence.push(format!(
                "Same public IP but a different port per destination ({list}): the NAT creates a new mapping per destination (endpoint-dependent)."
            ));
        }
        MappingBehaviour::EndpointDependent
    };
    let port_preserved = parsed.first().map(|a| a.port() == local_port);
    if port_preserved == Some(true) {
        evidence.push("The public port equals the local port (port preservation), as typical home routers do when the port is free.".into());
    } else if port_preserved == Some(false) {
        evidence.push(format!("The public port differs from the local port {local_port} (port translation)."));
    }
    NatMappingTest { local_port, mappings, behaviour, port_preserved, evidence, port_block: None }
}

/// Classify how the NAT allocates public ports from a fresh-socket probe (Phase 9, spike X2).
/// Rules: ≥ 80 % port-preserving ⇒ Preserving; ≥ 60 % of consecutive deltas in 1..=4 ⇒ Sequential;
/// otherwise a span < 4096 over ≥ 10 samples ⇒ RandomInBlock (per-subscriber block: carrier-grade NAT);
/// else Random. The block-size estimate corrects the observed span for sampling: span × (n+1)/(n−1).
pub fn classify_port_block(samples: &[(u16, std::net::SocketAddrV4)]) -> Option<PortBlock> {
    let n = samples.len();
    if n < 5 {
        return None;
    }
    let ports: Vec<u16> = samples.iter().map(|(_, m)| m.port()).collect();
    let min_port = *ports.iter().min()?;
    let max_port = *ports.iter().max()?;
    let mut ips: Vec<Ipv4Addr> = samples.iter().map(|(_, m)| *m.ip()).collect();
    ips.sort_unstable();
    ips.dedup();
    let preserved = samples.iter().filter(|(l, m)| *l == m.port()).count();
    let deltas: Vec<i32> = ports.windows(2).map(|w| i32::from(w[1]) - i32::from(w[0])).collect();
    let small_steps = deltas.iter().filter(|d| (1..=4).contains(*d)).count();
    let span = u32::from(max_port - min_port);
    let mut evidence = vec![format!("{n} fresh sockets mapped to public ports {min_port}–{max_port} ({} public IP(s)).", ips.len())];
    let (allocation, estimated_block, subscribers) = if preserved * 10 >= n * 8 {
        evidence.push(format!("{preserved}/{n} kept their local port: the NAT preserves ports, typical of a home router."));
        (PortAllocation::Preserving, None, None)
    } else if !deltas.is_empty() && small_steps * 10 >= deltas.len() * 6 {
        evidence.push(format!("{small_steps}/{} consecutive mappings stepped by 1–4: sequential allocation.", deltas.len()));
        (PortAllocation::Sequential, None, None)
    } else if n >= 10 && span < 4096 {
        let est = (span as f64 * (n as f64 + 1.0) / (n as f64 - 1.0)).round() as u32;
        let subs = (64_512 / est.max(1)).max(1);
        evidence.push(format!(
            "Ports are random but confined to a ~{est}-port range: a fixed per-subscriber port block, the footprint of carrier-grade NAT. Up to ~{subs} subscribers could share one public IP (upper estimate)."
        ));
        (PortAllocation::RandomInBlock, Some(est), Some(subs))
    } else {
        evidence.push(format!("Ports are spread over {span} values with no pattern: random allocation."));
        (PortAllocation::Random, None, None)
    };
    Some(PortBlock {
        samples: n as u32,
        min_port,
        max_port,
        allocation,
        estimated_block,
        subscribers_per_ip_max: subscribers,
        distinct_public_ips: ips.len() as u32,
        evidence,
    })
}

/// The mapping test saw different public IPs for different destinations (address pooling).
fn pooled_addresses(m: Option<&NatMappingTest>) -> bool {
    m.is_some_and(|m| {
        let ips: Vec<&str> = m.mappings.iter().filter_map(|x| x.mapped.split(':').next()).collect();
        ips.len() >= 2 && ips.iter().any(|i| *i != ips[0])
    })
}

fn min_rtt(h: &nc_model::Hop) -> Option<f64> {
    h.rtt_ms.iter().copied().fold(None, |m, x| Some(m.map_or(x, |m: f64| m.min(x))))
}

/// What the STUN mapping says about who translates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MappingHint {
    /// Pooled IPs, endpoint-dependent mapping or port translation: typical of carrier-grade NAT.
    CarrierLike,
    /// Endpoint-independent and port-preserving, one public IP: typical of a home router being the NAT.
    HomeLike,
    Unknown,
}

fn mapping_hint(m: Option<&NatMappingTest>) -> MappingHint {
    let Some(m) = m else { return MappingHint::Unknown };
    let block = m.port_block.as_ref().map(|b| b.allocation);
    if block == Some(PortAllocation::RandomInBlock) {
        return MappingHint::CarrierLike;
    }
    if block == Some(PortAllocation::Preserving) && m.behaviour != MappingBehaviour::EndpointDependent && !pooled_addresses(Some(m)) {
        return MappingHint::HomeLike;
    }
    if pooled_addresses(Some(m)) || m.behaviour == MappingBehaviour::EndpointDependent || m.port_preserved == Some(false) {
        MappingHint::CarrierLike
    } else if m.behaviour == MappingBehaviour::EndpointIndependent && m.port_preserved == Some(true) {
        MappingHint::HomeLike
    } else {
        MappingHint::Unknown
    }
}

/// Independent signs read from the path beyond the gateway (private hops only).
struct PathSigns {
    isp: u8,
    home: u8,
    evidence: Vec<String>,
}

/// Weigh path signs for the first private hops after the gateway. None when the path shows no private hop.
fn path_signs(i: &NatInputs, t: &Traceroute) -> Option<PathSigns> {
    let hops: Vec<&nc_model::Hop> = t.hops.iter().collect();
    let gw_hop = hops.first().filter(|h| {
        h.responder.as_deref().and_then(|r| r.parse::<Ipv4Addr>().ok())
            == i.gateway_ip.or_else(|| h.responder.as_deref().and_then(|r| r.parse().ok()))
    });
    let beyond: Vec<(&nc_model::Hop, Ipv4Addr)> =
        hops.iter().skip(1).filter_map(|h| h.responder.as_deref().and_then(|r| r.parse::<Ipv4Addr>().ok()).map(|ip| (*h, ip))).collect();
    let before_public: Vec<&(&nc_model::Hop, Ipv4Addr)> = beyond.iter().take_while(|(_, ip)| classify_ipv4(*ip) != AddrClass::Public).collect();
    let (h2, ip2) = before_public.first().filter(|(_, ip)| classify_ipv4(*ip) == AddrClass::Private).map(|x| (x.0, x.1))?;
    let mut s = PathSigns { isp: 0, home: 0, evidence: vec![] };
    let privates: Vec<String> =
        before_public.iter().filter(|(_, ip)| classify_ipv4(*ip) == AddrClass::Private).map(|(h, ip)| format!("hop {} {ip}", h.ttl)).collect();
    s.evidence.push(format!("After your gateway the path continues through private (RFC 1918) addresses: {}.", privates.join(", ")));
    match (gw_hop.and_then(|h| min_rtt(h)), min_rtt(h2)) {
        (Some(a), Some(b)) if b - a >= 3.0 => {
            s.isp += 1;
            s.evidence.push(format!(
                "Hop {} answers {:.1} ms later than your gateway, typical of ISP equipment rather than a box on your LAN.",
                h2.ttl,
                b - a
            ));
        }
        (Some(a), Some(b)) if b - a < 1.5 => {
            s.home += 1;
            s.evidence.push(format!("Hop {} answers only {:.1} ms after your gateway, as a device on the same premises would.", h2.ttl, b - a));
        }
        (Some(a), Some(b)) => {
            s.evidence.push(format!("Hop {} answers {:.1} ms after your gateway: neither clearly local nor clearly remote.", h2.ttl, b - a))
        }
        _ => {}
    }
    let private_ips: Vec<Ipv4Addr> = before_public.iter().filter(|(_, ip)| classify_ipv4(*ip) == AddrClass::Private).map(|(_, ip)| *ip).collect();
    let mut blocks: Vec<[u8; 2]> = private_ips.iter().map(|ip| [ip.octets()[0], ip.octets()[1]]).collect();
    blocks.sort_unstable();
    blocks.dedup();
    if blocks.len() >= 2 {
        s.isp += 1;
        s.evidence.push(format!(
            "The private hops span {} different /16 blocks, which looks like a routed carrier network rather than one home box.",
            blocks.len()
        ));
    } else if private_ips.len() == 1 {
        s.home += 1;
    }
    let benchmark: Vec<String> =
        before_public.iter().filter(|(_, ip)| classify_ipv4(*ip) == AddrClass::Benchmark).map(|(_, ip)| ip.to_string()).collect();
    if !benchmark.is_empty() {
        s.isp += 1;
        s.evidence.push(format!(
            "ISP hops use the 198.18.0.0/15 benchmarking range ({}), a sign of large carrier-internal addressing.",
            benchmark.join(", ")
        ));
    }
    if ip2.octets()[0] == 192 && ip2.octets()[1] == 168 {
        s.home += 1;
        s.evidence.push(format!("Hop {} ({ip2}) uses 192.168/16, the usual range of home routers and modems.", h2.ttl));
    }
    Some(s)
}

pub fn assess(i: &NatInputs) -> NatAssessment {
    let mut a = assess_inner(i);
    if let Some(m) = i.mapping {
        a.evidence.extend(m.evidence.iter().map(|e| format!("STUN mapping test: {e}")));
    }
    a
}

fn assess_inner(i: &NatInputs) -> NatAssessment {
    let mut ev: Vec<String> = vec![];
    let mut alt: Vec<String> = vec![];
    let done = |verdict, confidence, ev: Vec<String>, alt: Vec<String>| NatAssessment { verdict, confidence, evidence: ev, alternatives: alt };

    let Some(me) = i.observer_ip else {
        return done(NatVerdict::Inconclusive, LOW, vec!["No local IPv4 address observed.".into()], vec![]);
    };
    if let Some(p) = i.public_ip {
        ev.push(format!("Public address seen by the STUN server: {p}."));
    }
    // 1. Our own address is public.
    if classify_ipv4(me) == AddrClass::Public {
        if i.public_ip == Some(me) {
            ev.push(format!("This computer's address {me} is public and equals the address the internet sees."));
            return done(NatVerdict::NoNat, VERY_HIGH, ev, alt);
        }
        ev.push(format!("This computer's address {me} is public but the internet sees a different address."));
        return done(NatVerdict::Inconclusive, LOW, ev, vec!["A NAT/proxy with a public inside range".into()]);
    }
    ev.push(format!("This computer has a private address ({me}), so at least one NAT translates it."));

    // 2. Router WAN address via UPnP IGD (strongest evidence).
    if let Some(wan) = i.upnp_wan_ip {
        match classify_ipv4(wan) {
            AddrClass::Cgnat => {
                ev.push(format!(
                    "The router reports its internet-side (WAN) address {wan}, inside 100.64.0.0/10 (RFC 6598 shared space for carrier-grade NAT)."
                ));
                return done(NatVerdict::Cgnat, VERY_HIGH, ev, alt);
            }
            AddrClass::Private => {
                ev.push(format!("The router reports a private WAN address {wan}: another NAT sits upstream of your router."));
                // v0.2.0: whose NAT is it? A second box at home and an ISP's CGNAT on RFC 1918 space both
                // give a private WAN; the path and the STUN mapping tell them apart (Phase 8 calibration).
                let signs = i.trace.and_then(|t| path_signs(i, t));
                let mut isp = signs.as_ref().map_or(0, |s| s.isp);
                let home = signs.as_ref().map_or(0, |s| s.home);
                if let Some(s) = signs {
                    ev.extend(s.evidence);
                }
                if mapping_hint(i.mapping) == MappingHint::CarrierLike {
                    isp += 1;
                }
                return if home > isp {
                    alt.push("The upstream NAT is the ISP's carrier-grade NAT using private (RFC 1918) space.".into());
                    done(NatVerdict::DoubleNat, HIGH, ev, alt)
                } else if isp > home {
                    alt.push("Double NAT: a second router/modem at home.".into());
                    done(NatVerdict::Cgnat, MEDIUM, ev, alt)
                } else {
                    alt.push("The upstream NAT is the ISP's carrier-grade NAT using private (RFC 1918) space.".into());
                    done(NatVerdict::DoubleNat, MEDIUM, ev, alt)
                };
            }
            AddrClass::Public => {
                ev.push(format!("The router reports a public WAN address {wan}."));
                return match i.public_ip {
                    Some(p) if p == wan => {
                        ev.push("It matches the public address seen from the internet: your router performs the only NAT.".into());
                        done(NatVerdict::SingleNat, VERY_HIGH, ev, alt)
                    }
                    Some(p) => {
                        ev.push(format!("But the internet sees {p}: something beyond the router translates again (or a VPN/proxy is active)."));
                        alt.push("A VPN or proxy on this computer".into());
                        done(NatVerdict::Inconclusive, LOW, ev, alt)
                    }
                    None => done(NatVerdict::SingleNat, HIGH, ev, vec!["Without a public-IP check an upstream NAT can't be fully excluded.".into()]),
                };
            }
            _ => {}
        }
    } else {
        ev.push("The router did not report its WAN address (UPnP IGD unavailable), so the path is judged from traceroute.".into());
    }

    // 3. Traceroute evidence.
    let Some(t) = i.trace else {
        if pooled_addresses(i.mapping) {
            return done(NatVerdict::Cgnat, LOW, ev, vec!["A multi-WAN router or load-balanced proxy.".into()]);
        }
        return done(NatVerdict::Inconclusive, LOW, ev, vec!["Single NAT, double NAT or carrier-grade NAT are all possible.".into()]);
    };
    let hops: Vec<&nc_model::Hop> = t.hops.iter().collect();
    let beyond: Vec<(&nc_model::Hop, Ipv4Addr)> =
        hops.iter().skip(1).filter_map(|h| h.responder.as_deref().and_then(|r| r.parse::<Ipv4Addr>().ok()).map(|ip| (*h, ip))).collect();
    let before_public: Vec<&(&nc_model::Hop, Ipv4Addr)> = beyond.iter().take_while(|(_, ip)| classify_ipv4(*ip) != AddrClass::Public).collect();

    if let Some((h, ip)) = before_public.iter().find(|(_, ip)| classify_ipv4(*ip) == AddrClass::Cgnat) {
        ev.push(format!("Hop {} ({ip}) is inside 100.64.0.0/10, the address space reserved for carrier-grade NAT.", h.ttl));
        alt.push("An ISP using 100.64/10 internally without NAT (uncommon).".into());
        return done(NatVerdict::Cgnat, HIGH, ev, alt);
    }
    match path_signs(i, t) {
        Some(s) => {
            // Weigh independent signs instead of a single RTT cut-off (Wi-Fi jitter makes the delta noisy).
            let (mut isp, home) = (s.isp, s.home);
            ev.extend(s.evidence);
            let hint = mapping_hint(i.mapping);
            if pooled_addresses(i.mapping) {
                isp += 1;
            }
            if isp > home {
                // A carrier-looking path proves only that the ISP numbers its routers privately. Whether the
                // ISP also translates shows in the mapping: a port-preserving, endpoint-independent single
                // public IP is what a home router alone produces (v0.2.0).
                if hint == MappingHint::HomeLike {
                    ev.push("But the STUN mapping is endpoint-independent and keeps the port, as a home router alone would: the ISP may simply number its routers privately without translating.".into());
                    alt.push("Carrier-grade NAT that preserves ports".into());
                    alt.push("Your router is the only NAT; the ISP's routers just use private addresses".into());
                    done(NatVerdict::Inconclusive, LOW, ev, alt)
                } else {
                    alt.push("Double NAT: a second router/modem at home.".into());
                    alt.push("ISP routers numbered with private addresses but no extra NAT.".into());
                    done(NatVerdict::Cgnat, MEDIUM, ev, alt)
                }
            } else if home > isp {
                alt.push("ISP carrier-grade NAT using private addresses close to you.".into());
                done(NatVerdict::DoubleNat, MEDIUM, ev, alt)
            } else {
                alt.push("Double NAT at home".into());
                alt.push("Carrier-grade NAT using private space".into());
                done(NatVerdict::Inconclusive, LOW, ev, alt)
            }
        }
        None => {
            if beyond.first().is_some_and(|(_, ip)| classify_ipv4(*ip) == AddrClass::Public) {
                ev.push("The first hop after your gateway already has a public address.".into());
                alt.push("An upstream NAT that does not answer traceroute (anonymous hops).".into());
                done(NatVerdict::SingleNat, MEDIUM, ev, alt)
            } else {
                ev.push("No responding hops beyond the gateway; the upstream path is hidden.".into());
                done(NatVerdict::Inconclusive, LOW, ev, vec!["Single NAT".into(), "Double NAT".into(), "Carrier-grade NAT".into()])
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use nc_model::Hop;

    fn hop(ttl: u8, ip: Option<&str>, rtt: f64) -> Hop {
        Hop {
            ttl,
            responder: ip.map(str::to_owned),
            rtt_ms: if ip.is_some() { vec![rtt] } else { vec![] },
            class: None,
            asn: None,
            reverse_dns: None,
        }
    }
    fn trace(h: Vec<Hop>) -> Traceroute {
        Traceroute { target: "8.8.8.8".into(), at: Utc::now(), hops: h, reached: true, method: "icmp_echo_ttl".into() }
    }
    fn ip(s: &str) -> Option<Ipv4Addr> {
        s.parse().ok()
    }

    #[test]
    fn upnp_cgnat_is_very_high() {
        let a = assess(&NatInputs { observer_ip: ip("192.168.1.34"), upnp_wan_ip: ip("100.72.1.2"), ..Default::default() });
        assert_eq!((a.verdict, a.confidence), (NatVerdict::Cgnat, VERY_HIGH));
    }

    #[test]
    fn upnp_public_matching_stun_is_single_nat() {
        let a = assess(&NatInputs {
            observer_ip: ip("192.168.1.34"),
            upnp_wan_ip: ip("203.0.113.5"),
            public_ip: ip("203.0.113.5"),
            ..Default::default()
        });
        assert_eq!((a.verdict, a.confidence), (NatVerdict::SingleNat, VERY_HIGH));
    }

    #[test]
    fn upnp_private_needs_corroboration_v0_2() {
        // No path evidence: double NAT, but only medium (v0.1 said high and was wrong for CGNAT on RFC 1918).
        let a = assess(&NatInputs { observer_ip: ip("192.168.1.34"), upnp_wan_ip: ip("192.168.0.10"), ..Default::default() });
        assert_eq!((a.verdict, a.confidence), (NatVerdict::DoubleNat, MEDIUM));
        assert!(!a.alternatives.is_empty());
        // A fast 192.168 second hop corroborates a second box at home: high.
        let home = trace(vec![hop(1, Some("192.168.1.1"), 2.0), hop(2, Some("192.168.0.1"), 2.6), hop(3, Some("203.0.113.1"), 9.0)]);
        let a = assess(&NatInputs {
            observer_ip: ip("192.168.1.34"),
            gateway_ip: ip("192.168.1.1"),
            upnp_wan_ip: ip("192.168.0.10"),
            trace: Some(&home),
            ..Default::default()
        });
        assert_eq!((a.verdict, a.confidence), (NatVerdict::DoubleNat, HIGH));
        // Carrier-looking path behind a private WAN: CGNAT, medium.
        let carrier = trace(vec![
            hop(1, Some("192.168.1.1"), 2.0),
            hop(2, Some("10.20.0.1"), 9.0),
            hop(3, Some("10.99.4.1"), 11.0),
            hop(4, Some("203.0.113.1"), 14.0),
        ]);
        let a = assess(&NatInputs {
            observer_ip: ip("192.168.1.34"),
            gateway_ip: ip("192.168.1.1"),
            upnp_wan_ip: ip("10.20.5.6"),
            trace: Some(&carrier),
            ..Default::default()
        });
        assert_eq!((a.verdict, a.confidence), (NatVerdict::Cgnat, MEDIUM));
    }

    #[test]
    fn port_block_classification() {
        use std::net::SocketAddrV4;
        let pub_ip = Ipv4Addr::new(203, 0, 113, 5);
        // Live shape (spike X2): random inside 57537–57981, never preserved.
        let ports = [57540u16, 57801, 57622, 57977, 57555, 57700, 57610, 57899, 57538, 57950, 57660, 57720];
        let s: Vec<(u16, SocketAddrV4)> = ports.iter().enumerate().map(|(i, p)| (50_000 + i as u16, SocketAddrV4::new(pub_ip, *p))).collect();
        let b = classify_port_block(&s).unwrap();
        assert_eq!(b.allocation, PortAllocation::RandomInBlock);
        // span 439 × 13/11 ≈ 519 → 64512/519 = 124 subscribers.
        assert_eq!(b.estimated_block, Some(519));
        assert_eq!(b.subscribers_per_ip_max, Some(124));
        let pres: Vec<(u16, SocketAddrV4)> = (0..10).map(|i| (40_000 + i, SocketAddrV4::new(pub_ip, 40_000 + i))).collect();
        assert_eq!(classify_port_block(&pres).unwrap().allocation, PortAllocation::Preserving);
        let seq: Vec<(u16, SocketAddrV4)> = (0..10).map(|i| (50_000 + i * 7, SocketAddrV4::new(pub_ip, 1024 + i))).collect();
        assert_eq!(classify_port_block(&seq).unwrap().allocation, PortAllocation::Sequential);
        assert!(classify_port_block(&s[..3]).is_none());
    }

    #[test]
    fn random_port_block_is_a_carrier_sign() {
        use std::net::SocketAddrV4;
        let m = |s: &str, a: &str| StunMapping { server: s.into(), mapped: a.into() };
        // Mapping looks home-like (EIM, preserved) but the port-block probe shows a per-subscriber block.
        let mut eim = interpret_mapping(50000, vec![m("a", "203.0.113.5:50000"), m("b", "203.0.113.5:50000")]);
        let ports = [57540u16, 57801, 57622, 57977, 57555, 57700, 57610, 57899, 57538, 57950, 57660, 57720];
        let s: Vec<(u16, SocketAddrV4)> =
            ports.iter().enumerate().map(|(i, p)| (50_000 + i as u16, SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 5), *p))).collect();
        eim.port_block = classify_port_block(&s);
        let t = trace(vec![
            hop(1, Some("192.168.1.1"), 2.0),
            hop(2, Some("10.20.0.1"), 9.0),
            hop(3, Some("10.99.4.1"), 11.0),
            hop(4, Some("203.0.113.1"), 14.0),
        ]);
        let a = assess(&NatInputs {
            observer_ip: ip("192.168.1.34"),
            gateway_ip: ip("192.168.1.1"),
            trace: Some(&t),
            mapping: Some(&eim),
            ..Default::default()
        });
        assert_eq!((a.verdict, a.confidence), (NatVerdict::Cgnat, MEDIUM));
    }

    #[test]
    fn home_like_mapping_turns_carrier_path_into_inconclusive() {
        // ISP numbers its routers privately; the STUN mapping looks like a lone home router.
        let m = |s: &str, a: &str| StunMapping { server: s.into(), mapped: a.into() };
        let eim = interpret_mapping(50000, vec![m("a", "203.0.113.5:50000"), m("b", "203.0.113.5:50000")]);
        let t = trace(vec![
            hop(1, Some("192.168.1.1"), 2.0),
            hop(2, Some("10.20.0.1"), 9.0),
            hop(3, Some("10.99.4.1"), 11.0),
            hop(4, Some("203.0.113.1"), 14.0),
        ]);
        let a = assess(&NatInputs {
            observer_ip: ip("192.168.1.34"),
            gateway_ip: ip("192.168.1.1"),
            trace: Some(&t),
            mapping: Some(&eim),
            ..Default::default()
        });
        assert_eq!((a.verdict, a.confidence), (NatVerdict::Inconclusive, LOW));
        // Same path with a carrier-like mapping stays CGNAT.
        let edm = interpret_mapping(50000, vec![m("a", "203.0.113.5:1024"), m("b", "203.0.113.5:1025")]);
        let a = assess(&NatInputs {
            observer_ip: ip("192.168.1.34"),
            gateway_ip: ip("192.168.1.1"),
            trace: Some(&t),
            mapping: Some(&edm),
            ..Default::default()
        });
        assert_eq!((a.verdict, a.confidence), (NatVerdict::Cgnat, MEDIUM));
    }

    #[test]
    fn traceroute_cgnat_range_is_high() {
        let t = trace(vec![hop(1, Some("192.168.1.1"), 2.0), hop(2, Some("100.64.0.1"), 9.0), hop(3, Some("8.8.8.8"), 20.0)]);
        let a = assess(&NatInputs { observer_ip: ip("192.168.1.34"), gateway_ip: ip("192.168.1.1"), trace: Some(&t), ..Default::default() });
        assert_eq!((a.verdict, a.confidence), (NatVerdict::Cgnat, HIGH));
    }

    #[test]
    fn this_home_network_shape_is_medium_cgnat() {
        // Phase 0 shape: gateway, 10.x ISP hops ~5+ ms later, '*', 198.19.x, public.
        let t = trace(vec![
            hop(1, Some("192.168.1.1"), 6.0),
            hop(2, Some("10.174.0.1"), 11.0),
            hop(3, Some("10.127.45.23"), 17.0),
            hop(4, None, 0.0),
            hop(5, Some("198.19.76.6"), 24.0),
            hop(6, Some("142.250.174.198"), 24.0),
        ]);
        let a = assess(&NatInputs {
            observer_ip: ip("192.168.1.34"),
            gateway_ip: ip("192.168.1.1"),
            public_ip: ip("49.36.1.2"),
            trace: Some(&t),
            ..Default::default()
        });
        assert_eq!((a.verdict, a.confidence), (NatVerdict::Cgnat, MEDIUM));
        assert!(a.evidence.iter().any(|e| e.contains("198.18.0.0/15")));
        assert!(a.alternatives.iter().any(|x| x.contains("Double NAT")));
    }

    #[test]
    fn live_trace_small_delta_but_carrier_signs_is_cgnat() {
        // 2026-12-05 live run: hop 2 only 2.4 ms after the gateway, but two private /16s and 198.19.x follow.
        let t = trace(vec![
            hop(1, Some("192.168.1.1"), 2.6),
            hop(2, Some("10.174.0.1"), 5.0),
            hop(3, Some("10.127.45.23"), 4.0),
            hop(4, None, 0.0),
            hop(5, Some("198.19.76.6"), 28.1),
            hop(6, Some("142.250.174.198"), 22.1),
        ]);
        let a = assess(&NatInputs {
            observer_ip: ip("192.168.1.34"),
            gateway_ip: ip("192.168.1.1"),
            public_ip: ip("103.172.202.101"),
            trace: Some(&t),
            ..Default::default()
        });
        assert_eq!((a.verdict, a.confidence), (NatVerdict::Cgnat, MEDIUM));
    }

    #[test]
    fn mapping_interpretation() {
        let m = |s: &str, a: &str| StunMapping { server: s.into(), mapped: a.into() };
        let eim = interpret_mapping(50000, vec![m("a", "203.0.113.5:50000"), m("b", "203.0.113.5:50000")]);
        assert_eq!((eim.behaviour, eim.port_preserved), (MappingBehaviour::EndpointIndependent, Some(true)));
        let edm = interpret_mapping(50000, vec![m("a", "203.0.113.5:1024"), m("b", "203.0.113.5:1025")]);
        assert_eq!((edm.behaviour, edm.port_preserved), (MappingBehaviour::EndpointDependent, Some(false)));
        assert_eq!(interpret_mapping(1, vec![m("a", "203.0.113.5:1")]).behaviour, MappingBehaviour::Unknown);
    }

    #[test]
    fn pooled_public_addresses_tip_a_tie_to_cgnat() {
        let m = |s: &str, a: &str| StunMapping { server: s.into(), mapped: a.into() };
        let pooled = interpret_mapping(5, vec![m("a", "203.0.113.5:7"), m("b", "203.0.113.9:8")]);
        // Same ambiguous trace as below (tie), plus pooling → carrier sign wins.
        let t = trace(vec![
            hop(1, Some("192.168.1.1"), 2.0),
            hop(2, Some("10.0.0.1"), 4.0),
            hop(3, Some("198.18.0.9"), 9.0),
            hop(4, Some("203.0.113.1"), 12.0),
        ]);
        let a = assess(&NatInputs {
            observer_ip: ip("192.168.1.34"),
            gateway_ip: ip("192.168.1.1"),
            trace: Some(&t),
            mapping: Some(&pooled),
            ..Default::default()
        });
        assert_eq!((a.verdict, a.confidence), (NatVerdict::Cgnat, MEDIUM));
        assert!(a.evidence.iter().any(|e| e.starts_with("STUN mapping test:")));
    }

    #[test]
    fn ambiguous_single_private_hop_is_inconclusive() {
        let t = trace(vec![
            hop(1, Some("192.168.1.1"), 2.0),
            hop(2, Some("10.0.0.1"), 4.0),
            hop(3, Some("198.18.0.9"), 9.0),
            hop(4, Some("203.0.113.1"), 12.0),
        ]);
        let a = assess(&NatInputs { observer_ip: ip("192.168.1.34"), gateway_ip: ip("192.168.1.1"), trace: Some(&t), ..Default::default() });
        assert_eq!((a.verdict, a.confidence), (NatVerdict::Inconclusive, LOW));
    }

    #[test]
    fn second_router_at_home_is_medium_double_nat() {
        let t = trace(vec![hop(1, Some("192.168.1.1"), 2.0), hop(2, Some("192.168.0.1"), 3.0), hop(3, Some("203.0.113.1"), 9.0)]);
        let a = assess(&NatInputs { observer_ip: ip("192.168.1.34"), gateway_ip: ip("192.168.1.1"), trace: Some(&t), ..Default::default() });
        assert_eq!((a.verdict, a.confidence), (NatVerdict::DoubleNat, MEDIUM));
    }

    #[test]
    fn public_second_hop_is_medium_single_nat() {
        let t = trace(vec![hop(1, Some("192.168.1.1"), 2.0), hop(2, Some("203.0.113.1"), 9.0)]);
        let a = assess(&NatInputs { observer_ip: ip("192.168.1.34"), gateway_ip: ip("192.168.1.1"), trace: Some(&t), ..Default::default() });
        assert_eq!((a.verdict, a.confidence), (NatVerdict::SingleNat, MEDIUM));
    }

    #[test]
    fn nothing_known_is_inconclusive_low() {
        let a = assess(&NatInputs { observer_ip: ip("192.168.1.34"), ..Default::default() });
        assert_eq!((a.verdict, a.confidence), (NatVerdict::Inconclusive, LOW));
    }

    #[test]
    fn public_host_without_nat() {
        let a = assess(&NatInputs { observer_ip: ip("203.0.113.7"), public_ip: ip("203.0.113.7"), ..Default::default() });
        assert_eq!(a.verdict, NatVerdict::NoNat);
    }
}
