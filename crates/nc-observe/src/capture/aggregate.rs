//! Per-window aggregation (Phase 7): frames → flows, band totals, broadcast census, DNS/DHCP/RA/ARP observations
//! and passive sightings. Pure and bounded: every table has a cap, and overflow is counted in the totals only.
//!
//! Only parsed header fields and whitelisted metadata (see `parse`) reach the output. No payload bytes.
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use chrono::{DateTime, TimeDelta, Utc};
use nc_model::{
    AnnounceProtocol, ArpIntent, ArpObservation, BroadcastCensus, BroadcastSender, Counter, DeviceServices, DhcpObservation, DnsObservation,
    FlowRecord, FlowWindow, OfferedService, RouterAdvert, ServiceCensus, SoughtService, TrafficTotals,
};

use super::parse::{ArpKind, ArpMsg, Band, DhcpMsg, DnsMsg, Event, L2, NdpMsg, Parsed, TCP_FIN, TCP_RST, TCP_SYN, dns, is_local_ip, parse_frame};
use super::{Frame, LocalIdentity, PassiveSighting};
use crate::mac_str;

pub const MAX_FLOWS: usize = 5_000;
pub const MAX_SENDERS: usize = 1_000;
pub const MAX_ARP_INTENTS: usize = 2_000;
pub const MAX_DNS: usize = 2_000;
pub const MAX_DNS_PENDING: usize = 4_096;
pub const MAX_DHCP: usize = 500;
pub const MAX_RA: usize = 200;
pub const MAX_ARP: usize = 2_000;
pub const MAX_SIGHTINGS: usize = 1_000;
/// Distinct `by_protocol` labels per window; further labels count under "other".
pub const MAX_PROTOCOL_LABELS: usize = 64;
/// Unanswered DNS queries are emitted (rcode None) once older than this.
pub const DNS_TIMEOUT: TimeDelta = TimeDelta::seconds(5);
const MAX_NAMES: usize = 16;
const MAX_SERVICES: usize = 16;
/// Senders in the service census per window.
pub const MAX_SVC_DEVICES: usize = 1_000;
/// Per sender and window: offered services (deduplicated by protocol + type + instance).
pub const MAX_OFFERS: usize = 32;
/// Per sender and window: sought service types (deduplicated by protocol + type, counted).
pub const MAX_SEEKS: usize = 32;
/// Per sender and window: multicast groups joined.
pub const MAX_GROUPS: usize = 32;
/// Per sender: IPv6 addresses tied to its MAC.
pub const MAX_IPV6: usize = 8;
/// Service type recorded for a WS-Discovery Probe without `<Types>` (probe for anything).
pub const WSD_ANY: &str = "wsd:all";

/// Everything one flush produces.
#[derive(Debug, Clone, PartialEq)]
pub struct WindowOutput {
    pub window: FlowWindow,
    pub census: BroadcastCensus,
    pub dns: Vec<DnsObservation>,
    pub dhcp: Vec<DhcpObservation>,
    pub ra: Vec<RouterAdvert>,
    pub arp: Vec<ArpObservation>,
    pub sightings: Vec<PassiveSighting>,
    /// Per-sender offered/sought services, IPv6 addresses, multicast groups and chatter (LAN insight).
    pub services: nc_model::ServiceCensus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    proto: u8,
    local: IpAddr,
    lport: u16,
    remote: IpAddr,
    rport: u16,
}

#[derive(Debug, Clone)]
struct FlowAcc {
    first: DateTime<Utc>,
    last: DateTime<Utc>,
    packets_out: u64,
    packets_in: u64,
    bytes_out: u64,
    bytes_in: u64,
    syn: bool,
    fin_rst: bool,
}

#[derive(Debug, Clone)]
struct SenderAcc {
    ip: Option<Ipv4Addr>,
    protocols: BTreeSet<&'static str>,
    packets: u64,
    first: DateTime<Utc>,
    last: DateTime<Utc>,
    names: Vec<String>,
}

#[derive(Debug, Clone, Default)]
struct SightAcc {
    at: Option<DateTime<Utc>>,
    ipv4: Option<Ipv4Addr>,
    names: Vec<String>,
    protocols: BTreeSet<&'static str>,
    vendor_class: Option<String>,
    fingerprint: Option<String>,
    hostname: Option<String>,
    services: Vec<String>,
    ssdp_server: Option<String>,
    /// (rank, value): lower rank wins (TXT md < model < usb_mdl < product < SSDP SERVER product token).
    model: Option<(u8, String)>,
    friendly_name: Option<String>,
    /// (rank, value): usb_mfg < manufacturer.
    manufacturer: Option<(u8, String)>,
    /// IPP TXT "ty" (same key the active mDNS enrichment uses).
    printer_model: Option<String>,
}

impl SightAcc {
    fn ranked(slot: &mut Option<(u8, String)>, rank: u8, v: &str) {
        let v = v.trim().trim_start_matches('(').trim_end_matches(')').trim();
        if !v.is_empty() && slot.as_ref().is_none_or(|(r, _)| rank < *r) {
            *slot = Some((rank, v.to_string()));
        }
    }

    /// Model / friendly name / manufacturer from whitelisted (already filtered) TXT keys.
    fn apply_txt(&mut self, txt: &BTreeMap<String, String>) {
        for (k, v) in txt {
            match k.as_str() {
                "md" => Self::ranked(&mut self.model, 0, v),
                "model" => Self::ranked(&mut self.model, 1, v),
                "usb_mdl" => Self::ranked(&mut self.model, 2, v),
                "product" => Self::ranked(&mut self.model, 3, v),
                "usb_mfg" => Self::ranked(&mut self.manufacturer, 0, v),
                "manufacturer" => Self::ranked(&mut self.manufacturer, 1, v),
                "fn" => {
                    self.friendly_name.get_or_insert_with(|| v.clone());
                }
                "ty" => {
                    self.printer_model.get_or_insert_with(|| v.clone());
                }
                _ => {}
            }
        }
    }
}

/// Generic UPnP stack names that say nothing about the product.
const GENERIC_UPNP: &[&str] = &["upnp-device-host", "portable", "sdk", "miniupnpd", "libupnp", "intel_sdk_for_upnp_devices", "dlnadoc", "upnp"];

/// Product token of an SSDP SERVER header ("OS/ver UPnP/1.0 product/ver"): "Linux/4.9 UPnP/1.0 Roku/12" → "Roku".
/// None when there is no token after "UPnP/x" or it is a generic UPnP stack.
fn server_product(server: &str) -> Option<String> {
    let tokens: Vec<&str> = server.split([' ', ',']).filter(|t| !t.is_empty()).take(16).collect();
    let i = tokens.iter().position(|t| t.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("upnp/")))?;
    let name = tokens.get(i + 1)?.split('/').next()?.trim();
    let lower = name.to_ascii_lowercase();
    let ok = name.len() >= 2
        && name.chars().any(|c| c.is_ascii_alphabetic())
        && !GENERIC_UPNP.contains(&lower.as_str())
        && !super::parse::looks_like_identifier(name);
    ok.then(|| name.chars().take(64).collect())
}

/// Per-sender service census accumulator (one window).
#[derive(Debug, Clone, Default)]
struct SvcAcc {
    ipv4: Option<Ipv4Addr>,
    ipv6: Vec<Ipv6Addr>,
    names: Vec<String>,
    offers: Vec<OfferedService>,
    seeks: Vec<SoughtService>,
    groups: Vec<IpAddr>,
    legacy: BTreeSet<&'static str>,
    packets: u64,
    bytes: u64,
}

impl SvcAcc {
    fn offer(&mut self, o: OfferedService) {
        if o.service_type.is_empty() {
            return;
        }
        if let Some(e) = self.offers.iter_mut().find(|e| e.protocol == o.protocol && e.service_type == o.service_type && e.instance == o.instance) {
            e.port = e.port.or(o.port);
            e.server = e.server.take().or(o.server);
            for (k, v) in o.txt {
                e.txt.entry(k).or_insert(v);
            }
        } else if self.offers.len() < MAX_OFFERS {
            self.offers.push(o);
        }
    }

    fn seek(&mut self, protocol: AnnounceProtocol, service_type: &str) {
        if service_type.is_empty() {
            return;
        }
        if let Some(e) = self.seeks.iter_mut().find(|e| e.protocol == protocol && e.service_type == service_type) {
            e.count = e.count.saturating_add(1);
        } else if self.seeks.len() < MAX_SEEKS {
            self.seeks.push(SoughtService { protocol, service_type: service_type.to_string(), count: 1 });
        }
    }

    fn group(&mut self, g: IpAddr) {
        if self.groups.len() < MAX_GROUPS && !self.groups.contains(&g) {
            self.groups.push(g);
        }
    }

    fn v6(&mut self, a: Ipv6Addr) {
        if !a.is_unspecified() && !a.is_multicast() && !a.is_loopback() && self.ipv6.len() < MAX_IPV6 && !self.ipv6.contains(&a) {
            self.ipv6.push(a);
        }
    }

    /// Prefer private / link-local IPv4 (the device's LAN address) over anything else.
    fn v4(&mut self, a: Ipv4Addr) {
        if a.is_unspecified() || a.is_broadcast() || a.is_multicast() || a.is_loopback() {
            return;
        }
        if self.ipv4.is_none() || a.is_private() || a.is_link_local() {
            self.ipv4 = Some(a);
        }
    }
}

#[derive(Debug, Clone)]
struct PendingQuery {
    at: DateTime<Utc>,
    client: IpAddr,
    qtype: u16,
}

type DnsKey = (IpAddr, u16, String);
/// (claimed ip, mac, kind) → (last seen, count).
type ArpTable = HashMap<(Ipv4Addr, [u8; 6], ArpKind), (DateTime<Utc>, u64)>;

/// Folds frames into one window at a time. Call [`Aggregator::flush`] every window.
#[derive(Debug)]
pub struct Aggregator {
    local: LocalIdentity,
    interface: String,
    start: DateTime<Utc>,
    totals: TrafficTotals,
    flows: HashMap<FlowKey, FlowAcc>,
    senders: HashMap<[u8; 6], SenderAcc>,
    intents: HashMap<(Ipv4Addr, [u8; 6], Ipv4Addr), u64>,
    /// Kept across windows until answered or older than [`DNS_TIMEOUT`].
    dns_pending: HashMap<DnsKey, PendingQuery>,
    dns: Vec<DnsObservation>,
    dhcp: Vec<DhcpObservation>,
    ra: Vec<RouterAdvert>,
    arp: ArpTable,
    sightings: HashMap<[u8; 6], SightAcc>,
    services: HashMap<[u8; 6], SvcAcc>,
}

fn push_name(v: &mut Vec<String>, s: &str, cap: usize) {
    let s = s.trim();
    if !s.is_empty() && v.len() < cap && !v.iter().any(|x| x.eq_ignore_ascii_case(s)) {
        v.push(s.to_string());
    }
}

/// A unicast, non-zero MAC.
fn is_station_mac(m: &[u8; 6]) -> bool {
    m[0] & 1 == 0 && *m != [0; 6]
}

fn usable_v4(ip: Option<IpAddr>) -> Option<Ipv4Addr> {
    match ip {
        Some(IpAddr::V4(a)) if !a.is_unspecified() && !a.is_broadcast() && !a.is_multicast() => Some(a),
        _ => None,
    }
}

/// Service guess for one port.
fn app_for(proto: &str, port: u16) -> Option<&'static str> {
    Some(match (proto, port) {
        (_, 53) => "dns",
        ("tcp", 443) => "https",
        ("udp", 443) => "quic",
        (_, 80) => "http",
        ("udp", 123) => "ntp",
        ("tcp", 22) => "ssh",
        (_, 5353) => "mdns",
        (_, 1900) => "ssdp",
        ("udp", 67 | 68) => "dhcp",
        (_, 853) => "dot",
        (_, 3478 | 19302) => "stun",
        ("tcp", 5228) => "gcm",
        _ => return None,
    })
}

/// Census / sighting protocol tag.
fn census_proto(p: &Parsed) -> &'static str {
    match &p.event {
        Some(Event::Arp(_)) => return "arp",
        Some(Event::Dhcp(_)) => return "dhcp",
        Some(Event::Ndp(_)) => return "ndp",
        Some(Event::Mdns(_) | Event::MdnsQuery(_)) => return "mdns",
        Some(Event::Nbns(_)) => return "nbns",
        Some(Event::Llmnr(_)) => return "llmnr",
        Some(Event::Ssdp(_) | Event::SsdpSearch(_)) => return "ssdp",
        Some(Event::Wsd(_)) => return "wsd",
        Some(Event::Mcast(_)) => return if p.ip_proto == Some(2) { "igmp" } else { "mld" },
        _ => {}
    }
    if p.protocol == "arp" {
        return "arp";
    }
    let port = |x: u16| p.src_port == Some(x) || p.dst_port == Some(x);
    match p.ip_proto {
        Some(2) => "igmp",
        Some(17) if port(5353) => "mdns",
        Some(17) if port(1900) => "ssdp",
        Some(17) if port(5355) => "llmnr",
        Some(17) if port(137) || port(138) => "nbns",
        Some(17) if port(67) || port(68) => "dhcp",
        Some(17) if port(546) || port(547) => "dhcpv6",
        Some(17) if port(3702) => "wsd",
        _ => "other",
    }
}

fn add(c: &mut Counter, bytes: u64) {
    c.packets += 1;
    c.bytes += bytes;
}

impl Aggregator {
    pub fn new(local: LocalIdentity, interface: String, start: DateTime<Utc>) -> Self {
        Self {
            local,
            interface,
            start,
            totals: TrafficTotals::default(),
            flows: HashMap::new(),
            senders: HashMap::new(),
            intents: HashMap::new(),
            dns_pending: HashMap::new(),
            dns: Vec::new(),
            dhcp: Vec::new(),
            ra: Vec::new(),
            arp: HashMap::new(),
            sightings: HashMap::new(),
            services: HashMap::new(),
        }
    }

    /// Update the observer's identity (e.g. after a DHCP renew). Takes effect for subsequent frames.
    pub fn set_local(&mut self, local: LocalIdentity) {
        self.local = local;
    }

    fn is_foreign(&self, m: &[u8; 6]) -> bool {
        is_station_mac(m) && !self.local.macs.contains(m)
    }

    pub fn ingest(&mut self, f: &Frame) {
        let p = parse_frame(f, &self.local);
        let bytes = u64::from(f.orig_len);
        self.count(&p, bytes);
        let Some(l2) = p.l2 else { return };
        let ts = f.ts;

        if p.band == Band::OwnUnicast {
            self.flow(&p, l2.src, ts, bytes);
        }
        let foreign_src = self.is_foreign(&l2.src);
        let proto = census_proto(&p);
        if p.band == Band::BroadcastMulticast && foreign_src {
            self.census(l2.src, usable_v4(p.src_ip), proto, ts);
        }
        // Sightings: foreign sources heard via broadcast/multicast or speaking a link-local discovery protocol.
        let link_event = matches!(
            p.event,
            Some(
                Event::Arp(_)
                    | Event::Dhcp(_)
                    | Event::Ndp(_)
                    | Event::Mdns(_)
                    | Event::Llmnr(_)
                    | Event::Nbns(_)
                    | Event::Ssdp(_)
                    | Event::MdnsQuery(_)
                    | Event::SsdpSearch(_)
                    | Event::Wsd(_)
                    | Event::Mcast(_)
            )
        );
        if foreign_src && (p.band == Band::BroadcastMulticast || link_event) {
            let ip = usable_v4(p.src_ip);
            if let Some(s) = self.sighting(l2.src, ts) {
                s.protocols.insert(proto);
                if ip.is_some() {
                    s.ipv4 = ip;
                }
            }
        }

        match &p.event {
            Some(Event::Arp(a)) => self.on_arp(a, ts),
            Some(Event::Dhcp(d)) => self.on_dhcp(d, &p, l2.src, ts),
            Some(Event::Dns(m)) if p.band == Band::OwnUnicast => self.on_dns(m, &p, ts),
            Some(Event::Ndp(NdpMsg::RouterAdvert { router_lifetime_s, prefixes, rdnss, .. })) => {
                if self.ra.len() < MAX_RA
                    && let Some(src_ip) = p.src_ip
                {
                    self.ra.push(RouterAdvert {
                        at: ts,
                        src_mac: mac_str(&l2.src),
                        src_ip: src_ip.to_string(),
                        router_lifetime_s: *router_lifetime_s,
                        prefixes: prefixes.clone(),
                        dns_servers: rdnss.iter().map(ToString::to_string).collect(),
                    });
                }
            }
            Some(Event::Mdns(n)) if foreign_src => {
                let names: Vec<&String> = n.hosts.iter().chain(&n.instances).collect();
                self.add_names(l2.src, p.band, &names);
                if let Some(s) = self.sightings.get_mut(&l2.src) {
                    for svc in &n.services {
                        push_name(&mut s.services, svc, MAX_SERVICES);
                    }
                }
            }
            Some(Event::Nbns(n)) if foreign_src && n.is_self_announcement() => {
                self.add_names(l2.src, p.band, &[&n.name]);
            }
            Some(Event::Llmnr(n)) if foreign_src && n.response => {
                self.add_names(l2.src, p.band, &[&n.name]);
            }
            Some(Event::Ssdp(s)) if foreign_src => {
                if let (Some(server), Some(acc)) = (&s.server, self.sightings.get_mut(&l2.src)) {
                    acc.ssdp_server = Some(server.clone());
                    if let Some(product) = server_product(server) {
                        SightAcc::ranked(&mut acc.model, 9, &product);
                    }
                }
            }
            _ => {}
        }
        self.on_services(&p, l2, foreign_src, bytes);
    }

    /// Service-census accumulator for a foreign station MAC (None for ours / group / zero MACs, or when full).
    fn svc(&mut self, mac: [u8; 6]) -> Option<&mut SvcAcc> {
        if !self.is_foreign(&mac) || (!self.services.contains_key(&mac) && self.services.len() >= MAX_SVC_DEVICES) {
            return None;
        }
        Some(self.services.entry(mac).or_default())
    }

    /// Tie an IPv6 address to a MAC (foreign stations only).
    fn tie_v6(&mut self, mac: [u8; 6], ip: Option<IpAddr>) {
        if let Some(IpAddr::V6(a)) = ip
            && let Some(s) = self.svc(mac)
        {
            s.v6(a);
        }
    }

    /// Service census: offers, seeks, legacy name queries, groups, IPv6 ties and bcast/mcast chatter per sender.
    fn on_services(&mut self, p: &Parsed, l2: L2, foreign_src: bool, bytes: u64) {
        // ND ties may name another MAC than the frame source (link-layer options), so handle them first.
        if let Some(Event::Ndp(n)) = &p.event {
            match n {
                NdpMsg::NeighborSolicit { target, source_mac } => {
                    if p.src_ip.is_some_and(|ip| ip.is_unspecified()) {
                        // DAD: the frame's source is probing its own tentative address.
                        self.tie_v6(l2.src, Some(IpAddr::V6(*target)));
                    } else {
                        self.tie_v6(source_mac.unwrap_or(l2.src), p.src_ip);
                    }
                }
                NdpMsg::NeighborAdvert { target, target_mac } => {
                    self.tie_v6(target_mac.unwrap_or(l2.src), Some(IpAddr::V6(*target)));
                    self.tie_v6(l2.src, p.src_ip);
                }
                NdpMsg::RouterSolicit { source_mac } | NdpMsg::RouterAdvert { source_mac, .. } => {
                    self.tie_v6(source_mac.unwrap_or(l2.src), p.src_ip);
                }
            }
        }
        if !foreign_src {
            return;
        }
        let bcast = p.band == Band::BroadcastMulticast;
        let relevant = bcast
            || matches!(
                p.event,
                Some(
                    Event::Mdns(_)
                        | Event::MdnsQuery(_)
                        | Event::Ssdp(_)
                        | Event::SsdpSearch(_)
                        | Event::Wsd(_)
                        | Event::Llmnr(_)
                        | Event::Nbns(_)
                        | Event::Mcast(_)
                )
            );
        if !relevant {
            return;
        }
        // TXT-derived sighting attributes.
        if let Some(Event::Mdns(n)) = &p.event
            && let Some(s) = self.sightings.get_mut(&l2.src)
        {
            for o in &n.offers {
                s.apply_txt(&o.txt);
            }
        }
        let Some(s) = self.svc(l2.src) else { return };
        if bcast {
            s.packets += 1;
            s.bytes += bytes;
            match p.src_ip {
                Some(IpAddr::V4(a)) => s.v4(a),
                // Multicast from a link-local source cannot have been routed: it is the sender's own address.
                Some(IpAddr::V6(a)) if a.is_unicast_link_local() => s.v6(a),
                _ => {}
            }
        } else if let Some(IpAddr::V4(a)) = p.src_ip {
            s.v4(a); // link-local discovery reply (SSDP 200, WSD ProbeMatches, LLMNR answer) from the device itself
        }
        match &p.event {
            Some(Event::Mdns(n)) => {
                for o in &n.offers {
                    s.offer(OfferedService {
                        protocol: AnnounceProtocol::Mdns,
                        service_type: o.service_type.clone(),
                        instance: o.instance.clone(),
                        port: o.port,
                        txt: o.txt.clone(),
                        server: None,
                    });
                }
                for name in n.hosts.iter().chain(&n.instances) {
                    push_name(&mut s.names, name, MAX_NAMES);
                }
                for a in &n.addrs {
                    match a {
                        IpAddr::V6(v6) => s.v6(*v6),
                        IpAddr::V4(v4) if s.ipv4.is_none() => s.v4(*v4),
                        IpAddr::V4(_) => {}
                    }
                }
            }
            Some(Event::MdnsQuery(q)) => {
                for t in &q.service_types {
                    s.seek(AnnounceProtocol::Mdns, t);
                }
            }
            Some(Event::Ssdp(n)) => {
                if let Some(t) = n.offered_type() {
                    s.offer(OfferedService {
                        protocol: AnnounceProtocol::Ssdp,
                        service_type: t.to_string(),
                        instance: None,
                        port: n.location_port(),
                        txt: BTreeMap::new(),
                        server: n.server.clone(),
                    });
                }
            }
            Some(Event::SsdpSearch(q)) => s.seek(AnnounceProtocol::Ssdp, &q.st),
            Some(Event::Wsd(w)) if w.kind.is_offer() => {
                for t in &w.types {
                    s.offer(OfferedService {
                        protocol: AnnounceProtocol::WsDiscovery,
                        service_type: t.clone(),
                        instance: None,
                        port: None,
                        txt: BTreeMap::new(),
                        server: None,
                    });
                }
            }
            Some(Event::Wsd(w)) if w.kind == super::parse::WsdKind::Probe => {
                if w.types.is_empty() {
                    s.seek(AnnounceProtocol::WsDiscovery, WSD_ANY);
                }
                for t in &w.types {
                    s.seek(AnnounceProtocol::WsDiscovery, t);
                }
            }
            Some(Event::Llmnr(n)) => {
                if n.response {
                    push_name(&mut s.names, &n.name, MAX_NAMES);
                } else {
                    s.legacy.insert("llmnr");
                }
            }
            Some(Event::Nbns(n)) => {
                if n.opcode == 0 && !n.response {
                    s.legacy.insert("nbns");
                } else if n.is_self_announcement() {
                    push_name(&mut s.names, &n.name, MAX_NAMES);
                }
            }
            Some(Event::Mcast(r)) => {
                for g in &r.groups {
                    s.group(*g);
                }
            }
            _ => {}
        }
    }

    fn count(&mut self, p: &Parsed, bytes: u64) {
        let t = &mut self.totals;
        add(&mut t.all, bytes);
        add(
            match p.band {
                Band::OwnUnicast => &mut t.own_unicast,
                Band::BroadcastMulticast => &mut t.broadcast_multicast,
                Band::OtherUnicast => &mut t.other_unicast,
            },
            bytes,
        );
        let label =
            if t.by_protocol.contains_key(&p.protocol) || t.by_protocol.len() < MAX_PROTOCOL_LABELS - 1 { p.protocol.as_str() } else { "other" };
        add(t.by_protocol.entry(label.to_string()).or_default(), bytes);
    }

    fn flow(&mut self, p: &Parsed, src_mac: [u8; 6], ts: DateTime<Utc>, bytes: u64) {
        let (Some(sip), Some(dip), Some(proto)) = (p.src_ip, p.dst_ip, p.ip_proto) else { return };
        let out = if is_local_ip(sip, &self.local) {
            true
        } else if is_local_ip(dip, &self.local) {
            false
        } else {
            self.local.macs.contains(&src_mac)
        };
        let (sp, dp) = (p.src_port.unwrap_or(0), p.dst_port.unwrap_or(0));
        let key = if out {
            FlowKey { proto, local: sip, lport: sp, remote: dip, rport: dp }
        } else {
            FlowKey { proto, local: dip, lport: dp, remote: sip, rport: sp }
        };
        if !self.flows.contains_key(&key) && self.flows.len() >= MAX_FLOWS {
            return; // overflow: counted in totals only
        }
        let acc = self.flows.entry(key).or_insert(FlowAcc {
            first: ts,
            last: ts,
            packets_out: 0,
            packets_in: 0,
            bytes_out: 0,
            bytes_in: 0,
            syn: false,
            fin_rst: false,
        });
        acc.first = acc.first.min(ts);
        acc.last = acc.last.max(ts);
        if out {
            acc.packets_out += 1;
            acc.bytes_out += bytes;
        } else {
            acc.packets_in += 1;
            acc.bytes_in += bytes;
        }
        if let Some(fl) = p.tcp_flags {
            acc.syn |= fl & TCP_SYN != 0;
            acc.fin_rst |= fl & (TCP_FIN | TCP_RST) != 0;
        }
    }

    fn census(&mut self, mac: [u8; 6], ip: Option<Ipv4Addr>, proto: &'static str, ts: DateTime<Utc>) {
        if !self.senders.contains_key(&mac) && self.senders.len() >= MAX_SENDERS {
            return;
        }
        let s = self.senders.entry(mac).or_insert(SenderAcc { ip: None, protocols: BTreeSet::new(), packets: 0, first: ts, last: ts, names: vec![] });
        s.packets += 1;
        s.first = s.first.min(ts);
        s.last = s.last.max(ts);
        s.protocols.insert(proto);
        if ip.is_some() {
            s.ip = ip;
        }
    }

    /// Sighting accumulator for a foreign station MAC (None for ours / group / zero MACs, or when full).
    fn sighting(&mut self, mac: [u8; 6], ts: DateTime<Utc>) -> Option<&mut SightAcc> {
        if !self.is_foreign(&mac) || (!self.sightings.contains_key(&mac) && self.sightings.len() >= MAX_SIGHTINGS) {
            return None;
        }
        let s = self.sightings.entry(mac).or_default();
        s.at = Some(s.at.map_or(ts, |a| a.max(ts)));
        Some(s)
    }

    fn add_names(&mut self, mac: [u8; 6], band: Band, names: &[&String]) {
        if band == Band::BroadcastMulticast
            && let Some(s) = self.senders.get_mut(&mac)
        {
            for n in names {
                push_name(&mut s.names, n, MAX_NAMES);
            }
        }
        if let Some(s) = self.sightings.get_mut(&mac) {
            for n in names {
                push_name(&mut s.names, n, MAX_NAMES);
            }
        }
    }

    fn on_arp(&mut self, a: &ArpMsg, ts: DateTime<Utc>) {
        if a.sender_ip.is_unspecified() {
            return; // ARP probe: no claim, no intent
        }
        let key = (a.sender_ip, a.sender_mac, a.kind);
        if self.arp.contains_key(&key) || self.arp.len() < MAX_ARP {
            let e = self.arp.entry(key).or_insert((ts, 0));
            e.0 = e.0.max(ts);
            e.1 += 1;
        }
        if a.kind == ArpKind::Request {
            let k = (a.sender_ip, a.sender_mac, a.target_ip);
            if self.intents.contains_key(&k) || self.intents.len() < MAX_ARP_INTENTS {
                *self.intents.entry(k).or_insert(0) += 1;
            }
        }
        let ip = Some(a.sender_ip).filter(|i| !i.is_broadcast() && !i.is_multicast());
        if let Some(s) = self.sighting(a.sender_mac, ts) {
            s.protocols.insert("arp");
            if ip.is_some() {
                s.ipv4 = ip;
            }
        }
        if let Some(s) = self.senders.get_mut(&a.sender_mac)
            && ip.is_some()
        {
            s.ip = ip;
        }
    }

    fn on_dhcp(&mut self, d: &DhcpMsg, p: &Parsed, src_mac: [u8; 6], ts: DateTime<Utc>) {
        if self.dhcp.len() < MAX_DHCP {
            let v4 = |a: &Ipv4Addr| a.to_string();
            self.dhcp.push(DhcpObservation {
                at: ts,
                message_type: d.type_name().to_string(),
                client_mac: mac_str(&d.client_mac),
                src_mac: mac_str(&src_mac),
                src_ip: usable_v4(p.src_ip).map(|a| a.to_string()),
                server_id: d.server_id.as_ref().map(v4),
                your_ip: d.yiaddr.as_ref().map(v4),
                hostname: d.hostname.clone(),
                vendor_class: d.vendor_class.clone(),
                param_request_list: d.param_request_list.clone(),
                routers: d.routers.iter().map(v4).collect(),
                dns_servers: d.dns_servers.iter().map(v4).collect(),
            });
        }
        if d.from_client() {
            let Some(s) = self.sighting(d.client_mac, ts) else { return };
            s.protocols.insert("dhcp");
            if let Some(v) = &d.vendor_class {
                s.vendor_class = Some(v.clone());
            }
            if !d.param_request_list.is_empty() {
                let fp: Vec<String> = d.param_request_list.iter().map(ToString::to_string).collect();
                s.fingerprint = Some(fp.join(","));
            }
            if let Some(h) = &d.hostname {
                s.hostname = Some(h.clone());
                push_name(&mut s.names, h, MAX_NAMES);
            }
            if let Some(h) = &d.hostname
                && let Some(c) = self.senders.get_mut(&d.client_mac)
            {
                push_name(&mut c.names, h, MAX_NAMES);
            }
        } else if let Some(yi) = d.yiaddr {
            let ack = d.msg_type == Some(5);
            if ack || d.msg_type == Some(2) {
                let Some(s) = self.sighting(d.client_mac, ts) else { return };
                if ack || s.ipv4.is_none() {
                    s.ipv4 = Some(yi);
                }
            }
        }
    }

    fn on_dns(&mut self, m: &DnsMsg, p: &Parsed, ts: DateTime<Utc>) {
        let (Some(sip), Some(dip)) = (p.src_ip, p.dst_ip) else { return };
        if !m.response {
            if !is_local_ip(sip, &self.local) {
                return;
            }
            let key = (dip, m.id, m.qname.clone());
            if !self.dns_pending.contains_key(&key) && self.dns_pending.len() < MAX_DNS_PENDING {
                self.dns_pending.insert(key, PendingQuery { at: ts, client: sip, qtype: m.qtype });
            }
            return;
        }
        if !is_local_ip(dip, &self.local) {
            return;
        }
        let obs = match self.dns_pending.remove(&(sip, m.id, m.qname.clone())) {
            Some(q) => DnsObservation {
                at: q.at,
                client: q.client.to_string(),
                server: sip.to_string(),
                qname: m.qname.clone(),
                qtype: dns::qtype_name(q.qtype),
                rcode: Some(dns::rcode_name(m.rcode)),
                answers: m.answers.clone(),
                latency_ms: Some(((ts - q.at).num_microseconds().unwrap_or(0).max(0)) as f64 / 1000.0),
            },
            None => DnsObservation {
                at: ts,
                client: dip.to_string(),
                server: sip.to_string(),
                qname: m.qname.clone(),
                qtype: dns::qtype_name(m.qtype),
                rcode: Some(dns::rcode_name(m.rcode)),
                answers: m.answers.clone(),
                latency_ms: None,
            },
        };
        if self.dns.len() < MAX_DNS {
            self.dns.push(obs);
        }
    }

    /// Close the window at `now`: emit everything and reset per-window state. Pending DNS queries younger than
    /// [`DNS_TIMEOUT`] are kept for the next window; older ones are emitted unanswered.
    pub fn flush(&mut self, now: DateTime<Utc>, dropped: u64) -> WindowOutput {
        let expired: Vec<DnsKey> = self.dns_pending.iter().filter(|(_, q)| now - q.at >= DNS_TIMEOUT).map(|(k, _)| k.clone()).collect();
        for key in expired {
            let Some(q) = self.dns_pending.remove(&key) else { continue };
            if self.dns.len() < MAX_DNS {
                self.dns.push(DnsObservation {
                    at: q.at,
                    client: q.client.to_string(),
                    server: key.0.to_string(),
                    qname: key.2,
                    qtype: dns::qtype_name(q.qtype),
                    rcode: None,
                    answers: vec![],
                    latency_ms: None,
                });
            }
        }
        let start = std::mem::replace(&mut self.start, now);

        let mut flows: Vec<FlowRecord> = self
            .flows
            .drain()
            .map(|(k, a)| {
                let proto = match k.proto {
                    6 => "tcp",
                    17 => "udp",
                    1 => "icmp",
                    58 => "icmpv6",
                    _ => "other",
                };
                let app = app_for(proto, k.rport).or_else(|| app_for(proto, k.lport)).map(str::to_string);
                FlowRecord {
                    proto: proto.to_string(),
                    local: SocketAddr::new(k.local, k.lport).to_string(),
                    remote: SocketAddr::new(k.remote, k.rport).to_string(),
                    first: a.first,
                    last: a.last,
                    packets_out: a.packets_out,
                    packets_in: a.packets_in,
                    bytes_out: a.bytes_out,
                    bytes_in: a.bytes_in,
                    syn_seen: a.syn,
                    fin_or_rst_seen: a.fin_rst,
                    app,
                    pid: None,
                    process: None,
                }
            })
            .collect();
        flows.sort_by(|a, b| {
            (b.bytes_in + b.bytes_out).cmp(&(a.bytes_in + a.bytes_out)).then_with(|| (&a.local, &a.remote).cmp(&(&b.local, &b.remote)))
        });

        let mut senders: Vec<BroadcastSender> = self
            .senders
            .drain()
            .map(|(mac, s)| BroadcastSender {
                mac: mac_str(&mac),
                ip: s.ip.map(|i| i.to_string()),
                protocols: s.protocols.iter().map(|p| (*p).to_string()).collect(),
                packets: s.packets,
                first: s.first,
                last: s.last,
                names: s.names,
            })
            .collect();
        senders.sort_by(|a, b| a.mac.cmp(&b.mac));

        let mut arp_intents: Vec<ArpIntent> = self
            .intents
            .drain()
            .map(|((sip, smac, tip), count)| ArpIntent { sender_ip: sip.to_string(), sender_mac: mac_str(&smac), target_ip: tip.to_string(), count })
            .collect();
        arp_intents.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| (&a.sender_ip, &a.target_ip).cmp(&(&b.sender_ip, &b.target_ip))));

        let mut arp: Vec<ArpObservation> = self
            .arp
            .drain()
            .map(|((ip, mac, kind), (at, count))| ArpObservation {
                at,
                ip: ip.to_string(),
                mac: mac_str(&mac),
                kind: kind.as_str().to_string(),
                count,
            })
            .collect();
        arp.sort_by(|a, b| (&a.ip, &a.mac, &a.kind).cmp(&(&b.ip, &b.mac, &b.kind)));

        let mut devices: Vec<DeviceServices> = self
            .services
            .drain()
            .map(|(mac, mut s)| {
                // Names and the IPv4 address also come from the sighting (DHCP host name, ARP, DHCP ACK).
                if let Some(sight) = self.sightings.get(&mac) {
                    for n in &sight.names {
                        push_name(&mut s.names, n, MAX_NAMES);
                    }
                    if s.ipv4.is_none() {
                        s.ipv4 = sight.ipv4.filter(|i| !i.is_unspecified());
                    }
                }
                let mut groups: Vec<IpAddr> = s.groups;
                groups.sort();
                DeviceServices {
                    mac: mac_str(&mac),
                    ipv4: s.ipv4.map(|i| i.to_string()),
                    ipv6: s.ipv6.iter().map(ToString::to_string).collect(),
                    names: s.names,
                    offers: s.offers,
                    seeks: s.seeks,
                    multicast_groups: groups.iter().map(ToString::to_string).collect(),
                    legacy_name_queries: s.legacy.iter().map(|p| (*p).to_string()).collect(),
                    packets: s.packets,
                    bytes: s.bytes,
                }
            })
            .collect();
        devices.sort_by(|a, b| a.mac.cmp(&b.mac));
        let bm = &self.totals.broadcast_multicast;
        let services = ServiceCensus { start, end: now, devices, total_packets: bm.packets, total_bytes: bm.bytes };

        let mut sightings: Vec<PassiveSighting> = self
            .sightings
            .drain()
            .filter_map(|(mac, s)| {
                let mut attributes = BTreeMap::new();
                let mut put = |k: &str, v: Option<String>| {
                    if let Some(v) = v {
                        attributes.insert(k.to_string(), v);
                    }
                };
                put("dhcp_vendor_class", s.vendor_class);
                put("dhcp_fingerprint", s.fingerprint);
                put("dhcp_hostname", s.hostname);
                put("mdns_services", (!s.services.is_empty()).then(|| s.services.join(",")));
                // "server" is the key the active SSDP enrichment uses and the fingerprint HTTP rules read.
                put("server", s.ssdp_server.clone());
                put("ssdp_server", s.ssdp_server);
                put("model", s.model.map(|(_, v)| v));
                put("friendly_name", s.friendly_name);
                put("manufacturer", s.manufacturer.map(|(_, v)| v));
                put("printer_model", s.printer_model);
                Some(PassiveSighting {
                    at: s.at?,
                    mac: mac_str(&mac),
                    ipv4: s.ipv4.filter(|i| !i.is_unspecified()).map(|i| i.to_string()),
                    names: s.names,
                    protocols: s.protocols.iter().map(|p| (*p).to_string()).collect(),
                    attributes,
                })
            })
            .collect();
        sightings.sort_by(|a, b| a.mac.cmp(&b.mac));

        let mut dns = std::mem::take(&mut self.dns);
        dns.sort_by_key(|d| d.at);

        WindowOutput {
            window: FlowWindow { start, end: now, interface: self.interface.clone(), flows, totals: std::mem::take(&mut self.totals), dropped },
            services,
            census: BroadcastCensus { start, end: now, senders, arp_intents },
            dns,
            dhcp: std::mem::take(&mut self.dhcp),
            ra: std::mem::take(&mut self.ra),
            arp,
            sightings,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv6Addr;

    use super::super::parse::dhcp::tests::{discover, offer};
    use super::super::parse::ndp::tests::ra_frame;
    use super::super::parse::testutil::*;
    use super::*;

    const MY_V6: &str = "2001:db8::11";

    fn me() -> LocalIdentity {
        LocalIdentity { macs: vec![ME], ipv4: vec![MY_IP], ipv6: vec![MY_V6.parse().unwrap()] }
    }

    fn t0() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-12-05T10:00:00Z").unwrap().with_timezone(&Utc)
    }

    fn ms(n: i64) -> DateTime<Utc> {
        t0() + TimeDelta::milliseconds(n)
    }

    fn agg() -> Aggregator {
        Aggregator::new(me(), "wlan0".into(), t0())
    }

    fn feed(a: &mut Aggregator, at: DateTime<Utc>, data: &[u8]) {
        a.ingest(&Frame { ts: at, data, orig_len: data.len() as u32 });
    }

    #[test]
    fn tcp_flow_bidirectional_and_merged() {
        let mut a = agg();
        let remote = Ipv4Addr::new(1, 1, 1, 1);
        let syn = tcp4_frame(GW, ME, MY_IP, remote, 50000, 443, TCP_SYN);
        let synack = tcp4_frame(ME, GW, remote, MY_IP, 443, 50000, TCP_SYN | 0x10);
        let ack = tcp4_frame(GW, ME, MY_IP, remote, 50000, 443, 0x10);
        let fin = tcp4_frame(ME, GW, remote, MY_IP, 443, 50000, TCP_FIN | 0x10);
        for (i, f) in [&syn, &synack, &ack, &fin].iter().enumerate() {
            feed(&mut a, ms(i as i64 * 10), f);
        }
        // IPv6 UDP flow.
        let v6 =
            |src: &str, dst: &str, sp, dp| eth(GW, ME, 0x86DD, &ipv6(src.parse().unwrap(), dst.parse().unwrap(), 17, 64, &udp(sp, dp, b"\x00\x01")));
        feed(&mut a, ms(5), &v6(MY_V6, "2001:4860::1", 40000, 443));
        feed(&mut a, ms(6), &v6("2001:4860::1", MY_V6, 443, 40000));

        let out = a.flush(ms(1000), 3);
        let w = &out.window;
        assert_eq!((w.start, w.end, w.dropped, w.interface.as_str()), (t0(), ms(1000), 3, "wlan0"));
        assert_eq!(w.flows.len(), 2);
        let t = w.flows.iter().find(|f| f.proto == "tcp").unwrap();
        assert_eq!(t.local, "192.168.1.10:50000");
        assert_eq!(t.remote, "1.1.1.1:443");
        assert_eq!((t.packets_out, t.packets_in), (2, 2));
        assert_eq!(t.bytes_out, (syn.len() + ack.len()) as u64);
        assert!(t.syn_seen && t.fin_or_rst_seen);
        assert_eq!((t.first, t.last), (ms(0), ms(30)));
        assert_eq!(t.app.as_deref(), Some("https"));
        assert_eq!((t.pid, t.process.as_deref()), (None, None));
        let u = w.flows.iter().find(|f| f.proto == "udp").unwrap();
        assert_eq!(u.local, "[2001:db8::11]:40000");
        assert_eq!(u.remote, "[2001:4860::1]:443");
        assert_eq!((u.packets_out, u.packets_in, u.app.as_deref()), (1, 1, Some("quic")));

        // The window was reset.
        let next = a.flush(ms(2000), 0);
        assert!(next.window.flows.is_empty());
        assert_eq!(next.window.start, ms(1000));
        assert_eq!(next.window.totals, TrafficTotals::default());
    }

    #[test]
    fn band_totals_and_protocols() {
        let mut a = agg();
        let own = tcp4_frame(GW, ME, MY_IP, Ipv4Addr::new(8, 8, 8, 8), 1234, 80, TCP_SYN);
        let bcast = arp_frame(BCAST, 1, PEER, PEER_IP, [0; 6], GW_IP);
        let other = tcp4_frame(PEER, GW, Ipv4Addr::new(8, 8, 8, 8), PEER_IP, 80, 1234, 0x10);
        feed(&mut a, ms(0), &own);
        feed(&mut a, ms(1), &bcast);
        feed(&mut a, ms(2), &bcast);
        feed(&mut a, ms(3), &other);
        let t = a.flush(ms(10), 0).window.totals;
        assert_eq!(t.all.packets, 4);
        assert_eq!(t.all.bytes, (own.len() + 2 * bcast.len() + other.len()) as u64);
        assert_eq!(t.own_unicast, Counter { packets: 1, bytes: own.len() as u64 });
        assert_eq!(t.broadcast_multicast.packets, 2);
        assert_eq!(t.other_unicast.packets, 1);
        assert_eq!(t.by_protocol["arp"].packets, 2);
        assert_eq!(t.by_protocol["ipv4/tcp"].packets, 2);
    }

    #[test]
    fn protocol_labels_bounded() {
        let mut a = agg();
        for et in 0..200u16 {
            feed(&mut a, ms(0), &eth(BCAST, PEER, 0x9000 + et, &[0; 4]));
        }
        let t = a.flush(ms(1), 0).window.totals;
        assert!(t.by_protocol.len() <= MAX_PROTOCOL_LABELS);
        assert_eq!(t.by_protocol.values().map(|c| c.packets).sum::<u64>(), 200);
    }

    #[test]
    fn dns_matching_latency_and_timeout() {
        let mut a = agg();
        let q = udp4_frame(GW, ME, MY_IP, GW_IP, 53000, 53, &dns_query(0x1234, "www.example.com", 1));
        let r = udp4_frame(
            ME,
            GW,
            GW_IP,
            MY_IP,
            53,
            53000,
            &dns_response_cname(0x1234, "www.example.com", "edge.cdn.net", Ipv4Addr::new(93, 184, 216, 34)),
        );
        feed(&mut a, ms(0), &q);
        feed(&mut a, ms(25), &r);
        // A second query that is never answered, and one answered in the next window.
        feed(&mut a, ms(100), &udp4_frame(GW, ME, MY_IP, GW_IP, 53001, 53, &dns_query(7, "lost.test", 28)));
        feed(&mut a, ms(900), &udp4_frame(GW, ME, MY_IP, GW_IP, 53002, 53, &dns_query(8, "late.test", 1)));
        // Somebody else's DNS (other unicast) is ignored.
        feed(&mut a, ms(5), &udp4_frame(GW, PEER, PEER_IP, GW_IP, 5000, 53, &dns_query(9, "other.test", 1)));

        let w1 = a.flush(ms(1000), 0);
        assert_eq!(w1.dns.len(), 1);
        let d = &w1.dns[0];
        assert_eq!(
            (d.client.as_str(), d.server.as_str(), d.qname.as_str(), d.qtype.as_str()),
            ("192.168.1.10", "192.168.1.1", "www.example.com", "A")
        );
        assert_eq!(d.rcode.as_deref(), Some("NOERROR"));
        assert_eq!(d.answers, vec!["edge.cdn.net".to_string(), "93.184.216.34".to_string()]);
        assert_eq!(d.latency_ms, Some(25.0));
        assert_eq!(d.at, ms(0));

        // Next window: the late answer matches the query kept across the flush.
        let mut late = dns_header(8, 0x8180, 1, 1, 0, 0);
        late.extend_from_slice(&qname("late.test"));
        late.extend_from_slice(&[0, 1, 0, 1]);
        late.extend_from_slice(&rr(&[0xC0, 12], 1, 1, &[10, 0, 0, 8]));
        feed(&mut a, ms(1500), &udp4_frame(ME, GW, GW_IP, MY_IP, 53, 53002, &late));
        let w2 = a.flush(ms(2000), 0);
        assert_eq!(w2.dns.len(), 1);
        assert_eq!(w2.dns[0].qname, "late.test");
        assert_eq!(w2.dns[0].latency_ms, Some(600.0));

        // 5 s after the lost query it is emitted unanswered.
        let w3 = a.flush(ms(5050), 0);
        assert!(w3.dns.is_empty());
        let w4 = a.flush(ms(5100), 0);
        assert_eq!(w4.dns.len(), 1);
        assert_eq!((w4.dns[0].qname.as_str(), w4.dns[0].qtype.as_str(), w4.dns[0].rcode.as_ref()), ("lost.test", "AAAA", None));
        assert_eq!(w4.dns[0].latency_ms, None);
    }

    #[test]
    fn dhcp_sighting_attributes_and_observations() {
        let mut a = agg();
        feed(&mut a, ms(0), &discover(PEER));
        feed(&mut a, ms(5), &offer(GW, GW_IP, PEER, PEER_IP));
        let out = a.flush(ms(1000), 0);
        assert_eq!(out.dhcp.len(), 2);
        assert_eq!(out.dhcp[0].message_type, "discover");
        assert_eq!(out.dhcp[0].src_ip, None);
        assert_eq!(out.dhcp[0].param_request_list, vec![1, 3, 6, 15, 119, 252]);
        assert_eq!(out.dhcp[1].server_id.as_deref(), Some("192.168.1.1"));
        assert_eq!(out.dhcp[1].your_ip.as_deref(), Some("192.168.1.20"));
        assert_eq!(out.dhcp[1].src_mac, mac_str(&GW));

        let s = out.sightings.iter().find(|s| s.mac == mac_str(&PEER)).unwrap();
        assert_eq!(s.ipv4.as_deref(), Some("192.168.1.20"));
        assert_eq!(s.attributes["dhcp_fingerprint"], "1,3,6,15,119,252");
        assert_eq!(s.attributes["dhcp_vendor_class"], "android-dhcp-14");
        assert_eq!(s.attributes["dhcp_hostname"], "Pixel-8");
        assert!(s.names.contains(&"Pixel-8".to_string()));
        assert!(s.protocols.contains(&"dhcp".to_string()));
        let census = out.census.senders.iter().find(|c| c.mac == mac_str(&PEER)).unwrap();
        assert!(census.names.contains(&"Pixel-8".to_string()));
        assert_eq!(census.ip, None, "discover comes from 0.0.0.0");
        let gw = out.sightings.iter().find(|s| s.mac == mac_str(&GW)).unwrap();
        assert_eq!(gw.ipv4.as_deref(), Some("192.168.1.1"));
    }

    #[test]
    fn no_sighting_for_own_or_group_macs() {
        let mut a = agg();
        feed(&mut a, ms(0), &discover(ME));
        feed(&mut a, ms(1), &arp_frame(BCAST, 1, ME, MY_IP, [0; 6], GW_IP));
        // Group / zero source MACs (invalid but seen in the wild).
        feed(&mut a, ms(2), &arp_frame(BCAST, 2, [0x01, 0, 0x5e, 0, 0, 1], PEER_IP, ME, MY_IP));
        feed(&mut a, ms(3), &arp_frame(BCAST, 2, [0; 6], PEER_IP, ME, MY_IP));
        // ARP probe from a foreign host: sighting yes, but never 0.0.0.0.
        feed(&mut a, ms(4), &arp_frame(BCAST, 1, PEER, Ipv4Addr::UNSPECIFIED, [0; 6], PEER_IP));
        let out = a.flush(ms(10), 0);
        assert!(out.sightings.iter().all(|s| s.mac == mac_str(&PEER)), "{:?}", out.sightings);
        assert!(out.sightings.iter().all(|s| s.ipv4.as_deref() != Some("0.0.0.0")));
        assert!(out.census.senders.iter().all(|s| s.mac != mac_str(&ME)));
        // Our own ARP request is still an intent and an ARP observation.
        assert_eq!(out.census.arp_intents.len(), 1);
        assert_eq!(out.census.arp_intents[0].target_ip, "192.168.1.1");
    }

    #[test]
    fn arp_aggregation_census_and_ra() {
        let mut a = agg();
        for i in 0..3 {
            feed(&mut a, ms(i), &arp_frame(BCAST, 1, PEER, PEER_IP, [0; 6], GW_IP));
        }
        feed(&mut a, ms(10), &arp_frame(ME, 2, GW, GW_IP, ME, MY_IP));
        feed(&mut a, ms(11), &arp_frame(ME, 2, GW, GW_IP, ME, MY_IP));
        feed(&mut a, ms(12), &arp_frame(BCAST, 1, PEER, PEER_IP, [0; 6], PEER_IP));
        feed(&mut a, ms(20), &ra_frame(GW, "fe80::1".parse::<Ipv6Addr>().unwrap(), 1800));
        let out = a.flush(ms(100), 0);

        let reply = out.arp.iter().find(|o| o.kind == "reply").unwrap();
        assert_eq!((reply.ip.as_str(), reply.mac.clone(), reply.count, reply.at), ("192.168.1.1", mac_str(&GW), 2, ms(11)));
        assert_eq!(out.arp.iter().find(|o| o.kind == "request").unwrap().count, 3);
        assert_eq!(out.arp.iter().find(|o| o.kind == "gratuitous").unwrap().ip, "192.168.1.20");

        assert_eq!(out.census.arp_intents.len(), 1);
        let it = &out.census.arp_intents[0];
        assert_eq!((it.sender_ip.as_str(), it.target_ip.as_str(), it.count), ("192.168.1.20", "192.168.1.1", 3));
        let peer = out.census.senders.iter().find(|s| s.mac == mac_str(&PEER)).unwrap();
        assert_eq!((peer.ip.as_deref(), peer.packets, peer.protocols.clone()), (Some("192.168.1.20"), 4, vec!["arp".to_string()]));

        assert_eq!(out.ra.len(), 1);
        assert_eq!(out.ra[0].src_mac, mac_str(&GW));
        assert_eq!(out.ra[0].src_ip, "fe80::1");
        assert_eq!(out.ra[0].prefixes, vec!["2001:db8:1::/64".to_string()]);
        assert_eq!(out.ra[0].dns_servers.len(), 2);
        let gw = out.sightings.iter().find(|s| s.mac == mac_str(&GW)).unwrap();
        assert!(gw.protocols.contains(&"ndp".to_string()) && gw.protocols.contains(&"arp".to_string()));
    }

    #[test]
    fn mdns_names_and_services_reach_sighting() {
        let mut a = agg();
        let mut m = dns_header(0, 0x8400, 0, 2, 0, 0);
        let owner_off = m.len();
        let mut target = vec![7];
        target.extend_from_slice(b"Kitchen");
        target.extend_from_slice(&[0xC0, owner_off as u8]);
        m.extend_from_slice(&rr(&qname("_airplay._tcp.local"), 12, 1, &target));
        m.extend_from_slice(&rr(&qname("kitchen.local"), 1, 0x8001, &[192, 168, 1, 20]));
        let f = udp4_frame([1, 0, 0x5e, 0, 0, 0xfb], PEER, PEER_IP, Ipv4Addr::new(224, 0, 0, 251), 5353, 5353, &m);
        feed(&mut a, ms(0), &f);
        let out = a.flush(ms(10), 0);
        let s = &out.sightings[0];
        assert_eq!(s.ipv4.as_deref(), Some("192.168.1.20"));
        assert_eq!(s.attributes["mdns_services"], "_airplay._tcp");
        assert!(s.names.contains(&"kitchen.local".to_string()));
        assert!(s.names.contains(&"Kitchen".to_string()));
        assert_eq!(out.census.senders[0].protocols, vec!["mdns".to_string()]);
    }

    #[test]
    fn caps_respected() {
        let mut a = agg();
        for i in 0..6000u32 {
            let remote = Ipv4Addr::from(0x0a00_0000 + i);
            feed(&mut a, ms(0), &tcp4_frame(GW, ME, MY_IP, remote, 40000, 443, TCP_SYN));
        }
        for i in 0..1500u32 {
            let mac = [0x3c, 0, (i >> 16) as u8, (i >> 8) as u8, i as u8, 1];
            feed(&mut a, ms(0), &arp_frame(BCAST, 1, mac, Ipv4Addr::from(0x0a01_0000 + i), [0; 6], GW_IP));
        }
        let out = a.flush(ms(10), 0);
        assert_eq!(out.window.flows.len(), MAX_FLOWS);
        assert_eq!(out.window.totals.own_unicast.packets, 6000);
        assert_eq!(out.window.totals.all.packets, 7500);
        assert_eq!(out.census.senders.len(), MAX_SENDERS);
        assert_eq!(out.sightings.len(), MAX_SIGHTINGS);
        assert!(out.census.arp_intents.len() <= MAX_ARP_INTENTS);
        assert!(out.arp.len() <= MAX_ARP);
    }

    #[test]
    fn no_payload_bytes_in_output() {
        let mut a = agg();
        let marker = b"SECRETPAYLOAD-0xC0FFEE";
        // TCP data, UDP data, and a DNS TXT answer all carry the marker.
        let tcp = eth(GW, ME, 0x0800, &ipv4(MY_IP, GW_IP, 6, 64, &super::super::parse::testutil::tcp(1, 80, 0x18, marker)));
        let udp_f = udp4_frame(BCAST, PEER, PEER_IP, Ipv4Addr::BROADCAST, 9999, 9999, marker);
        let mut txt = dns_header(3, 0x8180, 1, 1, 0, 0);
        txt.extend_from_slice(&qname("t.test"));
        txt.extend_from_slice(&[0, 16, 0, 1]);
        let mut rd = vec![marker.len() as u8];
        rd.extend_from_slice(marker);
        txt.extend_from_slice(&rr(&[0xC0, 12], 16, 1, &rd));
        feed(&mut a, ms(0), &udp4_frame(GW, ME, MY_IP, GW_IP, 5000, 53, &dns_query(3, "t.test", 16)));
        feed(&mut a, ms(1), &udp4_frame(ME, GW, GW_IP, MY_IP, 53, 5000, &txt));
        feed(&mut a, ms(2), &tcp);
        feed(&mut a, ms(3), &udp_f);
        let out = a.flush(ms(10), 0);
        assert_eq!(out.dns.len(), 1);
        let dump = format!("{out:?}");
        assert!(!dump.contains("SECRETPAYLOAD"), "payload leaked");
    }

    const PC: [u8; 6] = [0x00, 0x15, 0x5d, 0x0a, 0x0b, 0x0c];
    const PC_IP: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 30);
    const SSDP_MAC: [u8; 6] = [1, 0, 0x5e, 0x7f, 0xff, 0xfa];
    const MDNS_MAC: [u8; 6] = [1, 0, 0x5e, 0, 0, 0xfb];

    fn ssdp_group() -> Ipv4Addr {
        Ipv4Addr::new(239, 255, 255, 250)
    }

    /// One window, two devices plus this laptop: a Chromecast-like TV (PEER) and a Windows PC (PC).
    #[test]
    fn service_census_end_to_end() {
        use super::super::parse::dns::tests::{mdns_announce, mdns_query, nb_encode};
        use super::super::parse::igmp::tests::{igmpv3_frame, mldv2_frame};
        use super::super::parse::ndp::tests::dad_frame;

        let mut a = agg();
        let mdns224 = Ipv4Addr::new(224, 0, 0, 251);
        let tv_ll: Ipv6Addr = "fe80::3e22:fbff:fe01:203".parse().unwrap();
        let tv_global: Ipv6Addr = "2001:db8::3e22:fbff:fe01:203".parse().unwrap();

        // TV: mDNS announcement (twice: dedup), IGMPv3, MLDv2, SSDP NOTIFY alive, DAD.
        let ann = udp4_frame(MDNS_MAC, PEER, PEER_IP, mdns224, 5353, 5353, &mdns_announce());
        feed(&mut a, ms(0), &ann);
        feed(&mut a, ms(1), &ann);
        let igmp = igmpv3_frame(PEER, PEER_IP);
        feed(&mut a, ms(2), &igmp);
        let mld = mldv2_frame(PEER, tv_ll);
        feed(&mut a, ms(3), &mld);
        let notify = udp4_frame(SSDP_MAC, PEER, PEER_IP, ssdp_group(), 1900, 1900,
            b"NOTIFY * HTTP/1.1\r\nLOCATION: http://192.168.1.20:8008/ssdp/device-desc.xml\r\nNT: urn:dial-multiscreen-org:service:dial:1\r\nNTS: ssdp:alive\r\nSERVER: Linux/3.8.13+, UPnP/1.0, Portable SDK for UPnP devices/1.6.18\r\nUSN: uuid:abcd\r\n\r\n");
        feed(&mut a, ms(4), &notify);
        let dad = dad_frame(PEER, tv_global);
        feed(&mut a, ms(5), &dad);

        // PC: mDNS query (twice: counted), LLMNR query, NBNS query, NBNS registration, SSDP M-SEARCH, WSD Probe + Hello.
        let q = udp4_frame(MDNS_MAC, PC, PC_IP, mdns224, 5353, 5353, &mdns_query());
        feed(&mut a, ms(10), &q);
        feed(&mut a, ms(11), &q);
        feed(&mut a, ms(12), &udp4_frame([1, 0, 0x5e, 0, 0, 0xfc], PC, PC_IP, Ipv4Addr::new(224, 0, 0, 252), 50000, 5355, &dns_query(5, "wpad", 1)));
        let mut nbq = dns_header(0x8002, 0x0110, 1, 0, 0, 0);
        nbq.extend_from_slice(&nb_encode("FILESERVER", 0x20));
        nbq.extend_from_slice(&[0, 0x20, 0, 1]);
        feed(&mut a, ms(13), &udp4_frame(BCAST, PC, PC_IP, Ipv4Addr::new(192, 168, 1, 255), 137, 137, &nbq));
        let mut nbr = dns_header(0x8003, 0x2910, 1, 0, 0, 1);
        nbr.extend_from_slice(&nb_encode("DESKTOP-ABC", 0x00));
        nbr.extend_from_slice(&[0, 0x20, 0, 1]);
        nbr.extend_from_slice(&rr(&[0xC0, 12], 0x20, 1, &[0x60, 0, 192, 168, 1, 30]));
        feed(&mut a, ms(14), &udp4_frame(BCAST, PC, PC_IP, Ipv4Addr::new(192, 168, 1, 255), 137, 137, &nbr));
        feed(
            &mut a,
            ms(15),
            &udp4_frame(
                SSDP_MAC,
                PC,
                PC_IP,
                ssdp_group(),
                50001,
                1900,
                b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n",
            ),
        );
        feed(&mut a, ms(16), &udp4_frame(SSDP_MAC, PC, PC_IP, ssdp_group(), 3702, 3702,
            b"<s:Envelope><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</a:Action></s:Header><s:Body><d:Probe><d:Types>wprt:PrintDeviceType</d:Types></d:Probe></s:Body></s:Envelope>"));
        feed(&mut a, ms(17), &udp4_frame(SSDP_MAC, PC, PC_IP, ssdp_group(), 3702, 3702,
            b"<s:Envelope><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Hello</a:Action></s:Header><s:Body><d:Hello><d:Types>wsdp:Device pub:Computer</d:Types></d:Hello></s:Body></s:Envelope>"));

        // Gateway: SSDP 200 response unicast to this laptop.
        feed(&mut a, ms(20), &udp4_frame(ME, GW, GW_IP, MY_IP, 1900, 50002,
            b"HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.1:5000/rootDesc.xml\r\nSERVER: Linux/5.4 UPnP/1.1 MiniUPnPd/2.2\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n"));

        // This laptop: its own mDNS query, IGMP report, SSDP search and DAD are never in the census.
        feed(&mut a, ms(30), &udp4_frame(MDNS_MAC, ME, MY_IP, mdns224, 5353, 5353, &mdns_query()));
        feed(&mut a, ms(31), &igmpv3_frame(ME, MY_IP));
        feed(&mut a, ms(32), &udp4_frame(SSDP_MAC, ME, MY_IP, ssdp_group(), 50003, 1900, b"M-SEARCH * HTTP/1.1\r\nST: ssdp:all\r\n\r\n"));
        feed(&mut a, ms(33), &dad_frame(ME, MY_V6.parse().unwrap()));

        let out = a.flush(ms(1000), 0);
        let sv = &out.services;
        assert_eq!((sv.start, sv.end), (t0(), ms(1000)));
        assert!(sv.devices.iter().all(|d| d.mac != mac_str(&ME)), "own frames excluded");
        assert_eq!(sv.devices.len(), 3, "{:#?}", sv.devices);
        assert_eq!(sv.total_packets, out.window.totals.broadcast_multicast.packets);
        assert_eq!(sv.total_packets, 18, "every bcast/mcast frame, ours included");
        assert_eq!(sv.total_bytes, out.window.totals.broadcast_multicast.bytes);

        // TV.
        let tv = sv.devices.iter().find(|d| d.mac == mac_str(&PEER)).unwrap();
        assert_eq!(tv.ipv4.as_deref(), Some("192.168.1.20"));
        assert_eq!(tv.packets, 6);
        assert_eq!(tv.bytes, (2 * ann.len() + igmp.len() + mld.len() + notify.len() + dad.len()) as u64);
        let cast = tv.offers.iter().find(|o| o.protocol == AnnounceProtocol::Mdns).unwrap();
        assert_eq!(tv.offers.iter().filter(|o| o.protocol == AnnounceProtocol::Mdns).count(), 1, "deduplicated");
        assert_eq!((cast.service_type.as_str(), cast.instance.as_deref(), cast.port), ("_googlecast._tcp", Some("Living Room TV"), Some(8009)));
        assert_eq!(cast.txt.get("md").map(String::as_str), Some("Chromecast Ultra"));
        assert!(!cast.txt.contains_key("rs") && !cast.txt.contains_key("secret"));
        let dial = tv.offers.iter().find(|o| o.protocol == AnnounceProtocol::Ssdp).unwrap();
        assert_eq!(dial.service_type, "urn:dial-multiscreen-org:service:dial:1");
        assert_eq!(dial.port, Some(8008));
        assert!(dial.server.as_deref().unwrap().starts_with("Linux/3.8.13+"));
        assert_eq!(tv.multicast_groups, vec!["224.0.0.251", "232.1.1.1", "239.255.255.250", "ff02::fb"]);
        for v6 in ["fe80::3e22:fbff:fe01:203", "2001:db8::20", "2001:db8::3e22:fbff:fe01:203"] {
            assert!(tv.ipv6.contains(&v6.to_string()), "{v6} missing from {:?}", tv.ipv6);
        }
        assert!(tv.ipv6.len() <= MAX_IPV6);
        assert!(tv.names.contains(&"tv-living.local".to_string()) && tv.names.contains(&"Living Room TV".to_string()));
        assert!(tv.seeks.is_empty() && tv.legacy_name_queries.is_empty());

        // PC.
        let pc = sv.devices.iter().find(|d| d.mac == mac_str(&PC)).unwrap();
        assert_eq!(pc.ipv4.as_deref(), Some("192.168.1.30"));
        assert_eq!(pc.legacy_name_queries, vec!["llmnr".to_string(), "nbns".to_string()]);
        let seek = |p: AnnounceProtocol, t: &str| pc.seeks.iter().find(|s| s.protocol == p && s.service_type == t).map(|s| s.count);
        assert_eq!(seek(AnnounceProtocol::Mdns, "_googlecast._tcp"), Some(2));
        assert_eq!(seek(AnnounceProtocol::Mdns, "_airplay._tcp"), Some(2));
        assert_eq!(seek(AnnounceProtocol::Mdns, "_services._dns-sd._udp"), Some(2));
        assert_eq!(seek(AnnounceProtocol::Ssdp, "ssdp:all"), Some(1));
        assert_eq!(seek(AnnounceProtocol::WsDiscovery, "wprt:PrintDeviceType"), Some(1));
        let wsd: Vec<&str> = pc.offers.iter().filter(|o| o.protocol == AnnounceProtocol::WsDiscovery).map(|o| o.service_type.as_str()).collect();
        assert_eq!(wsd, vec!["wsdp:Device", "pub:Computer"]);
        assert_eq!(pc.names, vec!["DESKTOP-ABC".to_string()]);
        assert_eq!(pc.packets, 8);

        // Gateway: unicast search response is an offer, but not broadcast chatter.
        let gw = sv.devices.iter().find(|d| d.mac == mac_str(&GW)).unwrap();
        assert_eq!(gw.packets, 0);
        assert_eq!(gw.offers[0].service_type, "urn:schemas-upnp-org:device:InternetGatewayDevice:1");
        assert_eq!(gw.offers[0].port, Some(5000));
        assert_eq!(gw.ipv4.as_deref(), Some("192.168.1.1"));

        // Sighting attributes derived from TXT / SSDP SERVER.
        let s = out.sightings.iter().find(|s| s.mac == mac_str(&PEER)).unwrap();
        assert_eq!(s.attributes["model"], "Chromecast Ultra");
        assert_eq!(s.attributes["friendly_name"], "Living Room TV");
        assert!(s.attributes["server"].starts_with("Linux/3.8.13+"));
        assert_eq!(s.attributes["ssdp_server"], s.attributes["server"]);
        let g = out.sightings.iter().find(|s| s.mac == mac_str(&GW)).unwrap();
        assert!(!g.attributes.contains_key("model"), "MiniUPnPd is a generic stack");
        let census_tv = out.census.senders.iter().find(|c| c.mac == mac_str(&PEER)).unwrap();
        assert!(census_tv.protocols.contains(&"mld".to_string()) && census_tv.protocols.contains(&"igmp".to_string()));

        // No payload-only text leaks, and the next window starts empty.
        let dump = format!("{out:?}");
        // (PEER's MAC legitimately appears as the `mac` field; the TXT "rs" copy of it was dropped, checked above.)
        for leaked in ["hunter2", "0123456789abcdef", "device-desc.xml", "rootDesc", "abc123def", "uuid:abcd"] {
            assert!(!dump.contains(leaked), "{leaked} leaked");
        }
        let next = a.flush(ms(2000), 0);
        assert!(next.services.devices.is_empty());
        assert_eq!((next.services.total_packets, next.services.total_bytes), (0, 0));
    }

    #[test]
    fn server_product_tokens() {
        assert_eq!(server_product("Linux/4.9 UPnP/1.0 Roku/12").as_deref(), Some("Roku"));
        assert_eq!(server_product("Linux/3.14.0 UPnP/1.0 IpBridge/1.26.0").as_deref(), Some("IpBridge"));
        assert_eq!(server_product("Microsoft-Windows/10.0 UPnP/1.0 UPnP-Device-Host/1.0"), None);
        assert_eq!(server_product("Linux, UPnP/1.0, Portable SDK for UPnP devices/1.6.18"), None);
        assert_eq!(server_product("Linux UPnP/1.0 MiniUPnPd/2.1"), None);
        assert_eq!(server_product("no upnp token here"), None);
        assert_eq!(server_product("UPnP/1.0"), None);
    }

    #[test]
    fn service_census_caps() {
        let mut a = agg();
        // One chatty device: 40 distinct mDNS queries and 40 SSDP types, 40 IGMP groups.
        for i in 0..40u8 {
            let q = dns_query(0, &format!("_svc{i}._tcp.local"), 12);
            feed(&mut a, ms(0), &udp4_frame(MDNS_MAC, PEER, PEER_IP, Ipv4Addr::new(224, 0, 0, 251), 5353, 5353, &q));
            let n = format!("NOTIFY * HTTP/1.1\r\nNT: urn:x:service:s{i}:1\r\nNTS: ssdp:alive\r\n\r\n");
            feed(&mut a, ms(0), &udp4_frame(SSDP_MAC, PEER, PEER_IP, ssdp_group(), 1900, 1900, n.as_bytes()));
            let igmp = [0x16, 0, 0, 0, 239, 9, 9, i];
            feed(&mut a, ms(0), &eth([1, 0, 0x5e, 9, 9, i], PEER, 0x0800, &ipv4(PEER_IP, Ipv4Addr::new(239, 9, 9, i), 2, 1, &igmp)));
        }
        // Many senders.
        for i in 0..1100u32 {
            let mac = [0x3c, 1, (i >> 16) as u8, (i >> 8) as u8, i as u8, 1];
            feed(&mut a, ms(1), &udp4_frame(MDNS_MAC, mac, PEER_IP, Ipv4Addr::new(224, 0, 0, 251), 5353, 5353, &dns_query(0, "_ipp._tcp.local", 12)));
        }
        let out = a.flush(ms(10), 0);
        assert_eq!(out.services.devices.len(), MAX_SVC_DEVICES);
        let p = out.services.devices.iter().find(|d| d.mac == mac_str(&PEER)).unwrap();
        assert_eq!(p.seeks.len(), MAX_SEEKS);
        assert_eq!(p.offers.len(), MAX_OFFERS);
        assert_eq!(p.multicast_groups.len(), MAX_GROUPS);
        assert_eq!(p.packets, 120);
        assert_eq!(out.services.total_packets, 120 + 1100);
    }
}
