//! Passive capture and traffic intelligence (plan M4, Phase 7; v1.1 scope: Wi-Fi client vantage).
//!
//! On Wi-Fi a station receives (a) its own unicast, (b) broadcast/multicast the AP forwards. Other clients'
//! unicast is never delivered: it is reported as *unknown*, never as absent (ADR 0006). No payload bytes are
//! persisted: only header fields, and parsed DNS/DHCP/ND metadata.
use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

pub mod traffic_kinds {
    pub const FLOW_WINDOW: &str = "flow_window";
    pub const BROADCAST_CENSUS: &str = "broadcast_census";
    pub const DNS_OBSERVATION: &str = "dns_observation";
    pub const DHCP_OBSERVATION: &str = "dhcp_observation";
    pub const ROUTER_ADVERT: &str = "router_advert";
    pub const ARP_OBSERVATION: &str = "arp_observation";
}

/// One bidirectional own-traffic flow (5-tuple) within a window. Observed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct FlowRecord {
    /// tcp | udp | icmp | icmpv6 | other
    pub proto: String,
    /// This computer's side, "ip:port" (IPv6 as "[ip]:port"); port 0 for ICMP.
    pub local: String,
    pub remote: String,
    pub first: DateTime<Utc>,
    pub last: DateTime<Utc>,
    pub packets_out: u64,
    pub packets_in: u64,
    /// Bytes on the wire (frame length).
    pub bytes_out: u64,
    pub bytes_in: u64,
    pub syn_seen: bool,
    pub fin_or_rst_seen: bool,
    /// Service guess from well-known ports: dns, https, http, quic, ntp, ssh, mdns, ssdp, dhcp, … or None.
    pub app: Option<String>,
    /// Filled by the server from the OS connection table (by local port), when known.
    pub pid: Option<u32>,
    pub process: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct Counter {
    pub packets: u64,
    pub bytes: u64,
}

/// What the adapter delivered in a window, split into the three visibility bands (plan M4).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct TrafficTotals {
    pub all: Counter,
    /// Unicast to/from this computer.
    pub own_unicast: Counter,
    pub broadcast_multicast: Counter,
    /// Unicast between other hosts that still reached the adapter (≈0 on Wi-Fi; non-zero hints at a hub/mirror).
    pub other_unicast: Counter,
    /// Per protocol label ("arp", "ipv4/tcp", "ipv6/udp", "eapol", "lldp", …).
    pub by_protocol: BTreeMap<String, Counter>,
}

/// One flush window of the capture. Stored as a `flow_window` observation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct FlowWindow {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    pub interface: String,
    pub flows: Vec<FlowRecord>,
    pub totals: TrafficTotals,
    /// Packets the driver/kernel dropped in this window (pcap stats delta).
    pub dropped: u64,
}

/// A host heard via broadcast/multicast. Observed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct BroadcastSender {
    pub mac: String,
    pub ip: Option<String>,
    /// Protocols heard from it: arp, mdns, ssdp, llmnr, nbns, dhcp, dhcpv6, ndp, igmp, wsd, other.
    pub protocols: Vec<String>,
    pub packets: u64,
    pub first: DateTime<Utc>,
    pub last: DateTime<Utc>,
    /// Self-announced names (mDNS/NBNS/LLMNR/DHCP host name).
    pub names: Vec<String>,
}

/// "who asked for whom" from ARP requests (intent graph; plan M6 communication projection).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct ArpIntent {
    pub sender_ip: String,
    pub sender_mac: String,
    pub target_ip: String,
    pub count: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct BroadcastCensus {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    pub senders: Vec<BroadcastSender>,
    pub arp_intents: Vec<ArpIntent>,
}

/// One plaintext DNS transaction of this computer (DoH/DoT are invisible by design). Observed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct DnsObservation {
    pub at: DateTime<Utc>,
    pub client: String,
    pub server: String,
    pub qname: String,
    /// A, AAAA, HTTPS, CNAME, PTR, TXT, … or the number.
    pub qtype: String,
    /// NOERROR, NXDOMAIN, SERVFAIL, … None if no response was seen.
    pub rcode: Option<String>,
    /// Answer data (addresses, CNAME targets), max 16.
    pub answers: Vec<String>,
    pub latency_ms: Option<f64>,
}

/// One DHCP message seen (broadcast ones from any client; own unicast ones). Observed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct DhcpObservation {
    pub at: DateTime<Utc>,
    /// discover | offer | request | decline | ack | nak | release | inform | other
    pub message_type: String,
    pub client_mac: String,
    /// Frame source (the sender of this message).
    pub src_mac: String,
    pub src_ip: Option<String>,
    /// Option 54.
    pub server_id: Option<String>,
    /// yiaddr when non-zero.
    pub your_ip: Option<String>,
    /// Option 12.
    pub hostname: Option<String>,
    /// Option 60.
    pub vendor_class: Option<String>,
    /// Option 55, in order: a classic DHCP fingerprint.
    pub param_request_list: Vec<u8>,
    /// Options 3 / 6 (offers and acks).
    pub routers: Vec<String>,
    pub dns_servers: Vec<String>,
}

/// IPv6 Router Advertisement. Observed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct RouterAdvert {
    pub at: DateTime<Utc>,
    pub src_mac: String,
    pub src_ip: String,
    pub router_lifetime_s: u16,
    pub prefixes: Vec<String>,
    /// RDNSS option.
    pub dns_servers: Vec<String>,
}

/// One ARP packet's claim "ip is-at mac" (replies and gratuitous ARP), aggregated per window. Observed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct ArpObservation {
    pub at: DateTime<Utc>,
    pub ip: String,
    pub mac: String,
    /// reply | gratuitous | request
    pub kind: String,
    pub count: u64,
}

/// GET /api/v1/capture/status
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct CaptureStatus {
    pub npcap_installed: bool,
    pub npcap_version: Option<String>,
    /// User consent setting `passive_capture`.
    pub consent: bool,
    pub running: bool,
    pub interface: Option<String>,
    pub started_at: Option<DateTime<Utc>>,
    pub packets: u64,
    pub bytes: u64,
    pub dropped: u64,
    pub windows_flushed: u64,
    pub window_s: u32,
    pub error: Option<String>,
}

/// Per-process own traffic (joined from flows by local port → OS connection table PID).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct AppUsage {
    /// Process name, or "(unknown)" when the socket was already closed.
    pub process: String,
    pub pids: Vec<u32>,
    pub flows: u32,
    pub bytes_out: u64,
    pub bytes_in: u64,
    /// Top remote endpoints (ip) by bytes, max 5.
    pub top_remotes: Vec<String>,
}

/// A remote endpoint with enrichment.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct RemoteUsage {
    pub ip: String,
    pub bytes_out: u64,
    pub bytes_in: u64,
    pub flows: u32,
    /// "AS15169 GOOGLE - Google LLC" from the offline ASN database.
    pub asn: Option<String>,
    pub country: Option<String>,
    /// Names this computer resolved to this IP (from DNS observations in the period).
    pub names: Vec<String>,
}

/// GET /api/v1/traffic
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct TrafficSummary {
    pub network_id: String,
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    pub windows: u32,
    pub totals: TrafficTotals,
    pub apps: Vec<AppUsage>,
    pub remotes: Vec<RemoteUsage>,
    /// Top flows by bytes, max 200.
    pub flows: Vec<FlowRecord>,
    /// Plain-language statement of what this vantage cannot see.
    pub unknown_band_note: String,
}

/// GET /api/v1/traffic/reconcile: capture vs the OS connection table (plan Phase 7 acceptance).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct Reconciliation {
    pub at: DateTime<Utc>,
    /// Established TCP connections to non-loopback remotes in the OS table.
    pub os_connections: u32,
    /// Of those, how many appear as captured flows in the last windows.
    pub matched: u32,
    pub coverage_pct: f64,
    pub unmatched_examples: Vec<String>,
    pub note: String,
}
