//! Ground truth of a generated network (shared contract of generators, simulator and evaluators).
//! The truth is never shown to the inference pipeline: only the simulator reads it.
use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use nc_model::{DeviceClass, MappingBehaviour, NatVerdict, SecurityMode, WifiBand};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LabNetwork {
    pub name: String,
    pub seed: u64,
    /// home | enterprise | classic
    pub kind: String,
    /// Simulated clock origin.
    pub start: DateTime<Utc>,
    /// The observer (this laptop in the simulation).
    pub observer: TruthDevice,
    pub devices: Vec<TruthDevice>,
    pub subnets: Vec<TruthSubnet>,
    /// Physical/logical links (L2 attachment, backhaul, WAN).
    pub links: Vec<TruthLink>,
    pub aps: Vec<TruthAp>,
    /// Foreign (neighbour) access points heard on air.
    pub foreign_bss: Vec<TruthBss>,
    pub upstream: TruthUpstream,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TruthSubnet {
    pub id: String,
    /// e.g. "192.168.1.0/24"
    pub cidr: String,
    pub gateway_ip: String,
    pub vlan: Option<u16>,
    /// home | staff | guest | iot | servers | mgmt | voice
    pub role: String,
    /// Wi-Fi client isolation on this subnet's SSID.
    pub client_isolation: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TruthDevice {
    /// Stable truth id, e.g. "d017".
    pub id: String,
    pub class: DeviceClass,
    /// Vendor name as an OUI database would report it (None for randomized MACs).
    pub vendor: Option<String>,
    /// Hardware MAC (globally administered).
    pub hw_mac: String,
    /// MAC shown on the network over time: (from, mac). Randomizing devices rotate; others keep hw_mac.
    pub macs: Vec<(DateTime<Utc>, String)>,
    pub ip: String,
    pub subnet: String,
    pub hostname: Option<String>,
    /// mDNS service types / SSDP device URNs it announces when asked.
    pub services: Vec<String>,
    /// Announcement attributes (model, manufacturer, friendly_name, server…).
    pub attributes: BTreeMap<String, String>,
    pub open_ports: Vec<u16>,
    /// Answers ICMP echo.
    pub icmp: bool,
    /// Initial TTL of its replies (64/128/255).
    pub ttl: u8,
    /// Probability of being asleep/unreachable at a given probe time.
    pub sleep_prob: f64,
    /// Answers multicast discovery (mDNS/SSDP/WSD/NBNS) when awake.
    pub announces: bool,
    /// HTTP title / server it would show to a GET / (for service checks).
    pub http_title: Option<String>,
    pub http_server: Option<String>,
    /// Attached via Wi-Fi to this AP id, or wired.
    pub attached_ap: Option<String>,
    pub wired: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TruthLink {
    pub a: String,
    pub b: String,
    /// wifi | wired | backhaul_wifi | backhaul_wired | wan | powerline
    pub kind: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TruthBss {
    pub bssid: String,
    pub ssid: Option<String>,
    pub band: WifiBand,
    pub channel: u32,
    pub width_mhz: u16,
    pub security: SecurityMode,
    pub ciphers: Vec<String>,
    pub wps: bool,
    pub pmf: bool,
    pub vendor_ouis: Vec<String>,
    /// RSSI as heard at the observer's position (dBm, before noise).
    pub rssi_dbm: i32,
    pub stations: Option<u16>,
    pub utilization_pct: Option<f32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TruthAp {
    /// Physical AP id, e.g. "ap0".
    pub id: String,
    pub vendor: String,
    /// Mesh node / controller-managed AP / router-integrated.
    pub role: String,
    pub bss: Vec<TruthBss>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TruthHop {
    pub ip: String,
    /// Answers TTL-exceeded.
    pub responds: bool,
    /// One-way added latency to reach this hop from the previous one (ms).
    pub added_ms: f64,
    /// This box performs NAT.
    pub nat: bool,
    /// cpe | isp_access | isp_core | cgnat | transit | target
    pub role: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TruthUpstream {
    /// The ground-truth NAT situation.
    pub verdict: NatVerdict,
    /// Path beyond the observer's gateway, in order (the gateway itself is not included).
    pub hops: Vec<TruthHop>,
    /// Router reports WAN via UPnP IGD.
    pub upnp: bool,
    /// The WAN address the home router has (private/CGNAT/public).
    pub router_wan_ip: String,
    pub public_ip: String,
    pub mapping: MappingBehaviour,
    /// Public IPs differ per destination (pooled CGNAT).
    pub pooled: bool,
}

/// Where the simulated observer stands and what the network lets it see.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Visibility {
    /// "wifi" | "wired"
    pub vantage: String,
    /// Multiplies every device's sleep probability.
    pub sleep_scale: f64,
    /// AP drops multicast/broadcast discovery replies.
    pub multicast_filtered: bool,
    /// Windows Public profile drops unsolicited replies to multicast queries.
    pub public_firewall_profile: bool,
    /// Probability any single probe reply is lost.
    pub loss: f64,
    /// RTT jitter model for the observer's own link: median and p95 extra delay (ms).
    pub jitter_median_ms: f64,
    pub jitter_p95_ms: f64,
    /// Gateway answers ARP for many IPs (proxy ARP artifact).
    pub proxy_arp: bool,
}

impl Default for Visibility {
    fn default() -> Self {
        Self {
            vantage: "wifi".into(),
            sleep_scale: 1.0,
            multicast_filtered: false,
            public_firewall_profile: false,
            loss: 0.02,
            jitter_median_ms: 2.0,
            jitter_p95_ms: 8.0,
            proxy_arp: false,
        }
    }
}
