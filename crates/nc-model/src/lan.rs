//! Passive LAN insight: what each device on the owner's network is, what it offers and looks for, who uses
//! whom, its IPv6 addresses, its multicast memberships, and when it is active. Built only from
//! broadcast/multicast traffic that every device sends to the whole network (mDNS, SSDP, LLMNR, NBNS,
//! DHCP, ARP, IPv6 ND, IGMP/MLD), heard by this laptop as an ordinary Wi-Fi client. Other devices'
//! unicast traffic is not visible and never inferred.
//!
//! - Per-window census entries are **Observed**.
//! - Device roles, ecosystems, "who uses whom" links and activity patterns are **Inferred**.
//! - Activity of personal devices (phones, computers, tablets, watches) is shown only when the owner
//!   enables the `personal_activity` setting.
use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::Epistemic;

pub mod lan_kinds {
    /// One capture window's service census ([`super::ServiceCensus`]).
    pub const SERVICE_CENSUS: &str = "service_census";
}

/// TXT / header keys kept from announcements. Anything else is dropped at parse time. Values that look like
/// hardware identifiers (MACs, serials, device ids) are never kept.
pub const TXT_KEYS: &[&str] =
    &["md", "fn", "model", "ty", "product", "manufacturer", "usb_mfg", "usb_mdl", "am", "osxvers", "rpmd", "vs", "ve", "note", "rs", "adminurl"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AnnounceProtocol {
    Mdns,
    Ssdp,
    Llmnr,
    Nbns,
    WsDiscovery,
}

/// A service a device announced (it *offers* it). Observed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct OfferedService {
    pub protocol: AnnounceProtocol,
    /// mDNS service type ("_googlecast._tcp"), SSDP NT/ST ("urn:schemas-upnp-org:device:MediaRenderer:1"), …
    pub service_type: String,
    /// mDNS instance name ("Living Room TV"), when announced.
    pub instance: Option<String>,
    /// SRV port, when announced.
    pub port: Option<u16>,
    /// Whitelisted TXT keys only (see [`TXT_KEYS`]); lower-case keys.
    pub txt: BTreeMap<String, String>,
    /// SSDP SERVER header ("Linux/4.9 UPnP/1.0 …").
    pub server: Option<String>,
}

/// A service type a device looked for (mDNS query, SSDP M-SEARCH ST). Observed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct SoughtService {
    pub protocol: AnnounceProtocol,
    pub service_type: String,
    pub count: u32,
}

/// Everything one sender (by MAC) said in one window.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct DeviceServices {
    pub mac: String,
    pub ipv4: Option<String>,
    /// IPv6 addresses tied to this MAC (ND source/target link-layer options, mDNS AAAA, DAD).
    pub ipv6: Vec<String>,
    /// Names it announced (mDNS hosts/instances, NBNS, LLMNR responses, DHCP host name).
    pub names: Vec<String>,
    pub offers: Vec<OfferedService>,
    pub seeks: Vec<SoughtService>,
    /// IPv4/IPv6 multicast groups joined (IGMP/MLD reports), e.g. "239.255.255.250", "ff02::fb".
    pub multicast_groups: Vec<String>,
    /// Name-resolution protocols it *uses as a client* (llmnr, nbns), which are spoofable on a LAN.
    pub legacy_name_queries: Vec<String>,
    /// Broadcast + multicast packets and bytes it sent in this window.
    pub packets: u64,
    pub bytes: u64,
}

/// Per capture window (stored as `service_census`). Observed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct ServiceCensus {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    pub devices: Vec<DeviceServices>,
    /// All broadcast/multicast packets/bytes in the window (airtime health).
    pub total_packets: u64,
    pub total_bytes: u64,
}

/// A service type in human terms.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct ServiceLabel {
    pub service_type: String,
    /// "Chromecast / Google Cast receiver", "AirPlay receiver", "IPP printer", …
    pub label: String,
    /// casting, audio, printing, file_sharing, remote_access, smart_home, camera, discovery, other
    pub category: String,
    /// The service is security-relevant when exposed (e.g. SMB, SSH, RDP, VNC, UPnP IGD control).
    pub sensitive: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct ServiceUse {
    pub service_type: String,
    pub label: String,
    pub category: String,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    /// Windows in which it was heard.
    pub windows: u32,
}

/// Hourly activity (broadcast/multicast packets) for one device. Inferred.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct ActivityProfile {
    /// Hour start → packets.
    pub hourly: Vec<(DateTime<Utc>, u64)>,
    /// Plain-language patterns, e.g. "chatters every 5 min (heartbeat)", "silent since 3 days".
    pub patterns: Vec<String>,
    pub last_heard: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct DeviceInsight {
    /// Inventory device id when matched by MAC or IP.
    pub device_id: Option<String>,
    /// Hardware identifier: shown to the owner, redacted in shared output.
    pub mac: String,
    pub ipv4: Option<String>,
    pub ipv6: Vec<String>,
    pub names: Vec<String>,
    /// Best descriptive strings from TXT/SSDP ("Chromecast Ultra", "AppleTV6,2", "HP OfficeJet 8020").
    pub model: Option<String>,
    pub friendly_name: Option<String>,
    pub manufacturer: Option<String>,
    /// OS hints with their source ("Linux 4.9 (SSDP server)", "Windows (NBNS + LLMNR)").
    pub os_hints: Vec<String>,
    pub offers: Vec<ServiceUse>,
    pub seeks: Vec<ServiceUse>,
    pub multicast_groups: Vec<String>,
    /// "media receiver", "casting controller", "printer", "file server", "smart-home hub", "camera", …
    pub roles: Vec<String>,
    /// "Google Home", "Apple Home", "Amazon Alexa", "Matter/Thread", "Sonos", "Spotify Connect", …
    pub ecosystems: Vec<String>,
    /// Personal device (phone, computer, tablet, watch): activity hidden unless the owner opted in.
    pub personal: bool,
    /// None when hidden (personal and not opted in) or when there is too little data.
    pub activity: Option<ActivityProfile>,
    pub packets: u64,
    pub first_heard: DateTime<Utc>,
    pub last_heard: DateTime<Utc>,
    pub epistemic: Epistemic,
    pub evidence: Vec<String>,
}

/// "A looks for a service that B offers": who probably uses whom. Inferred.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct ServiceLink {
    /// The seeker (MAC).
    pub from: String,
    /// The provider (MAC).
    pub to: String,
    pub service_type: String,
    pub label: String,
    /// Windows in which the seeker asked while the provider offered.
    pub count: u32,
    pub last_seen: DateTime<Utc>,
    pub confidence: f64,
    pub epistemic: Epistemic,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct Ecosystem {
    pub name: String,
    /// MACs of members (hubs first).
    pub members: Vec<String>,
    pub hubs: Vec<String>,
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct CatalogueEntry {
    pub service_type: String,
    pub label: String,
    pub category: String,
    pub sensitive: bool,
    pub offered_by: u32,
    pub sought_by: u32,
}

/// Broadcast/multicast health: airtime waste from chatter (broadcasts go out at the lowest Wi-Fi rate).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct ChatterHealth {
    /// Mean broadcast/multicast packets per second over the period.
    pub packets_per_s: f64,
    pub bytes_per_s: f64,
    /// Top talkers (MAC, share of packets 0–1).
    pub top_talkers: Vec<(String, f64)>,
    /// "ok", "busy", "storm"
    pub level: String,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct LanInsight {
    pub network_id: String,
    pub at: DateTime<Utc>,
    /// The period covered.
    pub since: DateTime<Utc>,
    pub windows: u32,
    pub devices: Vec<DeviceInsight>,
    pub links: Vec<ServiceLink>,
    pub ecosystems: Vec<Ecosystem>,
    pub catalogue: Vec<CatalogueEntry>,
    pub health: ChatterHealth,
    /// Whether personal-device activity is shown (owner setting `personal_activity`).
    pub personal_activity: bool,
    pub notes: Vec<String>,
}
