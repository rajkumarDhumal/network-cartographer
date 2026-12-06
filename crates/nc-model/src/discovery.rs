//! Discovery types (plan M2, Phase 3). Shared by probes, the engine, storage and the API.
use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::Tier;

pub mod discovery_kinds {
    pub const PROBE_RESULT: &str = "probe_result";
    pub const SERVICE_ANNOUNCEMENT: &str = "service_announcement";
    pub const DISCOVERY_RUN: &str = "discovery_run";
    pub const VISIBILITY_PROFILE: &str = "visibility_profile";
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProbeMethod {
    /// Passive read of the OS neighbour cache (observe tier).
    NeighborCache,
    /// SendARP / ARP-population sweep (discover tier).
    Arp,
    /// Multicast/unicast service discovery queries (discover tier).
    Mdns,
    Ssdp,
    Wsd,
    Nbns,
    /// ICMP echo (probe tier).
    Icmp,
    /// TCP connect to a curated port list (probe tier).
    Tcp,
    /// Heard in passive capture (broadcast/multicast, own traffic); observe tier (Phase 7).
    Passive,
}

impl ProbeMethod {
    /// Minimum tier that may use this method (plan section 14).
    pub fn required_tier(self) -> Tier {
        match self {
            ProbeMethod::NeighborCache | ProbeMethod::Passive => Tier::Observe,
            ProbeMethod::Arp | ProbeMethod::Mdns | ProbeMethod::Ssdp | ProbeMethod::Wsd | ProbeMethod::Nbns => Tier::Discover,
            ProbeMethod::Icmp | ProbeMethod::Tcp => Tier::Probe,
        }
    }
}

impl Tier {
    pub fn rank(self) -> u8 {
        match self {
            Tier::Observe => 0,
            Tier::Discover => 1,
            Tier::Probe => 2,
        }
    }
    pub fn allows(self, m: ProbeMethod) -> bool {
        self.rank() >= m.required_tier().rank()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProbeOutcome {
    Reply,
    Timeout,
    Refused,
    Filtered,
    Error,
}

/// Result of one probe to one target.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct ProbeResult {
    pub target: String,
    pub method: ProbeMethod,
    pub outcome: ProbeOutcome,
    pub mac: Option<String>,
    pub rtt_us: Option<u64>,
    pub ttl: Option<u8>,
    pub port: Option<u16>,
    pub at: DateTime<Utc>,
}

/// Information a device announced about itself (names, services, model attributes).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct ServiceAnnouncement {
    pub ip: String,
    #[schema(value_type = String)]
    pub method: Option<ProbeMethod>,
    /// Host names / instance names (e.g. "Living-Room-TV.local", NetBIOS name).
    pub names: Vec<String>,
    /// Service types (e.g. "_airplay._tcp", "urn:schemas-upnp-org:device:MediaRenderer:1").
    pub services: Vec<String>,
    /// Model-ish attributes: model, manufacturer, friendly_name, server, udn, device_id, workgroup, …
    pub attributes: BTreeMap<String, String>,
}

/// Network-level conditions that limit what discovery can see (plan section 3.3).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct VisibilityProfile {
    pub at: DateTime<Utc>,
    /// Devices answering discovery (excluding us).
    pub hosts_found: u32,
    /// Stations the AP reports in its beacon (incl. us), if known.
    pub ap_reported_stations: Option<u16>,
    /// Lower bound on devices present but not found (AP count − 1 − found), if computable.
    pub unseen_estimate: Option<u32>,
    /// Only the gateway answered although the AP reports other stations.
    pub isolation_suspected: bool,
    /// MACs answering for more than 3 IPs (proxy-ARP artifact).
    pub proxy_arp_macs: Vec<String>,
    /// Any multicast/announcement replies received.
    pub announcements_seen: bool,
    /// Windows reports constrained connectivity (captive portal / sign-in required).
    pub captive_portal_suspected: bool,
    pub notes: Vec<String>,
}

/// Summary of a discovery run (stored as an observation and returned by the jobs API).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct DiscoveryRun {
    pub job_id: String,
    pub session_id: String,
    pub tier: Tier,
    pub methods: Vec<ProbeMethod>,
    pub scope: Vec<String>,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
    pub probes_sent: u64,
    pub hosts_found: u32,
    /// running | completed | cancelled | failed
    pub status: String,
    pub error: Option<String>,
}

/// Curated TCP port list for the probe tier (plan M2). Small, no vulnerability probes.
/// v1.1 adds 21/23/3389/5900/8443 for exposure checks (plan Phase 6).
pub const TCP_PORTS: &[u16] = &[21, 22, 23, 53, 80, 443, 445, 554, 631, 1900, 3389, 5000, 5900, 8008, 8009, 8080, 8443, 9100, 49000, 62078];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tier_gating() {
        assert!(Tier::Observe.allows(ProbeMethod::NeighborCache));
        assert!(!Tier::Observe.allows(ProbeMethod::Arp));
        assert!(Tier::Discover.allows(ProbeMethod::Mdns));
        assert!(!Tier::Discover.allows(ProbeMethod::Tcp));
        assert!(Tier::Probe.allows(ProbeMethod::Icmp));
    }
}
