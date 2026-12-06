use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// What this observer can currently do. Drives the UI capability banner and feature gating.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Capabilities {
    pub platform: String,
    /// Process runs with an elevated token (not recommended).
    pub elevated: bool,
    pub npcap: NpcapCapability,
    pub location: LocationCapability,
    pub firewall_profile: FirewallProfile,
    pub egress: Option<EgressInfo>,
    pub timestamping: TimestampingCapability,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct NpcapCapability {
    pub installed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct LocationCapability {
    pub wifi_control: WifiControlAccess,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum WifiControlAccess {
    Allowed,
    Denied,
    PromptRequired,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum FirewallProfile {
    Public,
    Private,
    Domain,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct EgressInfo {
    pub interface: String,
    pub description: String,
    pub ipv4: Option<String>,
    pub prefix_len: u8,
    pub gateway: Option<String>,
    pub ssid: Option<String>,
    pub mac_randomized: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct TimestampingCapability {
    /// Kernel/NIC receive timestamps usable for µs timing research.
    pub kernel_rx: bool,
}

impl Capabilities {
    /// Value used before the first probe completes, and on non-Windows builds.
    pub fn unknown(platform: &str) -> Self {
        Self {
            platform: platform.to_string(),
            elevated: false,
            npcap: NpcapCapability { installed: false },
            location: LocationCapability { wifi_control: WifiControlAccess::Unknown },
            firewall_profile: FirewallProfile::Unknown,
            egress: None,
            timestamping: TimestampingCapability { kernel_rx: false },
        }
    }
}
