//! Device identification (plan M3, Phase 6): rules → tempered naive Bayes → class distribution.
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DeviceClass {
    Router,
    AccessPoint,
    Computer,
    Phone,
    Tablet,
    Printer,
    Tv,
    MediaStreamer,
    SmartSpeaker,
    Camera,
    Nas,
    GameConsole,
    IotDevice,
    Server,
    Unknown,
}

/// Everything the classifier may use about one device. Built by the server from stored observations.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DeviceFeatures {
    pub mac: Option<String>,
    pub mac_randomized: bool,
    /// Vendor from the OUI database (only for globally administered MACs).
    pub oui_vendor: Option<String>,
    /// IP TTL seen in ICMP echo replies (raw, not normalised).
    pub reply_ttl: Option<u8>,
    pub open_ports: Vec<u16>,
    /// Host / instance names from mDNS, NBNS, SSDP, reverse DNS.
    pub names: Vec<String>,
    /// Service types (mDNS "_ipp._tcp", SSDP device URNs, …).
    pub services: Vec<String>,
    /// Announcement attributes (model, manufacturer, friendly_name, server, …).
    pub attributes: BTreeMap<String, String>,
    pub http_titles: Vec<String>,
    pub http_servers: Vec<String>,
    pub tls_subjects: Vec<String>,
    /// The device is the observer's default gateway.
    pub is_gateway: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct ClassScore {
    pub class: DeviceClass,
    pub p: f64,
}

/// One rule that fired, with the likelihood ratio it contributed. Shown to the user as evidence.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct RuleHit {
    /// Stable rule id, e.g. "port.9100.printer".
    pub rule: String,
    /// Plain-language reason, e.g. "Port 9100 (raw printing) is open".
    pub reason: String,
    pub supports: DeviceClass,
    /// Likelihood ratio (> 1 supports `supports`).
    pub weight: f64,
}

/// Classification result. Always `Inferred`. `class` is `Unknown` when the top probability is < 0.5.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct Fingerprint {
    pub class: DeviceClass,
    /// Probability of `class` (or of the best class when `class` is Unknown).
    pub confidence: f64,
    /// Top classes, descending, at most 5, probabilities sum ≤ 1.
    pub distribution: Vec<ClassScore>,
    pub vendor: Option<String>,
    /// e.g. "windows", "linux/unix", "apple", "android", "embedded"; None if no basis.
    pub os_family: Option<String>,
    pub evidence: Vec<RuleHit>,
    pub algorithm: String,
}
