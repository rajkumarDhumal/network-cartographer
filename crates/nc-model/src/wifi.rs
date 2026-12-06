//! Wi-Fi survey and radio analysis (plan M11, Phase 6).
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{BssLoad, Finding};

pub mod wifi_kinds {
    pub const WIFI_SURVEY: &str = "wifi_survey";
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum WifiBand {
    #[serde(rename = "2.4ghz")]
    Ghz2_4,
    #[serde(rename = "5ghz")]
    Ghz5,
    #[serde(rename = "6ghz")]
    Ghz6,
    Unknown,
}

/// Security mode derived from the RSN/WPA IEs and the privacy capability bit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SecurityMode {
    Open,
    /// Opportunistic Wireless Encryption (Enhanced Open).
    Owe,
    Wep,
    /// WPA1 (vendor IE 00:50:F2:01).
    Wpa,
    Wpa2Personal,
    Wpa2Enterprise,
    /// WPA3-SAE together with WPA2-PSK (transition mode).
    Wpa3Transition,
    Wpa3Personal,
    Wpa3Enterprise,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PmfMode {
    Disabled,
    Capable,
    Required,
}

/// One BSS (one radio interface / virtual AP) seen in a scan. Observed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct BssEntry {
    /// Lowercase colon-separated BSSID.
    pub bssid: String,
    /// None for hidden SSIDs (zero-length or all-NUL SSID).
    pub ssid: Option<String>,
    pub rssi_dbm: i32,
    /// Windows link quality 0–100.
    pub link_quality: u32,
    pub channel: u32,
    pub band: WifiBand,
    pub center_freq_mhz: u32,
    /// From HT/VHT/HE operation IEs when present.
    pub channel_width_mhz: Option<u16>,
    pub phy: String,
    pub security: SecurityMode,
    /// Pairwise ciphers, e.g. ["ccmp"], ["tkip","ccmp"].
    pub ciphers: Vec<String>,
    /// AKM suites, e.g. ["psk"], ["sae"], ["8021x"], ["owe"].
    pub akms: Vec<String>,
    pub pmf: Option<PmfMode>,
    /// WPS IE present (vendor IE 00:50:F2 type 4).
    pub wps: bool,
    pub bss_load: Option<BssLoad>,
    /// OUIs of vendor-specific IEs (221), lowercase "aa:bb:cc", deduplicated, sorted.
    pub vendor_ouis: Vec<String>,
    pub beacon_interval_tu: u16,
    /// This is the BSS the observer is associated with.
    pub connected: bool,
}

/// Result of one scan of the radio environment from this observer's adapter.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct WifiSurvey {
    pub at: DateTime<Utc>,
    pub interface: String,
    pub connected_bssid: Option<String>,
    pub entries: Vec<BssEntry>,
    /// Notes about scan limits (location consent missing, scan refused, cached list only, …).
    pub notes: Vec<String>,
}

/// A group of BSSIDs judged to be one physical access point. Inferred.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct PhysicalAp {
    /// Stable id: the lowest BSSID of the group.
    pub id: String,
    pub bssids: Vec<String>,
    pub ssids: Vec<String>,
    pub bands: Vec<WifiBand>,
    /// Strongest RSSI across the group.
    pub rssi_dbm: i32,
    /// Includes the observer's connected BSS.
    pub connected: bool,
    /// Sum of BSS Load station counts across the group's BSSIDs, if any report it.
    pub stations: Option<u32>,
    pub confidence: f64,
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct ChannelLoad {
    pub channel: u32,
    /// BSSes whose primary channel is this one, or that overlap it (2.4 GHz: ±4 channels).
    pub networks: u32,
    pub strongest_dbm: Option<i32>,
    /// Max BSS Load utilization reported on this channel.
    pub utilization_pct: Option<f32>,
    /// Lower is better. Explained in `ChannelRecommendation::reasons`.
    pub score: f64,
}

/// Channel advice for the band the observer's AP uses (or each band seen). Inferred.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct ChannelRecommendation {
    pub band: WifiBand,
    pub current_channel: Option<u32>,
    /// None when the current channel is already within 10% of the best score.
    pub recommended_channel: Option<u32>,
    pub per_channel: Vec<ChannelLoad>,
    pub reasons: Vec<String>,
}

/// Analysis of one survey. Findings (weak security, evil-twin suspicion, WPS) use the shared Finding type.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct WifiAnalysis {
    pub survey_at: DateTime<Utc>,
    pub aps: Vec<PhysicalAp>,
    pub recommendations: Vec<ChannelRecommendation>,
    pub findings: Vec<Finding>,
    pub algorithm: String,
}

/// GET /api/v1/wifi
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct WifiReport {
    pub survey: WifiSurvey,
    pub analysis: WifiAnalysis,
}
