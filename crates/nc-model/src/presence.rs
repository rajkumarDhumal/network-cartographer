//! Presence, device counts and household load (plan Phase 9, re-focused after the creative-technique spikes:
//! X3 bufferbloat, X4 beacon TIM, X5 BSS Load station count). Everything here comes from a plain Wi-Fi client:
//! radio facts are Observed; joins/leaves, attributions and unseen counts are Inferred.
use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::Epistemic;

pub mod presence_kinds {
    /// One minute of radio samples of the connected AP (aggregated; raw 2 s samples are not stored).
    pub const RADIO_WINDOW: &str = "radio_window";
    pub const PRESENCE_EVENT: &str = "presence_event";
    /// One minute of load-sensor samples (aggregated).
    pub const LOAD_WINDOW: &str = "load_window";
    pub const LOAD_EVENT: &str = "load_event";
}

/// One read of the connected BSS's latest beacon (no scan triggered). Observed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct RadioSample {
    pub at: DateTime<Utc>,
    pub bssid: String,
    pub channel: u32,
    /// BSS Load element station count (None when the AP doesn't send BSS Load).
    pub stations: Option<u16>,
    pub utilization_pct: Option<f32>,
    /// Association IDs whose bit is set in the TIM partial virtual bitmap (sleeping stations with buffered frames).
    /// Empty when the IE blob has no TIM (driver gave a probe response) — see `tim_present`.
    pub tim_aids: Vec<u16>,
    pub tim_present: bool,
    pub dtim_period: Option<u8>,
    /// Group-addressed traffic buffered (bitmap control bit 0).
    pub multicast_buffered: bool,
    /// Host time minus the entry's host timestamp (freshness), ms.
    pub age_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct StationChange {
    pub at: DateTime<Utc>,
    pub from: u16,
    pub to: u16,
}

/// One minute of radio samples, stored as an observation. Observed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct RadioWindow {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    pub bssid: String,
    pub samples: u32,
    pub stations_last: Option<u16>,
    pub stations_min: Option<u16>,
    pub stations_max: Option<u16>,
    pub utilization_mean: Option<f32>,
    pub utilization_max: Option<f32>,
    /// AIDs seen in the TIM during the window → number of samples each was set.
    pub aid_activity: BTreeMap<u16, u32>,
    pub tim_samples: u32,
    pub changes: Vec<StationChange>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PresenceEventKind {
    /// Station count rose.
    Join,
    /// Station count fell.
    Leave,
    /// A leave and a join within a short gap with the count back where it was: likely one device that
    /// reconnected or rotated its MAC.
    Rejoin,
}

/// A join/leave of a device on the observer's access point. Inferred (from Observed radio facts).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct PresenceEvent {
    pub at: DateTime<Utc>,
    pub kind: PresenceEventKind,
    pub bssid: String,
    pub stations_before: u16,
    pub stations_after: u16,
    pub aids_added: Vec<u16>,
    pub aids_removed: Vec<u16>,
    /// Attributed device (by timing correlation with passive DHCP/ARP/mDNS sightings or probe results).
    pub device_id: Option<String>,
    pub mac: Option<String>,
    pub hostname: Option<String>,
    pub epistemic: Epistemic,
    /// Confidence that the event is real (and, when attributed, that the attribution is right).
    pub confidence: f64,
    pub evidence: Vec<String>,
}

/// How many devices are on the network right now, and how many we can't see. Mixed epistemics per field.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct DeviceCount {
    pub at: DateTime<Utc>,
    /// Stations associated to the observer's AP radios (BSS Load sum, incl. this computer). Observed.
    pub associated: Option<u32>,
    /// Devices that answered or were heard in the last 15 minutes (excluding this computer). Observed.
    pub seen_recently: u32,
    /// Of those, heard only passively.
    pub passive_only: u32,
    /// Devices present but not seen (point estimate). Inferred.
    pub unseen_estimate: Option<u32>,
    /// 90% interval for the total device count. Inferred.
    pub total_low: Option<u32>,
    pub total_high: Option<u32>,
    /// "bss_load" (AP station count), "chao1" (capture–recapture over sweep rounds) or "bss_load+chao1".
    pub method: String,
    pub evidence: Vec<String>,
}

/// One second of the bufferbloat sensor (kept in memory; minute aggregates are stored).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct LoadSample {
    pub at: DateTime<Utc>,
    pub gateway_rtt_ms: Option<f64>,
    pub hop_rtt_ms: Option<f64>,
    /// Upstream queueing estimate: min over the second of (hop − gateway), ms.
    pub queue_ms: Option<f64>,
    /// This computer's own adapter throughput (bytes/s), to subtract our own traffic.
    pub own_rx_bps: u64,
    pub own_tx_bps: u64,
}

/// One minute of the load sensor. Observed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct LoadWindow {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    pub hop: String,
    pub samples: u32,
    pub lost: u32,
    pub queue_median_ms: Option<f64>,
    pub queue_p95_ms: Option<f64>,
    pub queue_max_ms: Option<f64>,
    pub own_rx_mean_bps: u64,
    pub own_tx_mean_bps: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum LoadAttribution {
    /// This computer's own traffic explains the load.
    ThisComputer,
    /// The link was loaded while this computer was quiet: other devices.
    OtherDevices,
    Mixed,
}

/// A period when the household's internet link was saturated. Inferred.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct LoadEvent {
    pub start: DateTime<Utc>,
    /// None while ongoing.
    pub end: Option<DateTime<Utc>>,
    pub peak_queue_ms: f64,
    pub median_queue_ms: f64,
    pub baseline_ms: f64,
    pub attribution: LoadAttribution,
    pub confidence: f64,
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct MonitorStatus {
    pub radio_running: bool,
    pub load_running: bool,
    pub since: Option<DateTime<Utc>>,
    pub radio_interval_ms: u32,
    /// The driver delivers beacon IEs (TIM seen) for the connected BSS.
    pub beacons_available: Option<bool>,
    /// The AP sends BSS Load.
    pub bss_load_available: Option<bool>,
    /// Load sensor needs internet-diagnostics consent (it pings the first ISP hop).
    pub load_consent: bool,
    pub notes: Vec<String>,
}

/// GET /api/v1/presence
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct PresenceSummary {
    pub network_id: String,
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    pub monitor: MonitorStatus,
    pub count: Option<DeviceCount>,
    pub events: Vec<PresenceEvent>,
    pub radio: Vec<RadioWindow>,
    pub load: Vec<LoadWindow>,
    pub load_events: Vec<LoadEvent>,
    pub notes: Vec<String>,
}
