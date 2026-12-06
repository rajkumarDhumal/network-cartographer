//! Phase 12 (optional workstream): walk survey. The owner walks the home with this laptop and records Wi-Fi
//! readings at spots identified by a room label, a rough grid position, or both. A continuous walk is
//! also supported: readings arrive every few seconds and the owner taps room markers.
//!
//! Outputs:
//! - per-spot readings (**Observed**);
//! - per-room verdicts (**Inferred** from readings);
//! - an inferred **zone map** (fingerprint clustering plus a 2D layout; *not* a floor plan);
//! - an optional grid heatmap (Observed at spots, **Inferred** in between).
//!
//! Neighbouring networks are used only as anonymous signal landmarks. Their identities are never shown and
//! never raised as findings. Only the owner's own network gets verdicts.
use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{Epistemic, WifiBand};

pub mod survey_kinds {
    /// A survey session: the header ([`super::WalkSurvey`]); stored again when finished.
    pub const WALK_SURVEY: &str = "walk_survey";
    /// One recorded spot ([`super::SurveySpot`]).
    pub const SURVEY_SPOT: &str = "survey_spot";
    /// A spot the owner deleted (tombstone): {"survey_id", "spot_id"}.
    pub const SURVEY_SPOT_DELETED: &str = "survey_spot_deleted";
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SurveyMode {
    /// Spots identified by room name only.
    RoomLabels,
    /// Spots placed on a blank grid (optionally with sketched room boxes).
    GridSketch,
    /// Readings every few seconds while walking; the owner taps "now in <room>".
    ContinuousWalk,
}

/// A sketched room box on the grid (grid units; the owner says what one unit means, default 1 m).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct SketchRoom {
    pub name: String,
    pub x: f64,
    pub y: f64,
    pub w: f64,
    pub h: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct WalkSurvey {
    pub id: String,
    pub network_id: String,
    pub name: String,
    pub mode: SurveyMode,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
    /// Grid size in units (GridSketch). Default 20 × 15.
    pub grid_w: Option<f64>,
    pub grid_h: Option<f64>,
    /// Metres per grid unit, if the owner set it.
    pub unit_m: Option<f64>,
    #[serde(default)]
    pub rooms: Vec<SketchRoom>,
    /// Where the owner says the router sits (grid coordinates and/or room), if known.
    pub router_room: Option<String>,
    pub router_x: Option<f64>,
    pub router_y: Option<f64>,
}

/// One BSS heard at a spot. `own` = belongs to the owner's network (same SSID as the connected one, or a
/// BSSID of the owner's AP group). Foreign entries keep only an anonymised key.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct HeardBss {
    /// The BSSID for the owner's own BSSes; for foreign ones, a salted hash ("nb:xxxxxxxx") that is stable
    /// within one survey.
    pub key: String,
    pub own: bool,
    pub band: WifiBand,
    pub channel: u32,
    /// Median over the scans taken at this spot.
    pub rssi_dbm: f64,
    /// Scans in which it was heard / scans taken.
    pub seen: u32,
    pub scans: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct LinkReading {
    pub connected_bssid: Option<String>,
    pub band: Option<WifiBand>,
    pub channel: Option<u32>,
    /// Median RSSI of the connected BSS over the spot's samples.
    pub rssi_dbm: Option<f64>,
    pub rx_rate_mbps: Option<f64>,
    pub tx_rate_mbps: Option<f64>,
    /// Gateway (own router) echo RTT median and p90 (ms), and loss fraction, from a few light pings.
    pub gw_rtt_ms: Option<f64>,
    pub gw_rtt_p90_ms: Option<f64>,
    pub gw_loss: Option<f64>,
    /// The connected BSSID changed during the spot (roam).
    pub roamed: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct SurveySpot {
    pub id: String,
    pub survey_id: String,
    pub at: DateTime<Utc>,
    /// Room label, if given.
    pub room: Option<String>,
    /// Grid position, if given.
    pub x: Option<f64>,
    pub y: Option<f64>,
    /// Free text, e.g. "near window".
    pub note: Option<String>,
    pub link: LinkReading,
    pub heard: Vec<HeardBss>,
    /// Seconds spent collecting.
    pub duration_s: f64,
    pub epistemic: Epistemic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CoverageVerdict {
    /// Strong and fast (e.g. RSSI ≥ −60 dBm, low gateway RTT).
    Good,
    /// Works, but slower (−60 … −70 dBm or elevated RTT).
    Usable,
    /// Unreliable (−70 … −80 dBm, loss or very high RTT).
    Weak,
    /// Disconnected or below −80 dBm.
    Dead,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct RoomVerdict {
    /// The room label, or "zone:<n>" for unlabelled spots grouped by the zone map.
    pub room: String,
    pub spots: u32,
    pub verdict: CoverageVerdict,
    pub rssi_dbm: Option<f64>,
    pub rx_rate_mbps: Option<f64>,
    pub gw_rtt_ms: Option<f64>,
    pub gw_loss: Option<f64>,
    /// Best band heard for the owner's network here, with its RSSI.
    pub best_band: Option<WifiBand>,
    /// Estimated walls between here and the router (path-loss model; Inferred).
    pub walls_estimate: Option<f64>,
    /// Plain-language advice, e.g. "5 GHz drops here; 2.4 GHz still reaches".
    pub advice: Vec<String>,
    pub epistemic: Epistemic,
    pub evidence: Vec<String>,
}

/// One inferred zone: spots whose fingerprints are similar enough to be one area.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct Zone {
    /// "zone:<n>".
    pub id: String,
    /// Majority room label of its spots, if any.
    pub label: Option<String>,
    pub spot_ids: Vec<String>,
    /// 2D layout position (arbitrary units; from fingerprint distances, so relative only).
    pub x: f64,
    pub y: f64,
    pub verdict: CoverageVerdict,
    pub rssi_dbm: Option<f64>,
    pub walls_estimate: Option<f64>,
    /// Labels whose spots fell into this zone, with counts (e.g. Kitchen + Hall = one open space).
    pub labels: BTreeMap<String, u32>,
    pub epistemic: Epistemic,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct ZoneLink {
    pub a: String,
    pub b: String,
    /// Fingerprint dissimilarity (0 = identical); smaller means more open between the two.
    pub distance: f64,
    /// Likely wall count between them (path-loss model; Inferred).
    pub walls_estimate: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct ZoneMap {
    pub zones: Vec<Zone>,
    pub links: Vec<ZoneLink>,
    /// The zone that looks closest to the router (strongest own signal), if any.
    pub router_zone: Option<String>,
    /// Layout stress (0 = distances fit perfectly in 2D); a quality hint for the UI.
    pub stress: Option<f64>,
    /// Always Inferred: "a layout of how areas relate, not a floor plan".
    pub epistemic: Epistemic,
    pub notes: Vec<String>,
}

/// Interpolated grid of own-network RSSI (GridSketch only).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct Heatmap {
    pub cols: u32,
    pub rows: u32,
    /// Cell size in grid units.
    pub cell: f64,
    /// Row-major RSSI (dBm), `None` where too far from any spot to say.
    pub rssi_dbm: Vec<Option<f64>>,
    /// Interpolation method, e.g. "idw p=2, radius 4".
    pub method: String,
    pub epistemic: Epistemic,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct SurveyAnalysis {
    pub survey: WalkSurvey,
    pub spots: Vec<SurveySpot>,
    pub rooms: Vec<RoomVerdict>,
    pub zones: Option<ZoneMap>,
    pub heatmap: Option<Heatmap>,
    /// Whole-home summary lines (e.g. "2 of 7 rooms weak; the router appears to sit at one end").
    pub summary: Vec<String>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, ToSchema)]
pub struct StartSurvey {
    pub name: Option<String>,
    pub mode: Option<SurveyMode>,
    pub grid_w: Option<f64>,
    pub grid_h: Option<f64>,
    pub unit_m: Option<f64>,
    #[serde(default)]
    pub rooms: Vec<SketchRoom>,
    pub router_room: Option<String>,
    pub router_x: Option<f64>,
    pub router_y: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, ToSchema)]
pub struct RecordSpot {
    pub room: Option<String>,
    pub x: Option<f64>,
    pub y: Option<f64>,
    pub note: Option<String>,
    /// Collection time in seconds (default 8; clamped 3–30). Continuous mode uses short spots (3 s).
    pub seconds: Option<f64>,
    /// Gateway pings at this spot (default 5, max 10; 0 = none).
    pub pings: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct SurveyList {
    pub items: Vec<WalkSurvey>,
}
