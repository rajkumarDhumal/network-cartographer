//! Phase 10: time series, change detection, history and prediction (plan M8, M10, M13).
//! Series values are Observed aggregates; change events and forecasts are Inferred / Predicted.
use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::Epistemic;

pub mod history_kinds {
    /// A detected change (stored once, when confirmed).
    pub const CHANGE_EVENT: &str = "change_event";
    /// A prediction at the time it was made (immutable).
    pub const PREDICTION: &str = "prediction";
    /// The score of a prediction once its outcome is known.
    pub const PREDICTION_SCORE: &str = "prediction_score";
}

/// Well-known series keys (all per network).
pub mod series {
    /// Upstream queueing delay (ISP hop − gateway), ms, per-minute median (load sensor).
    pub const QUEUE_MS: &str = "link.queue_ms";
    /// Fraction of lost first-hop probes per minute.
    pub const HOP_LOSS: &str = "link.hop_loss";
    /// BSS Load station count of the connected AP (minute last value).
    pub const STATIONS: &str = "radio.stations";
    /// BSS Load channel utilisation %, minute mean.
    pub const UTILIZATION: &str = "radio.utilization";
    /// This computer's traffic, bytes per minute (adapter counters via the load sensor).
    pub const OWN_BYTES: &str = "own.bytes";
    /// Devices seen per hour (inventory last_seen).
    pub const DEVICES_SEEN: &str = "devices.seen";
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct SeriesInfo {
    pub key: String,
    pub title: String,
    pub unit: String,
    /// Native resolution of the stored data, seconds.
    pub resolution_s: u32,
    pub first: Option<DateTime<Utc>>,
    pub last: Option<DateTime<Utc>>,
    pub points: u64,
}

/// One aggregated bucket.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct Rollup {
    pub start: DateTime<Utc>,
    pub resolution_s: u32,
    pub n: u32,
    pub mean: f64,
    pub min: f64,
    pub max: f64,
    pub p50: f64,
    pub p95: f64,
}

/// Robust baseline band for one bucket (hour-of-week median ± k·MAD).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct BaselinePoint {
    pub start: DateTime<Utc>,
    pub median: f64,
    pub low: f64,
    pub high: f64,
}

/// GET /api/v1/timeseries
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct TimeSeries {
    pub key: String,
    pub title: String,
    pub unit: String,
    pub resolution_s: u32,
    pub points: Vec<Rollup>,
    /// Hour-of-week baseline over the same buckets (None until ≥ 1 week of data).
    pub baseline: Vec<BaselinePoint>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Detector {
    /// Page's CUSUM on robust-standardised values.
    Cusum,
    /// Bayesian online change-point detection (Adams & MacKay 2007).
    Bocpd,
    /// Loss-rate shift under a Beta-Binomial model.
    BetaBinomial,
    /// A device appeared / disappeared.
    Appearance,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ChangeDirection {
    Up,
    Down,
    Appeared,
    Disappeared,
}

/// A detected change in a series or the device population. Inferred.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct ChangeEvent {
    /// Stable id: "<series>@<unix seconds of `at`>".
    pub id: String,
    pub series: String,
    pub detector: Detector,
    /// Estimated change time (not the detection time).
    pub at: DateTime<Utc>,
    pub detected_at: DateTime<Utc>,
    pub direction: ChangeDirection,
    /// Level before / after (series units), when meaningful.
    pub before: Option<f64>,
    pub after: Option<f64>,
    pub confidence: f64,
    pub epistemic: Epistemic,
    /// Not alerted (still stored): "roaming", "own_traffic", "budget", "warmup".
    pub suppressed: Option<String>,
    pub device_id: Option<String>,
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct AlertBudget {
    /// Alerts allowed per network per day.
    pub per_day: u32,
    pub used_today: u32,
    pub suppressed_today: u32,
}

/// GET /api/v1/changes
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct ChangeList {
    pub events: Vec<ChangeEvent>,
    pub budget: AlertBudget,
}

// ---------------------------------------------------------------- history

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct DeviceDelta {
    pub device_id: String,
    pub label: String,
    /// "ip", "name", "services", "class", "mac"
    pub field: String,
    pub before: Option<String>,
    pub after: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct DeviceRef {
    pub device_id: String,
    pub label: String,
    pub ip: Option<String>,
}

/// GET /api/v1/history/compare?a=&b= — what differs between two sessions (b relative to a). Observed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct SessionDiff {
    pub a: String,
    pub b: String,
    pub a_started: DateTime<Utc>,
    pub b_started: DateTime<Utc>,
    pub added: Vec<DeviceRef>,
    pub removed: Vec<DeviceRef>,
    pub changed: Vec<DeviceDelta>,
    pub unchanged: u32,
    /// Interface/config differences (gateway, DNS, SSID/BSSID, public IP, NAT verdict).
    pub config: Vec<DeviceDelta>,
    pub notes: Vec<String>,
}

// ---------------------------------------------------------------- prediction

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PredictionKind {
    /// From structure (address plan, naming conventions, gaps): available immediately.
    Structural,
    /// From history (hour-of-week baseline / seasonal model): needs ≥ 2 weeks.
    Temporal,
}

/// A falsifiable prediction, stored when made and scored when the outcome is known.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct Prediction {
    pub id: String,
    pub kind: PredictionKind,
    /// What is predicted, e.g. "dhcp_pool", "next_new_device_ip", "hostname_pattern", "queue_ms@<hour>", "stations@<hour>".
    pub target: String,
    pub statement: String,
    pub made_at: DateTime<Utc>,
    /// The prediction can be scored after this time.
    pub resolves_at: Option<DateTime<Utc>>,
    /// For categorical/set predictions: probability of the stated outcome.
    pub probability: Option<f64>,
    /// For numeric predictions: quantiles (p10, p50, p90).
    pub quantiles: Option<(f64, f64, f64)>,
    pub epistemic: Epistemic,
    pub evidence: Vec<String>,
    /// Filled when scored.
    pub outcome: Option<String>,
    /// Brier (probability) or CRPS/pinball (quantiles): lower is better.
    pub score: Option<f64>,
    /// Same score for the baseline (seasonal-naive / base rate), when applicable.
    pub baseline_score: Option<f64>,
    /// Hidden from the main views (e.g. temporal forecasts that don't beat seasonal-naive).
    pub hidden: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct TrackRecord {
    pub made: u32,
    pub scored: u32,
    pub mean_score: Option<f64>,
    pub mean_baseline_score: Option<f64>,
    /// 1 − score / baseline (positive = beats the baseline).
    pub skill: Option<f64>,
    pub by_target: BTreeMap<String, (u32, Option<f64>)>,
}

/// GET /api/v1/predictions
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct PredictionReport {
    pub network_id: String,
    pub at: DateTime<Utc>,
    pub structural: Vec<Prediction>,
    pub temporal: Vec<Prediction>,
    pub track_record: TrackRecord,
    /// Days of history available (temporal predictions need ≥ 14).
    pub history_days: f64,
    pub notes: Vec<String>,
}
