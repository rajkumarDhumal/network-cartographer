//! Synthetic research lab (plan §8, Phase 8): experiment manifests and results. Everything here is
//! **Simulated**: synthetic success does not demonstrate real-world reconstruction.
use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

pub const LAB_DISCLAIMER: &str = "Synthetic results: success on generated networks does not demonstrate real-world reconstruction. Only validation on real networks with ground truth (owner inventories, LLDP, switch tables) does.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExperimentKind {
    /// NAT verdict calibration over scenario × jitter × UPnP × STUN-mapping sweeps (plan v1.1).
    NatCalibration,
    /// Device classification on simulated devices: macro-F1, log loss, ECE.
    Fingerprint,
    /// Discovery recall vs visibility conditions + identity resolution through the real store pipeline.
    Discovery,
    /// Graph algorithms on classic models (ER/BA/WS/SBM) as negative controls / sanity checks.
    GraphValidation,
    /// Presence: join/leave detection and device counts from simulated beacon (BSS Load + TIM) streams (Phase 9).
    Presence,
    /// Wired-vs-wireless classification from simulated RTT profiles (Phase 9b).
    Medium,
    /// Fellegi–Sunter identity linking under MAC rotation: pairwise F1 (Phase 9b).
    Identity,
    /// Topology hypothesis sets (top-k coverage, log score), EIG vs round-robin, unseen-count intervals (Phase 9b).
    TopologyInference,
    /// Change detection on synthetic series with injected change points: delay and false alarms/day (Phase 10).
    ChangeDetection,
    /// Hour-of-week forecasts vs seasonal-naive on synthetic weekly series (Phase 10).
    Forecast,
    /// Enterprise L3 mapping on simulated routed networks: subnet match rate, alias precision/recall,
    /// probe budget, sampled-betweenness accuracy (Phase 11).
    L3Topology,
    /// Walk survey on simulated homes with known walls: room verdict accuracy, zone recovery (ARI),
    /// wall-count error, heatmap error (Phase 12 optional workstream).
    WalkSurvey,
}

/// Reproducible description of one experiment. Same manifest (incl. seed) ⇒ byte-identical `output_hash`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct ExperimentManifest {
    pub name: String,
    pub kind: ExperimentKind,
    pub seed: u64,
    /// Simulated clock origin (no wall-clock time enters a run).
    pub start: DateTime<Utc>,
    /// Number of generated networks/replicates per sweep cell.
    pub replicates: u32,
    /// Generator configuration (kind-specific; see nc-lab docs).
    #[schema(value_type = Object)]
    pub generator: serde_json::Value,
    /// Visibility/noise configuration or sweep axes.
    #[schema(value_type = Object)]
    pub visibility: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct MetricValue {
    pub name: String,
    pub value: f64,
    /// 95% interval (bootstrap or Wilson) when computed.
    pub ci_low: Option<f64>,
    pub ci_high: Option<f64>,
    pub n: u64,
    /// Sweep cell this value belongs to, e.g. {"scenario":"cgnat_rfc1918","jitter":"wifi_busy"}.
    pub params: BTreeMap<String, String>,
}

/// One reliability-diagram bin: predicted confidence vs observed accuracy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct CalibrationBin {
    pub lower: f64,
    pub upper: f64,
    pub count: u64,
    pub mean_confidence: f64,
    pub accuracy: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct ResultTable {
    pub title: String,
    pub columns: Vec<String>,
    pub rows: Vec<Vec<String>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExperimentStatus {
    Running,
    Completed,
    Failed,
}

/// GET /api/v1/lab/experiments/{id}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct ExperimentResult {
    pub id: String,
    pub manifest: ExperimentManifest,
    /// SHA-256 of the canonical manifest JSON.
    pub manifest_hash: String,
    /// SHA-256 of the canonical outputs (metrics, tables, calibration) — the reproducibility check.
    pub output_hash: Option<String>,
    pub status: ExperimentStatus,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
    /// Algorithm versions evaluated, e.g. {"nat-tiers":"0.2.0","fingerprint-tnb":"0.1.0"}.
    pub algorithms: BTreeMap<String, String>,
    pub metrics: Vec<MetricValue>,
    /// Reliability diagram of the evaluated confidences (empty when not applicable).
    pub calibration: Vec<CalibrationBin>,
    pub tables: Vec<ResultTable>,
    pub notes: Vec<String>,
    pub error: Option<String>,
    pub disclaimer: String,
}

/// List entry for GET /api/v1/lab/experiments
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct ExperimentSummary {
    pub id: String,
    pub name: String,
    pub kind: ExperimentKind,
    pub seed: u64,
    pub status: ExperimentStatus,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
    pub output_hash: Option<String>,
    /// Up to 4 key metrics for the list view.
    pub headline: Vec<MetricValue>,
}
