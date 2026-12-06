//! Inference v1, Phase 9b (plan §9): wired-vs-wireless, identity linking (Fellegi–Sunter), topology hypothesis
//! sets with equivalence notes, AP attachment, and expected-information-gain (EIG) recommendations.
//! Every output here is Inferred; the features it rests on are Observed and listed as evidence.
use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{DeviceCount, Epistemic};

pub mod inference_kinds {
    /// One device's RTT profile (interleaved echoes to the device and the gateway).
    pub const RTT_PROFILE: &str = "rtt_profile";
    /// A full inference report (latest one per network is served).
    pub const INFERENCE_REPORT: &str = "inference_report";
    /// An owner decision on an identity link (accept/reject); reversible by a later decision.
    pub const IDENTITY_REVIEW: &str = "identity_review";
}

// ---------------------------------------------------------------- wired vs wireless

/// Interleaved ICMP echoes: gateway, device, gateway, device ... (same Wi-Fi conditions for both legs).
/// `None` = lost. Observed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct RttProfile {
    pub at: DateTime<Utc>,
    pub ip: String,
    pub device_id: Option<String>,
    pub spacing_ms: u32,
    pub device_rtt_ms: Vec<Option<f64>>,
    pub gateway_rtt_ms: Vec<Option<f64>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Medium {
    Wired,
    Wireless,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct MediumEstimate {
    pub device_id: Option<String>,
    pub ip: String,
    /// P(device's own link is Wi-Fi | evidence).
    pub p_wireless: f64,
    /// Committed only when p ≥ 0.8 or ≤ 0.2, else Unknown.
    pub medium: Medium,
    pub epistemic: Epistemic,
    /// Named numeric features (e.g. "excess_min_ms", "excess_iqr_ms", "spike_rate", "loss_rate").
    pub features: BTreeMap<String, f64>,
    pub evidence: Vec<String>,
}

// ---------------------------------------------------------------- identity (Fellegi–Sunter)

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Agreement {
    Agree,
    Disagree,
    /// Field missing on either side: contributes weight 0.
    Missing,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct FieldComparison {
    pub field: String,
    pub agreement: Agreement,
    /// log2(m/u) on agreement, log2((1−m)/(1−u)) on disagreement, 0 when missing.
    pub weight: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum LinkDecision {
    /// Weight above the upper threshold: proposed as the same device (never auto-merged).
    Link,
    /// Between thresholds: shown for review.
    Possible,
    NonLink,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReviewState {
    Accepted,
    Rejected,
}

/// Proposed "same device" link between two device records (typically one device across MAC rotation).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct IdentityLink {
    /// Stable id: "<smaller device id>~<larger device id>".
    pub id: String,
    pub a_device_id: String,
    pub b_device_id: String,
    pub a_label: String,
    pub b_label: String,
    /// Total Fellegi–Sunter weight (log2 likelihood ratio).
    pub weight: f64,
    /// Posterior P(match) using the fitted match prevalence.
    pub probability: f64,
    pub decision: LinkDecision,
    pub comparisons: Vec<FieldComparison>,
    pub review: Option<ReviewState>,
    pub evidence: Vec<String>,
}

/// POST /api/v1/identity/links/{id}/review
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct IdentityReview {
    pub link_id: String,
    pub decision: ReviewState,
    pub at: DateTime<Utc>,
}

// ---------------------------------------------------------------- topology hypotheses

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct HypothesisNode {
    pub key: String,
    /// "internet" | "isp_nat" | "router" | "access_point" | "switch" | "observer" | "device" | "unseen"
    pub kind: String,
    pub label: String,
    /// Not directly observed: implied by the hypothesis.
    pub hidden: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct HypothesisEdge {
    pub src: String,
    pub dst: String,
    /// "upstream" | "wired" | "wireless" | "unknown"
    pub kind: String,
}

/// One candidate model of the network: a graph with hidden nodes + its score.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct TopologyHypothesis {
    pub id: String,
    pub rank: u32,
    pub label: String,
    pub description: String,
    pub log_likelihood: f64,
    pub log_prior: f64,
    pub posterior: f64,
    /// Hidden nodes + extra edges (Occam penalty input).
    pub complexity: u32,
    pub nodes: Vec<HypothesisNode>,
    pub edges: Vec<HypothesisEdge>,
    pub supporting: Vec<String>,
    pub contradicting: Vec<String>,
}

/// Top-k hypotheses + equivalence-class notes ("indistinguishable under available measurements").
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct HypothesisSet {
    pub hypotheses: Vec<TopologyHypothesis>,
    /// Shannon entropy of the posterior, bits.
    pub entropy_bits: f64,
    pub equivalence_notes: Vec<String>,
    pub algorithm: String,
}

// ---------------------------------------------------------------- recommendations (EIG)

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Intrusiveness {
    /// Reads OS state or listens only.
    Passive,
    /// A few packets to the owner's own devices.
    Light,
    /// Sweeps/probes, or briefly changes this computer's Wi-Fi association.
    Active,
    /// Needs the owner to do something (look at the router UI, plug a cable, walk around).
    Manual,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct Recommendation {
    /// Measurement key, e.g. "rtt_profile:192.168.1.20", "wifi_scan", "upnp_query", "owner:router_ui".
    pub key: String,
    pub title: String,
    pub description: String,
    pub intrusiveness: Intrusiveness,
    pub probes: u32,
    pub seconds: f64,
    /// Expected reduction of posterior entropy, bits.
    pub expected_gain_bits: f64,
    pub gain_per_cost: f64,
    /// Hypothesis ids this measurement mostly separates.
    pub discriminates: Vec<String>,
    /// Consent / tier needed, if any.
    pub requires: Option<String>,
}

// ---------------------------------------------------------------- AP attachment

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct RadioAttachment {
    pub bssid: String,
    pub ssid: Option<String>,
    pub channel: u32,
    pub band: String,
    /// Physical AP group (same first five BSSID octets / IE fingerprint).
    pub physical_ap: String,
    pub stations: Option<u16>,
    pub connected: bool,
    /// Age of the radio's data, seconds.
    pub age_s: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct AttachmentSummary {
    pub radios: Vec<RadioAttachment>,
    pub physical_aps: u32,
    /// Stations per physical AP (BSS Load sums).
    pub stations_by_ap: BTreeMap<String, u32>,
    pub single_ap: bool,
    pub note: String,
}

// ---------------------------------------------------------------- report

/// GET /api/v1/inference — the latest inference run for a network.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct InferenceReport {
    pub network_id: String,
    pub run_id: String,
    pub at: DateTime<Utc>,
    pub hypotheses: HypothesisSet,
    pub media: Vec<MediumEstimate>,
    pub identity: Vec<IdentityLink>,
    pub unseen: Option<DeviceCount>,
    pub attachment: Option<AttachmentSummary>,
    pub recommendations: Vec<Recommendation>,
    /// (name, version) of every algorithm that contributed.
    pub algorithms: Vec<(String, String)>,
    pub notes: Vec<String>,
}
