//! Networks, authorizations and device inventory (Phase 3 API types).
use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{ProbeMethod, ProbeOutcome, Tier};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct Authorization {
    pub id: String,
    pub network_id: String,
    pub tier: Tier,
    pub scope_cidrs: Vec<String>,
    pub rate_limit_pps: i32,
    pub statement: String,
    pub granted_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct Network {
    pub id: String,
    pub label: Option<String>,
    #[schema(value_type = Object)]
    pub fingerprint: serde_json::Value,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub active_authorization: Option<Authorization>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct DeviceSummary {
    pub id: String,
    pub network_id: String,
    pub label: Option<String>,
    pub display_name: String,
    pub current_ip: Option<String>,
    pub mac: Option<String>,
    pub mac_randomized: bool,
    pub vendor: Option<String>,
    pub names: Vec<String>,
    pub services: Vec<String>,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub seen_by: Vec<ProbeMethod>,
    pub status: String,
    /// Latest classification (Phase 6); None until fingerprinting has run.
    pub fingerprint: Option<crate::Fingerprint>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct Identifier {
    pub kind: String,
    pub value: String,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub confidence: f32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct Sighting {
    pub at: DateTime<Utc>,
    pub method: ProbeMethod,
    pub outcome: ProbeOutcome,
    pub ip: String,
    pub rtt_us: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct DeviceDetail {
    #[serde(flatten)]
    pub summary: DeviceSummary,
    pub identifiers: Vec<Identifier>,
    pub attributes: BTreeMap<String, String>,
    pub sightings: Vec<Sighting>,
}
