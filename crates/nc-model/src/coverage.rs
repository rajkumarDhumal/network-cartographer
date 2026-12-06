//! Vantage-point coverage (ADR 0006): what this observer can and cannot see.
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CoverageStatus {
    Visible,
    Partial,
    Hidden,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct CoverageItem {
    /// local_subnet | other_subnets | other_clients_unicast | broadcast_multicast | announcements |
    /// upstream_path | router_wan_view | radio_environment
    pub area: String,
    pub status: CoverageStatus,
    /// Plain-language explanation with the evidence behind the status.
    pub reason: String,
    /// What would improve coverage (e.g. "connect by cable", "grant probe tier", "enable UPnP status").
    pub improve: Option<String>,
}

/// GET /api/v1/coverage
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct CoverageReport {
    pub network_id: String,
    pub at: DateTime<Utc>,
    pub items: Vec<CoverageItem>,
}
