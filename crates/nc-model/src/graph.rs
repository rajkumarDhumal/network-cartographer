//! Graph view types (plan M6, section 10.2). Typed nodes/edges; never a generic edge.
use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::Epistemic;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    Internet,
    Gateway,
    AccessPoint,
    Subnet,
    Observer,
    Device,
    Service,
    DnsResolver,
    Hop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    /// gateway → internet (our default route goes through the gateway)
    DefaultRoute,
    /// subnet → gateway (routing table)
    RoutesVia,
    /// interface/device → subnet (address within the on-link prefix)
    MemberOfSubnet,
    /// station → access point (BSSID association)
    AssociatedWith,
    /// observer → DNS resolver (configured)
    ResolvesVia,
    /// device → service (announcement or open port)
    Advertises,
    /// traceroute hop i → hop i+1 (logical L3 adjacency, Phase 5)
    NextHopObserved,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct NodeMetrics {
    pub degree: usize,
    pub betweenness: f64,
    pub articulation: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct GraphNode {
    pub id: String,
    pub kind: NodeKind,
    pub label: String,
    pub parent: Option<String>,
    pub epistemic: Epistemic,
    pub confidence: f64,
    pub ref_id: Option<String>,
    pub attrs: BTreeMap<String, String>,
    pub metrics: Option<NodeMetrics>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct GraphEdge {
    pub id: String,
    pub source: String,
    pub target: String,
    pub kind: EdgeKind,
    pub directed: bool,
    pub epistemic: Epistemic,
    pub confidence: f64,
    pub evidence_count: usize,
    pub label: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct GraphStats {
    pub node_count: usize,
    pub edge_count: usize,
    pub components: usize,
    pub articulation_points: Vec<String>,
    pub bridges: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct GraphView {
    pub snapshot_id: String,
    pub network_id: String,
    pub projection: String,
    pub as_of: DateTime<Utc>,
    pub algorithm_version: String,
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
    pub stats: GraphStats,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct EvidenceItem {
    pub observation_id: String,
    pub kind: String,
    pub method: String,
    pub observed_at: DateTime<Utc>,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct EdgeEvidence {
    pub edge: GraphEdge,
    pub evidence: Vec<EvidenceItem>,
}
