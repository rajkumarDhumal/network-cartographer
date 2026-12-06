//! Local HTTP API (plan Â§11). Bound to loopback by the server binary.

pub mod assess;
pub mod discovery;
pub mod enterprise;
pub mod graph;
pub mod history;
pub mod inference;
pub mod infra;
pub mod inventory;
pub mod lab;
pub mod lan;
pub mod presence;
pub mod privacy;
pub mod problem;
pub mod security;
pub mod sessions;
pub mod survey;
mod system;
pub mod traffic;

pub use discovery::{DiscoveryControl, DiscoveryError};
pub use sessions::SessionControl;

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::middleware;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::routing::get;
use chrono::{DateTime, Utc};
use futures_util::stream::Stream;
use nc_model::Capabilities;
use nc_store::Store;
use serde::Serialize;
use tokio::sync::{RwLock, broadcast};
use tokio_stream::StreamExt;
use tokio_stream::wrappers::BroadcastStream;
use utoipa::OpenApi;

/// Server-sent event published to all connected tabs.
#[derive(Debug, Clone, Serialize)]
pub struct ServerEvent {
    pub name: &'static str,
    pub data: serde_json::Value,
}

#[derive(Clone)]
pub struct AppState {
    pub token: Arc<str>,
    pub allowed_origins: Arc<Vec<String>>,
    pub started_at: DateTime<Utc>,
    pub app_version: &'static str,
    pub store: Option<Store>,
    /// Session control (None when the database is unavailable).
    pub sessions: Option<Arc<dyn SessionControl>>,
    /// Discovery engine (None when the database is unavailable).
    pub discovery: Option<Arc<dyn DiscoveryControl>>,
    /// Upstream analyzer (None when the database is unavailable).
    pub infra: Option<Arc<dyn infra::InfraControl>>,
    /// Phase 6 assessor: Wi-Fi, security checks, coverage, OUI (None when the database is unavailable).
    pub assess: Option<Arc<dyn assess::AssessControl>>,
    /// Phase 7 passive capture manager (None when the database is unavailable).
    pub capture: Option<Arc<dyn traffic::CaptureControl>>,
    /// Phase 8 research lab runner (None when the database is unavailable).
    pub lab: Option<Arc<dyn lab::LabControl>>,
    /// Phase 9 presence / load monitor (None when the database is unavailable).
    pub presence: Option<Arc<dyn presence::PresenceControl>>,
    /// Phase 9b inference manager (None when the database is unavailable).
    pub inference: Option<Arc<dyn inference::InferenceControl>>,
    /// Phase 10 history manager: series, change events, session compare, predictions.
    pub history: Option<Arc<dyn history::HistoryControl>>,
    /// Phase 11 enterprise L3 mapping (None when the database is unavailable).
    pub enterprise: Option<Arc<dyn enterprise::EnterpriseControl>>,
    /// Walk survey (Phase 12 optional; None when the database is unavailable).
    pub survey: Option<Arc<dyn survey::SurveyControl>>,
    /// Phase 12b passive LAN insight (None when the database is unavailable).
    pub lan: Option<Arc<dyn lan::LanControl>>,
    pub capabilities: Arc<RwLock<Capabilities>>,
    pub events: broadcast::Sender<ServerEvent>,
}

#[derive(OpenApi)]
#[openapi(
    info(title = "Network Cartographer local API", version = "0.1.0"),
    paths(
        system::status,
        system::capabilities,
        sessions::current,
        sessions::list,
        sessions::start,
        sessions::stop,
        sessions::config,
        sessions::neighbors,
        sessions::connections,
        inventory::networks,
        inventory::authorizations,
        inventory::grant,
        inventory::revoke,
        inventory::devices,
        inventory::device,
        inventory::label,
        discovery::start,
        discovery::job,
        discovery::stop,
        discovery::visibility,
        graph::get_graph,
        graph::rebuild,
        graph::edge_evidence,
        infra::get_settings,
        infra::put_settings,
        infra::download_asn,
        infra::analyze,
        infra::report,
        assess::wifi,
        assess::wifi_scan,
        assess::findings,
        assess::set_finding_status,
        assess::security_check,
        assess::service_checks,
        assess::coverage,
        assess::download_oui,
        traffic::status,
        traffic::start,
        traffic::stop,
        traffic::summary,
        traffic::dns,
        traffic::broadcast,
        traffic::reconcile,
        lab::presets,
        lab::list,
        lab::get,
        lab::start,
        lab::rerun,
        presence::status,
        presence::start,
        presence::stop,
        presence::summary,
        inference::start,
        inference::latest,
        inference::review,
        history::series_list,
        history::series,
        history::changes,
        history::compare,
        history::predictions,
        enterprise::status,
        enterprise::run,
        enterprise::latest,
        enterprise::tree,
        enterprise::what_if,
        survey::list,
        survey::start,
        survey::get,
        survey::record,
        survey::delete_spot,
        survey::finish,
        lan::insight,
        privacy::delete_data
    ),
    components(schemas(
        system::SystemStatus,
        system::DbStatus,
        problem::Problem,
        Capabilities,
        nc_model::Session,
        nc_model::Tier,
        nc_model::InterfaceSnapshot,
        nc_model::WlanInfo,
        nc_model::BssLoad,
        nc_model::ConfigChange,
        nc_model::Neighbor,
        nc_model::Connection,
        nc_model::Proto,
        sessions::StartSession,
        sessions::SessionList,
        sessions::SessionConfig,
        sessions::NeighborList,
        sessions::ConnectionList,
        nc_model::Network,
        nc_model::Authorization,
        nc_model::DeviceSummary,
        nc_model::DeviceDetail,
        nc_model::Identifier,
        nc_model::Sighting,
        nc_model::ProbeMethod,
        nc_model::ProbeOutcome,
        nc_model::DiscoveryRun,
        nc_model::VisibilityProfile,
        inventory::NetworkList,
        inventory::AuthorizationList,
        inventory::DeviceList,
        inventory::GrantAuthorization,
        inventory::LabelBody,
        discovery::StartDiscovery,
        discovery::StopResult,
        nc_model::GraphView,
        nc_model::GraphNode,
        nc_model::GraphEdge,
        nc_model::GraphStats,
        nc_model::NodeMetrics,
        nc_model::NodeKind,
        nc_model::EdgeKind,
        nc_model::Epistemic,
        nc_model::EdgeEvidence,
        nc_model::EvidenceItem,
        infra::Settings,
        infra::SettingsUpdate,
        infra::AsnDatabaseStatus,
        infra::RunStarted,
        nc_model::UpstreamReport,
        nc_model::Traceroute,
        nc_model::Hop,
        nc_model::AddrClass,
        nc_model::AsnInfo,
        nc_model::PublicIp,
        nc_model::NatAssessment,
        nc_model::NatVerdict,
        nc_model::ResolverIdentity,
        nc_model::Interception,
        nc_model::NatMappingTest,
        nc_model::StunMapping,
        nc_model::MappingBehaviour,
        nc_model::WifiReport,
        nc_model::WifiSurvey,
        nc_model::WifiAnalysis,
        nc_model::BssEntry,
        nc_model::WifiBand,
        nc_model::SecurityMode,
        nc_model::PmfMode,
        nc_model::PhysicalAp,
        nc_model::ChannelLoad,
        nc_model::ChannelRecommendation,
        nc_model::Finding,
        nc_model::FindingCategory,
        nc_model::FindingStatus,
        nc_model::Severity,
        nc_model::ServiceCheck,
        nc_model::TlsCertInfo,
        nc_model::Fingerprint,
        nc_model::DeviceClass,
        nc_model::ClassScore,
        nc_model::RuleHit,
        nc_model::CoverageReport,
        nc_model::CoverageItem,
        nc_model::CoverageStatus,
        assess::FindingList,
        assess::FindingCounts,
        assess::ServiceCheckList,
        assess::FindingStatusBody,
        nc_model::CaptureStatus,
        nc_model::TrafficSummary,
        nc_model::TrafficTotals,
        nc_model::Counter,
        nc_model::FlowRecord,
        nc_model::AppUsage,
        nc_model::RemoteUsage,
        nc_model::BroadcastCensus,
        nc_model::BroadcastSender,
        nc_model::ArpIntent,
        nc_model::DnsObservation,
        nc_model::DhcpObservation,
        nc_model::RouterAdvert,
        nc_model::ArpObservation,
        nc_model::FlowWindow,
        nc_model::Reconciliation,
        traffic::DnsList,
        nc_model::ExperimentManifest,
        nc_model::ExperimentKind,
        nc_model::ExperimentResult,
        nc_model::ExperimentStatus,
        nc_model::ExperimentSummary,
        nc_model::MetricValue,
        nc_model::CalibrationBin,
        nc_model::ResultTable,
        lab::PresetList,
        lab::ExperimentList,
        nc_model::PresenceSummary,
        nc_model::MonitorStatus,
        nc_model::DeviceCount,
        nc_model::PresenceEvent,
        nc_model::PresenceEventKind,
        nc_model::RadioWindow,
        nc_model::StationChange,
        nc_model::LoadWindow,
        nc_model::LoadEvent,
        nc_model::LoadAttribution,
        nc_model::PortBlock,
        nc_model::PortAllocation,
        nc_model::InferenceReport,
        nc_model::HypothesisSet,
        nc_model::TopologyHypothesis,
        nc_model::HypothesisNode,
        nc_model::HypothesisEdge,
        nc_model::MediumEstimate,
        nc_model::Medium,
        nc_model::IdentityLink,
        nc_model::FieldComparison,
        nc_model::Agreement,
        nc_model::LinkDecision,
        nc_model::ReviewState,
        nc_model::Recommendation,
        nc_model::Intrusiveness,
        nc_model::AttachmentSummary,
        nc_model::RadioAttachment,
        inference::StartInference,
        inference::InferenceStarted,
        inference::ReviewBody,
        nc_model::SeriesInfo,
        nc_model::Rollup,
        nc_model::BaselinePoint,
        nc_model::TimeSeries,
        nc_model::Detector,
        nc_model::ChangeDirection,
        nc_model::ChangeEvent,
        nc_model::AlertBudget,
        nc_model::ChangeList,
        nc_model::DeviceDelta,
        nc_model::DeviceRef,
        nc_model::SessionDiff,
        nc_model::PredictionKind,
        nc_model::Prediction,
        nc_model::TrackRecord,
        nc_model::PredictionReport,
        history::SeriesList,
        nc_model::ReplyKind,
        nc_model::ProbeReply,
        nc_model::L3Hop,
        nc_model::L3Trace,
        nc_model::IpIdSample,
        nc_model::SubnetMethod,
        nc_model::InferredSubnet,
        nc_model::AliasMethod,
        nc_model::IpIdCounter,
        nc_model::AliasSet,
        nc_model::HintSource,
        nc_model::NameHint,
        nc_model::SamplingBudget,
        nc_model::TargetReason,
        nc_model::TargetBlock,
        nc_model::BlockState,
        nc_model::JobSlice,
        nc_model::SamplingStats,
        nc_model::L3NodeKind,
        nc_model::L3Node,
        nc_model::L3EdgeKind,
        nc_model::L3Edge,
        nc_model::L3Graph,
        nc_model::AggregateKind,
        nc_model::AggregateEntry,
        nc_model::WhatIfRequest,
        nc_model::WhatIfResult,
        nc_model::EnterpriseRunRequest,
        nc_model::EnterpriseReport,
        nc_model::EnterpriseStatus,
        enterprise::RunBody,
        enterprise::WhatIfBody,
        nc_model::SurveyMode,
        nc_model::SketchRoom,
        nc_model::WalkSurvey,
        nc_model::HeardBss,
        nc_model::LinkReading,
        nc_model::SurveySpot,
        nc_model::CoverageVerdict,
        nc_model::RoomVerdict,
        nc_model::Zone,
        nc_model::ZoneLink,
        nc_model::ZoneMap,
        nc_model::Heatmap,
        nc_model::SurveyAnalysis,
        nc_model::StartSurvey,
        nc_model::RecordSpot,
        nc_model::SurveyList,
        nc_model::AnnounceProtocol,
        nc_model::OfferedService,
        nc_model::SoughtService,
        nc_model::DeviceServices,
        nc_model::ServiceCensus,
        nc_model::ServiceLabel,
        nc_model::ServiceUse,
        nc_model::ActivityProfile,
        nc_model::DeviceInsight,
        nc_model::ServiceLink,
        nc_model::Ecosystem,
        nc_model::CatalogueEntry,
        nc_model::ChatterHealth,
        nc_model::LanInsight,
        privacy::DeleteDataBody,
        privacy::DeleteDataResult
    ))
)]
pub struct ApiDoc;

/// Build the `/api/v1` router with security layers applied.
pub fn router(state: AppState) -> Router {
    let protected = Router::new()
        .route("/system/status", get(system::status))
        .route("/system/capabilities", get(system::capabilities))
        .route("/sessions", get(sessions::list).post(sessions::start))
        .route("/sessions/current", get(sessions::current))
        .route("/sessions/{id}/stop", axum::routing::post(sessions::stop))
        .route("/sessions/{id}/config", get(sessions::config))
        .route("/sessions/{id}/neighbors", get(sessions::neighbors))
        .route("/sessions/{id}/connections", get(sessions::connections))
        .route("/sessions/{id}/discovery", axum::routing::post(discovery::start))
        .route("/sessions/{id}/visibility", get(discovery::visibility))
        .route("/jobs/{id}", get(discovery::job))
        .route("/discovery/stop", axum::routing::post(discovery::stop))
        .route("/networks", get(inventory::networks))
        .route("/networks/{id}/authorizations", get(inventory::authorizations).post(inventory::grant))
        .route("/authorizations/{id}", axum::routing::delete(inventory::revoke))
        .route("/devices", get(inventory::devices))
        .route("/devices/{id}", get(inventory::device))
        .route("/devices/{id}/label", axum::routing::post(inventory::label))
        .route("/graph", get(graph::get_graph))
        .route("/graph/rebuild", axum::routing::post(graph::rebuild))
        .route("/graph/snapshots/{snapshot_id}/edges/{edge_id}/evidence", get(graph::edge_evidence))
        .route("/settings", get(infra::get_settings).put(infra::put_settings))
        .route("/settings/asn-database/download", axum::routing::post(infra::download_asn))
        .route("/infrastructure", get(infra::report))
        .route("/infrastructure/analyze", axum::routing::post(infra::analyze))
        .route("/settings/oui-database/download", axum::routing::post(assess::download_oui))
        .route("/wifi", get(assess::wifi))
        .route("/wifi/scan", axum::routing::post(assess::wifi_scan))
        .route("/findings", get(assess::findings))
        .route("/findings/{id}/status", axum::routing::post(assess::set_finding_status))
        .route("/security/check", axum::routing::post(assess::security_check))
        .route("/security/checks", get(assess::service_checks))
        .route("/coverage", get(assess::coverage))
        .route("/capture/status", get(traffic::status))
        .route("/capture/start", axum::routing::post(traffic::start))
        .route("/capture/stop", axum::routing::post(traffic::stop))
        .route("/traffic", get(traffic::summary))
        .route("/traffic/dns", get(traffic::dns))
        .route("/traffic/broadcast", get(traffic::broadcast))
        .route("/traffic/reconcile", get(traffic::reconcile))
        .route("/lab/presets", get(lab::presets))
        .route("/lab/experiments", get(lab::list).post(lab::start))
        .route("/lab/experiments/{id}", get(lab::get))
        .route("/lab/experiments/{id}/rerun", axum::routing::post(lab::rerun))
        .route("/presence", get(presence::summary))
        .route("/presence/status", get(presence::status))
        .route("/presence/start", axum::routing::post(presence::start))
        .route("/presence/stop", axum::routing::post(presence::stop))
        .route("/inference", get(inference::latest))
        .route("/inference/run", axum::routing::post(inference::start))
        .route("/identity/links/{id}/review", axum::routing::post(inference::review))
        .route("/timeseries", get(history::series))
        .route("/timeseries/series", get(history::series_list))
        .route("/changes", get(history::changes))
        .route("/history/compare", get(history::compare))
        .route("/predictions", get(history::predictions))
        .route("/enterprise", get(enterprise::latest))
        .route("/enterprise/status", get(enterprise::status))
        .route("/enterprise/run", axum::routing::post(enterprise::run))
        .route("/enterprise/tree", get(enterprise::tree))
        .route("/enterprise/whatif", axum::routing::post(enterprise::what_if))
        .route("/surveys", get(survey::list).post(survey::start))
        .route("/surveys/{id}", get(survey::get))
        .route("/surveys/{id}/spots", axum::routing::post(survey::record))
        .route("/surveys/{id}/spots/{spot_id}", axum::routing::delete(survey::delete_spot))
        .route("/surveys/{id}/finish", axum::routing::post(survey::finish))
        .route("/lan", get(lan::insight))
        .route("/data", axum::routing::delete(privacy::delete_data))
        .route("/events", get(events))
        .route_layer(middleware::from_fn_with_state(state.clone(), security::require_token));

    let public = Router::new().route("/openapi.json", get(|| async { axum::Json(ApiDoc::openapi()) }));

    let api = protected.merge(public).fallback(|| async { problem::Problem::not_found() });
    Router::new().nest("/api/v1", api).layer(middleware::from_fn_with_state(state.clone(), security::host_origin_guard)).with_state(state)
}

/// One multiplexed SSE stream per tab (plan Â§11): heartbeat + broadcast events.
async fn events(axum::extract::State(state): axum::extract::State<AppState>) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let rx = BroadcastStream::new(state.events.subscribe()).filter_map(|msg| match msg {
        Ok(ev) => Some(Ok(Event::default().event(ev.name).json_data(ev.data).unwrap_or_default())),
        Err(_) => None, // lagged receivers just skip; clients refetch via REST
    });
    let heartbeat = tokio_stream::wrappers::IntervalStream::new(tokio::time::interval(Duration::from_secs(15)))
        .map(|_| Ok(Event::default().event("heartbeat").json_data(serde_json::json!({"at": Utc::now()})).unwrap_or_default()));
    Sse::new(rx.merge(heartbeat)).keep_alive(KeepAlive::default())
}

#[cfg(test)]
mod tests;
