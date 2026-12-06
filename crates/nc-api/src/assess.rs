//! Phase 6: Wi-Fi survey, security findings, security checks, coverage, OUI database.
use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use futures_util::future::BoxFuture;
use nc_model::{CoverageReport, Finding, FindingStatus, ServiceCheck, WifiReport};
use serde::{Deserialize, Serialize};
use ulid::Ulid;
use utoipa::ToSchema;

use crate::AppState;
use crate::infra::{AsnDatabaseStatus, NetQuery, RunStarted, network_or_latest};
use crate::inventory::{db_unavailable, internal, parse_ulid};
use crate::problem::Problem;

#[derive(Debug, thiserror::Error)]
pub enum AssessError {
    #[error("already running")]
    Running,
    #[error("{0}")]
    NotAuthorized(String),
    #[error("no Wi-Fi adapter")]
    WifiUnavailable,
    #[error("{0}")]
    Other(String),
}

/// Implemented by the server's assessor.
pub trait AssessControl: Send + Sync {
    fn wifi_scan(&self, network: Option<Ulid>) -> BoxFuture<'_, Result<WifiReport, AssessError>>;
    /// Latest stored survey, re-analysed with the current algorithm.
    fn wifi_report(&self, network: Ulid) -> BoxFuture<'_, Result<Option<WifiReport>, AssessError>>;
    fn security_check(&self, network: Ulid) -> BoxFuture<'_, Result<Ulid, AssessError>>;
    fn coverage(&self, network: Ulid) -> BoxFuture<'_, Result<CoverageReport, AssessError>>;
    fn oui_status(&self) -> AsnDatabaseStatus;
    fn download_oui(&self) -> BoxFuture<'_, Result<(), AssessError>>;
    /// Kill switch: cancel running security checks; returns how many were cancelled.
    fn stop_all(&self) -> usize;
}

#[derive(Debug, Serialize, ToSchema)]
pub struct FindingCounts {
    pub high: u32,
    pub medium: u32,
    pub low: u32,
    pub info: u32,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct FindingList {
    pub items: Vec<Finding>,
    /// Open findings only.
    pub counts: FindingCounts,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ServiceCheckList {
    pub items: Vec<ServiceCheck>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct FindingStatusBody {
    pub status: FindingStatus,
}

#[derive(Debug, Deserialize)]
pub struct FindingQuery {
    pub network_id: Option<String>,
    /// open | acknowledged | resolved | all (default: open + acknowledged)
    pub status: Option<String>,
}

fn map_err(e: AssessError) -> Response {
    match e {
        AssessError::Running => Problem::new(StatusCode::CONFLICT, "check-running", "A check is already running", None).into_response(),
        AssessError::NotAuthorized(d) => {
            Problem::new(StatusCode::FORBIDDEN, "tier-not-authorized", "This needs a Probe-tier authorization for the network", Some(d))
                .into_response()
        }
        AssessError::WifiUnavailable => {
            Problem::new(StatusCode::SERVICE_UNAVAILABLE, "wifi-unavailable", "No Wi-Fi adapter available", None).into_response()
        }
        AssessError::Other(e) => internal(e),
    }
}

fn not_found(what: &str) -> Response {
    Problem::new(StatusCode::NOT_FOUND, "not-found", what, None).into_response()
}

#[utoipa::path(get, path = "/api/v1/wifi", params(("network_id" = Option<String>, Query)), responses((status = 200, body = WifiReport), (status = 404, body = Problem)))]
pub async fn wifi(State(s): State<AppState>, Query(q): Query<NetQuery>) -> Response {
    let Some(a) = s.assess.clone() else { return db_unavailable() };
    let net = match network_or_latest(&s, &q).await {
        Ok(n) => n,
        Err(r) => return r,
    };
    match a.wifi_report(net).await {
        Ok(Some(r)) => Json(r).into_response(),
        Ok(None) => not_found("No Wi-Fi scan for this network yet"),
        Err(e) => map_err(e),
    }
}

#[utoipa::path(post, path = "/api/v1/wifi/scan", responses((status = 200, body = WifiReport), (status = 503, body = Problem)))]
pub async fn wifi_scan(State(s): State<AppState>, Query(q): Query<NetQuery>) -> Response {
    let Some(a) = s.assess.clone() else { return db_unavailable() };
    let net = match q.network_id.as_deref().filter(|n| !n.is_empty()).map(parse_ulid) {
        Some(Ok(n)) => Some(n),
        Some(Err(r)) => return r,
        None => None,
    };
    match a.wifi_scan(net).await {
        Ok(r) => Json(r).into_response(),
        Err(e) => map_err(e),
    }
}

fn parse_statuses(s: Option<&str>) -> Result<Vec<FindingStatus>, Response> {
    Ok(match s.unwrap_or("") {
        "" => vec![FindingStatus::Open, FindingStatus::Acknowledged],
        "all" => vec![],
        "open" => vec![FindingStatus::Open],
        "acknowledged" => vec![FindingStatus::Acknowledged],
        "resolved" => vec![FindingStatus::Resolved],
        _ => {
            return Err(
                Problem::new(StatusCode::BAD_REQUEST, "bad-status", "status must be open, acknowledged, resolved or all", None).into_response()
            );
        }
    })
}

#[utoipa::path(get, path = "/api/v1/findings", params(("network_id" = Option<String>, Query), ("status" = Option<String>, Query)),
    responses((status = 200, body = FindingList)))]
pub async fn findings(State(s): State<AppState>, Query(q): Query<FindingQuery>) -> Response {
    let Some(store) = s.store.clone() else { return db_unavailable() };
    let statuses = match parse_statuses(q.status.as_deref()) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let net = match network_or_latest(&s, &NetQuery { network_id: q.network_id.clone() }).await {
        Ok(n) => n,
        Err(r) => return r,
    };
    let items = match store.list_findings(net, &statuses).await {
        Ok(v) => v,
        Err(e) => return internal(e),
    };
    let open = match store.list_findings(net, &[FindingStatus::Open]).await {
        Ok(v) => v,
        Err(e) => return internal(e),
    };
    let n = |sev: nc_model::Severity| open.iter().filter(|f| f.severity == sev).count() as u32;
    let counts = FindingCounts {
        high: n(nc_model::Severity::High),
        medium: n(nc_model::Severity::Medium),
        low: n(nc_model::Severity::Low),
        info: n(nc_model::Severity::Info),
    };
    Json(FindingList { items, counts }).into_response()
}

#[utoipa::path(post, path = "/api/v1/findings/{id}/status", request_body = FindingStatusBody, responses((status = 200, body = Finding), (status = 404, body = Problem)))]
pub async fn set_finding_status(State(s): State<AppState>, Path(id): Path<String>, Json(body): Json<FindingStatusBody>) -> Response {
    let Some(store) = s.store.clone() else { return db_unavailable() };
    let id = match parse_ulid(&id) {
        Ok(i) => i,
        Err(r) => return r,
    };
    if body.status == FindingStatus::Resolved {
        return Problem::new(StatusCode::BAD_REQUEST, "bad-status", "Only open or acknowledged can be set; checks resolve findings", None)
            .into_response();
    }
    match store.set_finding_status(id, body.status).await {
        Ok(Some(f)) => {
            let _ = store.audit("user", "finding.status", Some(&id.to_string()), serde_json::json!({ "status": body.status, "key": f.key })).await;
            Json(f).into_response()
        }
        Ok(None) => not_found("No such finding"),
        Err(e) => internal(e),
    }
}

#[utoipa::path(post, path = "/api/v1/security/check", params(("network_id" = Option<String>, Query)),
    responses((status = 202, body = RunStarted), (status = 403, body = Problem), (status = 409, body = Problem)))]
pub async fn security_check(State(s): State<AppState>, Query(q): Query<NetQuery>) -> Response {
    let Some(a) = s.assess.clone() else { return db_unavailable() };
    let net = match network_or_latest(&s, &q).await {
        Ok(n) => n,
        Err(r) => return r,
    };
    match a.security_check(net).await {
        Ok(run) => (StatusCode::ACCEPTED, Json(RunStarted { run_id: run.to_string(), status: "running".into() })).into_response(),
        Err(e) => map_err(e),
    }
}

#[utoipa::path(get, path = "/api/v1/security/checks", params(("network_id" = Option<String>, Query)), responses((status = 200, body = ServiceCheckList)))]
pub async fn service_checks(State(s): State<AppState>, Query(q): Query<NetQuery>) -> Response {
    let Some(store) = s.store.clone() else { return db_unavailable() };
    let net = match network_or_latest(&s, &q).await {
        Ok(n) => n,
        Err(r) => return r,
    };
    match store.latest_service_checks(net).await {
        Ok(items) => Json(ServiceCheckList { items }).into_response(),
        Err(e) => internal(e),
    }
}

#[utoipa::path(get, path = "/api/v1/coverage", params(("network_id" = Option<String>, Query)), responses((status = 200, body = CoverageReport), (status = 404, body = Problem)))]
pub async fn coverage(State(s): State<AppState>, Query(q): Query<NetQuery>) -> Response {
    let Some(a) = s.assess.clone() else { return db_unavailable() };
    let net = match network_or_latest(&s, &q).await {
        Ok(n) => n,
        Err(r) => return r,
    };
    match a.coverage(net).await {
        Ok(r) => Json(r).into_response(),
        Err(e) => map_err(e),
    }
}

#[utoipa::path(post, path = "/api/v1/settings/oui-database/download", responses((status = 202, body = RunStarted), (status = 403, body = Problem)))]
pub async fn download_oui(State(s): State<AppState>) -> Response {
    let (Some(store), Some(a)) = (&s.store, &s.assess) else { return db_unavailable() };
    if !store.external_lookups_enabled().await {
        return Problem::new(
            StatusCode::FORBIDDEN,
            "external-lookups-disabled",
            "Internet diagnostics are disabled",
            Some("Enable 'Internet diagnostics' in Settings to download the MAC vendor list.".into()),
        )
        .into_response();
    }
    match a.download_oui().await {
        Ok(()) => (StatusCode::ACCEPTED, Json(serde_json::json!({ "status": "downloading" }))).into_response(),
        Err(AssessError::Running) => Problem::new(StatusCode::CONFLICT, "download-running", "A download is already running", None).into_response(),
        Err(e) => map_err(e),
    }
}
