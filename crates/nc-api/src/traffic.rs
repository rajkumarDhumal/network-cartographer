//! Phase 7: passive capture control and traffic views.
use axum::Json;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use chrono::{Duration, Utc};
use futures_util::future::BoxFuture;
use nc_model::{BroadcastCensus, CaptureStatus, DnsObservation, Reconciliation, TrafficSummary, traffic_kinds};
use serde::{Deserialize, Serialize};
use ulid::Ulid;
use utoipa::ToSchema;

use crate::AppState;
use crate::infra::{NetQuery, network_or_latest};
use crate::inventory::{db_unavailable, internal};
use crate::problem::Problem;

#[derive(Debug, thiserror::Error)]
pub enum CaptureCtlError {
    #[error("consent required")]
    ConsentRequired,
    #[error("{0}")]
    NpcapUnavailable(String),
    #[error("already running")]
    Running,
    #[error("{0}")]
    Other(String),
}

/// Implemented by the server's capture manager.
pub trait CaptureControl: Send + Sync {
    fn status(&self) -> CaptureStatus;
    fn start(&self) -> BoxFuture<'_, Result<CaptureStatus, CaptureCtlError>>;
    fn stop(&self) -> BoxFuture<'_, CaptureStatus>;
    fn summary(&self, network: Ulid, minutes: i64) -> BoxFuture<'_, Result<Option<TrafficSummary>, String>>;
    fn reconcile(&self, network: Ulid) -> BoxFuture<'_, Result<Reconciliation, String>>;
}

#[derive(Debug, Deserialize)]
pub struct TrafficQuery {
    pub network_id: Option<String>,
    pub minutes: Option<i64>,
    pub q: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct DnsList {
    pub items: Vec<DnsObservation>,
}

fn minutes(q: &TrafficQuery) -> i64 {
    q.minutes.unwrap_or(60).clamp(5, 1440)
}

fn map_err(e: CaptureCtlError) -> Response {
    match e {
        CaptureCtlError::ConsentRequired => Problem::new(
            StatusCode::FORBIDDEN,
            "capture-consent-required",
            "Passive capture is not enabled",
            Some("Turn on 'Passive capture' in Settings first.".into()),
        )
        .into_response(),
        CaptureCtlError::NpcapUnavailable(d) => {
            Problem::new(StatusCode::SERVICE_UNAVAILABLE, "npcap-unavailable", "Npcap is not available", Some(d)).into_response()
        }
        CaptureCtlError::Running => Problem::new(StatusCode::CONFLICT, "capture-running", "Capture is already running", None).into_response(),
        CaptureCtlError::Other(e) => internal(e),
    }
}

async fn net(s: &AppState, q: &TrafficQuery) -> Result<Ulid, Response> {
    network_or_latest(s, &NetQuery { network_id: q.network_id.clone() }).await
}

#[utoipa::path(get, path = "/api/v1/capture/status", responses((status = 200, body = CaptureStatus)))]
pub async fn status(State(s): State<AppState>) -> Response {
    let Some(c) = &s.capture else { return db_unavailable() };
    Json(c.status()).into_response()
}

#[utoipa::path(post, path = "/api/v1/capture/start", responses((status = 200, body = CaptureStatus), (status = 403, body = Problem), (status = 409, body = Problem), (status = 503, body = Problem)))]
pub async fn start(State(s): State<AppState>) -> Response {
    let Some(c) = s.capture.clone() else { return db_unavailable() };
    match c.start().await {
        Ok(st) => Json(st).into_response(),
        Err(e) => map_err(e),
    }
}

#[utoipa::path(post, path = "/api/v1/capture/stop", responses((status = 200, body = CaptureStatus)))]
pub async fn stop(State(s): State<AppState>) -> Response {
    let Some(c) = s.capture.clone() else { return db_unavailable() };
    Json(c.stop().await).into_response()
}

#[utoipa::path(get, path = "/api/v1/traffic", params(("network_id" = Option<String>, Query), ("minutes" = Option<i64>, Query)),
    responses((status = 200, body = TrafficSummary), (status = 404, body = Problem)))]
pub async fn summary(State(s): State<AppState>, Query(q): Query<TrafficQuery>) -> Response {
    let Some(c) = s.capture.clone() else { return db_unavailable() };
    let n = match net(&s, &q).await {
        Ok(n) => n,
        Err(r) => return r,
    };
    match c.summary(n, minutes(&q)).await {
        Ok(Some(t)) => Json(t).into_response(),
        Ok(None) => Problem::new(StatusCode::NOT_FOUND, "not-found", "No capture data for this period", None).into_response(),
        Err(e) => internal(e),
    }
}

#[utoipa::path(get, path = "/api/v1/traffic/dns", params(("network_id" = Option<String>, Query), ("minutes" = Option<i64>, Query), ("q" = Option<String>, Query)),
    responses((status = 200, body = DnsList)))]
pub async fn dns(State(s): State<AppState>, Query(q): Query<TrafficQuery>) -> Response {
    let Some(store) = s.store.clone() else { return db_unavailable() };
    let n = match net(&s, &q).await {
        Ok(n) => n,
        Err(r) => return r,
    };
    let since = Utc::now() - Duration::minutes(minutes(&q));
    match store.network_payloads_since::<DnsObservation>(n, traffic_kinds::DNS_OBSERVATION, since, 20_000).await {
        Ok(v) => {
            let needle = q.q.as_deref().map(str::to_lowercase).filter(|x| !x.is_empty());
            let mut items: Vec<DnsObservation> =
                v.into_iter().map(|(_, d)| d).filter(|d| needle.as_ref().is_none_or(|n| d.qname.to_lowercase().contains(n))).collect();
            items.sort_by(|a, b| b.at.cmp(&a.at));
            items.truncate(500);
            Json(DnsList { items }).into_response()
        }
        Err(e) => internal(e),
    }
}

#[utoipa::path(get, path = "/api/v1/traffic/broadcast", params(("network_id" = Option<String>, Query), ("minutes" = Option<i64>, Query)),
    responses((status = 200, body = BroadcastCensus)))]
pub async fn broadcast(State(s): State<AppState>, Query(q): Query<TrafficQuery>) -> Response {
    let Some(store) = s.store.clone() else { return db_unavailable() };
    let n = match net(&s, &q).await {
        Ok(n) => n,
        Err(r) => return r,
    };
    let end = Utc::now();
    let start = end - Duration::minutes(minutes(&q));
    match store.network_payloads_since::<BroadcastCensus>(n, traffic_kinds::BROADCAST_CENSUS, start, 3_000).await {
        Ok(v) => {
            let items: Vec<BroadcastCensus> = v.into_iter().map(|(_, c)| c).collect();
            Json(nc_engine::traffic::merge_census(&items, start, end)).into_response()
        }
        Err(e) => internal(e),
    }
}

#[utoipa::path(get, path = "/api/v1/traffic/reconcile", params(("network_id" = Option<String>, Query)), responses((status = 200, body = Reconciliation)))]
pub async fn reconcile(State(s): State<AppState>, Query(q): Query<TrafficQuery>) -> Response {
    let Some(c) = s.capture.clone() else { return db_unavailable() };
    let n = match net(&s, &q).await {
        Ok(n) => n,
        Err(r) => return r,
    };
    match c.reconcile(n).await {
        Ok(r) => Json(r).into_response(),
        Err(e) => internal(e),
    }
}
