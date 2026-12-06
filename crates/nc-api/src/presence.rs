//! Phase 9: presence, device count and household load monitor.
use axum::Json;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use futures_util::future::BoxFuture;
use nc_model::{MonitorStatus, PresenceSummary};
use serde::Deserialize;
use ulid::Ulid;

use crate::AppState;
use crate::infra::{NetQuery, network_or_latest};
use crate::inventory::{db_unavailable, internal};
use crate::problem::Problem;

#[derive(Debug, thiserror::Error)]
pub enum PresenceCtlError {
    #[error("already running")]
    Running,
    #[error("{0}")]
    WifiUnavailable(String),
    #[error("{0}")]
    Other(String),
}

/// Implemented by the server's presence manager.
pub trait PresenceControl: Send + Sync {
    fn status(&self) -> MonitorStatus;
    fn start(&self) -> BoxFuture<'_, Result<MonitorStatus, PresenceCtlError>>;
    fn stop(&self) -> BoxFuture<'_, MonitorStatus>;
    fn summary(&self, network: Ulid, hours: i64) -> BoxFuture<'_, Result<PresenceSummary, String>>;
}

#[derive(Debug, Deserialize)]
pub struct PresenceQuery {
    pub network_id: Option<String>,
    pub hours: Option<i64>,
}

#[utoipa::path(get, path = "/api/v1/presence/status", responses((status = 200, body = MonitorStatus)))]
pub async fn status(State(s): State<AppState>) -> Response {
    let Some(p) = &s.presence else { return db_unavailable() };
    Json(p.status()).into_response()
}

#[utoipa::path(post, path = "/api/v1/presence/start", responses((status = 200, body = MonitorStatus), (status = 409, body = Problem), (status = 503, body = Problem)))]
pub async fn start(State(s): State<AppState>) -> Response {
    let Some(p) = s.presence.clone() else { return db_unavailable() };
    match p.start().await {
        Ok(st) => Json(st).into_response(),
        Err(PresenceCtlError::Running) => {
            Problem::new(StatusCode::CONFLICT, "monitor-running", "The presence monitor is already running", None).into_response()
        }
        Err(PresenceCtlError::WifiUnavailable(d)) => {
            Problem::new(StatusCode::SERVICE_UNAVAILABLE, "wifi-unavailable", "No connected Wi-Fi interface", Some(d)).into_response()
        }
        Err(PresenceCtlError::Other(e)) => internal(e),
    }
}

#[utoipa::path(post, path = "/api/v1/presence/stop", responses((status = 200, body = MonitorStatus)))]
pub async fn stop(State(s): State<AppState>) -> Response {
    let Some(p) = s.presence.clone() else { return db_unavailable() };
    Json(p.stop().await).into_response()
}

#[utoipa::path(get, path = "/api/v1/presence", params(("network_id" = Option<String>, Query), ("hours" = Option<i64>, Query)),
    responses((status = 200, body = PresenceSummary), (status = 404, body = Problem)))]
pub async fn summary(State(s): State<AppState>, Query(q): Query<PresenceQuery>) -> Response {
    let Some(p) = s.presence.clone() else { return db_unavailable() };
    let n = match network_or_latest(&s, &NetQuery { network_id: q.network_id.clone() }).await {
        Ok(n) => n,
        Err(r) => return r,
    };
    match p.summary(n, q.hours.unwrap_or(24).clamp(1, 24 * 14)).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => internal(e),
    }
}
