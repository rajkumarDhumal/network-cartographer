//! Discovery jobs, kill switch and visibility profile (Phase 3).
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use futures_util::future::BoxFuture;
use nc_model::{DiscoveryRun, ProbeMethod, VisibilityProfile, discovery_kinds};
use serde::{Deserialize, Serialize};
use ulid::Ulid;
use utoipa::ToSchema;

use crate::AppState;
use crate::inventory::{db_unavailable, internal, parse_ulid};
use crate::problem::Problem;

#[derive(Debug, thiserror::Error)]
pub enum DiscoveryError {
    #[error("no active session with that id")]
    NoSuchSession,
    #[error("{0}")]
    TierNotAuthorized(String),
    #[error("a discovery job is already running")]
    AlreadyRunning,
    #[error("{0}")]
    Other(String),
}

/// Implemented by the server's discovery engine.
pub trait DiscoveryControl: Send + Sync {
    fn start(&self, session: Ulid, methods: Option<Vec<ProbeMethod>>) -> BoxFuture<'_, Result<DiscoveryRun, DiscoveryError>>;
    fn job(&self, id: Ulid) -> Option<DiscoveryRun>;
    /// Kill switch: cancel every running job. Returns the number cancelled.
    fn stop_all(&self) -> usize;
}

#[derive(Debug, Deserialize, ToSchema, Default)]
pub struct StartDiscovery {
    pub methods: Option<Vec<ProbeMethod>>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct StopResult {
    pub cancelled: usize,
}

#[utoipa::path(post, path = "/api/v1/sessions/{id}/discovery", params(("id" = String, Path)), request_body = StartDiscovery,
    responses((status = 202, body = DiscoveryRun), (status = 403, body = Problem), (status = 409, body = Problem)))]
pub async fn start(State(s): State<AppState>, Path(id): Path<String>, body: Option<Json<StartDiscovery>>) -> Response {
    let Some(d) = &s.discovery else { return db_unavailable() };
    let id = match parse_ulid(&id) {
        Ok(i) => i,
        Err(r) => return r,
    };
    match d.start(id, body.and_then(|b| b.0.methods)).await {
        Ok(run) => (StatusCode::ACCEPTED, Json(run)).into_response(),
        Err(DiscoveryError::NoSuchSession) => {
            Problem::new(StatusCode::NOT_FOUND, "not-found", "No active session with that id", None).into_response()
        }
        Err(DiscoveryError::TierNotAuthorized(d)) => {
            Problem::new(StatusCode::FORBIDDEN, "tier-not-authorized", "Not authorized for these methods", Some(d)).into_response()
        }
        Err(DiscoveryError::AlreadyRunning) => {
            Problem::new(StatusCode::CONFLICT, "discovery-running", "A discovery job is already running", None).into_response()
        }
        Err(DiscoveryError::Other(e)) => internal(e),
    }
}

#[utoipa::path(get, path = "/api/v1/jobs/{id}", params(("id" = String, Path)), responses((status = 200, body = DiscoveryRun), (status = 404, body = Problem)))]
pub async fn job(State(s): State<AppState>, Path(id): Path<String>) -> Response {
    let Some(d) = &s.discovery else { return db_unavailable() };
    let id = match parse_ulid(&id) {
        Ok(i) => i,
        Err(r) => return r,
    };
    match d.job(id) {
        Some(j) => Json(j).into_response(),
        None => Problem::not_found().into_response(),
    }
}

/// Kill switch: always available, never requires a database.
#[utoipa::path(post, path = "/api/v1/discovery/stop", responses((status = 200, body = StopResult)))]
pub async fn stop(State(s): State<AppState>) -> Response {
    let cancelled = s.discovery.as_ref().map(|d| d.stop_all()).unwrap_or(0) + s.assess.as_ref().map(|a| a.stop_all()).unwrap_or(0);
    if let Some(store) = &s.store {
        let _ = store.audit("user", "discovery.kill_switch", None, serde_json::json!({ "cancelled": cancelled })).await;
    }
    Json(StopResult { cancelled }).into_response()
}

#[utoipa::path(get, path = "/api/v1/sessions/{id}/visibility", params(("id" = String, Path)), responses((status = 200, body = VisibilityProfile), (status = 404, body = Problem)))]
pub async fn visibility(State(s): State<AppState>, Path(id): Path<String>) -> Response {
    let Some(store) = &s.store else { return db_unavailable() };
    let id = match parse_ulid(&id) {
        Ok(i) => i,
        Err(r) => return r,
    };
    match store.payloads::<VisibilityProfile>(id, discovery_kinds::VISIBILITY_PROFILE, 1).await {
        Ok(mut v) => match v.pop() {
            Some((_, p)) => Json(p).into_response(),
            None => Problem::new(StatusCode::NOT_FOUND, "not-found", "No discovery has run in this session yet", None).into_response(),
        },
        Err(e) => internal(e),
    }
}
