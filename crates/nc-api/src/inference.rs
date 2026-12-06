//! Phase 9b: inference runs (hypothesis sets, wired-vs-wireless, identity links, recommendations).
use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use futures_util::future::BoxFuture;
use nc_model::{IdentityLink, InferenceReport, ReviewState};
use serde::{Deserialize, Serialize};
use ulid::Ulid;
use utoipa::ToSchema;

use crate::AppState;
use crate::infra::{NetQuery, network_or_latest};
use crate::inventory::{db_unavailable, internal};
use crate::problem::Problem;

#[derive(Debug, thiserror::Error)]
pub enum InferenceCtlError {
    #[error("already running")]
    Running,
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Other(String),
}

/// Implemented by the server's inference manager.
pub trait InferenceControl: Send + Sync {
    /// Start a run. `rtt_profiles`: also measure RTT profiles of current devices (light active probing;
    /// needs a probe-tier authorization, otherwise skipped with a note).
    fn start(&self, network: Ulid, rtt_profiles: bool) -> BoxFuture<'_, Result<Ulid, InferenceCtlError>>;
    fn running(&self) -> Option<Ulid>;
    fn latest(&self, network: Ulid) -> BoxFuture<'_, Result<Option<InferenceReport>, String>>;
    fn review(&self, network: Ulid, link_id: String, decision: ReviewState) -> BoxFuture<'_, Result<IdentityLink, InferenceCtlError>>;
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct StartInference {
    pub network_id: Option<String>,
    /// Default true.
    pub rtt_profiles: Option<bool>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct InferenceStarted {
    pub run_id: String,
    pub status: String,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct ReviewBody {
    pub decision: ReviewState,
    pub network_id: Option<String>,
}

#[utoipa::path(post, path = "/api/v1/inference/run", request_body = StartInference,
    responses((status = 202, body = InferenceStarted), (status = 409, body = Problem)))]
pub async fn start(State(s): State<AppState>, Json(b): Json<StartInference>) -> Response {
    let Some(c) = s.inference.clone() else { return db_unavailable() };
    let n = match network_or_latest(&s, &NetQuery { network_id: b.network_id.clone() }).await {
        Ok(n) => n,
        Err(r) => return r,
    };
    match c.start(n, b.rtt_profiles.unwrap_or(true)).await {
        Ok(id) => (StatusCode::ACCEPTED, Json(InferenceStarted { run_id: id.to_string(), status: "running".into() })).into_response(),
        Err(InferenceCtlError::Running) => {
            Problem::new(StatusCode::CONFLICT, "inference-running", "An inference run is already in progress", None).into_response()
        }
        Err(InferenceCtlError::NotFound(e)) => Problem::new(StatusCode::NOT_FOUND, "not-found", "Not found", Some(e)).into_response(),
        Err(InferenceCtlError::Other(e)) => internal(e),
    }
}

#[utoipa::path(get, path = "/api/v1/inference", params(("network_id" = Option<String>, Query)),
    responses((status = 200, body = InferenceReport), (status = 404, body = Problem)))]
pub async fn latest(State(s): State<AppState>, Query(q): Query<NetQuery>) -> Response {
    let Some(c) = s.inference.clone() else { return db_unavailable() };
    let n = match network_or_latest(&s, &q).await {
        Ok(n) => n,
        Err(r) => return r,
    };
    match c.latest(n).await {
        Ok(Some(r)) => Json(r).into_response(),
        Ok(None) => Problem::new(StatusCode::NOT_FOUND, "not-found", "No inference run yet", Some("Run inference first.".into())).into_response(),
        Err(e) => internal(e),
    }
}

#[utoipa::path(post, path = "/api/v1/identity/links/{id}/review", request_body = ReviewBody,
    responses((status = 200, body = IdentityLink), (status = 404, body = Problem)))]
pub async fn review(State(s): State<AppState>, Path(id): Path<String>, Json(b): Json<ReviewBody>) -> Response {
    let Some(c) = s.inference.clone() else { return db_unavailable() };
    let n = match network_or_latest(&s, &NetQuery { network_id: b.network_id.clone() }).await {
        Ok(n) => n,
        Err(r) => return r,
    };
    match c.review(n, id, b.decision).await {
        Ok(l) => Json(l).into_response(),
        Err(InferenceCtlError::NotFound(e)) => Problem::new(StatusCode::NOT_FOUND, "not-found", "No such identity link", Some(e)).into_response(),
        Err(InferenceCtlError::Running) => Problem::new(StatusCode::CONFLICT, "inference-running", "Busy", None).into_response(),
        Err(InferenceCtlError::Other(e)) => internal(e),
    }
}
