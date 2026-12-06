//! Phase 8: synthetic research lab. Everything returned here is Simulated.
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use futures_util::future::BoxFuture;
use nc_model::{ExperimentManifest, ExperimentResult, ExperimentSummary};
use serde::Serialize;
use ulid::Ulid;
use utoipa::ToSchema;

use crate::AppState;
use crate::infra::RunStarted;
use crate::inventory::{db_unavailable, internal, parse_ulid};
use crate::problem::Problem;

#[derive(Debug, thiserror::Error)]
pub enum LabError {
    #[error("{0}")]
    BadManifest(String),
    #[error("busy")]
    Busy,
    #[error("{0}")]
    Other(String),
}

/// Implemented by the server's lab runner.
pub trait LabControl: Send + Sync {
    fn presets(&self) -> Vec<ExperimentManifest>;
    fn start(&self, manifest: ExperimentManifest, rerun_of: Option<Ulid>) -> BoxFuture<'_, Result<Ulid, LabError>>;
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PresetList {
    pub items: Vec<ExperimentManifest>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ExperimentList {
    pub items: Vec<ExperimentSummary>,
}

fn map_err(e: LabError) -> Response {
    match e {
        LabError::BadManifest(d) => {
            Problem::new(StatusCode::BAD_REQUEST, "bad-manifest", "The experiment manifest is not valid", Some(d)).into_response()
        }
        LabError::Busy => Problem::new(StatusCode::CONFLICT, "lab-busy", "Another experiment is running", None).into_response(),
        LabError::Other(e) => internal(e),
    }
}

#[utoipa::path(get, path = "/api/v1/lab/presets", responses((status = 200, body = PresetList)))]
pub async fn presets(State(s): State<AppState>) -> Response {
    let Some(l) = &s.lab else { return db_unavailable() };
    Json(PresetList { items: l.presets() }).into_response()
}

#[utoipa::path(get, path = "/api/v1/lab/experiments", responses((status = 200, body = ExperimentList)))]
pub async fn list(State(s): State<AppState>) -> Response {
    let Some(store) = &s.store else { return db_unavailable() };
    match store.list_experiments(200).await {
        Ok(items) => Json(ExperimentList { items }).into_response(),
        Err(e) => internal(e),
    }
}

#[utoipa::path(get, path = "/api/v1/lab/experiments/{id}", responses((status = 200, body = ExperimentResult), (status = 404, body = Problem)))]
pub async fn get(State(s): State<AppState>, Path(id): Path<String>) -> Response {
    let Some(store) = &s.store else { return db_unavailable() };
    let id = match parse_ulid(&id) {
        Ok(i) => i,
        Err(r) => return r,
    };
    match store.experiment(id).await {
        Ok(Some(r)) => Json(r).into_response(),
        Ok(None) => Problem::not_found().into_response(),
        Err(e) => internal(e),
    }
}

#[utoipa::path(post, path = "/api/v1/lab/experiments", request_body = ExperimentManifest,
    responses((status = 202, body = RunStarted), (status = 400, body = Problem), (status = 409, body = Problem)))]
pub async fn start(State(s): State<AppState>, body: axum::body::Bytes) -> Response {
    let Some(l) = s.lab.clone() else { return db_unavailable() };
    // Parse ourselves so malformed manifests get a problem+json 400 with the serde message.
    let m: ExperimentManifest = match serde_json::from_slice(&body) {
        Ok(m) => m,
        Err(e) => return map_err(LabError::BadManifest(e.to_string())),
    };
    match l.start(m, None).await {
        Ok(id) => (StatusCode::ACCEPTED, Json(RunStarted { run_id: id.to_string(), status: "running".into() })).into_response(),
        Err(e) => map_err(e),
    }
}

#[utoipa::path(post, path = "/api/v1/lab/experiments/{id}/rerun", responses((status = 202, body = RunStarted), (status = 404, body = Problem), (status = 409, body = Problem)))]
pub async fn rerun(State(s): State<AppState>, Path(id): Path<String>) -> Response {
    let (Some(store), Some(l)) = (s.store.clone(), s.lab.clone()) else { return db_unavailable() };
    let id = match parse_ulid(&id) {
        Ok(i) => i,
        Err(r) => return r,
    };
    let prev = match store.experiment(id).await {
        Ok(Some(r)) => r,
        Ok(None) => return Problem::not_found().into_response(),
        Err(e) => return internal(e),
    };
    match l.start(prev.manifest, Some(id)).await {
        Ok(new_id) => (StatusCode::ACCEPTED, Json(RunStarted { run_id: new_id.to_string(), status: "running".into() })).into_response(),
        Err(e) => map_err(e),
    }
}
