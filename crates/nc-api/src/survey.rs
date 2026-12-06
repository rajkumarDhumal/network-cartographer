//! Walk survey (Phase 12 optional workstream). Sessions, spot recording (blocking: the laptop scans and
//! pings its own router for a few seconds) and the analysis (room verdicts, inferred zone map, heatmap).
use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use futures_util::future::BoxFuture;
use nc_model::{RecordSpot, StartSurvey, SurveyAnalysis, SurveyList, SurveySpot, WalkSurvey};
use ulid::Ulid;

use crate::AppState;
use crate::infra::{NetQuery, network_or_latest};
use crate::inventory::{db_unavailable, internal};
use crate::problem::Problem;

#[derive(Debug, thiserror::Error)]
pub enum SurveyCtlError {
    /// Another spot is being recorded.
    #[error("busy")]
    Busy,
    #[error("{0}")]
    WifiUnavailable(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    BadRequest(String),
    #[error("{0}")]
    Other(String),
}

/// Implemented by the server's survey manager.
pub trait SurveyControl: Send + Sync {
    fn list(&self, network: Ulid) -> BoxFuture<'_, Result<Vec<WalkSurvey>, String>>;
    fn start(&self, network: Ulid, req: StartSurvey) -> BoxFuture<'_, Result<WalkSurvey, SurveyCtlError>>;
    fn analysis(&self, network: Ulid, id: String) -> BoxFuture<'_, Result<SurveyAnalysis, SurveyCtlError>>;
    fn record(&self, network: Ulid, id: String, req: RecordSpot) -> BoxFuture<'_, Result<SurveySpot, SurveyCtlError>>;
    fn delete_spot(&self, network: Ulid, id: String, spot: String) -> BoxFuture<'_, Result<(), SurveyCtlError>>;
    fn finish(&self, network: Ulid, id: String) -> BoxFuture<'_, Result<WalkSurvey, SurveyCtlError>>;
}

fn err(e: SurveyCtlError) -> Response {
    match e {
        SurveyCtlError::Busy => Problem::new(StatusCode::CONFLICT, "survey-busy", "A spot is already being recorded", None).into_response(),
        SurveyCtlError::WifiUnavailable(d) => {
            Problem::new(StatusCode::SERVICE_UNAVAILABLE, "wifi-unavailable", "No connected Wi-Fi interface", Some(d)).into_response()
        }
        SurveyCtlError::NotFound(d) => Problem::new(StatusCode::NOT_FOUND, "not-found", "No such survey or spot", Some(d)).into_response(),
        SurveyCtlError::BadRequest(d) => Problem::new(StatusCode::BAD_REQUEST, "bad-request", "Invalid request", Some(d)).into_response(),
        SurveyCtlError::Other(d) => internal(d),
    }
}

async fn net(s: &AppState, q: &NetQuery) -> Result<Ulid, Response> {
    network_or_latest(s, q).await
}

#[utoipa::path(get, path = "/api/v1/surveys", params(("network_id" = Option<String>, Query)), responses((status = 200, body = SurveyList)))]
pub async fn list(State(s): State<AppState>, Query(q): Query<NetQuery>) -> Response {
    let Some(c) = s.survey.clone() else { return db_unavailable() };
    let n = match net(&s, &q).await {
        Ok(n) => n,
        Err(r) => return r,
    };
    match c.list(n).await {
        Ok(items) => Json(SurveyList { items }).into_response(),
        Err(e) => internal(e),
    }
}

#[utoipa::path(post, path = "/api/v1/surveys", params(("network_id" = Option<String>, Query)), request_body = StartSurvey,
    responses((status = 201, body = WalkSurvey)))]
pub async fn start(State(s): State<AppState>, Query(q): Query<NetQuery>, Json(b): Json<StartSurvey>) -> Response {
    let Some(c) = s.survey.clone() else { return db_unavailable() };
    let n = match net(&s, &q).await {
        Ok(n) => n,
        Err(r) => return r,
    };
    match c.start(n, b).await {
        Ok(w) => (StatusCode::CREATED, Json(w)).into_response(),
        Err(e) => err(e),
    }
}

#[utoipa::path(get, path = "/api/v1/surveys/{id}", params(("network_id" = Option<String>, Query)),
    responses((status = 200, body = SurveyAnalysis), (status = 404, body = Problem)))]
pub async fn get(State(s): State<AppState>, Path(id): Path<String>, Query(q): Query<NetQuery>) -> Response {
    let Some(c) = s.survey.clone() else { return db_unavailable() };
    let n = match net(&s, &q).await {
        Ok(n) => n,
        Err(r) => return r,
    };
    match c.analysis(n, id).await {
        Ok(a) => Json(a).into_response(),
        Err(e) => err(e),
    }
}

#[utoipa::path(post, path = "/api/v1/surveys/{id}/spots", params(("network_id" = Option<String>, Query)), request_body = RecordSpot,
    responses((status = 201, body = SurveySpot), (status = 404, body = Problem), (status = 409, body = Problem), (status = 503, body = Problem)))]
pub async fn record(State(s): State<AppState>, Path(id): Path<String>, Query(q): Query<NetQuery>, Json(b): Json<RecordSpot>) -> Response {
    let Some(c) = s.survey.clone() else { return db_unavailable() };
    let n = match net(&s, &q).await {
        Ok(n) => n,
        Err(r) => return r,
    };
    match c.record(n, id, b).await {
        Ok(sp) => (StatusCode::CREATED, Json(sp)).into_response(),
        Err(e) => err(e),
    }
}

#[utoipa::path(delete, path = "/api/v1/surveys/{id}/spots/{spot_id}", params(("network_id" = Option<String>, Query)),
    responses((status = 204), (status = 404, body = Problem)))]
pub async fn delete_spot(State(s): State<AppState>, Path((id, spot)): Path<(String, String)>, Query(q): Query<NetQuery>) -> Response {
    let Some(c) = s.survey.clone() else { return db_unavailable() };
    let n = match net(&s, &q).await {
        Ok(n) => n,
        Err(r) => return r,
    };
    match c.delete_spot(n, id, spot).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => err(e),
    }
}

#[utoipa::path(post, path = "/api/v1/surveys/{id}/finish", params(("network_id" = Option<String>, Query)),
    responses((status = 200, body = WalkSurvey), (status = 404, body = Problem)))]
pub async fn finish(State(s): State<AppState>, Path(id): Path<String>, Query(q): Query<NetQuery>) -> Response {
    let Some(c) = s.survey.clone() else { return db_unavailable() };
    let n = match net(&s, &q).await {
        Ok(n) => n,
        Err(r) => return r,
    };
    match c.finish(n, id).await {
        Ok(w) => Json(w).into_response(),
        Err(e) => err(e),
    }
}
