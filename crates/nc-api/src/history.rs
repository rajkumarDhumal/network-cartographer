//! Phase 10: time series, change events, session compare and predictions.
use axum::Json;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use futures_util::future::BoxFuture;
use nc_model::{ChangeList, PredictionReport, SeriesInfo, SessionDiff, TimeSeries};
use serde::{Deserialize, Serialize};
use ulid::Ulid;
use utoipa::ToSchema;

use crate::AppState;
use crate::infra::{NetQuery, network_or_latest};
use crate::inventory::{db_unavailable, internal};
use crate::problem::Problem;

/// Implemented by the server's history manager.
pub trait HistoryControl: Send + Sync {
    fn series_list(&self, network: Ulid) -> BoxFuture<'_, Result<Vec<SeriesInfo>, String>>;
    /// Ok(None) = unknown series key.
    fn series(&self, network: Ulid, key: String, hours: i64, resolution_s: u32) -> BoxFuture<'_, Result<Option<TimeSeries>, String>>;
    fn changes(&self, network: Ulid, hours: i64) -> BoxFuture<'_, Result<ChangeList, String>>;
    /// Ok(None) = a session does not exist.
    fn compare(&self, a: Ulid, b: Ulid) -> BoxFuture<'_, Result<Option<SessionDiff>, String>>;
    fn predictions(&self, network: Ulid) -> BoxFuture<'_, Result<PredictionReport, String>>;
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SeriesList {
    pub items: Vec<SeriesInfo>,
}

#[derive(Debug, Deserialize)]
pub struct SeriesQuery {
    pub network_id: Option<String>,
    pub key: String,
    pub hours: Option<i64>,
    pub resolution_s: Option<u32>,
}

#[derive(Debug, Deserialize)]
pub struct ChangesQuery {
    pub network_id: Option<String>,
    pub hours: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub struct CompareQuery {
    pub a: String,
    pub b: String,
}

async fn net(s: &AppState, id: Option<String>) -> Result<Ulid, Response> {
    network_or_latest(s, &NetQuery { network_id: id }).await
}

#[utoipa::path(get, path = "/api/v1/timeseries/series", params(("network_id" = Option<String>, Query)), responses((status = 200, body = SeriesList)))]
pub async fn series_list(State(s): State<AppState>, Query(q): Query<NetQuery>) -> Response {
    let Some(h) = s.history.clone() else { return db_unavailable() };
    let n = match net(&s, q.network_id.clone()).await {
        Ok(n) => n,
        Err(r) => return r,
    };
    match h.series_list(n).await {
        Ok(items) => Json(SeriesList { items }).into_response(),
        Err(e) => internal(e),
    }
}

#[utoipa::path(get, path = "/api/v1/timeseries",
    params(("network_id" = Option<String>, Query), ("key" = String, Query), ("hours" = Option<i64>, Query), ("resolution_s" = Option<u32>, Query)),
    responses((status = 200, body = TimeSeries), (status = 404, body = Problem)))]
pub async fn series(State(s): State<AppState>, Query(q): Query<SeriesQuery>) -> Response {
    let Some(h) = s.history.clone() else { return db_unavailable() };
    let n = match net(&s, q.network_id.clone()).await {
        Ok(n) => n,
        Err(r) => return r,
    };
    let hours = q.hours.unwrap_or(24).clamp(1, 24 * 90);
    // Default resolution keeps a chart under ~1,500 points.
    let res = q
        .resolution_s
        .unwrap_or_else(|| {
            if hours <= 24 {
                60
            } else if hours <= 24 * 7 {
                600
            } else {
                3600
            }
        })
        .clamp(60, 86_400);
    match h.series(n, q.key.clone(), hours, res).await {
        Ok(Some(t)) => Json(t).into_response(),
        Ok(None) => Problem::new(StatusCode::NOT_FOUND, "not-found", "Unknown series", Some(q.key)).into_response(),
        Err(e) => internal(e),
    }
}

#[utoipa::path(get, path = "/api/v1/changes", params(("network_id" = Option<String>, Query), ("hours" = Option<i64>, Query)),
    responses((status = 200, body = ChangeList)))]
pub async fn changes(State(s): State<AppState>, Query(q): Query<ChangesQuery>) -> Response {
    let Some(h) = s.history.clone() else { return db_unavailable() };
    let n = match net(&s, q.network_id.clone()).await {
        Ok(n) => n,
        Err(r) => return r,
    };
    match h.changes(n, q.hours.unwrap_or(24 * 7).clamp(1, 24 * 90)).await {
        Ok(c) => Json(c).into_response(),
        Err(e) => internal(e),
    }
}

#[utoipa::path(get, path = "/api/v1/history/compare", params(("a" = String, Query), ("b" = String, Query)),
    responses((status = 200, body = SessionDiff), (status = 404, body = Problem), (status = 400, body = Problem)))]
pub async fn compare(State(s): State<AppState>, Query(q): Query<CompareQuery>) -> Response {
    let Some(h) = s.history.clone() else { return db_unavailable() };
    let (Ok(a), Ok(b)) = (q.a.parse::<Ulid>(), q.b.parse::<Ulid>()) else {
        return Problem::new(StatusCode::BAD_REQUEST, "bad-request", "a and b must be session ids", None).into_response();
    };
    match h.compare(a, b).await {
        Ok(Some(d)) => Json(d).into_response(),
        Ok(None) => Problem::new(StatusCode::NOT_FOUND, "not-found", "Session not found", None).into_response(),
        Err(e) => internal(e),
    }
}

#[utoipa::path(get, path = "/api/v1/predictions", params(("network_id" = Option<String>, Query)), responses((status = 200, body = PredictionReport)))]
pub async fn predictions(State(s): State<AppState>, Query(q): Query<NetQuery>) -> Response {
    let Some(h) = s.history.clone() else { return db_unavailable() };
    let n = match net(&s, q.network_id.clone()).await {
        Ok(n) => n,
        Err(r) => return r,
    };
    match h.predictions(n).await {
        Ok(p) => Json(p).into_response(),
        Err(e) => internal(e),
    }
}
