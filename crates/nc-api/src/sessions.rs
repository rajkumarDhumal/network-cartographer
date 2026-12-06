//! Session endpoints (plan section 11): start/stop observation, config, neighbours, connections.
use std::str::FromStr;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use futures_util::future::BoxFuture;
use nc_model::{ConfigChange, Connection, InterfaceSnapshot, Neighbor, Session, Tier, kinds};
use nc_store::SessionError;
use serde::{Deserialize, Serialize};
use ulid::Ulid;
use utoipa::ToSchema;

use crate::AppState;
use crate::problem::Problem;

/// Implemented by the server: owns collectors for the active session.
pub trait SessionControl: Send + Sync {
    fn observer_id(&self) -> Ulid;
    fn start(&self, tier: Tier) -> BoxFuture<'_, Result<Session, SessionError>>;
    fn stop(&self, id: Ulid, reason: &'static str) -> BoxFuture<'_, Result<Option<Session>, SessionError>>;
}

#[derive(Debug, Deserialize, ToSchema, Default)]
pub struct StartSession {
    /// Only `observe` is available until Phase 3 adds authorizations.
    #[serde(default)]
    pub tier: Option<Tier>,
}

#[derive(Debug, Deserialize)]
pub struct ListQuery {
    pub limit: Option<i64>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SessionList {
    pub items: Vec<Session>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SessionConfig {
    pub snapshots: Vec<InterfaceSnapshot>,
    pub changes: Vec<ConfigChange>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct NeighborList {
    pub items: Vec<Neighbor>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ConnectionList {
    pub items: Vec<Connection>,
}

fn db_unavailable() -> Response {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "db-unavailable",
        "Database unavailable",
        Some("Sessions need PostgreSQL; check config/nc.local.toml and that the service is running.".into()),
    )
    .into_response()
}

fn internal(e: impl std::fmt::Display) -> Response {
    tracing::error!("{e}");
    Problem::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", "Internal error", None).into_response()
}

fn parse_id(id: &str) -> Result<Ulid, Response> {
    Ulid::from_str(id).map_err(|_| Problem::new(StatusCode::BAD_REQUEST, "bad-id", "Malformed session id", None).into_response())
}

#[utoipa::path(get, path = "/api/v1/sessions/current", responses((status = 200, body = Session), (status = 404, body = Problem), (status = 503, body = Problem)))]
pub async fn current(State(s): State<AppState>) -> Response {
    let (Some(store), Some(ctl)) = (&s.store, &s.sessions) else { return db_unavailable() };
    match store.current_session(ctl.observer_id()).await {
        Ok(Some(sess)) => Json(sess).into_response(),
        Ok(None) => Problem::new(StatusCode::NOT_FOUND, "not-found", "No active session", None).into_response(),
        Err(e) => internal(e),
    }
}

#[utoipa::path(get, path = "/api/v1/sessions", params(("limit" = Option<i64>, Query)), responses((status = 200, body = SessionList)))]
pub async fn list(State(s): State<AppState>, Query(q): Query<ListQuery>) -> Response {
    let Some(store) = &s.store else { return db_unavailable() };
    match store.list_sessions(q.limit.unwrap_or(20)).await {
        Ok(items) => Json(SessionList { items }).into_response(),
        Err(e) => internal(e),
    }
}

#[utoipa::path(post, path = "/api/v1/sessions", request_body = StartSession, responses((status = 201, body = Session), (status = 409, body = Problem), (status = 403, body = Problem), (status = 503, body = Problem)))]
pub async fn start(State(s): State<AppState>, body: Option<Json<StartSession>>) -> Response {
    let Some(ctl) = &s.sessions else { return db_unavailable() };
    let tier = body.and_then(|b| b.0.tier).unwrap_or(Tier::Observe);
    match ctl.start(tier).await {
        Err(SessionError::TierNotAuthorized(d)) => {
            Problem::new(StatusCode::FORBIDDEN, "tier-not-authorized", "Tier not authorized for this network", Some(d)).into_response()
        }
        Ok(sess) => (StatusCode::CREATED, Json(sess)).into_response(),
        Err(SessionError::AlreadyActive) => {
            Problem::new(StatusCode::CONFLICT, "session-active", "A session is already active", Some("Stop the current session first.".into()))
                .into_response()
        }
        Err(e) => internal(e),
    }
}

#[utoipa::path(post, path = "/api/v1/sessions/{id}/stop", params(("id" = String, Path)), responses((status = 200, body = Session), (status = 404, body = Problem)))]
pub async fn stop(State(s): State<AppState>, Path(id): Path<String>) -> Response {
    let Some(ctl) = &s.sessions else { return db_unavailable() };
    let id = match parse_id(&id) {
        Ok(i) => i,
        Err(r) => return r,
    };
    match ctl.stop(id, "user_stopped").await {
        Ok(Some(sess)) => Json(sess).into_response(),
        Ok(None) => Problem::not_found().into_response(),
        Err(e) => internal(e),
    }
}

#[utoipa::path(get, path = "/api/v1/sessions/{id}/config", params(("id" = String, Path)), responses((status = 200, body = SessionConfig)))]
pub async fn config(State(s): State<AppState>, Path(id): Path<String>) -> Response {
    let Some(store) = &s.store else { return db_unavailable() };
    let id = match parse_id(&id) {
        Ok(i) => i,
        Err(r) => return r,
    };
    let snaps = store.payloads::<InterfaceSnapshot>(id, kinds::INTERFACE_SNAPSHOT, 50).await;
    let changes = store.payloads::<ConfigChange>(id, kinds::CONFIG_CHANGE, 200).await;
    match (snaps, changes) {
        (Ok(sn), Ok(ch)) => {
            Json(SessionConfig { snapshots: sn.into_iter().map(|(_, p)| p).collect(), changes: ch.into_iter().map(|(_, p)| p).collect() })
                .into_response()
        }
        (Err(e), _) | (_, Err(e)) => internal(e),
    }
}

#[utoipa::path(get, path = "/api/v1/sessions/{id}/neighbors", params(("id" = String, Path)), responses((status = 200, body = NeighborList)))]
pub async fn neighbors(State(s): State<AppState>, Path(id): Path<String>) -> Response {
    latest_list::<NeighborList>(&s, &id, kinds::NEIGHBOR_TABLE, || NeighborList { items: vec![] }).await
}

#[utoipa::path(get, path = "/api/v1/sessions/{id}/connections", params(("id" = String, Path)), responses((status = 200, body = ConnectionList)))]
pub async fn connections(State(s): State<AppState>, Path(id): Path<String>) -> Response {
    latest_list::<ConnectionList>(&s, &id, kinds::CONNECTION_TABLE, || ConnectionList { items: vec![] }).await
}

async fn latest_list<T>(s: &AppState, id: &str, kind: &str, empty: impl Fn() -> T) -> Response
where
    T: serde::de::DeserializeOwned + Serialize,
{
    let Some(store) = &s.store else { return db_unavailable() };
    let id = match parse_id(id) {
        Ok(i) => i,
        Err(r) => return r,
    };
    match store.payloads::<T>(id, kind, 1).await {
        Ok(mut v) => Json(v.pop().map(|(_, p)| p).unwrap_or_else(empty)).into_response(),
        Err(e) => internal(e),
    }
}
