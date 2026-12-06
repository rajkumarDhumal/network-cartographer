//! Phase 11: enterprise L3 mapping. Covers runs (scope-checked against the active Probe-tier
//! authorization), the latest report, the site → subnet → host tree, and what-if analysis.
use axum::Json;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use futures_util::future::BoxFuture;
use nc_model::{AggregateEntry, EnterpriseReport, EnterpriseRunRequest, EnterpriseStatus, WhatIfRequest, WhatIfResult};
use serde::Deserialize;
use ulid::Ulid;
use utoipa::{IntoParams, ToSchema};

use crate::AppState;
use crate::infra::{NetQuery, network_or_latest};
use crate::inventory::{db_unavailable, internal};
use crate::problem::Problem;

#[derive(Debug, thiserror::Error)]
pub enum EnterpriseCtlError {
    #[error("already running")]
    Running,
    /// No active Probe-tier authorization, or a target lies outside its scope.
    #[error("{0}")]
    Forbidden(String),
    #[error("{0}")]
    BadRequest(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Other(String),
}

/// Implemented by the server's enterprise manager.
pub trait EnterpriseControl: Send + Sync {
    fn start(&self, network: Ulid, req: EnterpriseRunRequest) -> BoxFuture<'_, Result<EnterpriseStatus, EnterpriseCtlError>>;
    fn status(&self) -> EnterpriseStatus;
    fn latest(&self, network: Ulid) -> BoxFuture<'_, Result<Option<EnterpriseReport>, String>>;
    fn tree(&self, network: Ulid, include_hosts: bool) -> BoxFuture<'_, Result<Option<Vec<AggregateEntry>>, String>>;
    fn what_if(&self, network: Ulid, req: WhatIfRequest) -> BoxFuture<'_, Result<Option<WhatIfResult>, String>>;
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct RunBody {
    pub network_id: Option<String>,
    #[serde(flatten)]
    pub request: EnterpriseRunRequest,
}

#[derive(Debug, Deserialize, IntoParams)]
pub struct TreeQuery {
    pub network_id: Option<String>,
    pub include_hosts: Option<bool>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct WhatIfBody {
    pub network_id: Option<String>,
    #[serde(flatten)]
    pub request: WhatIfRequest,
}

fn no_report() -> Response {
    Problem::new(StatusCode::NOT_FOUND, "not-found", "No enterprise map yet", Some("Run an enterprise mapping first.".into())).into_response()
}

#[utoipa::path(get, path = "/api/v1/enterprise/status", responses((status = 200, body = EnterpriseStatus)))]
pub async fn status(State(s): State<AppState>) -> Response {
    let Some(c) = s.enterprise.clone() else { return db_unavailable() };
    Json(c.status()).into_response()
}

#[utoipa::path(post, path = "/api/v1/enterprise/run", request_body = RunBody,
    responses((status = 202, body = EnterpriseStatus), (status = 400, body = Problem), (status = 403, body = Problem), (status = 409, body = Problem)))]
pub async fn run(State(s): State<AppState>, Json(b): Json<RunBody>) -> Response {
    let Some(c) = s.enterprise.clone() else { return db_unavailable() };
    let n = match network_or_latest(&s, &NetQuery { network_id: b.network_id.clone() }).await {
        Ok(n) => n,
        Err(r) => return r,
    };
    match c.start(n, b.request).await {
        Ok(st) => (StatusCode::ACCEPTED, Json(st)).into_response(),
        Err(EnterpriseCtlError::Running) => {
            Problem::new(StatusCode::CONFLICT, "enterprise-running", "An enterprise mapping run is already in progress", None).into_response()
        }
        Err(EnterpriseCtlError::Forbidden(e)) => Problem::new(StatusCode::FORBIDDEN, "not-authorized", "Not authorized", Some(e)).into_response(),
        Err(EnterpriseCtlError::BadRequest(e)) => Problem::new(StatusCode::BAD_REQUEST, "bad-request", "Invalid request", Some(e)).into_response(),
        Err(EnterpriseCtlError::NotFound(e)) => Problem::new(StatusCode::NOT_FOUND, "not-found", "Not found", Some(e)).into_response(),
        Err(EnterpriseCtlError::Other(e)) => internal(e),
    }
}

#[utoipa::path(get, path = "/api/v1/enterprise", params(("network_id" = Option<String>, Query)),
    responses((status = 200, body = EnterpriseReport), (status = 404, body = Problem)))]
pub async fn latest(State(s): State<AppState>, Query(q): Query<NetQuery>) -> Response {
    let Some(c) = s.enterprise.clone() else { return db_unavailable() };
    let n = match network_or_latest(&s, &q).await {
        Ok(n) => n,
        Err(r) => return r,
    };
    match c.latest(n).await {
        Ok(Some(r)) => Json(r).into_response(),
        Ok(None) => no_report(),
        Err(e) => internal(e),
    }
}

#[utoipa::path(get, path = "/api/v1/enterprise/tree", params(TreeQuery),
    responses((status = 200, body = Vec<AggregateEntry>), (status = 404, body = Problem)))]
pub async fn tree(State(s): State<AppState>, Query(q): Query<TreeQuery>) -> Response {
    let Some(c) = s.enterprise.clone() else { return db_unavailable() };
    let n = match network_or_latest(&s, &NetQuery { network_id: q.network_id.clone() }).await {
        Ok(n) => n,
        Err(r) => return r,
    };
    match c.tree(n, q.include_hosts.unwrap_or(false)).await {
        Ok(Some(t)) => Json(t).into_response(),
        Ok(None) => no_report(),
        Err(e) => internal(e),
    }
}

#[utoipa::path(post, path = "/api/v1/enterprise/whatif", request_body = WhatIfBody,
    responses((status = 200, body = WhatIfResult), (status = 404, body = Problem)))]
pub async fn what_if(State(s): State<AppState>, Json(b): Json<WhatIfBody>) -> Response {
    let Some(c) = s.enterprise.clone() else { return db_unavailable() };
    let n = match network_or_latest(&s, &NetQuery { network_id: b.network_id.clone() }).await {
        Ok(n) => n,
        Err(r) => return r,
    };
    match c.what_if(n, b.request).await {
        Ok(Some(r)) => Json(r).into_response(),
        Ok(None) => no_report(),
        Err(e) => internal(e),
    }
}
