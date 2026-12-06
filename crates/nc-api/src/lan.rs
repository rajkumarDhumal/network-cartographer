//! Phase 12b: passive LAN insight. Built from broadcast/multicast announcements only.
use axum::Json;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use futures_util::future::BoxFuture;
use nc_model::LanInsight;
use serde::Deserialize;
use ulid::Ulid;
use utoipa::IntoParams;

use crate::AppState;
use crate::infra::{NetQuery, network_or_latest};
use crate::inventory::{db_unavailable, internal};
use crate::problem::Problem;

/// Implemented by the server's LAN-insight manager.
pub trait LanControl: Send + Sync {
    /// `None` when no service census has been stored for the period.
    fn insight(&self, network: Ulid, hours: u32) -> BoxFuture<'_, Result<Option<LanInsight>, String>>;
}

#[derive(Debug, Deserialize, IntoParams)]
pub struct LanQuery {
    pub network_id: Option<String>,
    /// Period in hours, 1–168 (default 24).
    pub hours: Option<u32>,
}

#[utoipa::path(get, path = "/api/v1/lan", params(LanQuery),
    responses((status = 200, body = LanInsight), (status = 404, body = Problem)))]
pub async fn insight(State(s): State<AppState>, Query(q): Query<LanQuery>) -> Response {
    let Some(c) = s.lan.clone() else { return db_unavailable() };
    let n = match network_or_latest(&s, &NetQuery { network_id: q.network_id.clone() }).await {
        Ok(n) => n,
        Err(r) => return r,
    };
    match c.insight(n, q.hours.unwrap_or(24).clamp(1, 168)).await {
        Ok(Some(i)) => Json(i).into_response(),
        Ok(None) => Problem::new(
            StatusCode::NOT_FOUND,
            "not-found",
            "No passive data for this period",
            Some("Start passive capture on the Traffic page; announcements are collected every 30 seconds.".into()),
        )
        .into_response(),
        Err(e) => internal(e),
    }
}
