//! Graph endpoints (Phase 4): typed projections with metrics and per-edge evidence.
use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use nc_engine::graph_build::{PROJECTIONS, build_and_store};
use nc_model::{EdgeEvidence, GraphView};
use serde::Deserialize;
use ulid::Ulid;

use crate::AppState;
use crate::inventory::{db_unavailable, internal, parse_ulid};
use crate::problem::Problem;

/// Snapshots younger than this are served from the store instead of rebuilding.
const MAX_AGE_S: i64 = 30;

#[derive(Debug, Deserialize)]
pub struct GraphQuery {
    pub network_id: Option<String>,
    pub projection: Option<String>,
}

async fn resolve(s: &AppState, q: &GraphQuery) -> Result<(Ulid, String), Response> {
    let Some(store) = &s.store else { return Err(db_unavailable()) };
    let projection = q.projection.clone().unwrap_or_else(|| "l3_connectivity".into());
    if !PROJECTIONS.contains(&projection.as_str()) {
        return Err(Problem::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "projection-invalid",
            "Unknown projection",
            Some(format!("Use one of: {}", PROJECTIONS.join(", "))),
        )
        .into_response());
    }
    let network = match q.network_id.as_deref().filter(|n| !n.is_empty()) {
        Some(n) => parse_ulid(n)?,
        None => match store.latest_network().await {
            Ok(Some(n)) => n,
            Ok(None) => {
                return Err(Problem::new(
                    StatusCode::NOT_FOUND,
                    "not-found",
                    "No network observed yet",
                    Some("Start an observation session first.".into()),
                )
                .into_response());
            }
            Err(e) => return Err(internal(e)),
        },
    };
    Ok((network, projection))
}

#[utoipa::path(get, path = "/api/v1/graph", params(("network_id" = Option<String>, Query), ("projection" = Option<String>, Query)),
    responses((status = 200, body = GraphView), (status = 404, body = Problem)))]
pub async fn get_graph(State(s): State<AppState>, Query(q): Query<GraphQuery>) -> Response {
    let (network, projection) = match resolve(&s, &q).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let store = s.store.as_ref().expect("checked in resolve");
    match store.load_latest_graph(network, &projection).await {
        Ok(Some((view, age))) if age < MAX_AGE_S => return Json(view).into_response(),
        Ok(_) => {}
        Err(e) => return internal(e),
    }
    match build_and_store(store, network, &projection).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => internal(e),
    }
}

#[utoipa::path(post, path = "/api/v1/graph/rebuild", params(("network_id" = Option<String>, Query), ("projection" = Option<String>, Query)),
    responses((status = 200, body = GraphView)))]
pub async fn rebuild(State(s): State<AppState>, Query(q): Query<GraphQuery>) -> Response {
    let (network, projection) = match resolve(&s, &q).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    match build_and_store(s.store.as_ref().expect("checked"), network, &projection).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => internal(e),
    }
}

#[utoipa::path(get, path = "/api/v1/graph/snapshots/{snapshot_id}/edges/{edge_id}/evidence",
    params(("snapshot_id" = String, Path), ("edge_id" = String, Path)), responses((status = 200, body = EdgeEvidence), (status = 404, body = Problem)))]
pub async fn edge_evidence(State(s): State<AppState>, Path((snap, edge)): Path<(String, String)>) -> Response {
    let Some(store) = &s.store else { return db_unavailable() };
    let snap = match parse_ulid(&snap) {
        Ok(v) => v,
        Err(r) => return r,
    };
    match store.edge_evidence(snap, &edge).await {
        Ok(Some(e)) => Json(e).into_response(),
        Ok(None) => Problem::not_found().into_response(),
        Err(e) => internal(e),
    }
}
