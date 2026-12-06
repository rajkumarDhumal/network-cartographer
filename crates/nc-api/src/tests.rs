use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use chrono::Utc;
use nc_model::Capabilities;
use tokio::sync::{RwLock, broadcast};
use tower::ServiceExt;

use crate::{AppState, router};

fn state() -> AppState {
    AppState {
        token: Arc::from("secret-token"),
        allowed_origins: Arc::new(vec!["http://127.0.0.1:7878".into()]),
        started_at: Utc::now(),
        app_version: "test",
        store: None,
        sessions: None,
        discovery: None,
        infra: None,
        assess: None,
        capture: None,
        lab: None,
        presence: None,
        inference: None,
        history: None,
        enterprise: None,
        survey: None,
        lan: None,
        capabilities: Arc::new(RwLock::new(Capabilities::unknown("test"))),
        events: broadcast::channel(16).0,
    }
}

fn req(path: &str) -> axum::http::request::Builder {
    Request::builder().uri(path).header(header::HOST, "127.0.0.1:7878")
}

#[tokio::test]
async fn rejects_missing_token_with_problem_json() {
    let res = router(state()).oneshot(req("/api/v1/system/status").body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(res.headers()[header::CONTENT_TYPE], "application/problem+json");
}

#[tokio::test]
async fn accepts_bearer_token() {
    let res = router(state())
        .oneshot(req("/api/v1/system/status").header(header::AUTHORIZATION, "Bearer secret-token").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["db"]["connected"], false);
}

#[tokio::test]
async fn rejects_non_loopback_host_dns_rebinding() {
    let res = router(state())
        .oneshot(
            Request::builder()
                .uri("/api/v1/system/status")
                .header(header::HOST, "evil.example:7878")
                .header(header::AUTHORIZATION, "Bearer secret-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn rejects_foreign_origin() {
    let res = router(state())
        .oneshot(
            req("/api/v1/system/capabilities")
                .header(header::ORIGIN, "https://evil.example")
                .header(header::AUTHORIZATION, "Bearer secret-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn openapi_is_public_and_lists_paths() {
    let res = router(state()).oneshot(req("/api/v1/openapi.json").body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(v["paths"]["/api/v1/system/status"].is_object());
}

#[tokio::test]
async fn sessions_without_db_is_503_problem() {
    let res = router(state())
        .oneshot(req("/api/v1/sessions").method("POST").header(header::AUTHORIZATION, "Bearer secret-token").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["code"], "db-unavailable");
}

#[tokio::test]
async fn kill_switch_works_without_db() {
    let res = router(state())
        .oneshot(req("/api/v1/discovery/stop").method("POST").header(header::AUTHORIZATION, "Bearer secret-token").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["cancelled"], 0);
}

#[tokio::test]
async fn unknown_route_is_problem_404() {
    let res =
        router(state()).oneshot(req("/api/v1/nope").header(header::AUTHORIZATION, "Bearer secret-token").body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
}

const TOKEN: &str = "Bearer secret-token";

async fn send(r: Request<Body>) -> axum::response::Response {
    router(state()).oneshot(r).await.unwrap()
}

async fn body_text(res: axum::response::Response) -> String {
    String::from_utf8_lossy(&axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap()).into_owned()
}

#[tokio::test]
async fn wrong_or_malformed_token_is_401() {
    for auth in ["Bearer wrong-token", "Bearer secret-tokenX", "Bearer ", "secret-token", "Basic secret-token", "bearer secret-token"] {
        let res = send(req("/api/v1/system/status").header(header::AUTHORIZATION, auth).body(Body::empty()).unwrap()).await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED, "{auth}");
        let text = body_text(res).await;
        assert!(!text.contains("secret-token"), "401 body must not echo the token");
    }
}

#[tokio::test]
async fn query_token_rejected_outside_event_stream() {
    for (method, path) in [("GET", "/api/v1/system/status"), ("POST", "/api/v1/discovery/stop"), ("GET", "/api/v1/devices")] {
        let res = send(req(&format!("{path}?token=secret-token")).method(method).body(Body::empty()).unwrap()).await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED, "{method} {path}");
    }
}

#[tokio::test]
async fn query_token_accepted_for_event_stream_only() {
    let res = send(req("/api/v1/events?token=secret-token").body(Body::empty()).unwrap()).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert!(res.headers()[header::CONTENT_TYPE].to_str().unwrap().starts_with("text/event-stream"));
    let res = send(req("/api/v1/events?token=wrong").body(Body::empty()).unwrap()).await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    let res = send(req("/api/v1/events").body(Body::empty()).unwrap()).await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn host_must_be_loopback_even_with_valid_token() {
    for host in ["evil.example", "evil.example:7878", "localhost.evil.example:7878", "192.168.1.5:7878", "0.0.0.0:7878", ""] {
        let mut b = Request::builder().uri("/api/v1/system/status").header(header::AUTHORIZATION, TOKEN);
        if !host.is_empty() {
            b = b.header(header::HOST, host);
        }
        let res = send(b.body(Body::empty()).unwrap()).await;
        assert_eq!(res.status(), StatusCode::FORBIDDEN, "host {host:?}");
    }
    // Public routes are host-checked too (the guard wraps the whole /api/v1 tree).
    let res = send(Request::builder().uri("/api/v1/openapi.json").header(header::HOST, "evil.example").body(Body::empty()).unwrap()).await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    for host in ["localhost:7878", "[::1]:7878", "127.0.0.1"] {
        let res = send(
            Request::builder()
                .uri("/api/v1/system/status")
                .header(header::HOST, host)
                .header(header::AUTHORIZATION, TOKEN)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(res.status(), StatusCode::OK, "host {host}");
    }
}

#[tokio::test]
async fn foreign_origin_rejected_for_state_changing_requests() {
    for origin in ["https://evil.example", "null", "http://127.0.0.1:7878.evil.example", "http://localhost:9999"] {
        let res = send(
            req("/api/v1/discovery/stop")
                .method("POST")
                .header(header::ORIGIN, origin)
                .header(header::AUTHORIZATION, TOKEN)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(res.status(), StatusCode::FORBIDDEN, "origin {origin}");
        assert!(!body_text(res).await.contains(origin), "origin must not be reflected");
    }
    // Our own origin passes.
    let res = send(
        req("/api/v1/discovery/stop")
            .method("POST")
            .header(header::ORIGIN, "http://127.0.0.1:7878")
            .header(header::AUTHORIZATION, TOKEN)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn cross_site_post_without_origin_rejected() {
    let res = send(
        req("/api/v1/discovery/stop")
            .method("POST")
            .header("sec-fetch-site", "cross-site")
            .header(header::AUTHORIZATION, TOKEN)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn cors_is_not_permissive() {
    // Preflight from a foreign origin: refused, and never any Access-Control-Allow-* header.
    let res = send(
        req("/api/v1/system/status")
            .method("OPTIONS")
            .header(header::ORIGIN, "https://evil.example")
            .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
            .header(header::ACCESS_CONTROL_REQUEST_HEADERS, "authorization")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_ne!(res.status(), StatusCode::OK);
    assert!(res.headers().keys().all(|k| !k.as_str().starts_with("access-control-")));
    // Even an allowed, authenticated request gets no CORS grant (same-origin UI needs none).
    let res = send(
        req("/api/v1/system/status")
            .header(header::ORIGIN, "http://127.0.0.1:7878")
            .header(header::AUTHORIZATION, TOKEN)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    assert!(res.headers().keys().all(|k| !k.as_str().starts_with("access-control-")));
    assert_eq!(res.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(res.headers()[header::X_FRAME_OPTIONS], "DENY");
}

#[tokio::test]
async fn large_bodies_are_limited() {
    // Declared length over the limit: refused before routing or auth.
    let big = vec![b' '; (crate::security::MAX_BODY_BYTES + 1) as usize];
    let res = send(
        req("/api/v1/inference/run")
            .method("POST")
            .header(header::AUTHORIZATION, TOKEN)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::CONTENT_LENGTH, big.len())
            .body(Body::from(big))
            .unwrap(),
    )
    .await;
    assert_eq!(res.status(), StatusCode::PAYLOAD_TOO_LARGE);
    // Undeclared (streamed) length: axum's extractor limit still applies.
    let chunks: Vec<Result<Vec<u8>, std::io::Error>> = (0..3).map(|_| Ok(vec![b' '; 1 << 20])).collect();
    let res = send(
        req("/api/v1/inference/run")
            .method("POST")
            .header(header::AUTHORIZATION, TOKEN)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from_stream(futures_util::stream::iter(chunks)))
            .unwrap(),
    )
    .await;
    assert_eq!(res.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn problem_details_do_not_leak_the_token() {
    let res = send(req("/api/v1/nope").header(header::AUTHORIZATION, TOKEN).body(Body::empty()).unwrap()).await;
    assert!(!body_text(res).await.contains("secret-token"));
    let res = send(req("/api/v1/system/status").header(header::AUTHORIZATION, TOKEN).body(Body::empty()).unwrap()).await;
    assert!(!body_text(res).await.contains("secret-token"));
    let res = send(req("/api/v1/openapi.json").body(Body::empty()).unwrap()).await;
    assert!(!body_text(res).await.contains("secret-token"));
}
