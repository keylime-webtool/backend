//! Router-level HTTP contract for the paginated failure list (FR-112):
//! query-string parsing, the 400 envelope for invalid pagination
//! parameters, page-size clamping, and `result` filter composition.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use chrono::Utc;
use tower::ServiceExt;
use uuid::Uuid;

use keylime_webtool_backend::api::routes::build_router;
use keylime_webtool_backend::config::{CircuitBreakerConfig, KeylimeConfig};
use keylime_webtool_backend::keylime::client::KeylimeClient;
use keylime_webtool_backend::models::attestation::{AttestationResult, FailureType};
use keylime_webtool_backend::repository::{InMemoryCacheBackend, Repositories};
use keylime_webtool_backend::state::AppState;

async fn app_with_seeded_failures() -> axum::Router {
    let config = KeylimeConfig {
        verifier_url: "http://127.0.0.1:1".into(),
        registrar_url: "http://127.0.0.1:1".into(),
        mtls: None,
        timeout_secs: 1,
        observation_interval_secs: 30,
        circuit_breaker: CircuitBreakerConfig {
            failure_threshold: 1,
            reset_timeout_secs: 3600,
        },
    };
    let client = KeylimeClient::new(config).unwrap();
    let repos = Repositories::in_memory();
    let state = AppState::new(
        client,
        repos.alert,
        repos.attestation,
        repos.policy,
        repos.audit,
        Arc::new(InMemoryCacheBackend::new()),
        None,
        false,
    );
    let agent_id = Uuid::new_v4();
    for failure_type in [
        FailureType::QuoteInvalid,
        FailureType::QuoteInvalid,
        FailureType::Timeout,
    ] {
        state
            .attestation_repo
            .store_result(&AttestationResult {
                id: Uuid::new_v4(),
                agent_id,
                timestamp: Utc::now(),
                success: false,
                failure_type: Some(failure_type),
                failure_reason: Some("boom".into()),
                latency_ms: 1,
                verifier_id: "default".into(),
            })
            .await
            .unwrap();
    }
    build_router(state)
}

async fn get(app: axum::Router, uri: &str) -> (StatusCode, serde_json::Value) {
    let req = Request::builder().uri(uri).body(Body::empty()).unwrap();
    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let value: serde_json::Value =
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, value)
}

#[tokio::test]
async fn fr112_http_contract() {
    let app = app_with_seeded_failures().await;

    let (status, body) = get(app.clone(), "/api/attestations/failures").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["data"]["page"], 1);
    assert_eq!(body["data"]["page_size"], 25);
    assert_eq!(body["data"]["total_items"], 3);
    assert_eq!(body["data"]["total_pages"], 1);
    assert_eq!(body["data"]["items"].as_array().unwrap().len(), 3);

    let (status, body) = get(app.clone(), "/api/attestations/failures?page=0").await;
    assert_eq!(status, 400, "{body}");
    assert!(body.to_string().contains("page"), "{body}");

    let (status, body) = get(app.clone(), "/api/attestations/failures?page_size=0").await;
    assert_eq!(status, 400, "{body}");
    assert!(body.to_string().contains("page_size"), "{body}");

    let (status, body) = get(app.clone(), "/api/attestations/failures?page=-1").await;
    assert_eq!(status, 400, "{body}");
    assert!(body.to_string().contains("page"), "{body}");

    let (status, body) = get(app.clone(), "/api/attestations/failures?page_size=5000").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["data"]["page_size"], 100);

    let (status, body) = get(
        app.clone(),
        "/api/attestations/failures?result=failed&page_size=1&page=2",
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["data"]["total_items"], 2);
    assert_eq!(body["data"]["total_pages"], 2);
    assert_eq!(body["data"]["items"].as_array().unwrap().len(), 1);

    let (status, body) = get(app.clone(), "/api/attestations/failures?result=timed_out").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["data"]["total_items"], 1);
    assert_eq!(body["data"]["items"][0]["failure_type"], "TIMEOUT");

    let (status, body) = get(app, "/api/attestations/failures?page=99").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["data"]["items"].as_array().unwrap().len(), 0);
    assert_eq!(body["data"]["total_items"], 3);
}
