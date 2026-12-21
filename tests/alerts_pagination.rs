//! Router-level HTTP contract for the paginated alert list (FR-118):
//! query-string parsing, the 400 envelope for invalid pagination
//! parameters, page-size clamping, filter composition with severity /
//! type / state, the deprecated `per_page` alias, and the absence of
//! any unbounded full-list mode.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use chrono::{Duration, Utc};
use tower::ServiceExt;
use uuid::Uuid;

use keylime_webtool_backend::api::routes::build_router;
use keylime_webtool_backend::config::{CircuitBreakerConfig, KeylimeConfig};
use keylime_webtool_backend::keylime::client::KeylimeClient;
use keylime_webtool_backend::models::alert::{Alert, AlertSeverity, AlertState, AlertType};
use keylime_webtool_backend::repository::{InMemoryCacheBackend, Repositories};
use keylime_webtool_backend::state::AppState;

fn test_app_state() -> AppState {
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
    AppState::new(
        client,
        repos.alert,
        repos.attestation,
        repos.policy,
        repos.audit,
        Arc::new(InMemoryCacheBackend::new()),
        None,
        false,
    )
}

fn runtime_alert(index: usize, alert_type: AlertType, severity: AlertSeverity) -> Alert {
    Alert {
        id: Uuid::parse_str(&format!("e0000000-0000-4000-8000-{:012}", index)).unwrap(),
        alert_type,
        severity,
        description: "FR-118 contract alert".into(),
        affected_agents: vec!["agent-1".into()],
        state: AlertState::New,
        created_timestamp: Utc::now() - Duration::minutes(index as i64),
        acknowledged_timestamp: None,
        assigned_to: None,
        investigation_notes: None,
        root_cause: None,
        resolution: None,
        auto_resolved: false,
        escalation_count: 0,
        sla_window: None,
        source: "test".into(),
        external_ticket_id: None,
        mock: false,
    }
}

/// App whose repository holds `count` non-mock alerts spread over
/// `count` minutes (index 0 is the newest).
async fn app_with_alerts(count: usize) -> axum::Router {
    let state = test_app_state();
    for index in 0..count {
        let alert_type = if index % 2 == 0 {
            AlertType::AttestationFailure
        } else {
            AlertType::CertExpiry
        };
        let severity = match index % 3 {
            0 => AlertSeverity::Critical,
            1 => AlertSeverity::Warning,
            _ => AlertSeverity::Info,
        };
        state
            .alert_repo
            .create(&runtime_alert(index, alert_type, severity))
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

/// FR-118: the requested page is returned with correct metadata, in
/// deterministic newest-first order.
#[tokio::test]
async fn fr118_requested_page_returned_with_metadata() {
    let app = app_with_alerts(12).await;

    let (status, body) = get(app, "/api/alerts?page=2&page_size=5").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["data"]["page"], 2);
    assert_eq!(body["data"]["page_size"], 5);
    assert_eq!(body["data"]["items"].as_array().unwrap().len(), 5);
    assert_eq!(body["data"]["total_items"], 12);
    assert_eq!(body["data"]["total_pages"], 3);

    let items = body["data"]["items"].as_array().unwrap();
    let timestamps: Vec<&str> = items
        .iter()
        .map(|item| item["created_timestamp"].as_str().unwrap())
        .collect();
    let mut sorted = timestamps.clone();
    sorted.sort();
    sorted.reverse();
    assert_eq!(
        timestamps, sorted,
        "items must be newest-first within the page"
    );
}

/// FR-118: a bare request serves page 1 with the default page_size of
/// 5, aligned with the FR-111/FR-117 frontend entries-per-page default.
#[tokio::test]
async fn fr118_defaults_are_page_one_and_page_size_five() {
    let app = app_with_alerts(30).await;

    let (status, body) = get(app, "/api/alerts").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["data"]["page"], 1);
    assert_eq!(body["data"]["page_size"], 5);
    assert_eq!(body["data"]["items"].as_array().unwrap().len(), 5);
    assert_eq!(body["data"]["total_items"], 30);
    assert_eq!(body["data"]["total_pages"], 6);
}

/// FR-118: `page` below 1 is rejected with 400 naming the parameter.
#[tokio::test]
async fn fr118_rejects_page_below_one() {
    let app = app_with_alerts(3).await;

    for query in ["page=0", "page=-1"] {
        let (status, body) = get(app.clone(), &format!("/api/alerts?{query}")).await;
        assert_eq!(status, 400, "{query}: {body}");
        assert!(body.to_string().contains("page"), "{query}: {body}");
    }
}

/// FR-118: `page_size` below 1 is rejected with 400 naming the
/// parameter — including when sent through the deprecated alias.
#[tokio::test]
async fn fr118_rejects_page_size_below_one() {
    let app = app_with_alerts(3).await;

    for query in ["page_size=0", "page_size=-5", "per_page=0", "per_page=-5"] {
        let (status, body) = get(app.clone(), &format!("/api/alerts?{query}")).await;
        assert_eq!(status, 400, "{query}: {body}");
        assert!(body.to_string().contains("page_size"), "{query}: {body}");
    }
}

/// FR-118: an excessive `page_size` is served with the configured cap
/// (default 100), not rejected.
#[tokio::test]
async fn fr118_excessive_page_size_served_with_cap() {
    let app = app_with_alerts(12).await;

    let (status, body) = get(app, "/api/alerts?page_size=5000").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["data"]["page_size"], 100);
    assert_eq!(body["data"]["items"].as_array().unwrap().len(), 12);
    assert_eq!(body["data"]["total_pages"], 1);
}

/// FR-118: a page beyond the last returns an empty `items` array with
/// the correct totals rather than an error.
#[tokio::test]
async fn fr118_page_beyond_last_is_empty_with_totals() {
    let app = app_with_alerts(12).await;

    let (status, body) = get(app, "/api/alerts?page=99").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["data"]["items"].as_array().unwrap().len(), 0);
    assert_eq!(body["data"]["total_items"], 12);
    assert_eq!(body["data"]["total_pages"], 3);
}

/// FR-118: pagination composes with the severity filter — totals
/// describe the filtered set, never the whole fleet.
#[tokio::test]
async fn fr118_severity_filter_composes_with_pagination() {
    let app = app_with_alerts(12).await;

    // indexes 0, 3, 6, 9 are critical → 4 critical alerts.
    let (status, body) = get(app.clone(), "/api/alerts?severity=critical&page_size=2").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["data"]["total_items"], 4);
    assert_eq!(body["data"]["total_pages"], 2);
    assert_eq!(body["data"]["items"].as_array().unwrap().len(), 2);
    for item in body["data"]["items"].as_array().unwrap() {
        assert_eq!(item["severity"], "critical");
    }

    // Unknown filter values yield an empty page, not an error.
    let (status, body) = get(app, "/api/alerts?severity=no_such_severity").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["data"]["total_items"], 0);
    assert_eq!(body["data"]["items"].as_array().unwrap().len(), 0);
}

/// FR-118: pagination composes with the type filter.
#[tokio::test]
async fn fr118_type_filter_composes_with_pagination() {
    let app = app_with_alerts(12).await;

    let (status, body) = get(app, "/api/alerts?type=cert_expiry&page_size=3").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["data"]["total_items"], 6);
    assert_eq!(body["data"]["total_pages"], 2);
    for item in body["data"]["items"].as_array().unwrap() {
        assert_eq!(item["type"], "cert_expiry");
    }
}

/// FR-118: pagination composes with the state filter.
#[tokio::test]
async fn fr118_state_filter_composes_with_pagination() {
    let app = app_with_alerts(12).await;

    let (status, body) = get(app, "/api/alerts?state=new&page_size=5").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["data"]["total_items"], 12);
    for item in body["data"]["items"].as_array().unwrap() {
        assert_eq!(item["state"], "new");
    }
}

/// FR-118: the response is bounded regardless of alert volume — the
/// default serves one 5-item page even against a very large fleet;
/// there is no unbounded full-list mode.
#[tokio::test]
async fn fr118_response_is_bounded_regardless_of_volume() {
    let app = app_with_alerts(500).await;

    let (status, body) = get(app, "/api/alerts").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["data"]["page"], 1);
    assert_eq!(body["data"]["page_size"], 5);
    assert_eq!(body["data"]["items"].as_array().unwrap().len(), 5);
    assert_eq!(body["data"]["total_items"], 500);
    assert_eq!(body["data"]["total_pages"], 100);
}

/// FR-118: the deprecated `per_page` alias (FR-117 frontend contract)
/// still works; an explicit `page_size` wins when both are present.
#[tokio::test]
async fn fr118_per_page_alias_still_works() {
    let app = app_with_alerts(12).await;

    let (status, body) = get(app.clone(), "/api/alerts?per_page=3").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["data"]["page_size"], 3);
    assert_eq!(body["data"]["items"].as_array().unwrap().len(), 3);

    let (status, body) = get(app, "/api/alerts?page_size=4&per_page=3").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body["data"]["page_size"], 4,
        "an explicit page_size must win over the deprecated alias"
    );
}
