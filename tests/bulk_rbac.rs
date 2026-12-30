use axum::body::Body;
use axum::http::{Request, StatusCode};
use tower::ServiceExt;

use keylime_webtool_backend::api::routes::build_router;
use keylime_webtool_backend::auth::rbac::Role;
use keylime_webtool_backend::auth::service::{AuthService, AuthSettings};
use keylime_webtool_backend::config::KeylimeConfig;
use keylime_webtool_backend::keylime::client::KeylimeClient;
use keylime_webtool_backend::repository::{InMemoryCacheBackend, Repositories};
use keylime_webtool_backend::state::AppState;
use std::sync::Arc;

#[tokio::test]
async fn viewer_bulk_is_forbidden_operator_succeeds() {
    let config = KeylimeConfig {
        verifier_url: "http://localhost:3000".into(),
        registrar_url: "http://localhost:3001".into(),
        mtls: None,
        timeout_secs: 5,
        observation_interval_secs: 30,
        circuit_breaker: Default::default(),
    };
    let client = KeylimeClient::new(config).unwrap();
    let repos = Repositories::in_memory();
    for i in 0..2 {
        let rec = keylime_webtool_backend::models::notification::NotificationRecord {
            id: uuid::Uuid::parse_str(&format!("00000000-0000-4000-8000-00000000000{}", i + 1))
                .unwrap(),
            keylime_type:
                keylime_webtool_backend::models::notification::KeylimeNotificationType::Revocation,
            agent_id: "agent-1".into(),
            event_id: Some("event-1".into()),
            severity_label: None,
            context: None,
            meta_data: None,
            source_channel:
                keylime_webtool_backend::models::notification::NotificationSourceChannel::Zeromq,
            event_time: "Thu Dec  3 09:00:00 2026".into(),
            received_at: chrono::Utc::now(),
            signature_valid: true,
            dedup_key: format!("dedup-{}", i),
            read_at: None,
            severity: keylime_webtool_backend::models::alert::AlertSeverity::Critical,
        };
        repos.notification.insert(&rec).await.unwrap();
    }
    let settings = AuthSettings::development().with_jwt_secret("test-secret-32-bytes-long!!!!");
    let auth = Arc::new(AuthService::new(settings));
    let state = AppState::new(
        client,
        repos.alert,
        repos.attestation,
        repos.policy,
        repos.audit,
        Arc::new(InMemoryCacheBackend::new()),
        None,
        false,
    )
    .with_auth(auth.clone())
    .with_notification_repo(repos.notification.clone());

    let app = build_router(state.clone());
    let operator_token = auth
        .issue_token("op", Role::Operator, None)
        .unwrap()
        .access_token;
    let viewer_token = auth
        .issue_token("viewer", Role::Viewer, None)
        .unwrap()
        .access_token;

    let req = Request::builder()
        .uri("/api/alerts/notifications/read")
        .method("PUT")
        .header("Authorization", format!("Bearer {}", operator_token))
        .header("Content-Type", "application/json")
        .body(Body::from(r#"{"all":true}"#))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let req = Request::builder()
        .uri("/api/alerts/notifications/read")
        .method("PUT")
        .header("Authorization", format!("Bearer {}", viewer_token))
        .header("Content-Type", "application/json")
        .body(Body::from(r#"{"all":true}"#))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    let req = Request::builder()
        .uri("/api/alerts/notifications/read")
        .method("PUT")
        .header("Content-Type", "application/json")
        .body(Body::from(r#"{"all":true}"#))
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn bulk_validation_returns_400() {
    let config = KeylimeConfig {
        verifier_url: "http://localhost:3000".into(),
        registrar_url: "http://localhost:3001".into(),
        mtls: None,
        timeout_secs: 5,
        observation_interval_secs: 30,
        circuit_breaker: Default::default(),
    };
    let client = KeylimeClient::new(config).unwrap();
    let repos = Repositories::in_memory();
    let settings = AuthSettings::development().with_jwt_secret("test-secret-32-bytes-long!!!!");
    let auth = Arc::new(AuthService::new(settings));
    let state = AppState::new(
        client,
        repos.alert,
        repos.attestation,
        repos.policy,
        repos.audit,
        Arc::new(InMemoryCacheBackend::new()),
        None,
        false,
    )
    .with_auth(auth.clone());
    let app = build_router(state);
    let token = auth
        .issue_token("op", Role::Operator, None)
        .unwrap()
        .access_token;

    for (payload, desc) in [
        (r#"{"ids":[],"all":false}"#, "empty ids"),
        (
            r#"{"ids":["00000000-0000-4000-8000-000000000001"],"all":true}"#,
            "both",
        ),
        (r#"{"ids":null,"all":false}"#, "neither"),
        (r#"{"all":true,"unknown":123}"#, "unknown field"),
    ] {
        let req = Request::builder()
            .uri("/api/alerts/notifications/read")
            .method("PUT")
            .header("Authorization", format!("Bearer {}", token))
            .header("Content-Type", "application/json")
            .body(Body::from(payload))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{desc}");
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["error"]["code"], "BAD_REQUEST", "{desc}");
    }
}

#[tokio::test]
async fn literal_before_param_routing() {
    let config = KeylimeConfig {
        verifier_url: "http://localhost:3000".into(),
        registrar_url: "http://localhost:3001".into(),
        mtls: None,
        timeout_secs: 5,
        observation_interval_secs: 30,
        circuit_breaker: Default::default(),
    };
    let client = KeylimeClient::new(config).unwrap();
    let repos = Repositories::in_memory();
    let rec = keylime_webtool_backend::models::notification::NotificationRecord {
        id: uuid::Uuid::parse_str("11111111-0000-4000-8000-000000000001").unwrap(),
        keylime_type:
            keylime_webtool_backend::models::notification::KeylimeNotificationType::Revocation,
        agent_id: "agent-1".into(),
        event_id: Some("event-1".into()),
        severity_label: None,
        context: None,
        meta_data: None,
        source_channel:
            keylime_webtool_backend::models::notification::NotificationSourceChannel::Zeromq,
        event_time: "Thu Dec  3 09:00:00 2026".into(),
        received_at: chrono::Utc::now(),
        signature_valid: true,
        dedup_key: "dedup-single".into(),
        read_at: None,
        severity: keylime_webtool_backend::models::alert::AlertSeverity::Critical,
    };
    repos.notification.insert(&rec).await.unwrap();
    let settings = AuthSettings::development().with_jwt_secret("test-secret-32-bytes-long!!!!");
    let auth = Arc::new(AuthService::new(settings));
    let state = AppState::new(
        client,
        repos.alert,
        repos.attestation,
        repos.policy,
        repos.audit,
        Arc::new(InMemoryCacheBackend::new()),
        None,
        false,
    )
    .with_auth(auth.clone())
    .with_notification_repo(repos.notification.clone());
    let app = build_router(state);
    let token = auth
        .issue_token("op", Role::Operator, None)
        .unwrap()
        .access_token;

    // Bulk literal should succeed
    let req = Request::builder()
        .uri("/api/alerts/notifications/read")
        .method("PUT")
        .header("Authorization", format!("Bearer {}", token))
        .header("Content-Type", "application/json")
        .body(Body::from(r#"{"all":true}"#))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Single id should still work (but now already read, still OK)
    let req = Request::builder()
        .uri("/api/alerts/notifications/11111111-0000-4000-8000-000000000001/read")
        .method("PUT")
        .header("Authorization", format!("Bearer {}", token))
        .header("Content-Type", "application/json")
        .body(Body::empty())
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}
