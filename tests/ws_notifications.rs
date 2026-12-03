//! End-to-end WebSocket notification tests (FR-100, SDD 3.4.4).
//!
//! Spawns the real router on an ephemeral port, upgrades a real
//! WebSocket client, and asserts the full delivery path:
//! webhook receiver → ingestion pipeline → broadcast bus →
//! `notification.created` frame on the notifications channel.

use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use keylime_webtool_backend::api::routes::build_router;
use keylime_webtool_backend::auth::rbac::Role;
use keylime_webtool_backend::auth::service::{AuthService, AuthSettings};
use keylime_webtool_backend::config::{KeylimeConfig, NotificationsConfig};
use keylime_webtool_backend::keylime::client::KeylimeClient;
use keylime_webtool_backend::repository::{InMemoryCacheBackend, Repositories};
use keylime_webtool_backend::state::AppState;
use tokio::net::TcpListener;

const WS_E2E_SECRET: &str = "ws-e2e-test-secret-32-bytes-long!!";

struct TestBackend {
    http_base: String,
    ws_base: String,
    state: AppState,
}

async fn spawn_backend() -> TestBackend {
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
    let auth = Arc::new(AuthService::new(
        AuthSettings::development().with_jwt_secret(WS_E2E_SECRET),
    ));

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
    .with_notification_repo(repos.notification)
    .with_notifications(
        // The unsigned test envelopes are accepted but marked untrusted.
        NotificationsConfig {
            allow_unsigned: true,
            ..Default::default()
        },
        None,
    )
    .with_auth(auth);

    let app = build_router(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });

    TestBackend {
        http_base: format!("http://{addr}"),
        ws_base: format!("ws://{addr}"),
        state,
    }
}

fn session_token(backend: &TestBackend) -> String {
    backend
        .state
        .auth
        .issue_token("ws-e2e-user", Role::Viewer, None)
        .unwrap()
        .access_token
}

fn revocation_envelope(agent_id: &str) -> String {
    let msg = serde_json::to_string(&serde_json::json!({
        "type": "revocation",
        "agent_id": agent_id,
        "event_time": "Thu Dec  3 12:00:00 2026",
        "event_id": "qoute_validation.quote_validation",
        "severity_label": "critical",
        "context": {"message": "quote validation failed"},
    }))
    .unwrap();
    serde_json::to_string(&serde_json::json!({"msg": msg, "signature": ""})).unwrap()
}

async fn post_envelope(backend: &TestBackend, agent_id: &str) -> reqwest::StatusCode {
    reqwest::Client::new()
        .post(format!(
            "{}/api/integrations/notifications/revocation",
            backend.http_base
        ))
        .header("Content-Type", "application/json")
        .body(revocation_envelope(agent_id))
        .send()
        .await
        .unwrap()
        .status()
}

async fn next_text<S>(stream: &mut S) -> String
where
    S: StreamExt<
            Item = Result<
                tokio_tungstenite::tungstenite::Message,
                tokio_tungstenite::tungstenite::Error,
            >,
        > + Unpin,
{
    let message = tokio::time::timeout(Duration::from_secs(5), stream.next())
        .await
        .expect("timed out waiting for a WebSocket frame")
        .expect("stream ended")
        .expect("WebSocket error");
    message.into_text().expect("expected a text frame")
}

/// The full frontend flow (FR-009 + FR-100): subscribe via the
/// `channel` query parameter, receive the live event, and hydrate
/// history from the REST list.
#[tokio::test]
async fn websocket_delivers_notification_created_with_channel_param() {
    let backend = spawn_backend().await;
    let token = session_token(&backend);

    let (mut socket, _response) = tokio_tungstenite::connect_async(format!(
        "{}/ws/events?token={token}&channel=notifications",
        backend.ws_base
    ))
    .await
    .expect("upgrade with a valid token must succeed");

    // The select loop starts after the upgrade; sync on a no-op
    // subscribe so the subscription is definitely live before we POST.
    socket
        .send(
            serde_json::json!({"action": "subscribe", "channel": "notifications"})
                .to_string()
                .into(),
        )
        .await
        .unwrap();
    let ack: serde_json::Value = serde_json::from_str(&next_text(&mut socket).await).unwrap();
    assert_eq!(ack["type"], "subscription.subscribed");

    let status = post_envelope(&backend, "agent-ws-e2e").await;
    assert_eq!(status, reqwest::StatusCode::ACCEPTED);

    let frame: serde_json::Value = serde_json::from_str(&next_text(&mut socket).await).unwrap();
    assert_eq!(frame["type"], "notification.created");
    assert_eq!(frame["data"]["agent_id"], "agent-ws-e2e");
    assert_eq!(frame["data"]["severity"], "critical");
    assert_eq!(frame["data"]["keylime_type"], "revocation");

    // Hydration path: the same record is served by the REST list.
    let list: serde_json::Value = reqwest::Client::new()
        .get(format!("{}/api/alerts/notifications", backend.http_base))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list["data"]["total_items"], 1);
    assert_eq!(list["data"]["items"][0]["agent_id"], "agent-ws-e2e");
}

/// First-message subscription (the other SDD 3.4.4 variant): connect
/// with only a token, then subscribe via a client command.
#[tokio::test]
async fn websocket_supports_first_message_subscription() {
    let backend = spawn_backend().await;
    let token = session_token(&backend);

    let (mut socket, _) =
        tokio_tungstenite::connect_async(format!("{}/ws/events?token={token}", backend.ws_base))
            .await
            .expect("upgrade with a valid token must succeed");

    socket
        .send(
            serde_json::json!({"action": "subscribe", "channel": "notifications"})
                .to_string()
                .into(),
        )
        .await
        .unwrap();
    let ack: serde_json::Value = serde_json::from_str(&next_text(&mut socket).await).unwrap();
    assert_eq!(ack["type"], "subscription.subscribed");
    assert_eq!(ack["data"]["channel"], "notifications");

    let status = post_envelope(&backend, "agent-ws-subscribe").await;
    assert_eq!(status, reqwest::StatusCode::ACCEPTED);

    let frame: serde_json::Value = serde_json::from_str(&next_text(&mut socket).await).unwrap();
    assert_eq!(frame["type"], "notification.created");
    assert_eq!(frame["data"]["agent_id"], "agent-ws-subscribe");
}

/// The bus does not replay history: events published before the
/// subscription are never delivered on the socket — the frontend must
/// hydrate from GET /api/alerts/notifications (FR-009).
#[tokio::test]
async fn websocket_does_not_replay_past_events() {
    let backend = spawn_backend().await;
    let token = session_token(&backend);

    // Ingest before any client connects.
    let status = post_envelope(&backend, "agent-ws-history").await;
    assert_eq!(status, reqwest::StatusCode::ACCEPTED);
    // Give the spawned pipeline a moment to finish.
    tokio::time::sleep(Duration::from_millis(300)).await;

    let list: serde_json::Value = reqwest::Client::new()
        .get(format!("{}/api/alerts/notifications", backend.http_base))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        list["data"]["total_items"], 1,
        "the record must be visible through the REST list"
    );

    // Now connect: no frame may arrive for the past event.
    let (mut socket, _) = tokio_tungstenite::connect_async(format!(
        "{}/ws/events?token={token}&channel=notifications",
        backend.ws_base
    ))
    .await
    .unwrap();
    let result = tokio::time::timeout(Duration::from_millis(500), socket.next()).await;
    assert!(
        result.is_err(),
        "past events must not be replayed on the WebSocket"
    );

    // A NEW event still arrives live.
    let status = post_envelope(&backend, "agent-ws-live").await;
    assert_eq!(status, reqwest::StatusCode::ACCEPTED);
    let frame: serde_json::Value = serde_json::from_str(&next_text(&mut socket).await).unwrap();
    assert_eq!(frame["data"]["agent_id"], "agent-ws-live");
}

/// Unauthenticated upgrades are rejected before the handshake
/// completes (the FE must pass ?token=).
#[tokio::test]
async fn websocket_rejects_upgrade_without_token() {
    let backend = spawn_backend().await;

    let result = tokio_tungstenite::connect_async(format!("{}/ws/events", backend.ws_base)).await;
    assert!(result.is_err(), "upgrade without a token must be rejected");

    let result =
        tokio_tungstenite::connect_async(format!("{}/ws/events?token=not-a-jwt", backend.ws_base))
            .await;
    assert!(result.is_err(), "upgrade with an invalid token must fail");
}

/// The unknown-command protocol replies with an error frame instead
/// of silently dropping (frontend developer experience).
#[tokio::test]
async fn websocket_replies_error_for_unknown_channel() {
    let backend = spawn_backend().await;
    let token = session_token(&backend);

    let (mut socket, _) =
        tokio_tungstenite::connect_async(format!("{}/ws/events?token={token}", backend.ws_base))
            .await
            .unwrap();

    socket
        .send(
            serde_json::json!({"action": "subscribe", "channel": "bogus"})
                .to_string()
                .into(),
        )
        .await
        .unwrap();

    let reply: serde_json::Value = serde_json::from_str(&next_text(&mut socket).await).unwrap();
    assert_eq!(reply["type"], "error");
    assert!(reply["data"]["message"]
        .as_str()
        .unwrap()
        .contains("unknown channel"));
}
