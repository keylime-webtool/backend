use std::collections::HashSet;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use tokio::sync::broadcast;

use crate::api::events::{BusEvent, EventChannel};
use crate::state::AppState;

/// Query parameters accepted on the upgrade request (SDD 3.4.4):
/// `?token=<jwt>` authenticates the connection (same mechanism as
/// `require_auth`) and `?channel=<name>` optionally pre-subscribes.
#[derive(Debug, Deserialize)]
pub struct WsParams {
    pub token: Option<String>,
    pub channel: Option<String>,
}

/// Client-to-server subscription protocol (first-message variant of
/// SDD 3.4.4): `{"action": "subscribe", "channel": "<name>"}` and
/// `{"action": "unsubscribe", "channel": "<name>"}`.
#[derive(Debug, Deserialize)]
struct ClientCommand {
    action: String,
    channel: String,
}

/// WebSocket upgrade handler for real-time updates (FR-100, SDD 3.4.4).
///
/// The connection is authenticated on upgrade via the `token` query
/// parameter using the same JWT validation as `require_auth`
/// (including server-side session revocation, SR-011). The caller
/// then subscribes to event channels — either with the `channel`
/// query parameter or by sending subscribe messages. Server → client
/// frames follow `{"type": "<event>", "data": {...}}`.
#[cfg(not(tarpaulin_include))]
pub async fn ws_handler(
    State(state): State<AppState>,
    Query(params): Query<WsParams>,
    ws: WebSocketUpgrade,
) -> Response {
    let identity = match authenticate_upgrade(&state, params.token.as_deref()).await {
        Ok(identity) => identity,
        Err(reason) => return unauthorized(&reason),
    };
    let initial_channel = params.channel.as_deref().and_then(EventChannel::parse);
    tracing::debug!(actor = identity.actor(), "WebSocket client connected");

    ws.on_upgrade(move |socket| handle_socket(socket, state, initial_channel))
}

/// Validate the `?token=` query parameter with the same JWT mechanism
/// as `require_auth` (SR-010/011 — signature, expiry, and
/// server-side revocation all checked).
async fn authenticate_upgrade(
    state: &AppState,
    token: Option<&str>,
) -> Result<crate::auth::service::AuthIdentity, String> {
    let token = token.ok_or_else(|| "missing token query parameter".to_string())?;
    state
        .auth
        .authenticate(token)
        .await
        .map_err(|e| e.to_string())
}

fn unauthorized(reason: &str) -> Response {
    (
        StatusCode::UNAUTHORIZED,
        format!("WebSocket authentication failed: {reason}"),
    )
        .into_response()
}

#[cfg(not(tarpaulin_include))]
async fn handle_socket(
    mut socket: WebSocket,
    state: AppState,
    initial_channel: Option<EventChannel>,
) {
    let mut receiver = state.events().subscribe();
    let mut subscriptions: HashSet<EventChannel> = initial_channel.into_iter().collect();

    loop {
        tokio::select! {
            incoming = socket.recv() => {
                match incoming {
                    None => break,
                    Some(Ok(Message::Text(text))) => {
                        if let Some(reply) = apply_client_command(&text, &mut subscriptions) {
                            if socket.send(Message::Text(reply.into())).await.is_err() {
                                break;
                            }
                        }
                    }
                    Some(Ok(Message::Ping(data))) => {
                        if socket.send(Message::Pong(data)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | Some(Err(_)) => break,
                    _ => {}
                }
            }
            event = receiver.recv() => {
                match event {
                    Ok(event) => {
                        if subscriptions.contains(&event.channel)
                            && socket.send(Message::Text(frame_message(&event).into())).await.is_err()
                        {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(count)) => {
                        tracing::warn!(count, "WebSocket subscriber lagged; events dropped");
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }
    // Graceful cleanup on disconnect: dropping the socket closes it
    // and dropping the receiver releases the bus slot.
    tracing::debug!("WebSocket client disconnected");
}

/// Apply a subscribe/unsubscribe command; returns an optional reply
/// frame (ack or error) to send back to the client.
fn apply_client_command(text: &str, subscriptions: &mut HashSet<EventChannel>) -> Option<String> {
    let command: ClientCommand = match serde_json::from_str(text) {
        Ok(command) => command,
        Err(e) => {
            return Some(
                serde_json::json!({
                    "type": "error",
                    "data": {"message": format!("invalid command: {e}")}
                })
                .to_string(),
            );
        }
    };
    let Some(channel) = EventChannel::parse(&command.channel) else {
        return Some(
            serde_json::json!({
                "type": "error",
                "data": {"message": format!("unknown channel: {}", command.channel)}
            })
            .to_string(),
        );
    };
    match command.action.as_str() {
        "subscribe" => {
            subscriptions.insert(channel);
            Some(ack("subscribed", channel))
        }
        "unsubscribe" => {
            subscriptions.remove(&channel);
            Some(ack("unsubscribed", channel))
        }
        other => Some(
            serde_json::json!({
                "type": "error",
                "data": {"message": format!("unknown action: {other} (expected subscribe|unsubscribe)")}
            })
            .to_string(),
        ),
    }
}

fn ack(action: &str, channel: EventChannel) -> String {
    serde_json::json!({
        "type": format!("subscription.{action}"),
        "data": {"channel": channel.as_str()},
    })
    .to_string()
}

/// Serialize a bus event into the server → client frame (FR-100).
fn frame_message(event: &BusEvent) -> String {
    event.message.to_string()
}

/// Publish the caller's current unread notification count on the
/// `notifications` channel (FR-100, SDD 3.4.3). Frontend bell icons
/// subscribe to this channel to keep the badge in sync after bulk
/// mark-read.
pub fn broadcast_unread_count(state: &AppState, unread_count: u64) {
    state.events().publish(BusEvent {
        channel: EventChannel::Notifications,
        message: serde_json::json!({
            "type": "notifications.unread_count",
            "data": {"unread_count": unread_count}
        }),
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::rbac::Role;
    use crate::auth::service::{AuthService, AuthSettings};
    use crate::config::{KeylimeConfig, NotificationsConfig};
    use crate::keylime::client::KeylimeClient;
    use crate::repository::{InMemoryCacheBackend, Repositories};
    use std::sync::Arc;

    fn test_state() -> AppState {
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
        .with_notifications(NotificationsConfig::default(), None)
    }

    fn state_with_known_auth() -> (AppState, String) {
        let mut state = test_state();
        let auth = Arc::new(AuthService::new(
            AuthSettings::development().with_jwt_secret("ws-test-secret-32-bytes-long"),
        ));
        let token = auth
            .issue_token("ws-user", Role::Viewer, None)
            .unwrap()
            .access_token;
        state = state.with_auth(auth);
        (state, token)
    }

    #[tokio::test]
    async fn valid_token_authenticates_upgrade() {
        let (state, token) = state_with_known_auth();
        let identity = authenticate_upgrade(&state, Some(&token)).await.unwrap();
        assert!(identity.is_authenticated());
        assert_eq!(identity.actor(), "ws-user");
    }

    #[tokio::test]
    async fn missing_token_rejects_upgrade() {
        let (state, _) = state_with_known_auth();
        let error = authenticate_upgrade(&state, None).await.unwrap_err();
        assert!(error.contains("missing token"));
    }

    #[tokio::test]
    async fn invalid_token_rejects_upgrade() {
        let (state, _) = state_with_known_auth();
        let error = authenticate_upgrade(&state, Some("not-a-jwt"))
            .await
            .unwrap_err();
        assert!(!error.is_empty());
    }

    #[tokio::test]
    async fn foreign_secret_token_rejects_upgrade() {
        // A token signed by a different service must be rejected —
        // the state's auth service is what validates WS tokens.
        let state = test_state();
        let other = AuthService::new(AuthSettings::development());
        let token = other
            .issue_token("attacker", Role::Admin, None)
            .unwrap()
            .access_token;
        assert!(authenticate_upgrade(&state, Some(&token)).await.is_err());
    }

    #[tokio::test]
    async fn revoked_session_rejects_upgrade() {
        let (state, token) = state_with_known_auth();
        state.auth.revoke_session("will-not-match").await;
        // Issue a token, then revoke its session id via refresh flow:
        // simplest is to authenticate and revoke that session.
        let identity = authenticate_upgrade(&state, Some(&token)).await.unwrap();
        let session_id = identity.session_id().unwrap().to_string();
        state.auth.revoke_session(&session_id).await;
        assert!(authenticate_upgrade(&state, Some(&token)).await.is_err());
    }

    #[test]
    fn subscribe_command_adds_channel() {
        let mut subscriptions = HashSet::new();
        let reply = apply_client_command(
            r#"{"action": "subscribe", "channel": "notifications"}"#,
            &mut subscriptions,
        )
        .unwrap();
        assert!(subscriptions.contains(&EventChannel::Notifications));
        let reply: serde_json::Value = serde_json::from_str(&reply).unwrap();
        assert_eq!(reply["type"], "subscription.subscribed");
        assert_eq!(reply["data"]["channel"], "notifications");
    }

    #[test]
    fn unsubscribe_command_removes_channel() {
        let mut subscriptions = HashSet::new();
        subscriptions.insert(EventChannel::Notifications);
        apply_client_command(
            r#"{"action": "unsubscribe", "channel": "notifications"}"#,
            &mut subscriptions,
        )
        .unwrap();
        assert!(!subscriptions.contains(&EventChannel::Notifications));
    }

    #[test]
    fn unknown_channel_replies_error() {
        let mut subscriptions = HashSet::new();
        let reply = apply_client_command(
            r#"{"action": "subscribe", "channel": "bogus"}"#,
            &mut subscriptions,
        )
        .unwrap();
        let reply: serde_json::Value = serde_json::from_str(&reply).unwrap();
        assert_eq!(reply["type"], "error");
        assert!(subscriptions.is_empty());
    }

    #[test]
    fn unknown_action_replies_error() {
        let mut subscriptions = HashSet::new();
        let reply = apply_client_command(
            r#"{"action": "nonsense", "channel": "alerts"}"#,
            &mut subscriptions,
        )
        .unwrap();
        let reply: serde_json::Value = serde_json::from_str(&reply).unwrap();
        assert_eq!(reply["type"], "error");
    }

    #[test]
    fn malformed_command_replies_error() {
        let mut subscriptions = HashSet::new();
        let reply = apply_client_command("not json", &mut subscriptions).unwrap();
        let reply: serde_json::Value = serde_json::from_str(&reply).unwrap();
        assert_eq!(reply["type"], "error");
    }

    #[test]
    fn frame_message_serializes_notification_created() {
        let event = BusEvent {
            channel: EventChannel::Notifications,
            message: serde_json::json!({
                "type": "notification.created",
                "data": {"agent_id": "agent-1"},
            }),
        };
        let frame: serde_json::Value = serde_json::from_str(&frame_message(&event)).unwrap();
        assert_eq!(frame["type"], "notification.created");
        assert_eq!(frame["data"]["agent_id"], "agent-1");
    }
}
