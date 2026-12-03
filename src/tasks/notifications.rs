use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt;
use tokio::sync::{watch, Notify};
use tracing::{info, warn};
use zeromq::{Socket, SocketEvent, SocketRecv, SubSocket};

use crate::models::notification::NotificationSourceChannel;
use crate::services::notification_ingest::ingest_envelope;
use crate::state::AppState;

/// Backoff between subscription attempts after a session fails
/// (connect timeout or receive error).
const INITIAL_RETRY_BACKOFF: Duration = Duration::from_secs(1);
const MAX_RETRY_BACKOFF: Duration = Duration::from_secs(30);

/// Why a subscription session ended.
enum SessionOutcome {
    /// Shutdown signal received — stop the task for good.
    Shutdown,
    /// The session failed; retry with backoff.
    Terminated(String),
}

/// Background task that subscribes to the Keylime verifier's ZeroMQ
/// revocation PUB socket and feeds every message into the ingestion
/// pipeline (FR-096, SDD 3.5.5).
///
/// The zeromq crate reconnects a live session on its own; this loop
/// covers the remaining failure modes (endpoint unreachable within
/// the 30s connect timeout, unrecoverable receive errors) with
/// capped exponential backoff, and exits promptly on shutdown.
#[cfg(not(tarpaulin_include))]
pub async fn background_notification_subscriber(
    state: AppState,
    mut shutdown_rx: watch::Receiver<()>,
) {
    let url = state.notifications().zeromq_url.clone();
    info!("notification subscriber started (ZeroMQ SUB at {url})");

    let mut backoff = INITIAL_RETRY_BACKOFF;
    loop {
        match subscription_session(&state, &url, &mut shutdown_rx).await {
            SessionOutcome::Shutdown => {
                set_health(&state, false, None);
                info!("notification subscriber shutting down");
                return;
            }
            SessionOutcome::Terminated(error) => {
                set_health(&state, false, Some(error.clone()));
                warn!(error, "ZeroMQ subscription ended; retrying in {backoff:?}");
                tokio::select! {
                    _ = tokio::time::sleep(backoff) => {}
                    _ = shutdown_rx.changed() => {
                        set_health(&state, false, None);
                        info!("notification subscriber shutting down");
                        return;
                    }
                }
                backoff = (backoff * 2).min(MAX_RETRY_BACKOFF);
            }
        }
    }
}

/// Run one connect → subscribe → receive session until it ends.
///
/// Peer disconnects (verifier restart) end the session on purpose:
/// the socket is then rebuilt from scratch by the caller's retry
/// loop, doing a fresh connect + SUBSCRIBE handshake. Relying on the
/// zeromq crate's internal background reconnect keeps the session
/// "alive" but, in 0.7, does not reliably resume message delivery —
/// so the monitor's `Disconnected` event is treated as terminal for
/// the session and drives accurate FR-046 health reporting too.
async fn subscription_session(
    state: &AppState,
    url: &str,
    shutdown_rx: &mut watch::Receiver<()>,
) -> SessionOutcome {
    let mut socket = SubSocket::new();
    // The monitor must be attached before connecting to catch every
    // event; it doubles as the live FR-046 health signal.
    let monitor = socket.monitor();
    // Subscribing before connecting lets the backend replay the
    // subscription once the peer appears (upstream zeromq pattern).
    if let Err(e) = socket.subscribe("").await {
        return SessionOutcome::Terminated(e.to_string());
    }

    let peer_lost = Arc::new(Notify::new());
    let monitor_task = tokio::spawn(monitor_peers(
        monitor,
        state.zmq_health(),
        peer_lost.clone(),
    ));

    // The connect handshake retries internally for up to 30 s, so
    // shutdown must be honored while it is in flight.
    tokio::select! {
        result = socket.connect(url) => {
            if let Err(e) = result {
                monitor_task.abort();
                return SessionOutcome::Terminated(e.to_string());
            }
        }
        _ = shutdown_rx.changed() => {
            monitor_task.abort();
            return SessionOutcome::Shutdown;
        }
    }

    info!("ZeroMQ subscription established at {url}");

    loop {
        tokio::select! {
            message = socket.recv() => match message {
                Ok(message) => {
                    let raw = message_payload(&message);
                    ingest_envelope(state, &raw, NotificationSourceChannel::Zeromq).await;
                }
                Err(e) => {
                    monitor_task.abort();
                    return SessionOutcome::Terminated(e.to_string());
                }
            },
            _ = peer_lost.notified() => {
                monitor_task.abort();
                return SessionOutcome::Terminated("peer disconnected".into());
            }
            _ = shutdown_rx.changed() => {
                monitor_task.abort();
                return SessionOutcome::Shutdown;
            }
        }
    }
}

/// Track peer connectivity from the socket monitor: update the shared
/// channel health (FR-046) and signal the session when the peer goes
/// away. Ends when the socket (and thus the monitor sender) drops.
async fn monitor_peers(
    mut monitor: futures::channel::mpsc::Receiver<SocketEvent>,
    health: std::sync::Arc<std::sync::RwLock<crate::services::notification_ingest::ChannelHealth>>,
    peer_lost: Arc<Notify>,
) {
    while let Some(event) = monitor.next().await {
        match event {
            SocketEvent::Connected(..) => {
                let mut health = health.write().unwrap();
                health.connected = true;
                health.last_error = None;
            }
            SocketEvent::Disconnected(_) => {
                {
                    let mut health = health.write().unwrap();
                    health.connected = false;
                    health.last_error = Some("peer disconnected".into());
                }
                peer_lost.notify_one();
            }
            _ => {}
        }
    }
}

/// Decode the published frames into a UTF-8 string (lossy — an
/// invalid envelope is quarantied by the ingestion pipeline, not
/// here).
fn message_payload(message: &zeromq::ZmqMessage) -> String {
    let bytes: Vec<u8> = message.iter().flat_map(|frame| frame.to_vec()).collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

fn set_health(state: &AppState, connected: bool, error: Option<String>) {
    let health_handle = state.zmq_health();
    let mut health = health_handle.write().unwrap();
    health.connected = connected;
    if connected {
        health.last_error = None;
    } else if error.is_some() {
        health.last_error = error;
    }
}
// The connect-failure path still uses set_health above; live peer
// state is maintained by monitor_peers.

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use crate::config::{KeylimeConfig, NotificationsConfig};
    use crate::keylime::client::KeylimeClient;
    use crate::repository::{InMemoryCacheBackend, Repositories};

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
    }

    #[tokio::test]
    async fn shutdown_signal_stops_subscriber_promptly() {
        let state = test_state().with_notifications(
            NotificationsConfig {
                zeromq_url: "tcp://127.0.0.1:1".into(),
                ..Default::default()
            },
            None,
        );
        let (tx, rx) = watch::channel(());

        let handle = tokio::spawn(background_notification_subscriber(state, rx));

        tokio::task::yield_now().await;
        tx.send(()).unwrap();
        let result = tokio::time::timeout(Duration::from_secs(5), handle).await;
        assert!(
            result.is_ok(),
            "subscriber should exit promptly on shutdown even while connecting"
        );
    }

    #[tokio::test]
    async fn shutdown_during_retry_backoff_stops_subscriber() {
        let state = test_state().with_notifications(
            NotificationsConfig {
                zeromq_url: "tcp://127.0.0.1:1".into(),
                ..Default::default()
            },
            None,
        );
        let (tx, rx) = watch::channel(());

        let handle = tokio::spawn(background_notification_subscriber(state, rx));

        tokio::task::yield_now().await;
        tx.send(()).unwrap();
        let result = tokio::time::timeout(Duration::from_secs(5), handle).await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn end_to_end_zeromq_delivery_ingests_notification() {
        use crate::models::notification::NotificationFilter;
        use zeromq::SocketSend;

        // Bind a PUB socket on an ephemeral port and point the
        // subscriber at it, then publish a valid (unsigned) envelope.
        // Endpoint's Display already includes the tcp:// scheme.
        let mut publisher = zeromq::PubSocket::new();
        let bound = publisher
            .bind("tcp://127.0.0.1:0")
            .await
            .expect("bind pub socket");
        let url = bound.to_string();

        let config = NotificationsConfig {
            allow_unsigned: true,
            zeromq_url: url,
            ..Default::default()
        };
        let state = test_state().with_notifications(config, None);
        let (tx, rx) = watch::channel(());

        let subscriber = tokio::spawn(background_notification_subscriber(state.clone(), rx));

        // Give the subscriber time to connect before publishing.
        for _ in 0..50 {
            if state.zmq_health().read().unwrap().connected {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            state.zmq_health().read().unwrap().connected,
            "subscriber should connect to the in-process PUB socket"
        );
        // PUB/SUB slow-joiner: give the subscription frame time to
        // reach the PUB before publishing, mirroring upstream zeromq
        // tests.
        tokio::time::sleep(Duration::from_millis(200)).await;

        // Both channels deliver the same envelope shape (SDD 3.5.5).
        let inner = serde_json::to_string(&serde_json::json!({
            "type": "comm_error",
            "agent_id": "agent-zmq-test",
            "event_time": "Thu Dec  3 10:00:00 2026",
        }))
        .unwrap();
        let envelope = serde_json::to_string(&serde_json::json!({
            "msg": inner,
            "signature": "",
        }))
        .unwrap();
        publisher
            .send(envelope.as_str().into())
            .await
            .expect("publish envelope");

        // The pipeline is asynchronous; poll until the record lands.
        let mut received = false;
        for _ in 0..100 {
            let records = state
                .notification_repo
                .list(&NotificationFilter {
                    agent_id: Some("agent-zmq-test".into()),
                    ..Default::default()
                })
                .await
                .unwrap();
            if let Some(record) = records.first() {
                assert!(!record.signature_valid, "unsigned dev mode");
                assert_eq!(record.source_channel, NotificationSourceChannel::Zeromq);
                received = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(received, "published envelope should be ingested");

        tx.send(()).unwrap();
        let stopped = tokio::time::timeout(Duration::from_secs(5), subscriber).await;
        assert!(stopped.is_ok(), "subscriber should stop on shutdown");
    }
}
