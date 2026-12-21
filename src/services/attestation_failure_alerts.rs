use chrono::Utc;
use tracing::{info, warn};
use uuid::Uuid;

use crate::audit::logger::{AuditEntryParams, AuditSeverity};
use crate::models::alert::{Alert, AlertSeverity, AlertState, AlertType};
use crate::state::AppState;

/// `Alert.source` for consecutive-failure alerts raised by the
/// observation loop, distinct from the notification pipeline's
/// `keylime-notification` source so dedup never conflates them.
const SOURCE: &str = "attestation-monitor";

/// Evaluate one agent's verifier-reported consecutive attestation
/// failure count (FR-011/047): at/above the configured threshold,
/// raise one WARNING `attestation_failure` alert per agent; when
/// the count drops back below it (the agent attested successfully
/// again, which resets the verifier counter), auto-resolve that
/// alert (FR-049). Level-triggered with a repository dedup lookup,
/// so restarts and repeated observations never duplicate alerts.
///
/// `failure_detail` is the caller-built human-readable failure
/// context (state plus verifier-reported event), used verbatim in
/// the alert description.
pub async fn evaluate_consecutive_failure_alert(
    state: &AppState,
    agent_id: &str,
    consecutive_failures: u64,
    failure_detail: &str,
) {
    let config = state.attestation_alerts();
    if !config.enabled {
        return;
    }
    let threshold = u64::from(config.failure_threshold.max(1));

    if consecutive_failures >= threshold {
        raise_failure_alert(
            state,
            agent_id,
            consecutive_failures,
            threshold,
            failure_detail,
        )
        .await;
    } else {
        resolve_failure_alert(state, agent_id, consecutive_failures).await;
    }
}

async fn raise_failure_alert(
    state: &AppState,
    agent_id: &str,
    consecutive_failures: u64,
    threshold: u64,
    failure_detail: &str,
) {
    if let Some(existing) = find_active_failure_alert(state, agent_id).await {
        info!(
            agent_id,
            alert_id = %existing.id,
            "consecutive-failure alert already active; not creating a duplicate"
        );
        return;
    }

    let alert = build_failure_alert(agent_id, consecutive_failures, threshold, failure_detail);
    match state.alert_repo.create(&alert).await {
        Ok(()) => {
            warn!(
                agent_id,
                consecutive_failures,
                alert_id = %alert.id,
                "consecutive attestation failure alert raised (FR-011)"
            );
            audit_failure_alert(
                state,
                &alert,
                "ATTESTATION_ALERT_RAISED",
                AuditSeverity::Warning,
            )
            .await;
        }
        Err(e) => {
            warn!(agent_id, "failed to raise attestation failure alert: {e}");
        }
    }
}

async fn resolve_failure_alert(state: &AppState, agent_id: &str, consecutive_failures: u64) {
    let Some(alert) = find_active_failure_alert(state, agent_id).await else {
        return;
    };
    let resolution = format!(
        "Agent {agent_id} back below the consecutive-failure threshold \
         ({consecutive_failures} consecutive failure(s)); auto-resolved on recovery (FR-049)"
    );
    match state
        .alert_repo
        .resolve_auto(alert.id, Some(resolution.clone()))
        .await
    {
        Ok(()) => {
            info!(
                agent_id,
                alert_id = %alert.id,
                "consecutive-failure alert auto-resolved on recovery (FR-049)"
            );
            audit_failure_alert(
                state,
                &alert,
                "ATTESTATION_ALERT_AUTO_RESOLVED",
                AuditSeverity::Info,
            )
            .await;
        }
        Err(e) => {
            warn!(
                agent_id,
                alert_id = %alert.id,
                "failed to auto-resolve attestation failure alert: {e}"
            );
        }
    }
}

/// The active (non-terminal) consecutive-failure alert for an
/// agent, if any. Dedup keys on (type, source, affected agent)
/// over non-mock alerts — the only kind this service creates.
async fn find_active_failure_alert(state: &AppState, agent_id: &str) -> Option<Alert> {
    state
        .alert_repo
        .list_all(None, None, false)
        .await
        .into_iter()
        .find(|alert| {
            alert.alert_type == AlertType::AttestationFailure
                && alert.source == SOURCE
                && alert.affected_agents.iter().any(|id| id == agent_id)
                && !matches!(alert.state, AlertState::Resolved | AlertState::Dismissed)
        })
}

fn build_failure_alert(
    agent_id: &str,
    consecutive_failures: u64,
    threshold: u64,
    failure_detail: &str,
) -> Alert {
    Alert {
        id: Uuid::new_v4(),
        alert_type: AlertType::AttestationFailure,
        severity: AlertSeverity::Warning,
        description: format!(
            "Agent {agent_id} has {consecutive_failures} consecutive attestation \
             failures (threshold {threshold}, FR-011): {failure_detail}"
        ),
        affected_agents: vec![agent_id.to_string()],
        state: AlertState::New,
        created_timestamp: Utc::now(),
        acknowledged_timestamp: None,
        assigned_to: None,
        investigation_notes: None,
        root_cause: None,
        resolution: None,
        auto_resolved: false,
        escalation_count: 0,
        sla_window: None,
        source: SOURCE.to_string(),
        external_ticket_id: None,
        mock: false,
    }
}

/// Audit a raised/auto-resolved consecutive-failure alert (system
/// actor), mirroring the health monitor's `SERVICE_DOWN` entries.
async fn audit_failure_alert(
    state: &AppState,
    alert: &Alert,
    action: &str,
    severity: AuditSeverity,
) {
    let resource = alert.id.to_string();
    let params = AuditEntryParams::system(severity, action, &resource, &alert.description);
    if let Err(e) = state.audit.record(params).await {
        warn!("failed to audit attestation alert {}: {e}", alert.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Arc;

    use crate::config::{AttestationAlertConfig, KeylimeConfig};
    use crate::keylime::client::KeylimeClient;
    use crate::repository::audit::AuditFilter;
    use crate::repository::{InMemoryCacheBackend, Repositories};

    const AGENT_ID: &str = "a1b2c3d4-0000-1111-2222-333344445555";
    const OTHER_AGENT_ID: &str = "b2c3d4e5-a1b0-8765-4321-fedcba987654";

    fn test_state_with_threshold(failure_threshold: u32) -> AppState {
        let config = KeylimeConfig {
            verifier_url: "http://localhost:3000".into(),
            registrar_url: "http://localhost:3001".into(),
            mtls: None,
            timeout_secs: 2,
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
        .with_attestation_alerts(AttestationAlertConfig {
            enabled: true,
            failure_threshold,
        })
    }

    async fn failure_alerts(state: &AppState, agent_id: &str) -> Vec<Alert> {
        state
            .alert_repo
            .list_all(None, None, true)
            .await
            .into_iter()
            .filter(|alert| {
                alert.alert_type == AlertType::AttestationFailure
                    && alert.source == SOURCE
                    && alert.affected_agents.iter().any(|id| id == agent_id)
            })
            .collect()
    }

    #[tokio::test]
    async fn attestation_alert_raised_at_threshold_as_warning() {
        let state = test_state_with_threshold(3);

        evaluate_consecutive_failure_alert(&state, AGENT_ID, 2, "Agent in Fail state").await;
        assert!(
            failure_alerts(&state, AGENT_ID).await.is_empty(),
            "below-threshold failures must not alert"
        );

        evaluate_consecutive_failure_alert(&state, AGENT_ID, 3, "Agent in Fail state").await;
        let alerts = failure_alerts(&state, AGENT_ID).await;
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].severity, AlertSeverity::Warning);
        assert_eq!(alerts[0].state, AlertState::New);
        assert!(!alerts[0].mock, "alerts must be visible in Production");
        assert_eq!(alerts[0].affected_agents, vec![AGENT_ID.to_string()]);
        assert!(
            alerts[0]
                .description
                .contains("3 consecutive attestation failures"),
            "description must carry the count: {}",
            alerts[0].description
        );
        assert!(alerts[0].description.contains("Agent in Fail state"));
    }

    #[tokio::test]
    async fn attestation_alert_not_duplicated_above_threshold() {
        let state = test_state_with_threshold(3);

        for failures in [3u64, 4, 7, 12] {
            evaluate_consecutive_failure_alert(&state, AGENT_ID, failures, "detail").await;
        }

        assert_eq!(failure_alerts(&state, AGENT_ID).await.len(), 1);
    }

    #[tokio::test]
    async fn attestation_alert_auto_resolved_below_threshold() {
        let state = test_state_with_threshold(3);

        evaluate_consecutive_failure_alert(&state, AGENT_ID, 5, "detail").await;
        evaluate_consecutive_failure_alert(&state, AGENT_ID, 0, "").await;

        let alerts = failure_alerts(&state, AGENT_ID).await;
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].state, AlertState::Resolved);
        assert!(
            alerts[0].auto_resolved,
            "recovery must auto-resolve (FR-049)"
        );
        assert!(alerts[0]
            .resolution
            .as_deref()
            .unwrap_or_default()
            .contains("below the consecutive-failure threshold"));
    }

    #[tokio::test]
    async fn attestation_alert_re_raised_after_recovery() {
        let state = test_state_with_threshold(2);

        evaluate_consecutive_failure_alert(&state, AGENT_ID, 2, "detail").await;
        evaluate_consecutive_failure_alert(&state, AGENT_ID, 0, "").await;
        evaluate_consecutive_failure_alert(&state, AGENT_ID, 4, "detail").await;

        let alerts = failure_alerts(&state, AGENT_ID).await;
        assert_eq!(alerts.len(), 2, "a later failure streak must alert again");
        assert_ne!(alerts[0].id, alerts[1].id);
        assert_eq!(alerts[0].state, AlertState::Resolved);
        assert_eq!(alerts[1].state, AlertState::New);
    }

    #[tokio::test]
    async fn attestation_alerts_are_tracked_per_agent() {
        let state = test_state_with_threshold(3);

        evaluate_consecutive_failure_alert(&state, AGENT_ID, 9, "detail").await;
        evaluate_consecutive_failure_alert(&state, OTHER_AGENT_ID, 0, "").await;

        assert_eq!(failure_alerts(&state, AGENT_ID).await.len(), 1);
        assert!(
            failure_alerts(&state, OTHER_AGENT_ID).await.is_empty(),
            "recovery of one agent must not touch another's alert"
        );
    }

    #[tokio::test]
    async fn attestation_alert_disabled_config_raises_nothing() {
        let state = test_state_with_threshold(1).with_attestation_alerts(AttestationAlertConfig {
            enabled: false,
            failure_threshold: 1,
        });

        evaluate_consecutive_failure_alert(&state, AGENT_ID, 99, "detail").await;

        assert!(failure_alerts(&state, AGENT_ID).await.is_empty());
    }

    #[tokio::test]
    async fn attestation_alert_raise_and_resolve_are_audit_logged() {
        let state = test_state_with_threshold(2);

        evaluate_consecutive_failure_alert(&state, AGENT_ID, 2, "detail").await;
        evaluate_consecutive_failure_alert(&state, AGENT_ID, 0, "").await;

        let entries = state
            .audit_repo
            .query(&AuditFilter::default())
            .await
            .unwrap();
        let raised: Vec<_> = entries
            .iter()
            .filter(|entry| entry.action == "ATTESTATION_ALERT_RAISED")
            .collect();
        assert_eq!(raised.len(), 1);
        assert_eq!(raised[0].actor, "system");
        assert_eq!(raised[0].severity, AuditSeverity::Warning);

        let resolved: Vec<_> = entries
            .iter()
            .filter(|entry| entry.action == "ATTESTATION_ALERT_AUTO_RESOLVED")
            .collect();
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].severity, AuditSeverity::Info);
        assert_eq!(raised[0].resource, resolved[0].resource);
    }

    /// Spawn a stub Verifier serving one push agent whose reported
    /// `consecutive_attestation_failures` is driven by `failures`
    /// and whose status flips PASS at zero — the same toggle the
    /// health-monitor stub uses, over real HTTP through
    /// `record_agent_observations`.
    async fn spawn_stub_verifier(failures: Arc<AtomicU32>) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let list = {
            let agent_id = AGENT_ID.to_string();
            move || async move {
                axum::Json(serde_json::json!({
                    "code": 200,
                    "status": "OK",
                    "results": {"uuids": [[agent_id.clone()]]},
                }))
            }
        };
        let detail = {
            let failures = failures.clone();
            let agent_id = AGENT_ID.to_string();
            move |axum::extract::Path(_id): axum::extract::Path<String>| {
                let failures = failures.clone();
                let agent_id = agent_id.clone();
                async move {
                    let count = failures.load(Ordering::Relaxed);
                    let status = if count == 0 { "PASS" } else { "FAIL" };
                    axum::Json(serde_json::json!({
                        "code": 200,
                        "status": "OK",
                        "results": {
                            "agent_id": agent_id,
                            "accept_attestations": true,
                            "attestation_status": status,
                            "attestation_count": 42,
                            "consecutive_attestation_failures": count,
                        },
                    }))
                }
            }
        };
        let app = axum::Router::new()
            .route("/v2/agents/", axum::routing::get(list))
            .route("/v2/agents/{agent_id}", axum::routing::get(detail));
        tokio::spawn(async move { axum::serve(listener, app).await });
        addr
    }

    /// Spawn a stub Verifier serving one *pull-mode* agent whose
    /// `operational_state` is driven by `state` — it reports none of
    /// the push-specific fields, so no verifier failure counter ever
    /// exists and only the dashboard's observation streak can raise
    /// the alert (FR-011/047).
    async fn spawn_stub_pull_verifier(state: Arc<AtomicU32>) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let list = {
            let agent_id = AGENT_ID.to_string();
            move || async move {
                axum::Json(serde_json::json!({
                    "code": 200,
                    "status": "OK",
                    "results": {"uuids": [[agent_id.clone()]]},
                }))
            }
        };
        let detail = {
            let operational_state = state.clone();
            let agent_id = AGENT_ID.to_string();
            move |axum::extract::Path(_id): axum::extract::Path<String>| {
                let operational_state = operational_state.clone();
                let agent_id = agent_id.clone();
                async move {
                    axum::Json(serde_json::json!({
                        "code": 200,
                        "status": "OK",
                        "results": {
                            "agent_id": agent_id,
                            "ip": "10.0.1.10",
                            "port": 9002,
                            "operational_state": operational_state.load(Ordering::Relaxed),
                        },
                    }))
                }
            }
        };
        let app = axum::Router::new()
            .route("/v2/agents/", axum::routing::get(list))
            .route("/v2/agents/{agent_id}", axum::routing::get(detail));
        tokio::spawn(async move { axum::serve(listener, app).await });
        addr
    }

    fn state_against_stub(addr: std::net::SocketAddr, failure_threshold: u32) -> AppState {
        let config = KeylimeConfig {
            verifier_url: format!("http://{addr}"),
            registrar_url: "http://localhost:3001".into(),
            mtls: None,
            timeout_secs: 2,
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
        .with_attestation_alerts(AttestationAlertConfig {
            enabled: true,
            failure_threshold,
        })
    }

    #[tokio::test]
    async fn attestation_alert_integration_stub_agent_fails_then_recovers() {
        use crate::api::handlers::attestations::record_agent_observations;

        let failures = Arc::new(AtomicU32::new(0));
        let addr = spawn_stub_verifier(failures.clone()).await;
        let state = state_against_stub(addr, 3);

        // Healthy agent: no alert.
        record_agent_observations(&state).await;
        assert!(failure_alerts(&state, AGENT_ID).await.is_empty());

        // Agent crosses the threshold: WARNING alert raised through
        // the real observation path.
        failures.store(3, Ordering::Relaxed);
        record_agent_observations(&state).await;
        let alerts = failure_alerts(&state, AGENT_ID).await;
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].severity, AlertSeverity::Warning);
        assert_eq!(alerts[0].state, AlertState::New);

        // Further observations above threshold: no duplicate.
        failures.store(5, Ordering::Relaxed);
        record_agent_observations(&state).await;
        assert_eq!(failure_alerts(&state, AGENT_ID).await.len(), 1);

        // Agent attests successfully again (counter resets): the
        // alert auto-resolves.
        failures.store(0, Ordering::Relaxed);
        record_agent_observations(&state).await;
        let alerts = failure_alerts(&state, AGENT_ID).await;
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].state, AlertState::Resolved);
        assert!(alerts[0].auto_resolved);
    }

    /// FR-011/047 for pull-mode agents: the v2 verifier never reports
    /// a consecutive-failure counter, so a persistently FAILED agent
    /// must cross the alert threshold through the dashboard's own
    /// observation streak over real HTTP.
    #[tokio::test]
    async fn attestation_alert_pull_agent_fails_across_observations() {
        use crate::api::handlers::attestations::record_agent_observations;

        const OPERATIONAL_STATE_START: u32 = 1;
        const OPERATIONAL_STATE_FAILED: u32 = 7;

        let operational_state = Arc::new(AtomicU32::new(OPERATIONAL_STATE_START));
        let addr = spawn_stub_pull_verifier(operational_state.clone()).await;
        let state = state_against_stub(addr, 3);

        record_agent_observations(&state).await;
        assert!(failure_alerts(&state, AGENT_ID).await.is_empty());

        // Two consecutive failed observations stay below threshold.
        operational_state.store(OPERATIONAL_STATE_FAILED, Ordering::Relaxed);
        record_agent_observations(&state).await;
        record_agent_observations(&state).await;
        assert!(
            failure_alerts(&state, AGENT_ID).await.is_empty(),
            "below-threshold streak must not alert"
        );

        // The third failed observation crosses the threshold.
        record_agent_observations(&state).await;
        let alerts = failure_alerts(&state, AGENT_ID).await;
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].severity, AlertSeverity::Warning);
        assert_eq!(alerts[0].state, AlertState::New);
        assert!(
            alerts[0].description.contains("Agent in Failed state"),
            "description must carry the failure context: {}",
            alerts[0].description
        );

        // Recovery resets the streak and auto-resolves the alert.
        operational_state.store(OPERATIONAL_STATE_START, Ordering::Relaxed);
        record_agent_observations(&state).await;
        let alerts = failure_alerts(&state, AGENT_ID).await;
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].state, AlertState::Resolved);
        assert!(alerts[0].auto_resolved);
    }
}
