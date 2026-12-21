use std::time::Duration;

use chrono::Utc;
use tokio::sync::watch;
use tracing::{info, warn};
use uuid::Uuid;

use crate::audit::logger::{AuditEntryParams, AuditSeverity};
use crate::config::HealthMonitorConfig;
use crate::models::alert::{Alert, AlertSeverity, AlertState, AlertType};
use crate::state::AppState;

/// A Keylime service whose reachability the health monitor tracks
/// independently (FR-046).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MonitoredService {
    Verifier,
    Registrar,
}

impl MonitoredService {
    /// Human-readable service name used in descriptions and audit
    /// results.
    fn label(&self) -> &'static str {
        match self {
            Self::Verifier => "verifier",
            Self::Registrar => "registrar",
        }
    }

    /// `Alert.source` value identifying this service's
    /// `service_down` alerts. Matches the `ServiceHealth` names on
    /// the Integrations page (`keylime-verifier`/`keylime-registrar`)
    /// so dedup can key on (type, source) alone.
    fn alert_source(&self) -> &'static str {
        match self {
            Self::Verifier => "keylime-verifier",
            Self::Registrar => "keylime-registrar",
        }
    }

    fn endpoint(&self, state: &AppState) -> String {
        let client = state.keylime();
        match self {
            Self::Verifier => client.verifier_url().to_string(),
            Self::Registrar => client.registrar_url().to_string(),
        }
    }

    /// Lightweight connectivity probe. Both methods bypass the
    /// Verifier circuit breaker (`probe_*` doc comments) so the
    /// result always reflects real reachability; Registrar probing
    /// deliberately does not reuse `list_*`, which would record
    /// Registrar failures on the Verifier breaker via `get_json`.
    async fn probe(&self, state: &AppState) -> Result<(), String> {
        let client = state.keylime();
        let result = match self {
            Self::Verifier => client.probe_verifier().await,
            Self::Registrar => client.probe_registrar().await,
        };
        result.map_err(|e| e.to_string())
    }
}

/// Edge of the per-service state machine: the only moments that
/// produce side effects (alert create / auto-resolve).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HealthTransition {
    BecameDown,
    BecameUp,
}

/// Per-service edge-triggered tracker with consecutive-failure
/// debounce (flap suppression): Up -> Down only after `failure_threshold`
/// consecutive failed probes, Down -> Up on the first success.
#[derive(Debug)]
struct ServiceTracker {
    failure_threshold: u32,
    consecutive_failures: u32,
    down: bool,
    alert_id: Option<Uuid>,
    last_error: Option<String>,
}

impl ServiceTracker {
    fn new(failure_threshold: u32) -> Self {
        Self {
            failure_threshold: failure_threshold.max(1),
            consecutive_failures: 0,
            down: false,
            alert_id: None,
            last_error: None,
        }
    }

    fn observe(&mut self, outcome: &Result<(), String>) -> Option<HealthTransition> {
        match outcome {
            Err(error) => {
                self.consecutive_failures += 1;
                self.last_error = Some(error.clone());
                if !self.down && self.consecutive_failures >= self.failure_threshold {
                    self.down = true;
                    Some(HealthTransition::BecameDown)
                } else {
                    None
                }
            }
            Ok(()) => {
                self.consecutive_failures = 0;
                self.last_error = None;
                if self.down {
                    self.down = false;
                    Some(HealthTransition::BecameUp)
                } else {
                    None
                }
            }
        }
    }

    /// Adopt an alert a previous monitor instance left active across
    /// a restart, so recovery resolves it and further failures do
    /// not duplicate it.
    fn restore_existing_alert(&mut self, alert_id: Uuid) {
        self.down = true;
        self.consecutive_failures = self.failure_threshold;
        self.alert_id = Some(alert_id);
    }

    /// The raise side effect failed: step back to just-below the
    /// threshold while staying Up, so the next failed probe retries
    /// the raise instead of waiting for a whole new outage.
    fn note_raise_failed(&mut self) {
        self.down = false;
        self.consecutive_failures = self.failure_threshold.saturating_sub(1);
        self.alert_id = None;
    }

    /// The auto-resolve side effect failed against a still-active
    /// alert: return to Down so the next successful probe retries.
    fn note_resolve_failed(&mut self) {
        self.down = true;
        self.consecutive_failures = self.failure_threshold;
    }
}

/// Health-monitor state for both services.
#[derive(Debug)]
pub struct HealthMonitor {
    verifier: ServiceTracker,
    registrar: ServiceTracker,
}

impl HealthMonitor {
    pub fn new(config: &HealthMonitorConfig) -> Self {
        Self {
            verifier: ServiceTracker::new(config.failure_threshold),
            registrar: ServiceTracker::new(config.failure_threshold),
        }
    }

    fn tracker(&self, service: MonitoredService) -> &ServiceTracker {
        match service {
            MonitoredService::Verifier => &self.verifier,
            MonitoredService::Registrar => &self.registrar,
        }
    }

    fn tracker_mut(&mut self, service: MonitoredService) -> &mut ServiceTracker {
        match service {
            MonitoredService::Verifier => &mut self.verifier,
            MonitoredService::Registrar => &mut self.registrar,
        }
    }

    /// Adopt any already-active `service_down` alerts (e.g. left by
    /// a previous backend run against SQLite) before the first
    /// probe, so a service that is still down is not re-alerted and
    /// a recovered one still gets its alert auto-resolved.
    async fn restore_existing_alerts(&mut self, state: &AppState) {
        for service in [MonitoredService::Verifier, MonitoredService::Registrar] {
            if let Some(existing) = find_active_service_down_alert(state, service).await {
                info!(
                    service = service.label(),
                    alert_id = %existing.id,
                    "health monitor: adopting existing active service_down alert"
                );
                self.tracker_mut(service)
                    .restore_existing_alert(existing.id);
            }
        }
    }
}

/// Background health-monitor task (FR-046/FR-049/FR-115): probes the
/// Verifier and Registrar independently every cycle and raises /
/// auto-resolves `service_down` alerts on state-machine edges.
pub async fn background_health_monitor_loop(
    state: AppState,
    config: HealthMonitorConfig,
    mut shutdown_rx: watch::Receiver<()>,
) {
    let sleep_duration = Duration::from_secs(config.interval_secs.max(1));
    let mut monitor = HealthMonitor::new(&config);
    monitor.restore_existing_alerts(&state).await;
    let mut cycles: u64 = 0;

    info!(
        interval_secs = config.interval_secs,
        failure_threshold = config.failure_threshold,
        "health monitor task started (FR-046)"
    );

    loop {
        cycles += 1;
        run_health_check_cycle(&state, &mut monitor).await;

        tokio::select! {
            _ = tokio::time::sleep(sleep_duration) => {},
            _ = shutdown_rx.changed() => {
                info!(cycles, "health monitor task shutting down");
                return;
            }
        }
    }
}

/// One probe cycle: Verifier and Registrar are probed concurrently
/// and independently, then each outcome is fed to its tracker.
async fn run_health_check_cycle(state: &AppState, monitor: &mut HealthMonitor) {
    let (verifier_outcome, registrar_outcome) = tokio::join!(
        MonitoredService::Verifier.probe(state),
        MonitoredService::Registrar.probe(state),
    );
    record_probe_outcome(state, monitor, MonitoredService::Verifier, verifier_outcome).await;
    record_probe_outcome(
        state,
        monitor,
        MonitoredService::Registrar,
        registrar_outcome,
    )
    .await;
}

/// Feed one probe outcome into the state machine and apply the
/// resulting edge, if any. Probe outcomes are injected as values so
/// tests can drive the machine without live Keylime services.
async fn record_probe_outcome(
    state: &AppState,
    monitor: &mut HealthMonitor,
    service: MonitoredService,
    outcome: Result<(), String>,
) {
    let transition = monitor.tracker_mut(service).observe(&outcome);
    match transition {
        Some(HealthTransition::BecameDown) => {
            raise_service_down_alert(state, monitor, service).await;
        }
        Some(HealthTransition::BecameUp) => {
            resolve_service_down_alert(state, monitor, service).await;
        }
        None => {}
    }
}

/// Up -> Down edge: create exactly one CRITICAL `service_down` alert
/// for the service. An already-active alert for the same service
/// (from a previous monitor instance) is adopted instead of
/// duplicated.
async fn raise_service_down_alert(
    state: &AppState,
    monitor: &mut HealthMonitor,
    service: MonitoredService,
) {
    if let Some(existing) = find_active_service_down_alert(state, service).await {
        info!(
            service = service.label(),
            alert_id = %existing.id,
            "service_down alert already active; not creating a duplicate"
        );
        monitor.tracker_mut(service).alert_id = Some(existing.id);
        return;
    }

    let tracker = monitor.tracker(service);
    let endpoint = service.endpoint(state);
    let error = tracker
        .last_error
        .clone()
        .unwrap_or_else(|| "unknown probe error".to_string());
    let alert = build_service_down_alert(service, &endpoint, &error, tracker.consecutive_failures);

    match state.alert_repo.create(&alert).await {
        Ok(()) => {
            warn!(
                service = service.label(),
                endpoint = %endpoint,
                alert_id = %alert.id,
                "service_down alert raised (FR-046): {error}"
            );
            monitor.tracker_mut(service).alert_id = Some(alert.id);
            audit_service_down(state, service, &alert, &endpoint, &error).await;
        }
        Err(e) => {
            warn!(
                service = service.label(),
                "failed to raise service_down alert: {e}"
            );
            monitor.tracker_mut(service).note_raise_failed();
        }
    }
}

/// Down -> Up edge: auto-resolve the service's active alert
/// (FR-049). Alerts an operator already resolved/dismissed manually
/// while the service was down are left alone.
async fn resolve_service_down_alert(
    state: &AppState,
    monitor: &mut HealthMonitor,
    service: MonitoredService,
) {
    let alert_id = match monitor.tracker(service).alert_id {
        Some(id) => Some(id),
        None => find_active_service_down_alert(state, service)
            .await
            .map(|alert| alert.id),
    };
    let Some(alert_id) = alert_id else {
        info!(
            service = service.label(),
            "service recovered; no active service_down alert to resolve"
        );
        return;
    };

    let endpoint = service.endpoint(state);
    let resolution = format!(
        "Keylime {} reachable again at {} (auto-resolved on recovery, FR-049)",
        service.label(),
        endpoint
    );

    match state
        .alert_repo
        .resolve_auto(alert_id, Some(resolution.clone()))
        .await
    {
        Ok(()) => {
            info!(
                service = service.label(),
                alert_id = %alert_id,
                "service_down alert auto-resolved on recovery (FR-049)"
            );
            monitor.tracker_mut(service).alert_id = None;
            audit_service_down_auto_resolved(state, alert_id, &resolution).await;
        }
        Err(e) => {
            warn!(
                service = service.label(),
                alert_id = %alert_id,
                "failed to auto-resolve service_down alert: {e}"
            );
            if alert_is_terminal(state, alert_id).await {
                // Already resolved/dismissed (or gone) by an
                // operator: nothing left to retry.
                monitor.tracker_mut(service).alert_id = None;
            } else {
                monitor.tracker_mut(service).note_resolve_failed();
            }
        }
    }
}

/// The active (non-terminal) `service_down` alert for a service, if
/// any. Dedup keys on (`service_down`, the per-service source) over
/// non-mock alerts — the only kind this monitor creates.
async fn find_active_service_down_alert(
    state: &AppState,
    service: MonitoredService,
) -> Option<Alert> {
    state
        .alert_repo
        .list_all(None, None, false)
        .await
        .into_iter()
        .find(|alert| {
            alert.alert_type == AlertType::ServiceDown
                && alert.source == service.alert_source()
                && !matches!(alert.state, AlertState::Resolved | AlertState::Dismissed)
        })
}

async fn alert_is_terminal(state: &AppState, alert_id: Uuid) -> bool {
    match state.alert_repo.get(alert_id).await {
        Some(alert) => {
            matches!(alert.state, AlertState::Resolved | AlertState::Dismissed)
        }
        None => true,
    }
}

fn build_service_down_alert(
    service: MonitoredService,
    endpoint: &str,
    error: &str,
    consecutive_failures: u32,
) -> Alert {
    Alert {
        id: Uuid::new_v4(),
        alert_type: AlertType::ServiceDown,
        severity: AlertSeverity::Critical,
        description: format!(
            "Keylime {} unreachable at {} after {} consecutive failed probe(s) (FR-046): {}",
            service.label(),
            endpoint,
            consecutive_failures,
            error
        ),
        affected_agents: Vec::new(),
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
        source: service.alert_source().to_string(),
        external_ticket_id: None,
        mock: false,
    }
}

/// Audit a raised `service_down` alert (system actor, CRITICAL),
/// mirroring `reject_envelope` in the notification pipeline.
async fn audit_service_down(
    state: &AppState,
    service: MonitoredService,
    alert: &Alert,
    endpoint: &str,
    error: &str,
) {
    let result = format!("{} unreachable at {}: {}", service.label(), endpoint, error);
    let resource = alert.id.to_string();
    let params =
        AuditEntryParams::system(AuditSeverity::Critical, "SERVICE_DOWN", &resource, &result);
    if let Err(e) = state.audit.record(params).await {
        warn!("failed to audit service_down alert {}: {e}", alert.id);
    }
}

/// Audit an auto-resolved `service_down` alert (system actor).
async fn audit_service_down_auto_resolved(state: &AppState, alert_id: Uuid, resolution: &str) {
    let resource = alert_id.to_string();
    let params = AuditEntryParams::system(
        AuditSeverity::Info,
        "SERVICE_DOWN_AUTO_RESOLVED",
        &resource,
        resolution,
    );
    if let Err(e) = state.audit.record(params).await {
        warn!("failed to audit auto-resolved alert {alert_id}: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    use crate::config::KeylimeConfig;
    use crate::keylime::client::KeylimeClient;
    use crate::repository::audit::AuditFilter;
    use crate::repository::{InMemoryCacheBackend, Repositories};

    fn test_config(failure_threshold: u32) -> HealthMonitorConfig {
        HealthMonitorConfig {
            enabled: true,
            interval_secs: 15,
            failure_threshold,
        }
    }

    fn test_state() -> AppState {
        test_state_with_urls("http://localhost:3000", "http://localhost:3001")
    }

    fn test_state_with_urls(verifier_url: &str, registrar_url: &str) -> AppState {
        let config = KeylimeConfig {
            verifier_url: verifier_url.into(),
            registrar_url: registrar_url.into(),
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
    }

    fn failed() -> Result<(), String> {
        Err("connection refused".into())
    }

    async fn service_down_alerts(state: &AppState, service: MonitoredService) -> Vec<Alert> {
        state
            .alert_repo
            .list_all(None, None, true)
            .await
            .into_iter()
            .filter(|alert| {
                alert.alert_type == AlertType::ServiceDown && alert.source == service.alert_source()
            })
            .collect()
    }

    async fn fail_probes(
        state: &AppState,
        monitor: &mut HealthMonitor,
        service: MonitoredService,
        count: u32,
    ) {
        for _ in 0..count {
            record_probe_outcome(state, monitor, service, failed()).await;
        }
    }

    async fn succeed_probe(
        state: &AppState,
        monitor: &mut HealthMonitor,
        service: MonitoredService,
    ) {
        record_probe_outcome(state, monitor, service, Ok(())).await;
    }

    #[test]
    fn service_down_tracker_debounces_until_threshold() {
        let mut tracker = ServiceTracker::new(3);

        assert_eq!(tracker.observe(&failed()), None);
        assert_eq!(tracker.observe(&failed()), None);
        assert!(!tracker.down);

        assert_eq!(
            tracker.observe(&failed()),
            Some(HealthTransition::BecameDown)
        );
        assert!(tracker.down);

        // Staying down is not an edge.
        assert_eq!(tracker.observe(&failed()), None);
    }

    #[test]
    fn service_down_tracker_success_resets_failure_streak() {
        let mut tracker = ServiceTracker::new(3);

        assert_eq!(tracker.observe(&failed()), None);
        assert_eq!(tracker.observe(&failed()), None);
        assert_eq!(tracker.observe(&Ok(())), None);
        assert_eq!(tracker.consecutive_failures, 0);

        // The pre-success failures must not count toward the threshold.
        assert_eq!(tracker.observe(&failed()), None);
        assert_eq!(tracker.observe(&failed()), None);
        assert!(!tracker.down);
    }

    #[test]
    fn service_down_tracker_recovers_on_first_success() {
        let mut tracker = ServiceTracker::new(2);

        let _ = tracker.observe(&failed());
        assert_eq!(
            tracker.observe(&failed()),
            Some(HealthTransition::BecameDown)
        );
        assert_eq!(tracker.observe(&Ok(())), Some(HealthTransition::BecameUp));
        assert!(!tracker.down);
        assert_eq!(tracker.observe(&Ok(())), None);
    }

    #[tokio::test]
    async fn service_down_alert_raised_after_threshold_failures() {
        let state = test_state();
        let mut monitor = HealthMonitor::new(&test_config(3));

        fail_probes(&state, &mut monitor, MonitoredService::Verifier, 2).await;
        assert!(
            service_down_alerts(&state, MonitoredService::Verifier)
                .await
                .is_empty(),
            "below-threshold failures must not alert (flap suppression)"
        );

        fail_probes(&state, &mut monitor, MonitoredService::Verifier, 1).await;
        let alerts = service_down_alerts(&state, MonitoredService::Verifier).await;
        assert_eq!(alerts.len(), 1);
        let alert = &alerts[0];
        assert_eq!(alert.alert_type, AlertType::ServiceDown);
        assert_eq!(alert.severity, AlertSeverity::Critical);
        assert_eq!(alert.state, AlertState::New);
        assert!(
            !alert.mock,
            "service_down alerts must be visible in Production"
        );
        assert_eq!(alert.source, "keylime-verifier");
        assert!(alert.affected_agents.is_empty());
        assert!(
            alert.description.contains("http://localhost:3000"),
            "description must name the endpoint: {}",
            alert.description
        );
        assert!(
            alert.description.contains("connection refused"),
            "description must carry the probe error: {}",
            alert.description
        );
        assert!(!alert.auto_resolved);
    }

    #[tokio::test]
    async fn service_down_alert_not_duplicated_during_continued_outage() {
        let state = test_state();
        let mut monitor = HealthMonitor::new(&test_config(2));

        fail_probes(&state, &mut monitor, MonitoredService::Verifier, 2).await;
        fail_probes(&state, &mut monitor, MonitoredService::Verifier, 5).await;

        let alerts = service_down_alerts(&state, MonitoredService::Verifier).await;
        assert_eq!(alerts.len(), 1, "one alert per outage, not per probe");
    }

    #[tokio::test]
    async fn service_down_alert_auto_resolved_on_recovery() {
        let state = test_state();
        let mut monitor = HealthMonitor::new(&test_config(2));

        fail_probes(&state, &mut monitor, MonitoredService::Registrar, 2).await;
        succeed_probe(&state, &mut monitor, MonitoredService::Registrar).await;

        let alerts = service_down_alerts(&state, MonitoredService::Registrar).await;
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].state, AlertState::Resolved);
        assert!(
            alerts[0].auto_resolved,
            "recovery must auto-resolve with auto_resolved=true (FR-049)"
        );
        let resolution = alerts[0].resolution.as_deref().unwrap_or_default();
        assert!(
            resolution.contains("reachable again"),
            "resolution must explain the recovery: {resolution}"
        );

        // Staying up must not re-resolve or create anything.
        succeed_probe(&state, &mut monitor, MonitoredService::Registrar).await;
        assert_eq!(
            service_down_alerts(&state, MonitoredService::Registrar)
                .await
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn service_down_alert_re_raised_after_recovery() {
        let state = test_state();
        let mut monitor = HealthMonitor::new(&test_config(2));

        fail_probes(&state, &mut monitor, MonitoredService::Verifier, 2).await;
        succeed_probe(&state, &mut monitor, MonitoredService::Verifier).await;
        fail_probes(&state, &mut monitor, MonitoredService::Verifier, 2).await;

        let alerts = service_down_alerts(&state, MonitoredService::Verifier).await;
        assert_eq!(alerts.len(), 2, "a later outage must raise a fresh alert");
        assert_ne!(alerts[0].id, alerts[1].id);
        assert_eq!(alerts[0].state, AlertState::Resolved);
        assert!(alerts[0].auto_resolved);
        assert_eq!(alerts[1].state, AlertState::New);
        assert!(!alerts[1].auto_resolved);
    }

    #[tokio::test]
    async fn service_down_services_are_tracked_independently() {
        let state = test_state();
        let mut monitor = HealthMonitor::new(&test_config(2));

        fail_probes(&state, &mut monitor, MonitoredService::Registrar, 2).await;
        succeed_probe(&state, &mut monitor, MonitoredService::Verifier).await;

        assert!(service_down_alerts(&state, MonitoredService::Verifier)
            .await
            .is_empty());
        let registrar_alerts = service_down_alerts(&state, MonitoredService::Registrar).await;
        assert_eq!(registrar_alerts.len(), 1);
        assert_eq!(registrar_alerts[0].source, "keylime-registrar");
        assert!(
            registrar_alerts[0]
                .description
                .contains("http://localhost:3001"),
            "registrar alert must name the registrar endpoint: {}",
            registrar_alerts[0].description
        );
    }

    #[tokio::test]
    async fn service_down_existing_alert_not_duplicated_on_new_monitor() {
        let state = test_state();
        let mut first = HealthMonitor::new(&test_config(2));
        fail_probes(&state, &mut first, MonitoredService::Verifier, 2).await;
        assert_eq!(
            service_down_alerts(&state, MonitoredService::Verifier)
                .await
                .len(),
            1
        );

        // A fresh monitor (restart) without restore still dedups via
        // the repository lookup on the Up -> Down edge.
        let mut restarted = HealthMonitor::new(&test_config(2));
        fail_probes(&state, &mut restarted, MonitoredService::Verifier, 2).await;
        assert_eq!(
            service_down_alerts(&state, MonitoredService::Verifier)
                .await
                .len(),
            1,
            "restarted monitor must adopt the active alert, not duplicate it"
        );

        // And recovery through the restarted monitor resolves it.
        succeed_probe(&state, &mut restarted, MonitoredService::Verifier).await;
        let alerts = service_down_alerts(&state, MonitoredService::Verifier).await;
        assert_eq!(alerts[0].state, AlertState::Resolved);
        assert!(alerts[0].auto_resolved);
    }

    #[tokio::test]
    async fn service_down_restore_adopts_alert_and_resolves_on_recovery() {
        let state = test_state();
        let mut first = HealthMonitor::new(&test_config(2));
        fail_probes(&state, &mut first, MonitoredService::Verifier, 2).await;

        // Backend restart while the Verifier is still down, then it
        // recovers before any new failure edge: restore marks the
        // tracker Down so the first success auto-resolves.
        let mut restarted = HealthMonitor::new(&test_config(2));
        restarted.restore_existing_alerts(&state).await;
        assert!(restarted.tracker(MonitoredService::Verifier).down);
        succeed_probe(&state, &mut restarted, MonitoredService::Verifier).await;

        let alerts = service_down_alerts(&state, MonitoredService::Verifier).await;
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].state, AlertState::Resolved);
        assert!(alerts[0].auto_resolved);
    }

    #[tokio::test]
    async fn service_down_raise_and_resolve_are_audit_logged() {
        let state = test_state();
        let mut monitor = HealthMonitor::new(&test_config(2));

        fail_probes(&state, &mut monitor, MonitoredService::Verifier, 2).await;
        let alerts = service_down_alerts(&state, MonitoredService::Verifier).await;
        succeed_probe(&state, &mut monitor, MonitoredService::Verifier).await;

        let entries = state
            .audit_repo
            .query(&AuditFilter::default())
            .await
            .unwrap();
        let raised: Vec<_> = entries
            .iter()
            .filter(|entry| entry.action == "SERVICE_DOWN")
            .collect();
        assert_eq!(raised.len(), 1);
        assert_eq!(raised[0].actor, "system");
        assert_eq!(raised[0].severity, AuditSeverity::Critical);
        assert_eq!(raised[0].resource, alerts[0].id.to_string());

        let resolved: Vec<_> = entries
            .iter()
            .filter(|entry| entry.action == "SERVICE_DOWN_AUTO_RESOLVED")
            .collect();
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].actor, "system");
        assert_eq!(resolved[0].resource, alerts[0].id.to_string());
    }

    /// Spawn a stub Keylime service answering `GET /v2/agents/` with
    /// 200 while `up` is set and 500 otherwise — a service being
    /// "taken down" and "restored" in-process over real HTTP.
    async fn spawn_stub_service(up: Arc<AtomicBool>) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let answer = move || {
            let up = up.clone();
            async move {
                if up.load(Ordering::Relaxed) {
                    axum::http::StatusCode::OK
                } else {
                    axum::http::StatusCode::INTERNAL_SERVER_ERROR
                }
            }
        };
        let app = axum::Router::new().route("/v2/agents/", axum::routing::get(answer));
        tokio::spawn(async move { axum::serve(listener, app).await });
        addr
    }

    #[tokio::test]
    async fn service_down_integration_stub_down_then_restored_creates_and_resolves_alert() {
        let verifier_up = Arc::new(AtomicBool::new(true));
        let registrar_up = Arc::new(AtomicBool::new(true));
        let verifier_addr = spawn_stub_service(verifier_up.clone()).await;
        let registrar_addr = spawn_stub_service(registrar_up.clone()).await;
        let state = test_state_with_urls(
            &format!("http://{verifier_addr}"),
            &format!("http://{registrar_addr}"),
        );
        let mut monitor = HealthMonitor::new(&test_config(2));

        // Both services up: no alerts.
        run_health_check_cycle(&state, &mut monitor).await;
        assert!(service_down_alerts(&state, MonitoredService::Verifier)
            .await
            .is_empty());

        // Verifier taken down: threshold cycles raise exactly one alert.
        verifier_up.store(false, Ordering::Relaxed);
        run_health_check_cycle(&state, &mut monitor).await;
        assert!(
            service_down_alerts(&state, MonitoredService::Verifier)
                .await
                .is_empty(),
            "first failed probe is below the debounce threshold"
        );
        run_health_check_cycle(&state, &mut monitor).await;
        let alerts = service_down_alerts(&state, MonitoredService::Verifier).await;
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].state, AlertState::New);
        assert_eq!(alerts[0].severity, AlertSeverity::Critical);
        assert!(
            service_down_alerts(&state, MonitoredService::Registrar)
                .await
                .is_empty(),
            "registrar stayed up and must not alert"
        );

        // Verifier restored: first successful cycle auto-resolves.
        verifier_up.store(true, Ordering::Relaxed);
        run_health_check_cycle(&state, &mut monitor).await;
        let alerts = service_down_alerts(&state, MonitoredService::Verifier).await;
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].state, AlertState::Resolved);
        assert!(alerts[0].auto_resolved);
    }

    #[tokio::test]
    async fn service_down_loop_stops_on_shutdown() {
        // Port 1 refuses connections immediately in every cycle.
        let state = test_state_with_urls("http://127.0.0.1:1", "http://127.0.0.1:1");
        let (tx, rx) = watch::channel(());

        let handle = tokio::spawn(background_health_monitor_loop(state, test_config(3), rx));

        tokio::task::yield_now().await;
        tx.send(()).unwrap();
        let result = tokio::time::timeout(Duration::from_secs(5), handle).await;
        assert!(
            result.is_ok(),
            "health monitor should exit promptly on shutdown signal"
        );
    }
}
