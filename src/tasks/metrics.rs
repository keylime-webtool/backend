use std::collections::HashMap;
use std::time::{Duration, Instant};

use tokio::sync::watch;
use tracing::{info, warn};

use crate::api::handlers::performance::derive_circuit_breaker_state;
use crate::keylime::models::VerifierAgent;
use crate::models::alert::{AlertSeverity, AlertState};
use crate::state::AppState;

/// Background collector for the `/metrics` Prometheus endpoint
/// (FR-063). One pass gathers the four metric families the spec
/// requires — attestation success rate, alert counts, agent fleet
/// size, and verifier round-trip latency — plus circuit-breaker and
/// reachability gauges. Every collector swallows its own API errors
/// (logged at WARN): a scraping cycle must never crash the loop.
pub async fn metrics_collection_loop(
    state: AppState,
    interval_secs: u64,
    mut shutdown_rx: watch::Receiver<()>,
) {
    let sleep_duration = Duration::from_secs(interval_secs);
    let mut cycles: u64 = 0;

    info!(interval_secs, "metrics collection task started (FR-063)");

    loop {
        cycles += 1;
        collect_metrics(&state).await;

        tokio::select! {
            _ = tokio::time::sleep(sleep_duration) => {},
            _ = shutdown_rx.changed() => {
                info!(cycles, "metrics collection task shutting down");
                return;
            }
        }
    }
}

async fn collect_metrics(state: &AppState) {
    collect_verifier_latency(state).await;
    collect_agent_derived_metrics(state).await;
    collect_alert_metrics(state).await;
}

/// Record the verifier round-trip latency (FR-066 baseline), plus
/// reachability and circuit-breaker state as gauges.
async fn collect_verifier_latency(state: &AppState) {
    let start = Instant::now();
    let reachable = state.keylime().list_verifier_agents().await.is_ok();
    let latency_ms = start.elapsed().as_millis() as f64;

    metrics::histogram!("keylime_verifier_api_latency_ms").record(latency_ms);
    metrics::gauge!("keylime_verifier_reachable").set(on_off(reachable));
    metrics::gauge!("keylime_circuit_breaker_open")
        .set(on_off(derive_circuit_breaker_state(reachable) == "open"));
}

/// Fleet size and attestation success rate, split by attestation mode
/// (pull/push). Both derive from the same per-agent verifier data, so
/// they share one pass: successes come from `attestation_count`,
/// failures from `consecutive_attestation_failures` (same sources as
/// the `/api/attestations/summary` fallback KPIs, FR-024).
async fn collect_agent_derived_metrics(state: &AppState) {
    let agent_ids = match state.keylime().list_verifier_agents().await {
        Ok(ids) => ids,
        Err(e) => {
            warn!("metrics: failed to list verifier agents: {e}");
            return;
        }
    };

    let mut totals: HashMap<&str, ModeTotals> = HashMap::new();
    for agent_id in &agent_ids {
        match state.keylime().get_verifier_agent(agent_id).await {
            Ok(agent) => record_agent_totals(&agent, &mut totals),
            Err(e) => warn!(agent_id, "metrics: failed to fetch agent: {e}"),
        }
    }

    publish_agent_metrics(&totals);
}

fn record_agent_totals(agent: &VerifierAgent, totals: &mut HashMap<&str, ModeTotals>) {
    let mode = if agent.is_push_mode() { "push" } else { "pull" };
    let entry = totals.entry(mode).or_default();
    entry.fleet_size += 1;
    entry.successful += agent.attestation_count.unwrap_or(0);
    entry.failed += agent.consecutive_attestation_failures.unwrap_or(0) as u64;
}

fn publish_agent_metrics(totals: &HashMap<&str, ModeTotals>) {
    for (mode, entry) in totals {
        let mode = mode.to_string();
        metrics::gauge!("keylime_agent_fleet_size", "mode" => mode.clone())
            .set(entry.fleet_size as f64);
        metrics::gauge!("keylime_attestation_success_rate_percent", "mode" => mode)
            .set(entry.success_rate_pct());
    }
}

/// Alert counts labelled by severity and lifecycle state (FR-025/047).
///
/// Uses the repository-internal unbounded read: the gauge must count
/// every alert, not one page of the FR-118 paginated list.
async fn collect_alert_metrics(state: &AppState) {
    let alerts = state.alert_repo.list_all(None, None, true).await;
    let mut counts: HashMap<(&str, &str), u64> = HashMap::new();
    for alert in &alerts {
        let severity = severity_label(&alert.severity);
        let alert_state = state_label(&alert.state);
        *counts.entry((severity, alert_state)).or_default() += 1;
    }

    for ((severity, alert_state), count) in counts {
        metrics::gauge!("keylime_alerts_total", "severity" => severity, "state" => alert_state)
            .set(count as f64);
    }
}

fn severity_label(severity: &AlertSeverity) -> &'static str {
    match severity {
        AlertSeverity::Critical => "critical",
        AlertSeverity::Warning => "warning",
        AlertSeverity::Info => "info",
    }
}

fn state_label(state: &AlertState) -> &'static str {
    match state {
        AlertState::New => "new",
        AlertState::Acknowledged => "acknowledged",
        AlertState::UnderInvestigation => "under_investigation",
        AlertState::Resolved => "resolved",
        AlertState::Dismissed => "dismissed",
    }
}

fn on_off(flag: bool) -> f64 {
    if flag {
        1.0
    } else {
        0.0
    }
}

/// Per-mode aggregates backing the fleet-size and success-rate gauges.
#[derive(Default)]
struct ModeTotals {
    fleet_size: u64,
    successful: u64,
    failed: u64,
}

impl ModeTotals {
    /// Same formula as the FR-024 summary KPI: successful / total * 100,
    /// with an empty fleet reporting a perfect rate.
    fn success_rate_pct(&self) -> f64 {
        let total = self.successful + self.failed;
        if total > 0 {
            (self.successful as f64 / total as f64) * 100.0
        } else {
            100.0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use crate::config::KeylimeConfig;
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

    fn push_agent(successful: u64, failed: u32) -> VerifierAgent {
        VerifierAgent {
            agent_id: "agent-push-1".into(),
            accept_attestations: Some(true),
            attestation_count: Some(successful),
            consecutive_attestation_failures: Some(failed),
            ..Default::default()
        }
    }

    fn pull_agent(successful: u64, failed: u32) -> VerifierAgent {
        VerifierAgent {
            agent_id: "agent-pull-1".into(),
            ip: Some("10.0.0.1".into()),
            port: Some(9002),
            attestation_count: Some(successful),
            consecutive_attestation_failures: Some(failed),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn shutdown_signal_stops_loop() {
        let state = test_state();
        let (tx, rx) = watch::channel(());

        let handle = tokio::spawn(metrics_collection_loop(state, 3600, rx));

        tokio::task::yield_now().await;
        tx.send(()).unwrap();
        let result = tokio::time::timeout(Duration::from_secs(5), handle).await;
        assert!(
            result.is_ok(),
            "collector should exit promptly on shutdown signal"
        );
    }

    #[tokio::test]
    async fn api_error_does_not_crash_loop() {
        // The test verifier URL points at nothing, so every cycle hits
        // API errors — the loop must keep running.
        let state = test_state();
        let (_tx, rx) = watch::channel(());

        let handle = tokio::spawn(metrics_collection_loop(state, 1, rx));

        let result = tokio::time::timeout(Duration::from_secs(5), handle).await;
        assert!(
            result.is_err(),
            "collector should keep running despite API errors"
        );
    }

    #[test]
    fn mode_totals_success_rate_matches_kpi_formula() {
        let totals = ModeTotals {
            fleet_size: 3,
            successful: 7,
            failed: 3,
        };
        assert!((totals.success_rate_pct() - 70.0).abs() < 0.01);
    }

    #[test]
    fn mode_totals_empty_fleet_reports_perfect_rate() {
        assert_eq!(ModeTotals::default().success_rate_pct(), 100.0);
    }

    #[test]
    fn mode_totals_without_failures_is_full_rate() {
        let totals = ModeTotals {
            fleet_size: 1,
            successful: 9,
            failed: 0,
        };
        assert_eq!(totals.success_rate_pct(), 100.0);
    }

    #[test]
    fn agent_totals_split_by_mode() {
        let mut totals: HashMap<&str, ModeTotals> = HashMap::new();
        record_agent_totals(&push_agent(10, 2), &mut totals);
        record_agent_totals(&pull_agent(5, 5), &mut totals);

        assert_eq!(totals["push"].fleet_size, 1);
        assert_eq!(totals["push"].successful, 10);
        assert_eq!(totals["push"].failed, 2);
        assert_eq!(totals["pull"].fleet_size, 1);
        assert!((totals["pull"].success_rate_pct() - 50.0).abs() < 0.01);
    }

    #[test]
    fn alert_labels_match_serde_names() {
        assert_eq!(severity_label(&AlertSeverity::Critical), "critical");
        assert_eq!(severity_label(&AlertSeverity::Warning), "warning");
        assert_eq!(severity_label(&AlertSeverity::Info), "info");
        assert_eq!(state_label(&AlertState::New), "new");
        assert_eq!(state_label(&AlertState::Acknowledged), "acknowledged");
        assert_eq!(
            state_label(&AlertState::UnderInvestigation),
            "under_investigation"
        );
        assert_eq!(state_label(&AlertState::Resolved), "resolved");
        assert_eq!(state_label(&AlertState::Dismissed), "dismissed");
    }

    #[tokio::test]
    async fn alert_collector_counts_severity_and_state() {
        crate::metrics::init().unwrap();
        let state = test_state();

        collect_alert_metrics(&state).await;

        let exposition = crate::metrics::render();
        assert!(
            exposition.contains("keylime_alerts_total"),
            "alert gauges must be rendered: {exposition}"
        );
    }
}
