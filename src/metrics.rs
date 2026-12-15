//! Prometheus metrics infrastructure (FR-063).
//!
//! This module owns the process-wide `metrics` recorder and the handle
//! used to render the exposition text served by `GET /metrics`. HTTP
//! handlers stay dumb: they only decide status vs body, all recording
//! lives in the background collector (`crate::tasks::metrics`).

use std::sync::OnceLock;

use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};

/// Upper bound (ms) of the verifier round-trip latency histogram.
const LATENCY_BUCKETS_MS: &[f64] = &[
    1.0, 5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0, 2500.0,
];

static HANDLE: OnceLock<Option<PrometheusHandle>> = OnceLock::new();

/// Install the Prometheus recorder (idempotent, safe under races).
///
/// The recorder is installed at most once per process; subsequent
/// calls are no-ops. Returns an error only when installation failed.
pub fn init() -> Result<(), String> {
    let handle = HANDLE.get_or_init(|| {
        PrometheusBuilder::new()
            .set_buckets(LATENCY_BUCKETS_MS)
            .ok()
            .and_then(|builder| builder.install_recorder().ok())
    });
    if handle.is_some() {
        Ok(())
    } else {
        Err("failed to install Prometheus recorder".to_string())
    }
}

/// Render the current exposition text (`text/plain; version=0.0.4`).
///
/// Empty when the recorder is not installed (e.g. `init` never ran or
/// failed) — the caller decides how to degrade.
pub fn render() -> String {
    HANDLE
        .get()
        .and_then(|handle| handle.as_ref())
        .map(|handle| handle.render())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_is_idempotent() {
        assert!(init().is_ok());
        assert!(init().is_ok());
    }

    #[test]
    fn render_contains_recorded_metric() {
        init().unwrap();
        metrics::gauge!("keylime_agent_fleet_size", "mode" => "pull").set(7.0);
        let exposition = render();
        assert!(
            exposition.contains("keylime_agent_fleet_size"),
            "exposition must include recorded gauge: {exposition}"
        );
    }

    #[test]
    fn render_returns_prometheus_content() {
        init().unwrap();
        let exposition = render();
        assert!(
            exposition.contains('#'),
            "exposition must include HELP/TYPE comments: {exposition}"
        );
    }
}
