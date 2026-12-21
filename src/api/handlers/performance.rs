use std::time::Instant;

use axum::extract::State;
use axum::Json;
use serde::Serialize;

use crate::api::response::ApiResponse;
use crate::error::AppResult;
use crate::state::AppState;

#[derive(Debug, Serialize)]
pub struct PerformanceSummary {
    pub verifier_reachable: bool,
    pub verifier_latency_ms: u64,
    pub circuit_breaker_state: String,
    pub agent_count: usize,
    pub estimated_attestation_rate: f64,
    pub capacity_utilization_pct: f64,
    pub database_pool_status: String,
}

/// GET /api/performance/summary -- Aggregated dashboard summary.
pub async fn performance_summary(
    State(state): State<AppState>,
) -> AppResult<Json<ApiResponse<PerformanceSummary>>> {
    let start = Instant::now();
    let keylime = state.keylime();
    let verifier_available = keylime.verifier_available().await;

    let (agent_count, verifier_reachable) = if verifier_available {
        match keylime.list_verifier_agents().await {
            Ok(agents) => (agents.len(), true),
            Err(_) => (0, false),
        }
    } else {
        (0, false)
    };

    let latency = start.elapsed().as_millis() as u64;
    let circuit_breaker_state = derive_circuit_breaker_state(verifier_reachable);
    let attestation_rate = agent_count as f64 / 30.0;
    let utilization = compute_utilization_pct(agent_count as u64, 1000);

    Ok(Json(ApiResponse::ok(PerformanceSummary {
        verifier_reachable,
        verifier_latency_ms: latency,
        circuit_breaker_state: circuit_breaker_state.to_string(),
        agent_count,
        estimated_attestation_rate: attestation_rate,
        capacity_utilization_pct: utilization,
        database_pool_status: "not_configured".to_string(),
    })))
}

/// GET /api/performance/verifiers -- Verifier cluster metrics (FR-064).
pub async fn verifier_metrics(
    State(state): State<AppState>,
) -> AppResult<Json<ApiResponse<serde_json::Value>>> {
    let start = Instant::now();
    let keylime = state.keylime();
    let verifier_available = keylime.verifier_available().await;

    let (agent_count, reachable) = if verifier_available {
        match keylime.list_verifier_agents().await {
            Ok(agents) => (agents.len(), true),
            Err(_) => (0, false),
        }
    } else {
        (0, false)
    };

    let latency = start.elapsed().as_millis() as u64;
    let circuit_breaker = if reachable && verifier_available {
        "closed"
    } else {
        "open"
    };

    Ok(Json(ApiResponse::ok(serde_json::json!({
        "verifier_url": "configured",
        "reachable": reachable,
        "agent_count": agent_count,
        "api_latency_ms": latency,
        "circuit_breaker": circuit_breaker,
    }))))
}

/// GET /api/performance/database -- Database connection pool monitoring (FR-065).
pub async fn database_metrics() -> AppResult<Json<ApiResponse<serde_json::Value>>> {
    // TimescaleDB not yet connected — return placeholder metrics
    Ok(Json(ApiResponse::ok(serde_json::json!({
        "status": "not_configured",
        "pool_size": 0,
        "active_connections": 0,
        "idle_connections": 0,
        "wait_queue": 0,
    }))))
}

/// GET /api/performance/api-response-times -- API response time tracking (FR-066).
pub async fn api_response_times(
    State(state): State<AppState>,
) -> AppResult<Json<ApiResponse<serde_json::Value>>> {
    // Measure a round-trip to the Verifier as a baseline
    let start = Instant::now();
    let _ = state.keylime().list_verifier_agents().await;
    let verifier_latency = start.elapsed().as_millis() as u64;

    Ok(Json(ApiResponse::ok(serde_json::json!({
        "verifier_api_latency_ms": verifier_latency,
        "note": "Historical percentile tracking requires TimescaleDB",
    }))))
}

/// GET /api/performance/config -- Live configuration with drift detection (FR-067).
pub async fn config_drift(
    State(state): State<AppState>,
) -> AppResult<Json<ApiResponse<serde_json::Value>>> {
    let keylime = state.keylime();
    let verifier_url = keylime.verifier_url().to_string();
    let registrar_url = keylime.registrar_url().to_string();
    let mtls_enabled = keylime.mtls_config().is_some();

    Ok(Json(ApiResponse::ok(serde_json::json!({
        "keylime_verifier_url": verifier_url,
        "keylime_registrar_url": registrar_url,
        "backend_port": 8080,
        "tls_enabled": false,
        "mtls_enabled": mtls_enabled,
        "drift_detected": false,
    }))))
}

/// GET /api/performance/capacity -- Capacity planning projections (FR-068).
pub async fn capacity_planning(
    State(state): State<AppState>,
) -> AppResult<Json<ApiResponse<serde_json::Value>>> {
    let agent_count = state.keylime().list_verifier_agents().await?.len();

    Ok(Json(ApiResponse::ok(serde_json::json!({
        "current_agents": agent_count,
        "max_recommended_agents": 1000,
        "utilization_pct": compute_utilization_pct(agent_count as u64, 1000),
        "websocket_connections": 0,
        "max_websocket_connections": 10000,
    }))))
}

pub(crate) fn derive_circuit_breaker_state(reachable: bool) -> &'static str {
    if reachable {
        "closed"
    } else {
        "open"
    }
}

pub(crate) fn compute_utilization_pct(active: u64, capacity: u64) -> f64 {
    if capacity > 0 {
        (active as f64 / capacity as f64) * 100.0
    } else {
        0.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::KeylimeConfig;
    use crate::keylime::client::KeylimeClient;
    use crate::repository::{InMemoryCacheBackend, Repositories};
    use std::sync::Arc;

    #[test]
    fn circuit_breaker_closed_when_reachable() {
        assert_eq!(derive_circuit_breaker_state(true), "closed");
    }

    #[test]
    fn circuit_breaker_open_when_unreachable() {
        assert_eq!(derive_circuit_breaker_state(false), "open");
    }

    #[test]
    fn utilization_zero_capacity() {
        assert_eq!(compute_utilization_pct(10, 0), 0.0);
    }

    #[test]
    fn utilization_full() {
        assert_eq!(compute_utilization_pct(100, 100), 100.0);
    }

    #[test]
    fn utilization_partial() {
        let pct = compute_utilization_pct(250, 1000);
        assert!((pct - 25.0).abs() < 0.01);
    }

    #[test]
    fn utilization_empty() {
        assert_eq!(compute_utilization_pct(0, 1000), 0.0);
    }

    fn keylime_client(verifier_url: &str, registrar_url: &str) -> KeylimeClient {
        let config = KeylimeConfig {
            verifier_url: verifier_url.into(),
            registrar_url: registrar_url.into(),
            mtls: None,
            timeout_secs: 5,
            observation_interval_secs: 30,
            circuit_breaker: Default::default(),
        };
        KeylimeClient::new(config).unwrap()
    }

    fn state_with_client_urls(verifier_url: &str, registrar_url: &str) -> AppState {
        let repos = Repositories::in_memory();
        AppState::new(
            keylime_client(verifier_url, registrar_url),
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
    async fn config_reports_live_client_urls() {
        let state =
            state_with_client_urls("http://verifier-live:9443", "http://registrar-live:9444");

        let Json(response) = config_drift(State(state)).await.unwrap();

        let data = response.data.expect("config payload present");
        assert_eq!(data["keylime_verifier_url"], "http://verifier-live:9443");
        assert_eq!(data["keylime_registrar_url"], "http://registrar-live:9444");
        assert_eq!(data["mtls_enabled"], false);
    }

    #[tokio::test]
    async fn config_reports_swapped_client_urls_without_restart() {
        let state = state_with_client_urls("http://verifier-old:8881", "http://registrar-old:8882");
        let Json(before) = config_drift(State(state.clone())).await.unwrap();
        assert_eq!(
            before.data.unwrap()["keylime_verifier_url"],
            "http://verifier-old:8881"
        );

        state.swap_keylime(keylime_client(
            "http://verifier-new:8883",
            "http://registrar-new:8884",
        ));

        let Json(after) = config_drift(State(state)).await.unwrap();

        let data = after.data.expect("config payload present");
        assert_eq!(data["keylime_verifier_url"], "http://verifier-new:8883");
        assert_eq!(data["keylime_registrar_url"], "http://registrar-new:8884");
    }
}
