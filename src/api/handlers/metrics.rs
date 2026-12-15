use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};

use crate::state::AppState;

/// Prometheus exposition content type (text format, version 0.0.4).
const CONTENT_TYPE: &str = "text/plain; version=0.0.4";

/// GET /metrics -- Prometheus scrape endpoint (FR-063).
///
/// This route intentionally sits outside the `/api` nest and its
/// `optional_auth` group layer: Prometheus scrapers cannot perform an
/// OIDC login, so demanding a bearer token would break every scrape.
/// The exposure is therefore governed by
/// `IntegrationsConfig.siem.prometheus_enabled` (default: enabled),
/// and deployments that must not expose metrics set
/// `SIEM_PROMETHEUS_ENABLED=false` — the endpoint then answers 503
/// with an empty body, which Prometheus records as a failed scrape
/// rather than an application with zero metrics.
///
/// The response is raw Prometheus exposition text, not the JSON
/// `{success, data}` envelope used by the `/api` routes.
pub async fn prometheus_metrics(State(state): State<AppState>) -> Response {
    if state.siem().prometheus_enabled {
        exposition_response(crate::metrics::render())
    } else {
        disabled_response()
    }
}

fn exposition_response(body: String) -> Response {
    (StatusCode::OK, [(header::CONTENT_TYPE, CONTENT_TYPE)], body).into_response()
}

fn disabled_response() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        [(header::CONTENT_TYPE, CONTENT_TYPE)],
        String::new(),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use crate::config::{KeylimeConfig, SiemConfig};
    use crate::keylime::client::KeylimeClient;
    use crate::repository::{InMemoryCacheBackend, Repositories};

    const REQUIRED_FAMILIES: [&str; 4] = [
        "keylime_attestation_success_rate_percent",
        "keylime_alerts_total",
        "keylime_agent_fleet_size",
        "keylime_verifier_api_latency_ms",
    ];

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

    async fn body_string(response: Response) -> String {
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    #[tokio::test]
    async fn metrics_endpoint_renders_required_families() {
        crate::metrics::init().unwrap();
        // Seed the recorder the way the background collector does; the
        // test verifier is unreachable so the loop itself records
        // nothing for the fleet-derived gauges.
        for family in REQUIRED_FAMILIES {
            metrics::gauge!(family, "mode" => "pull", "severity" => "info", "state" => "new")
                .set(1.0);
        }

        let response = prometheus_metrics(State(test_state())).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_string(response).await;
        for family in REQUIRED_FAMILIES {
            assert!(
                body.contains(family),
                "exposition must expose {family}: {body}"
            );
        }
    }

    #[tokio::test]
    async fn metrics_endpoint_sets_prometheus_content_type() {
        crate::metrics::init().unwrap();
        let response = prometheus_metrics(State(test_state())).await;
        assert_eq!(
            response.headers().get(header::CONTENT_TYPE).unwrap(),
            CONTENT_TYPE
        );
    }

    #[tokio::test]
    async fn disabled_prometheus_returns_503_with_empty_body() {
        let state = test_state().with_siem(SiemConfig {
            prometheus_enabled: false,
            ..Default::default()
        });

        let response = prometheus_metrics(State(state)).await;

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body_string(response).await, "");
    }

    #[tokio::test]
    async fn default_state_serves_metrics() {
        crate::metrics::init().unwrap();
        let response = prometheus_metrics(State(test_state())).await;
        assert_eq!(response.status(), StatusCode::OK);
    }
}
