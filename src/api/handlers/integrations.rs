use std::net::SocketAddr;
use std::time::Instant;

use axum::extract::{ConnectInfo, Path, State};
use axum::http::StatusCode;
use axum::Extension;
use axum::Json;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::api::response::ApiResponse;
use crate::audit::logger::{AuditEntryParams, AuditSeverity};
use crate::auth::rbac::Permission;
use crate::auth::service::AuthIdentity;
use crate::error::{AppError, AppResult};
use crate::models::kpi::{ServiceHealth, ServiceStatus};
use crate::models::notification::NotificationSourceChannel;
use crate::services::notification_ingest::{
    ingest_envelope, parse_envelope, parse_notification_msg,
};
use crate::state::AppState;

/// SSH reachability probe result (FR-086).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshCheckResult {
    pub service: String,
    pub ssh_host: String,
    pub ssh_port: u16,
    pub reachable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
}

/// Extract the hostname from a URL string.
fn extract_host(endpoint: &str) -> Option<String> {
    Url::parse(endpoint)
        .ok()
        .and_then(|u| u.host_str().map(String::from))
}

/// Resolve the SSH port for a named service.
fn resolve_ssh_port(state: &AppState, service_name: &str) -> u16 {
    let ssh = state.ssh_config();
    ssh.ports
        .get(service_name)
        .copied()
        .unwrap_or(ssh.default_port)
}

/// GET /api/integrations/status -- Backend connectivity status (FR-057).
pub async fn connectivity_status(
    State(state): State<AppState>,
    Extension(identity): Extension<AuthIdentity>,
) -> AppResult<Json<ApiResponse<Vec<ServiceHealth>>>> {
    let mut services = Vec::new();

    let ssh_enabled = state.ssh_config().enabled;
    // The SSH Connect action is rendered only for Operator+ (FR-086);
    // anonymous viewers and authenticated Viewers do not see endpoints.
    let can_see_ssh = ssh_enabled && identity.role().has_permission(Permission::Write);

    // Check Verifier connectivity (bypasses circuit breaker so health check is always live)
    let verifier_start = Instant::now();
    let verifier_status = match state.keylime().probe_verifier().await {
        Ok(_) => ServiceStatus::Up,
        Err(_) => ServiceStatus::Down,
    };
    let verifier_latency = verifier_start.elapsed().as_millis() as u64;
    let keylime = state.keylime();
    let verifier_endpoint = keylime.verifier_url().to_string();

    let (v_ssh_host, v_ssh_port) = if can_see_ssh {
        (
            extract_host(&verifier_endpoint),
            Some(resolve_ssh_port(&state, "verifier")),
        )
    } else {
        (None, None)
    };

    services.push(ServiceHealth {
        name: "keylime-verifier".into(),
        endpoint: verifier_endpoint,
        status: verifier_status,
        uptime_seconds: None,
        latency_ms: Some(verifier_latency),
        ssh_host: v_ssh_host,
        ssh_port: v_ssh_port,
    });

    // Check Registrar connectivity
    let registrar_start = Instant::now();
    let registrar_status = match state.keylime().probe_registrar().await {
        Ok(_) => ServiceStatus::Up,
        Err(_) => ServiceStatus::Down,
    };
    let registrar_latency = registrar_start.elapsed().as_millis() as u64;
    let registrar_endpoint = keylime.registrar_url().to_string();

    let (r_ssh_host, r_ssh_port) = if can_see_ssh {
        (
            extract_host(&registrar_endpoint),
            Some(resolve_ssh_port(&state, "registrar")),
        )
    } else {
        (None, None)
    };

    services.push(ServiceHealth {
        name: "keylime-registrar".into(),
        endpoint: registrar_endpoint,
        status: registrar_status,
        uptime_seconds: None,
        latency_ms: Some(registrar_latency),
        ssh_host: r_ssh_host,
        ssh_port: r_ssh_port,
    });

    Ok(Json(ApiResponse::ok(services)))
}

/// GET /api/integrations/ssh-check/:service_name -- SSH reachability probe (FR-086).
///
/// Performs a TCP connect to the service's SSH port with a 2-second timeout.
/// Requires Write permission (Operator+).
pub async fn ssh_check(
    State(state): State<AppState>,
    Extension(identity): Extension<AuthIdentity>,
    Path(service_name): Path<String>,
) -> AppResult<Json<ApiResponse<SshCheckResult>>> {
    if !state.ssh_config().enabled {
        return Err(AppError::BadRequest("SSH connectivity is disabled".into()));
    }

    let keylime = state.keylime();
    let endpoint = match service_name.as_str() {
        "verifier" => keylime.verifier_url().to_string(),
        "registrar" => keylime.registrar_url().to_string(),
        _ => {
            return Err(AppError::NotFound(format!(
                "unknown service: {service_name}"
            )));
        }
    };

    let ssh_host = extract_host(&endpoint).ok_or_else(|| {
        AppError::Internal(format!("cannot extract host from endpoint: {endpoint}"))
    })?;
    let ssh_port = resolve_ssh_port(&state, &service_name);

    let addr = format!("{ssh_host}:{ssh_port}");
    let start = Instant::now();
    let reachable = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        tokio::net::TcpStream::connect(&addr),
    )
    .await
    .map(|r| r.is_ok())
    .unwrap_or(false);
    let latency = start.elapsed().as_millis() as u64;

    record_integration_check(
        &state,
        &service_name,
        identity.actor(),
        reachable,
        if reachable { Some(latency) } else { None },
    )
    .await;

    Ok(Json(ApiResponse::ok(SshCheckResult {
        service: service_name,
        ssh_host,
        ssh_port,
        reachable,
        latency_ms: if reachable { Some(latency) } else { None },
    })))
}

/// Append an `integration_check` audit entry for an SSH probe, attributed
/// to the authenticated actor (SDD 3.5.3).
///
/// Audit failures are logged but never fail the user-facing operation.
async fn record_integration_check(
    state: &AppState,
    service_name: &str,
    actor: &str,
    reachable: bool,
    latency_ms: Option<u64>,
) {
    let result = match (reachable, latency_ms) {
        (true, Some(ms)) => format!("SUCCESS ({ms}ms)"),
        (true, None) => "SUCCESS".to_string(),
        (false, _) => "UNREACHABLE".to_string(),
    };
    let severity = if reachable {
        AuditSeverity::Info
    } else {
        AuditSeverity::Warning
    };
    let params =
        AuditEntryParams::actor(actor, severity, "integration_check", service_name, &result);
    if let Err(e) = state.audit.record(params).await {
        tracing::warn!("failed to record audit entry for ssh-check {service_name}: {e}");
    }
}

/// GET /api/integrations/durable -- Durable attestation backend status (FR-058).
pub async fn durable_backends() -> AppResult<Json<ApiResponse<serde_json::Value>>> {
    Ok(Json(ApiResponse::ok(serde_json::json!({
        "timescaledb": {
            "status": "not_configured",
            "note": "TimescaleDB integration pending",
        },
        "redis": {
            "status": "not_configured",
            "note": "Redis cache integration pending",
        },
    }))))
}

/// GET /api/integrations/revocation-channels -- Revocation channel
/// monitoring (FR-046). Reports live ZeroMQ subscriber health and
/// webhook receiver configuration.
pub async fn revocation_channels(
    State(state): State<AppState>,
) -> AppResult<Json<ApiResponse<Vec<serde_json::Value>>>> {
    let config = state.notifications();

    let zmq_health = state.zmq_health().read().unwrap().clone();
    let zmq_status = if !config.enabled {
        "not_configured"
    } else if zmq_health.connected {
        "connected"
    } else {
        "disconnected"
    };
    let mut zmq_entry = serde_json::json!({
        "name": "zeromq",
        "status": zmq_status,
        "protocol": "ZeroMQ PUB/SUB",
        "url": config.zeromq_url,
    });
    if let Some(ref error) = zmq_health.last_error {
        zmq_entry["last_error"] = serde_json::json!(error);
    }

    let webhook_entry = serde_json::json!({
        "name": "webhook",
        "status": if config.webhook_receiver_enabled {
            "configured"
        } else {
            "not_configured"
        },
        "protocol": "HTTPS POST",
        "endpoint": "/api/integrations/notifications/revocation",
    });

    Ok(Json(ApiResponse::ok(vec![zmq_entry, webhook_entry])))
}

/// POST /api/integrations/notifications/revocation -- Keylime
/// verifier webhook receiver (FR-097).
///
/// The body must parse as the revocation envelope
/// `{"msg": "...", "signature": "..."}` — anything else is a 400 so
/// misconfigured senders surface immediately. Valid envelopes get a
/// 202 right away and are processed asynchronously: the verifier only
/// treats 200/202 as success and retries otherwise, and SR-031
/// signature rejections must never be surfaced as HTTP errors.
pub async fn receive_revocation_webhook(
    State(state): State<AppState>,
    ConnectInfo(source_addr): ConnectInfo<SocketAddr>,
    body: String,
) -> AppResult<StatusCode> {
    // Structural validation only; signature verification (SR-031)
    // happens in the async pipeline. Both the outer envelope and the
    // inner msg must carry their required fields so misconfigured
    // senders fail fast with a 400.
    let envelope = parse_envelope(&body).map_err(|e| AppError::BadRequest(e.to_string()))?;
    parse_notification_msg(&envelope.msg, "").map_err(|e| AppError::BadRequest(e.to_string()))?;

    record_revocation_receipt(&state, source_addr).await;

    let raw = body.clone();
    tokio::spawn(async move {
        ingest_envelope(&state, &raw, NotificationSourceChannel::Webhook).await;
    });

    Ok(StatusCode::ACCEPTED)
}

/// Append the `notification_received` audit entry attributing the
/// delivery to the verifier's source address (SDD 3.5.5).
async fn record_revocation_receipt(state: &AppState, source_addr: SocketAddr) {
    let params = AuditEntryParams {
        severity: AuditSeverity::Info,
        actor: "keylime-verifier",
        action: "notification_received",
        resource: "revocation-channel/webhook",
        source_ip: &source_addr.ip().to_string(),
        user_agent: None,
        result: "ACCEPTED",
    };
    if let Err(e) = state.audit.record(params).await {
        tracing::warn!("failed to audit webhook notification receipt: {e}");
    }
}

/// GET /api/integrations/siem -- SIEM integration status (FR-063).
///
/// Reports per-channel configuration state. The Splunk HEC token is a
/// secret and is never included in the response — only whether one is
/// configured.
pub async fn siem_status(
    State(state): State<AppState>,
) -> AppResult<Json<ApiResponse<serde_json::Value>>> {
    let siem = state.siem();

    Ok(Json(ApiResponse::ok(serde_json::json!({
        "syslog_cef": {
            "status": channel_status(siem.syslog_endpoint.as_deref()),
            "format": "CEF/LEEF",
        },
        "splunk_hec": {
            "status": splunk_status(siem),
            "format": "Splunk HEC JSON",
        },
        "elastic": {
            "status": "not_configured",
            "format": "Elastic Common Schema",
            "note": "ECS export pending (FR-063)",
        },
        "prometheus": {
            "status": if siem.prometheus_enabled { "enabled" } else { "disabled" },
            "endpoint": "/metrics",
            "format": "Prometheus text 0.0.4",
        },
    }))))
}

fn channel_status(endpoint: Option<&str>) -> &'static str {
    if endpoint.is_some() {
        "configured"
    } else {
        "not_configured"
    }
}

fn splunk_status(siem: &crate::config::SiemConfig) -> &'static str {
    if siem.splunk_hec_endpoint.is_some() && siem.splunk_token.is_some() {
        "configured"
    } else {
        "not_configured"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::rbac::Role;
    use crate::config::SshConfig;
    use crate::repository::audit::AuditFilter;
    use crate::repository::{InMemoryCacheBackend, Repositories};
    use std::collections::HashMap;
    use std::sync::Arc;

    #[test]
    fn extract_host_from_https_url() {
        assert_eq!(
            extract_host("https://10.0.0.1:8881"),
            Some("10.0.0.1".into())
        );
    }

    #[test]
    fn extract_host_from_hostname_url() {
        assert_eq!(
            extract_host("https://verifier.example.com:8881/v2/agents"),
            Some("verifier.example.com".into())
        );
    }

    #[test]
    fn extract_host_invalid_url() {
        assert_eq!(extract_host("not-a-url"), None);
    }

    #[test]
    fn ssh_fields_omitted_when_none() {
        let health = ServiceHealth {
            name: "verifier".into(),
            endpoint: "https://v:8881".into(),
            status: ServiceStatus::Up,
            uptime_seconds: None,
            latency_ms: Some(5),
            ssh_host: None,
            ssh_port: None,
        };
        let json = serde_json::to_value(&health).unwrap();
        assert!(json.get("ssh_host").is_none());
        assert!(json.get("ssh_port").is_none());
    }

    #[test]
    fn ssh_fields_present_when_set() {
        let health = ServiceHealth {
            name: "verifier".into(),
            endpoint: "https://v:8881".into(),
            status: ServiceStatus::Up,
            uptime_seconds: None,
            latency_ms: Some(5),
            ssh_host: Some("10.0.0.1".into()),
            ssh_port: Some(22),
        };
        let json = serde_json::to_value(&health).unwrap();
        assert_eq!(json["ssh_host"], "10.0.0.1");
        assert_eq!(json["ssh_port"], 22);
    }

    #[test]
    fn operator_has_write_permission() {
        assert!(Role::Operator.has_permission(Permission::Write));
    }

    #[test]
    fn viewer_lacks_write_permission() {
        assert!(!Role::Viewer.has_permission(Permission::Write));
    }

    #[test]
    fn ssh_check_result_serializes() {
        let result = SshCheckResult {
            service: "verifier".into(),
            ssh_host: "10.0.0.1".into(),
            ssh_port: 22,
            reachable: true,
            latency_ms: Some(3),
        };
        let json = serde_json::to_value(&result).unwrap();
        assert_eq!(json["service"], "verifier");
        assert_eq!(json["ssh_host"], "10.0.0.1");
        assert_eq!(json["ssh_port"], 22);
        assert_eq!(json["reachable"], true);
        assert_eq!(json["latency_ms"], 3);
    }

    #[test]
    fn ssh_check_result_omits_latency_when_unreachable() {
        let result = SshCheckResult {
            service: "registrar".into(),
            ssh_host: "10.0.0.2".into(),
            ssh_port: 22,
            reachable: false,
            latency_ms: None,
        };
        let json = serde_json::to_value(&result).unwrap();
        assert_eq!(json["reachable"], false);
        assert!(json.get("latency_ms").is_none());
    }

    #[test]
    fn ssh_config_deserialize_with_all_fields() {
        let toml_str = r#"
            enabled = true
            default_port = 22
            [ports]
            verifier = 2222
            registrar = 22
        "#;
        let cfg: SshConfig = toml::from_str(toml_str).unwrap();
        assert!(cfg.enabled);
        assert_eq!(cfg.default_port, 22);
        assert_eq!(cfg.ports.get("verifier"), Some(&2222));
        assert_eq!(cfg.ports.get("registrar"), Some(&22));
    }

    #[test]
    fn ssh_config_deserialize_empty() {
        let toml_str = "";
        let cfg: SshConfig = toml::from_str(toml_str).unwrap();
        assert!(!cfg.enabled);
        assert_eq!(cfg.default_port, 22);
        assert!(cfg.ports.is_empty());
    }

    #[test]
    fn ssh_config_deserialize_enabled_only() {
        let toml_str = "enabled = true";
        let cfg: SshConfig = toml::from_str(toml_str).unwrap();
        assert!(cfg.enabled);
        assert_eq!(cfg.default_port, 22);
        assert!(cfg.ports.is_empty());
    }

    #[test]
    fn ssh_config_custom_default_port() {
        let toml_str = r#"
            enabled = true
            default_port = 2222
        "#;
        let cfg: SshConfig = toml::from_str(toml_str).unwrap();
        assert_eq!(cfg.default_port, 2222);
    }

    #[test]
    fn ssh_config_port_override_takes_precedence() {
        let mut ports = HashMap::new();
        ports.insert("verifier".to_string(), 2222);
        let cfg = SshConfig {
            enabled: true,
            default_port: 22,
            ports,
        };
        assert_eq!(
            cfg.ports
                .get("verifier")
                .copied()
                .unwrap_or(cfg.default_port),
            2222
        );
        assert_eq!(
            cfg.ports
                .get("registrar")
                .copied()
                .unwrap_or(cfg.default_port),
            22
        );
    }

    #[tokio::test]
    async fn ssh_check_records_integration_check_audit_entry() {
        let state = test_state_with_ssh();
        let reachable_probe = ssh_check(
            State(state.clone()),
            Extension(operator_identity()),
            Path("verifier".to_string()),
        )
        .await
        .unwrap();

        assert_eq!(reachable_probe.0.data.unwrap().service, "verifier");

        let entries = state
            .audit_repo
            .query(&AuditFilter::default())
            .await
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].action, "integration_check");
        assert_eq!(entries[0].resource, "verifier");
        assert_eq!(entries[0].actor, "operator@corp.example");
        assert!(
            entries[0].result == "UNREACHABLE" || entries[0].result.starts_with("SUCCESS"),
            "unexpected result: {}",
            entries[0].result
        );
    }

    #[tokio::test]
    async fn ssh_check_disabled_records_no_audit_entry() {
        let state = test_state_with_ssh();
        let state = AppState::with_ssh_config(
            state,
            SshConfig {
                enabled: false,
                default_port: 22,
                ports: HashMap::new(),
            },
        );

        let result = ssh_check(
            State(state.clone()),
            Extension(operator_identity()),
            Path("verifier".to_string()),
        )
        .await;

        assert!(result.is_err());
        let entries = state
            .audit_repo
            .query(&AuditFilter::default())
            .await
            .unwrap();
        assert!(entries.is_empty());
    }

    fn webhook_state() -> AppState {
        let config = crate::config::KeylimeConfig {
            verifier_url: "http://localhost:3000".into(),
            registrar_url: "http://localhost:3001".into(),
            mtls: None,
            timeout_secs: 5,
            observation_interval_secs: 30,
            circuit_breaker: Default::default(),
        };
        let client = crate::keylime::client::KeylimeClient::new(config).unwrap();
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
        .with_notification_repo(repos.notification)
        .with_notifications(
            // Dev escape hatch so the async pipeline accepts the
            // unsigned sample envelope.
            crate::config::NotificationsConfig {
                allow_unsigned: true,
                ..Default::default()
            },
            None,
        )
    }

    fn valid_webhook_body() -> String {
        serde_json::to_string(&serde_json::json!({
            "msg": serde_json::to_string(&serde_json::json!({
                "type": "revocation",
                "agent_id": "agent-webhook-test",
                "event_time": "Thu Dec  3 11:00:00 2026",
                "event_id": "qoute_validation.quote_validation",
                "severity_label": "critical",
                "context": {"message": "quote validation failed"},
            })).unwrap(),
            "signature": "",
        }))
        .unwrap()
    }

    fn webhook_source_addr() -> ConnectInfo<SocketAddr> {
        ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 44444)))
    }

    #[tokio::test]
    async fn webhook_receiver_accepts_valid_envelope_with_202() {
        let state = webhook_state();
        let status =
            receive_revocation_webhook(State(state), webhook_source_addr(), valid_webhook_body())
                .await
                .unwrap();
        assert_eq!(status, StatusCode::ACCEPTED);
    }

    #[tokio::test]
    async fn webhook_receiver_rejects_malformed_json_with_400() {
        let state = webhook_state();
        let result =
            receive_revocation_webhook(State(state), webhook_source_addr(), "not json".into())
                .await;
        assert!(matches!(result, Err(AppError::BadRequest(_))));
    }

    #[tokio::test]
    async fn webhook_receiver_rejects_missing_fields_with_400() {
        let state = webhook_state();
        for body in [
            r#"{"msg": "x"}"#,
            r#"{"signature": "x"}"#,
            r#"{}"#,
            r#"{"msg": 42, "signature": "x"}"#,
        ] {
            let result = receive_revocation_webhook(
                State(state.clone()),
                webhook_source_addr(),
                body.into(),
            )
            .await;
            assert!(
                matches!(result, Err(AppError::BadRequest(_))),
                "body {body} must be rejected with 400"
            );
        }
    }

    #[tokio::test]
    async fn webhook_receiver_rejects_invalid_inner_msg_with_400() {
        let state = webhook_state();
        let body = serde_json::to_string(&serde_json::json!({
            "msg": "{\"type\": \"bogus\", \"agent_id\": \"a\"}",
            "signature": "",
        }))
        .unwrap();
        let result = receive_revocation_webhook(State(state), webhook_source_addr(), body).await;
        assert!(matches!(result, Err(AppError::BadRequest(_))));
    }

    #[tokio::test]
    async fn webhook_processing_is_spawned_and_record_appears() {
        use crate::models::notification::NotificationFilter;

        let state = webhook_state();
        let status = receive_revocation_webhook(
            State(state.clone()),
            webhook_source_addr(),
            valid_webhook_body(),
        )
        .await
        .unwrap();
        assert_eq!(status, StatusCode::ACCEPTED);

        // The pipeline runs in a spawned task; poll with a deadline
        // until the record lands.
        let mut received = false;
        for _ in 0..100 {
            let records = state
                .notification_repo
                .list(&NotificationFilter {
                    agent_id: Some("agent-webhook-test".into()),
                    ..Default::default()
                })
                .await
                .unwrap();
            if records.is_empty() {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            } else {
                assert_eq!(
                    records[0].source_channel,
                    crate::models::notification::NotificationSourceChannel::Webhook
                );
                received = true;
                break;
            }
        }
        assert!(received, "spawned ingestion should persist the record");
    }

    #[tokio::test]
    async fn revocation_channels_reflects_disabled_state() {
        let state = webhook_state();
        let response = revocation_channels(State(state)).await.unwrap();
        let channels = response.0.data.unwrap();

        assert_eq!(channels[0]["name"], "zeromq");
        // In-memory test state never connects a subscriber.
        assert_eq!(channels[0]["status"], "disconnected");
        assert_eq!(channels[1]["name"], "webhook");
        assert_eq!(channels[1]["status"], "configured");
        assert_eq!(
            channels[1]["endpoint"],
            "/api/integrations/notifications/revocation"
        );
    }

    #[tokio::test]
    async fn revocation_channels_reports_zeromq_connection_and_error() {
        let state = webhook_state();
        {
            let handle = state.zmq_health();
            let mut health = handle.write().unwrap();
            health.connected = true;
        }
        let response = revocation_channels(State(state.clone())).await.unwrap();
        let channels = response.0.data.unwrap();
        assert_eq!(channels[0]["status"], "connected");
        assert!(channels[0].get("last_error").is_none());

        {
            let handle = state.zmq_health();
            let mut health = handle.write().unwrap();
            health.connected = false;
            health.last_error = Some("connect timeout".into());
        }
        let response = revocation_channels(State(state)).await.unwrap();
        let channels = response.0.data.unwrap();
        assert_eq!(channels[0]["status"], "disconnected");
        assert_eq!(channels[0]["last_error"], "connect timeout");
    }

    #[tokio::test]
    async fn siem_status_defaults_report_prometheus_enabled() {
        let state = webhook_state();
        let response = siem_status(State(state)).await.unwrap();
        let status = response.0.data.unwrap();

        assert_eq!(status["syslog_cef"]["status"], "not_configured");
        assert_eq!(status["splunk_hec"]["status"], "not_configured");
        assert_eq!(status["elastic"]["status"], "not_configured");
        assert_eq!(status["prometheus"]["status"], "enabled");
        assert_eq!(status["prometheus"]["endpoint"], "/metrics");
    }

    #[tokio::test]
    async fn siem_status_reports_configured_channels() {
        let state = webhook_state().with_siem(crate::config::SiemConfig {
            syslog_endpoint: Some("tcp://siem.example.com:514".into()),
            splunk_hec_endpoint: Some("https://splunk.example.com:8088".into()),
            splunk_token: Some("splunk-secret-token".into()),
            prometheus_enabled: false,
        });

        let response = siem_status(State(state)).await.unwrap();
        let status = response.0.data.unwrap();

        assert_eq!(status["syslog_cef"]["status"], "configured");
        assert_eq!(status["splunk_hec"]["status"], "configured");
        assert_eq!(status["prometheus"]["status"], "disabled");
    }

    #[tokio::test]
    async fn siem_status_splunk_without_token_is_not_configured() {
        let state = webhook_state().with_siem(crate::config::SiemConfig {
            splunk_hec_endpoint: Some("https://splunk.example.com:8088".into()),
            ..Default::default()
        });

        let response = siem_status(State(state)).await.unwrap();
        let status = response.0.data.unwrap();

        assert_eq!(status["splunk_hec"]["status"], "not_configured");
    }

    #[tokio::test]
    async fn siem_status_never_leaks_splunk_token() {
        let state = webhook_state().with_siem(crate::config::SiemConfig {
            splunk_hec_endpoint: Some("https://splunk.example.com:8088".into()),
            splunk_token: Some("splunk-secret-token".into()),
            ..Default::default()
        });

        let body = serde_json::to_string(&siem_status(State(state)).await.unwrap().0).unwrap();

        assert!(
            !body.contains("splunk-secret-token"),
            "the HEC token must never appear in the response: {body}"
        );
    }

    fn test_state_with_ssh() -> AppState {
        let config = crate::config::KeylimeConfig {
            verifier_url: "http://localhost:3000".into(),
            registrar_url: "http://localhost:3001".into(),
            mtls: None,
            timeout_secs: 5,
            observation_interval_secs: 30,
            circuit_breaker: Default::default(),
        };
        let client = crate::keylime::client::KeylimeClient::new(config).unwrap();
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
        .with_ssh_config(SshConfig {
            enabled: true,
            default_port: 22,
            ports: HashMap::new(),
        })
    }

    fn operator_identity() -> AuthIdentity {
        AuthIdentity::authenticated(crate::auth::jwt::Claims {
            sub: "operator@corp.example".to_string(),
            role: Role::Operator,
            iat: 0,
            exp: 0,
            session_id: "test-session".to_string(),
            tenant_id: None,
        })
    }
}
