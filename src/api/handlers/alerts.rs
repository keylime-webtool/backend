use axum::extract::{Path, Query, State};
use axum::Json;
use serde::Deserialize;
use uuid::Uuid;

use crate::api::response::{ApiResponse, PaginatedResponse};
use crate::audit::logger::{AuditEntryParams, AuditSeverity};
use crate::auth::service::AuthIdentity;
use crate::error::{AppError, AppResult};
use crate::models::alert::{Alert, AlertSeverity, AlertSummary};
use crate::models::notification::{
    KeylimeNotificationType, NotificationFilter, NotificationRecord,
};
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub struct AlertListParams {
    pub severity: Option<String>,
    pub state: Option<String>,
    pub page: Option<u64>,
    pub per_page: Option<u64>,
}

/// Append an `alert_action` audit entry for a successful lifecycle change,
/// attributed to the authenticated actor (SDD 3.5.3).
///
/// Audit failures are logged but never fail the user-facing operation.
async fn record_alert_action(state: &AppState, alert_id: Uuid, result: &str, actor: &str) {
    let resource = alert_id.to_string();
    let params = AuditEntryParams::actor(
        actor,
        AuditSeverity::Info,
        "alert_action",
        &resource,
        result,
    );
    if let Err(e) = state.audit.record(params).await {
        tracing::warn!("failed to record audit entry for alert {alert_id}: {e}");
    }
}

/// GET /api/alerts -- Alert management dashboard (FR-047).
pub async fn list_alerts(
    State(state): State<AppState>,
    Query(params): Query<AlertListParams>,
) -> AppResult<Json<ApiResponse<PaginatedResponse<Alert>>>> {
    let alerts = state
        .alert_repo
        .list(
            params.severity.as_deref(),
            params.state.as_deref(),
            state.seed_mock_data(),
        )
        .await;

    let page = params.page.unwrap_or(1).max(1);
    let per_page = params.per_page.unwrap_or(25).min(100);
    let total_items = alerts.len() as u64;
    let total_pages = (total_items + per_page - 1) / per_page.max(1);
    let start = ((page - 1) * per_page) as usize;
    let items: Vec<Alert> = alerts
        .into_iter()
        .skip(start)
        .take(per_page as usize)
        .collect();

    Ok(Json(ApiResponse::ok(PaginatedResponse {
        items,
        page,
        page_size: per_page,
        total_items,
        total_pages,
    })))
}

/// GET /api/alerts/summary -- Alert summary KPIs for dashboard.
pub async fn get_summary(
    State(state): State<AppState>,
) -> AppResult<Json<ApiResponse<AlertSummary>>> {
    let summary = state.alert_repo.summary(state.seed_mock_data()).await;
    Ok(Json(ApiResponse::ok(summary)))
}

/// GET /api/alerts/:id -- Get a single alert.
pub async fn get_alert(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> AppResult<Json<ApiResponse<Alert>>> {
    let alert = state
        .alert_repo
        .get(id)
        .await
        .ok_or_else(|| AppError::NotFound(format!("alert {id} not found")))?;
    Ok(Json(ApiResponse::ok(alert)))
}

/// POST /api/alerts/:id/acknowledge -- Acknowledge an alert (FR-047).
pub async fn acknowledge_alert(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    axum::Extension(identity): axum::Extension<AuthIdentity>,
) -> AppResult<Json<ApiResponse<()>>> {
    state
        .alert_repo
        .acknowledge(id)
        .await
        .map_err(AppError::BadRequest)?;
    record_alert_action(&state, id, "acknowledged", identity.actor()).await;
    Ok(Json(ApiResponse::ok(())))
}

/// POST /api/alerts/:id/investigate -- Move to investigation (FR-047).
#[derive(Debug, Deserialize)]
pub struct InvestigateRequest {
    pub assigned_to: Option<String>,
}

pub async fn investigate_alert(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    axum::Extension(identity): axum::Extension<AuthIdentity>,
    Json(body): Json<InvestigateRequest>,
) -> AppResult<Json<ApiResponse<()>>> {
    state
        .alert_repo
        .investigate(id, body.assigned_to)
        .await
        .map_err(AppError::BadRequest)?;
    record_alert_action(&state, id, "investigated", identity.actor()).await;
    Ok(Json(ApiResponse::ok(())))
}

/// POST /api/alerts/:id/resolve -- Resolve an alert (FR-047).
#[derive(Debug, Deserialize)]
pub struct ResolveRequest {
    pub resolution: Option<String>,
}

pub async fn resolve_alert(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    axum::Extension(identity): axum::Extension<AuthIdentity>,
    Json(body): Json<ResolveRequest>,
) -> AppResult<Json<ApiResponse<()>>> {
    state
        .alert_repo
        .resolve(id, body.resolution)
        .await
        .map_err(AppError::BadRequest)?;
    record_alert_action(&state, id, "resolved", identity.actor()).await;
    Ok(Json(ApiResponse::ok(())))
}

/// POST /api/alerts/:id/dismiss -- Dismiss an alert (FR-047).
pub async fn dismiss_alert(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    axum::Extension(identity): axum::Extension<AuthIdentity>,
) -> AppResult<Json<ApiResponse<()>>> {
    state
        .alert_repo
        .dismiss(id)
        .await
        .map_err(AppError::BadRequest)?;
    record_alert_action(&state, id, "dismissed", identity.actor()).await;
    Ok(Json(ApiResponse::ok(())))
}

/// POST /api/alerts/:id/escalate -- Escalate an alert (FR-048).
pub async fn escalate_alert(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    axum::Extension(identity): axum::Extension<AuthIdentity>,
) -> AppResult<Json<ApiResponse<()>>> {
    state
        .alert_repo
        .escalate(id)
        .await
        .map_err(AppError::BadRequest)?;
    record_alert_action(&state, id, "escalated", identity.actor()).await;
    Ok(Json(ApiResponse::ok(())))
}

/// Query parameters for the notification list (FR-096, FR-009).
#[derive(Debug, Deserialize)]
pub struct NotificationListParams {
    pub agent_id: Option<String>,
    #[serde(rename = "type")]
    pub keylime_type: Option<String>,
    pub severity: Option<String>,
    pub page: Option<u64>,
    pub per_page: Option<u64>,
}

/// GET /api/alerts/notifications -- In-app notification bell data
/// source (FR-009, FR-096). Ordered by `received_at` descending.
pub async fn list_notifications(
    State(state): State<AppState>,
    Query(params): Query<NotificationListParams>,
) -> AppResult<Json<ApiResponse<PaginatedResponse<NotificationRecord>>>> {
    let keylime_type = match params.keylime_type.as_deref() {
        Some(raw) => Some(parse_notification_type(raw)?),
        None => None,
    };
    let severity = match params.severity.as_deref() {
        Some(raw) => Some(parse_notification_severity(raw)?),
        None => None,
    };

    let filter = NotificationFilter {
        agent_id: params.agent_id.clone(),
        keylime_type,
        severity,
    };
    let records = state.notification_repo.list(&filter).await?;

    let page = params.page.unwrap_or(1).max(1);
    let per_page = params.per_page.unwrap_or(25).min(100);
    let total_items = records.len() as u64;
    let total_pages = (total_items + per_page - 1) / per_page.max(1);
    let start = ((page - 1) * per_page) as usize;
    let items: Vec<NotificationRecord> = records
        .into_iter()
        .skip(start)
        .take(per_page as usize)
        .collect();

    Ok(Json(ApiResponse::ok(PaginatedResponse {
        items,
        page,
        page_size: per_page,
        total_items,
        total_pages,
    })))
}

fn parse_notification_type(raw: &str) -> AppResult<KeylimeNotificationType> {
    serde_json::from_value(serde_json::Value::String(raw.to_string())).map_err(|_| {
        AppError::BadRequest(format!(
            "invalid notification type: {raw} (expected revocation, comm_error, or agent_removed)"
        ))
    })
}

fn parse_notification_severity(raw: &str) -> AppResult<AlertSeverity> {
    serde_json::from_value(serde_json::Value::String(raw.to_string())).map_err(|_| {
        AppError::BadRequest(format!(
            "invalid severity: {raw} (expected critical, warning, or info)"
        ))
    })
}

/// PUT /api/alerts/notifications/:id/read -- Mark a notification as
/// read (FR-009). Returns 404 when the id is unknown.
pub async fn mark_notification_read(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> AppResult<Json<ApiResponse<NotificationRecord>>> {
    let record = state
        .notification_repo
        .mark_read(id)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("notification {id} not found")))?;
    Ok(Json(ApiResponse::ok(record)))
}

/// PUT /api/alerts/thresholds -- Configure alert thresholds (FR-011, Admin only).
#[derive(Debug, Deserialize)]
pub struct ThresholdsConfig {
    pub attestation_success_rate: Option<f64>,
    pub latency_ceiling_factor: Option<f64>,
    pub cert_expiry_days: Option<u32>,
    pub consecutive_failures: Option<u32>,
}

pub async fn update_thresholds(
    State(_state): State<AppState>,
    Json(_body): Json<ThresholdsConfig>,
) -> AppResult<Json<ApiResponse<()>>> {
    Err(AppError::Internal("not implemented".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::rbac::Role;
    use crate::config::KeylimeConfig;
    use crate::keylime::client::KeylimeClient;
    use crate::repository::audit::AuditFilter;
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

    #[tokio::test]
    async fn acknowledge_records_alert_action_audit_entry() {
        let state = test_state();
        let id = state
            .alert_repo
            .list(None, Some("new"), true)
            .await
            .first()
            .unwrap()
            .id;

        let _ = acknowledge_alert(
            State(state.clone()),
            Path(id),
            axum::Extension(operator_identity()),
        )
        .await
        .unwrap();

        let entries = state
            .audit_repo
            .query(&AuditFilter::default())
            .await
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].action, "alert_action");
        assert_eq!(entries[0].resource, id.to_string());
        assert_eq!(entries[0].result, "acknowledged");
        assert_eq!(entries[0].actor, "operator@corp.example");
    }

    #[tokio::test]
    async fn failed_action_records_no_audit_entry() {
        let state = test_state();
        let id = state
            .alert_repo
            .list(None, Some("acknowledged"), true)
            .await
            .first()
            .unwrap()
            .id;

        let result = acknowledge_alert(
            State(state.clone()),
            Path(id),
            axum::Extension(operator_identity()),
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

    fn notification_record(
        id: &str,
        agent_id: &str,
        keylime_type: KeylimeNotificationType,
        severity: AlertSeverity,
        received_at: chrono::DateTime<chrono::Utc>,
    ) -> NotificationRecord {
        NotificationRecord {
            id: Uuid::parse_str(id).unwrap(),
            keylime_type,
            agent_id: agent_id.into(),
            event_id: Some("event-1".into()),
            severity_label: None,
            context: None,
            meta_data: None,
            source_channel: crate::models::notification::NotificationSourceChannel::Zeromq,
            event_time: "Thu Dec  3 09:00:00 2026".into(),
            received_at,
            signature_valid: true,
            dedup_key: format!("dedup-{id}"),
            read_at: None,
            severity,
        }
    }

    async fn state_with_notifications() -> AppState {
        let state = test_state();
        let now = chrono::Utc::now();
        state
            .notification_repo
            .insert(&notification_record(
                "00000000-0000-4000-8000-0000000000a1",
                "agent-1",
                KeylimeNotificationType::Revocation,
                AlertSeverity::Critical,
                now - chrono::Duration::minutes(30),
            ))
            .await
            .unwrap();
        state
            .notification_repo
            .insert(&notification_record(
                "00000000-0000-4000-8000-0000000000a2",
                "agent-2",
                KeylimeNotificationType::CommError,
                AlertSeverity::Warning,
                now - chrono::Duration::minutes(5),
            ))
            .await
            .unwrap();
        state
            .notification_repo
            .insert(&notification_record(
                "00000000-0000-4000-8000-0000000000a3",
                "agent-1",
                KeylimeNotificationType::Revocation,
                AlertSeverity::Info,
                now - chrono::Duration::minutes(15),
            ))
            .await
            .unwrap();
        state
    }

    #[tokio::test]
    async fn list_notifications_returns_all_newest_first() {
        let state = state_with_notifications().await;
        let response = list_notifications(
            State(state),
            Query(NotificationListParams {
                agent_id: None,
                keylime_type: None,
                severity: None,
                page: None,
                per_page: None,
            }),
        )
        .await
        .unwrap();

        let page = response.0.data.unwrap();
        assert_eq!(page.total_items, 3);
        assert_eq!(page.items.len(), 3);
        // received_at descending: agent-2 (5 min ago) comes first
        assert_eq!(page.items[0].agent_id, "agent-2");
    }

    #[tokio::test]
    async fn list_notifications_filters_by_agent_type_and_severity() {
        let state = state_with_notifications().await;

        let by_agent = list_notifications(
            State(state.clone()),
            Query(NotificationListParams {
                agent_id: Some("agent-1".into()),
                keylime_type: None,
                severity: None,
                page: None,
                per_page: None,
            }),
        )
        .await
        .unwrap();
        assert_eq!(by_agent.0.data.unwrap().total_items, 2);

        let by_type = list_notifications(
            State(state.clone()),
            Query(NotificationListParams {
                agent_id: None,
                keylime_type: Some("comm_error".into()),
                severity: None,
                page: None,
                per_page: None,
            }),
        )
        .await
        .unwrap();
        assert_eq!(by_type.0.data.unwrap().total_items, 1);

        let by_severity = list_notifications(
            State(state.clone()),
            Query(NotificationListParams {
                agent_id: None,
                keylime_type: None,
                severity: Some("critical".into()),
                page: None,
                per_page: None,
            }),
        )
        .await
        .unwrap();
        assert_eq!(by_severity.0.data.unwrap().total_items, 1);
    }

    #[tokio::test]
    async fn list_notifications_paginates() {
        let state = state_with_notifications().await;
        let response = list_notifications(
            State(state),
            Query(NotificationListParams {
                agent_id: None,
                keylime_type: None,
                severity: None,
                page: Some(2),
                per_page: Some(2),
            }),
        )
        .await
        .unwrap();

        let page = response.0.data.unwrap();
        assert_eq!(page.page, 2);
        assert_eq!(page.page_size, 2);
        assert_eq!(page.total_items, 3);
        assert_eq!(page.total_pages, 2);
        assert_eq!(page.items.len(), 1);
    }

    #[tokio::test]
    async fn list_notifications_rejects_invalid_filters() {
        let state = state_with_notifications().await;
        let result = list_notifications(
            State(state),
            Query(NotificationListParams {
                agent_id: None,
                keylime_type: Some("bogus".into()),
                severity: None,
                page: None,
                per_page: None,
            }),
        )
        .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn mark_notification_read_sets_read_at() {
        let state = state_with_notifications().await;
        let id = Uuid::parse_str("00000000-0000-4000-8000-0000000000a1").unwrap();

        let response = mark_notification_read(State(state), Path(id))
            .await
            .unwrap();
        let record = response.0.data.unwrap();
        assert_eq!(record.id, id);
        assert!(record.read_at.is_some());
    }

    #[tokio::test]
    async fn mark_notification_read_returns_404_for_unknown_id() {
        let state = state_with_notifications().await;
        let result = mark_notification_read(State(state), Path(Uuid::nil())).await;
        assert!(matches!(result, Err(AppError::NotFound(_))));
    }
}
