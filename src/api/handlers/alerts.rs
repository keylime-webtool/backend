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
use crate::repository::{
    AlertFilter, SummaryFilter, DEFAULT_ALERTS_PAGE_SIZE, MAX_ALERTS_PAGE_SIZE,
};
use crate::state::AppState;

/// Query parameters for the paginated alert list (FR-118).
///
/// `page`/`page_size` are signed so values below 1 (including
/// negatives) reach validation and are rejected with a named 400
/// instead of a generic deserialization error.
///
/// `per_page` is a deprecated alias for `page_size`, kept for the
/// currently deployed frontend (FR-117 contract); when both are
/// present `page_size` wins. Remove the alias once the frontend
/// migrates to `page_size`.
#[derive(Debug, Deserialize)]
pub struct AlertListParams {
    pub severity: Option<String>,
    pub state: Option<String>,
    #[serde(rename = "type")]
    pub alert_type: Option<String>,
    pub page: Option<i64>,
    pub page_size: Option<i64>,
    pub per_page: Option<i64>,
}

/// Environment variable overriding the alert-list page-size cap
/// (default [`MAX_ALERTS_PAGE_SIZE`], FR-118 "configurable maximum").
pub const ALERTS_MAX_PAGE_SIZE_ENV: &str = "ALERTS_MAX_PAGE_SIZE";

/// The configured maximum page size: the env override when it parses
/// to a positive integer, otherwise the FR-118 default of 100.
fn alerts_max_page_size() -> u64 {
    alerts_max_page_size_from(std::env::var(ALERTS_MAX_PAGE_SIZE_ENV).ok())
}

fn alerts_max_page_size_from(raw: Option<String>) -> u64 {
    raw.and_then(|value| value.trim().parse::<u64>().ok())
        .filter(|maximum| *maximum > 0)
        .unwrap_or(MAX_ALERTS_PAGE_SIZE)
}

/// Pagination validated at the handler boundary (FR-118):
/// `page`/`page_size` below 1 are rejected naming the offending
/// parameter, and an excessive `page_size` is clamped to the
/// configured cap (and reported as served).
#[derive(Debug, PartialEq)]
struct ValidatedAlertQuery {
    page: u64,
    page_size: u64,
    max_page_size: u64,
}

fn validate_alert_query(params: &AlertListParams) -> AppResult<ValidatedAlertQuery> {
    let page = match params.page {
        Some(page) if page < 1 => {
            return Err(AppError::BadRequest(format!(
                "invalid 'page' parameter: must be >= 1 (got {page})"
            )));
        }
        Some(page) => page as u64,
        None => 1,
    };
    // `per_page` is the deprecated alias (FR-117); an explicit
    // `page_size` always wins over it.
    let requested_page_size = params.page_size.or(params.per_page);
    let page_size = match requested_page_size {
        Some(page_size) if page_size < 1 => {
            return Err(AppError::BadRequest(format!(
                "invalid 'page_size' parameter: must be >= 1 (got {page_size})"
            )));
        }
        Some(page_size) => page_size as u64,
        None => DEFAULT_ALERTS_PAGE_SIZE,
    };
    let max_page_size = alerts_max_page_size();
    Ok(ValidatedAlertQuery {
        page,
        page_size: page_size.min(max_page_size),
        max_page_size,
    })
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
///
/// Every successful response is one page inside the standard
/// `PaginatedResponse` wrapper (FR-118): `page` (1-based, default 1)
/// and `page_size` (default 5, aligned with the FR-111/FR-117
/// frontend entries-per-page default, capped at the configurable
/// maximum, default 100) select the slice, and the optional
/// severity/type/state filters compose with pagination — totals
/// always describe the filtered set. There is no unbounded mode.
pub async fn list_alerts(
    State(state): State<AppState>,
    Query(params): Query<AlertListParams>,
) -> AppResult<Json<ApiResponse<PaginatedResponse<Alert>>>> {
    let query = validate_alert_query(&params)?;

    let filter = AlertFilter {
        severity: params.severity.clone(),
        state: params.state.clone(),
        alert_type: params.alert_type.clone(),
        include_mock: state.seed_mock_data(),
        page: query.page,
        page_size: query.page_size,
        max_page_size: query.max_page_size,
    };
    let page = state.alert_repo.list(filter).await?;

    Ok(Json(ApiResponse::ok(page)))
}

/// Query parameters for the filtered summary (FR-085): the same
/// loose-string severity/type/state filters as the list, without
/// pagination — totals describe the full filtered set so donut charts
/// stay correct (FR-118). Pagination aliases (`page`/`page_size`/
/// `per_page`) are accepted but ignored for backward compat with the
/// currently deployed frontend (FR-117).
#[derive(Debug, Deserialize)]
pub struct AlertSummaryParams {
    pub severity: Option<String>,
    pub state: Option<String>,
    #[serde(rename = "type")]
    pub alert_type: Option<String>,
    // Pagination aliases: accepted and ignored (FR-118 forbids unbounded
    // GET /api/alerts; only summary aggregates the full filtered set).
    pub page: Option<i64>,
    pub page_size: Option<i64>,
    pub per_page: Option<i64>,
}

/// GET /api/alerts/summary -- Alert summary KPIs + breakdowns (FR-085).
///
/// Returns `AlertSummary` with `by_severity` / `by_type` / `by_state`
/// aggregated over the full filtered set (FR-118). Filters use loose-
/// string matching: unknown values yield empty breakdowns and zero
/// totals, not a 400, mirroring `GET /api/alerts`.
pub async fn get_summary(
    State(state): State<AppState>,
    Query(params): Query<AlertSummaryParams>,
) -> AppResult<Json<ApiResponse<AlertSummary>>> {
    let filter = SummaryFilter {
        severity: params.severity,
        state: params.state,
        alert_type: params.alert_type,
        include_mock: state.seed_mock_data(),
    };
    let summary = state.alert_repo.summary(filter).await;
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

/// PUT /api/alerts/notifications/read -- Bulk mark read (FR-124).
/// Delegates to the canonical handler.
pub async fn bulk_mark_read(
    State(state): State<AppState>,
    Json(value): Json<serde_json::Value>,
) -> AppResult<Json<ApiResponse<crate::models::alert::BulkMarkReadResponse>>> {
    crate::api::handlers::notifications::bulk_mark_read(State(state), Json(value)).await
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

    fn alert_params() -> AlertListParams {
        AlertListParams {
            severity: None,
            state: None,
            alert_type: None,
            page: None,
            page_size: None,
            per_page: None,
        }
    }

    fn make_runtime_alert(id: &str, minutes_ago: i64) -> Alert {
        Alert {
            id: Uuid::parse_str(id).unwrap(),
            alert_type: crate::models::alert::AlertType::AttestationFailure,
            severity: AlertSeverity::Warning,
            description: "runtime alert".into(),
            affected_agents: vec!["agent-1".into()],
            state: crate::models::alert::AlertState::New,
            created_timestamp: chrono::Utc::now() - chrono::Duration::minutes(minutes_ago),
            acknowledged_timestamp: None,
            assigned_to: None,
            investigation_notes: None,
            root_cause: None,
            resolution: None,
            auto_resolved: false,
            escalation_count: 0,
            sla_window: None,
            source: "test".into(),
            external_ticket_id: None,
            mock: false,
        }
    }

    async fn state_with_runtime_alerts(count: i64) -> AppState {
        let state = test_state();
        for i in 0..count {
            let alert = make_runtime_alert(&format!("f0000000-0000-4000-8000-{:012}", i), i);
            state.alert_repo.create(&alert).await.unwrap();
        }
        state
    }

    async fn alerts_page(state: AppState, params: AlertListParams) -> PaginatedResponse<Alert> {
        let Json(response) = list_alerts(State(state), Query(params)).await.unwrap();
        response.data.expect("response carries data")
    }

    #[test]
    fn alert_query_defaults_to_first_page_of_five() {
        let query = validate_alert_query(&alert_params()).unwrap();
        assert_eq!(query.page, 1);
        assert_eq!(query.page_size, DEFAULT_ALERTS_PAGE_SIZE);
        assert_eq!(query.max_page_size, MAX_ALERTS_PAGE_SIZE);
    }

    #[test]
    fn alert_query_rejects_page_below_one() {
        for invalid in [0, -1] {
            let mut params = alert_params();
            params.page = Some(invalid);
            match validate_alert_query(&params) {
                Err(AppError::BadRequest(message)) => {
                    assert!(
                        message.contains("'page'"),
                        "message must name page: {message}"
                    );
                }
                other => panic!("expected BadRequest naming page, got {other:?}"),
            }
        }
    }

    #[test]
    fn alert_query_rejects_page_size_below_one() {
        for invalid in [0, -5] {
            let mut params = alert_params();
            params.page_size = Some(invalid);
            match validate_alert_query(&params) {
                Err(AppError::BadRequest(message)) => {
                    assert!(
                        message.contains("'page_size'"),
                        "message must name page_size: {message}"
                    );
                }
                other => panic!("expected BadRequest naming page_size, got {other:?}"),
            }

            // The deprecated alias is rejected the same way.
            let mut params = alert_params();
            params.per_page = Some(invalid);
            assert!(matches!(
                validate_alert_query(&params),
                Err(AppError::BadRequest(_))
            ));
        }
    }

    #[test]
    fn alert_query_clamps_excessive_page_size_to_cap() {
        let mut params = alert_params();
        params.page_size = Some(5_000);
        let query = validate_alert_query(&params).unwrap();
        assert_eq!(query.page_size, MAX_ALERTS_PAGE_SIZE);
    }

    #[test]
    fn alerts_max_page_size_falls_back_to_default() {
        assert_eq!(alerts_max_page_size_from(None), MAX_ALERTS_PAGE_SIZE);
        assert_eq!(
            alerts_max_page_size_from(Some("0".into())),
            MAX_ALERTS_PAGE_SIZE
        );
        assert_eq!(
            alerts_max_page_size_from(Some("not-a-number".into())),
            MAX_ALERTS_PAGE_SIZE
        );
        assert_eq!(alerts_max_page_size_from(Some("50".into())), 50);
    }

    #[tokio::test]
    async fn list_alerts_serves_requested_page_from_the_repository() {
        let state = state_with_runtime_alerts(7).await;

        let page = alerts_page(state.clone(), alert_params()).await;
        assert_eq!(page.page, 1);
        assert_eq!(page.page_size, 5);
        assert_eq!(page.items.len(), 5);
        assert_eq!(page.total_items, 7);
        assert_eq!(page.total_pages, 2);

        let mut params = alert_params();
        params.page = Some(2);
        let page = alerts_page(state, params).await;
        assert_eq!(page.page, 2);
        assert_eq!(page.items.len(), 2);
    }

    #[tokio::test]
    async fn list_alerts_per_page_alias_still_works_and_page_size_wins() {
        let state = state_with_runtime_alerts(7).await;

        let mut params = alert_params();
        params.per_page = Some(3);
        let page = alerts_page(state.clone(), params).await;
        assert_eq!(page.page_size, 3, "the deprecated alias must be honoured");
        assert_eq!(page.items.len(), 3);

        let mut params = alert_params();
        params.page_size = Some(4);
        params.per_page = Some(3);
        let page = alerts_page(state, params).await;
        assert_eq!(
            page.page_size, 4,
            "an explicit page_size wins over per_page"
        );
    }

    #[tokio::test]
    async fn acknowledge_records_alert_action_audit_entry() {
        let state = test_state();
        let id = state
            .alert_repo
            .list_all(None, Some("new"), true)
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
            .list_all(None, Some("acknowledged"), true)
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

    // ── Summary (FR-085) — breakdowns over the full filtered set, not the page slice ──

    fn summary_params(
        severity: Option<&str>,
        state_filter: Option<&str>,
        alert_type: Option<&str>,
    ) -> AlertSummaryParams {
        AlertSummaryParams {
            severity: severity.map(|s| s.to_string()),
            state: state_filter.map(|s| s.to_string()),
            alert_type: alert_type.map(|s| s.to_string()),
            page: None,
            page_size: None,
            per_page: None,
        }
    }

    async fn summary_for(state: AppState, params: AlertSummaryParams) -> AlertSummary {
        let Json(response) = get_summary(State(state), Query(params)).await.unwrap();
        response.data.expect("summary carries data")
    }

    #[tokio::test]
    async fn get_summary_returns_breakdowns_for_full_filtered_set() {
        // state_with_runtime_alerts creates non-mock alerts so the default
        // seed_mock_data=false still includes them (FR-085 totals must not
        // be a paginated slice).
        let state = state_with_runtime_alerts(12).await;
        // Add a mix of severities/types/states by creating extra alerts
        let extra = Alert {
            id: Uuid::parse_str("f0000000-0000-4000-8000-000000000099").unwrap(),
            alert_type: crate::models::alert::AlertType::CertExpiry,
            severity: AlertSeverity::Info,
            description: "extra".into(),
            affected_agents: vec!["agent-2".into()],
            state: crate::models::alert::AlertState::Resolved,
            created_timestamp: chrono::Utc::now(),
            acknowledged_timestamp: None,
            assigned_to: None,
            investigation_notes: None,
            root_cause: None,
            resolution: None,
            auto_resolved: false,
            escalation_count: 0,
            sla_window: None,
            source: "test".into(),
            external_ticket_id: None,
            mock: false,
        };
        state.alert_repo.create(&extra).await.unwrap();

        let summary = summary_for(state, summary_params(None, None, None)).await;
        // 12 runtime warning + 1 extra info = 13 total
        assert_eq!(summary.warnings, 12);
        assert_eq!(summary.info, 1);
        assert_eq!(summary.critical, 0);
        assert_eq!(summary.by_severity.get("warning"), Some(&12));
        assert_eq!(summary.by_severity.get("info"), Some(&1));
        assert_eq!(summary.by_type.get("attestation_failure"), Some(&12));
        assert_eq!(summary.by_type.get("cert_expiry"), Some(&1));
        assert_eq!(summary.by_state.get("new"), Some(&12));
        assert_eq!(summary.by_state.get("resolved"), Some(&1));
    }

    #[tokio::test]
    async fn get_summary_filters_by_severity_state_type() {
        let state = state_with_runtime_alerts(4).await;
        // Inject a diversified alert so filtering actually narrows
        let diversified = Alert {
            id: Uuid::parse_str("f0000000-0000-4000-8000-0000000000aa").unwrap(),
            alert_type: crate::models::alert::AlertType::CertExpiry,
            severity: AlertSeverity::Critical,
            description: "critical cert".into(),
            affected_agents: vec!["agent-9".into()],
            state: crate::models::alert::AlertState::Resolved,
            created_timestamp: chrono::Utc::now(),
            acknowledged_timestamp: None,
            assigned_to: None,
            investigation_notes: None,
            root_cause: None,
            resolution: None,
            auto_resolved: false,
            escalation_count: 0,
            sla_window: None,
            source: "test".into(),
            external_ticket_id: None,
            mock: false,
        };
        state.alert_repo.create(&diversified).await.unwrap();

        // severity=warning → only the 4 runtime warnings
        let warning = summary_for(state.clone(), summary_params(Some("warning"), None, None)).await;
        assert_eq!(warning.warnings, 4);
        assert_eq!(warning.critical, 0);
        assert_eq!(warning.by_severity.get("warning"), Some(&4));
        assert!(!warning.by_severity.contains_key("critical"));

        // severity=warning & state=resolved → none (runtime are new)
        let empty = summary_for(
            state.clone(),
            summary_params(Some("warning"), Some("resolved"), None),
        )
        .await;
        assert_eq!(empty.warnings, 0);
        assert!(empty.by_severity.is_empty());

        // type=cert_expiry → only the diversified critical cert alert
        let by_type = summary_for(
            state.clone(),
            summary_params(None, None, Some("cert_expiry")),
        )
        .await;
        assert_eq!(by_type.critical, 1);
        assert_eq!(by_type.by_type.get("cert_expiry"), Some(&1));

        // state=resolved → only the diversified alert
        let by_state = summary_for(state, summary_params(None, Some("resolved"), None)).await;
        assert_eq!(by_state.critical, 1);
        assert_eq!(by_state.by_state.get("resolved"), Some(&1));
    }

    #[tokio::test]
    async fn get_summary_unknown_filter_yields_empty_not_400() {
        let state = state_with_runtime_alerts(3).await;
        let summary =
            summary_for(state, summary_params(Some("no_such_severity"), None, None)).await;
        assert_eq!(summary.critical, 0);
        assert_eq!(summary.warnings, 0);
        assert_eq!(summary.info, 0);
        assert_eq!(summary.active_alerts, 0);
        assert!(summary.by_severity.is_empty());
        assert!(summary.by_type.is_empty());
        assert!(summary.by_state.is_empty());
    }

    #[tokio::test]
    async fn get_summary_ignores_pagination_aliases() {
        let state = state_with_runtime_alerts(12).await;
        // Even with page=2&page_size=1 or per_page=1, totals must reflect the full set
        let with_page = summary_for(
            state.clone(),
            AlertSummaryParams {
                severity: None,
                state: None,
                alert_type: None,
                page: Some(2),
                page_size: Some(1),
                per_page: None,
            },
        )
        .await;
        let with_per_page = summary_for(
            state.clone(),
            AlertSummaryParams {
                severity: None,
                state: None,
                alert_type: None,
                page: None,
                page_size: None,
                per_page: Some(1),
            },
        )
        .await;
        let plain = summary_for(state, summary_params(None, None, None)).await;
        assert_eq!(with_page.warnings, plain.warnings);
        assert_eq!(with_page.by_severity, plain.by_severity);
        assert_eq!(with_per_page.warnings, plain.warnings);
        assert_eq!(with_per_page.by_type, plain.by_type);
    }

    #[tokio::test]
    async fn get_summary_severity_type_state_breakdowns_are_complete() {
        let state = state_with_runtime_alerts(6).await;
        // Add varied states/types
        for (suffix, sev, st, ty) in [
            (
                "aa",
                AlertSeverity::Critical,
                crate::models::alert::AlertState::Acknowledged,
                crate::models::alert::AlertType::PolicyViolation,
            ),
            (
                "ab",
                AlertSeverity::Info,
                crate::models::alert::AlertState::Dismissed,
                crate::models::alert::AlertType::PcrChange,
            ),
        ] {
            let alert = Alert {
                id: Uuid::parse_str(&format!("f0000000-0000-4000-8000-0000000000{suffix}"))
                    .unwrap(),
                alert_type: ty,
                severity: sev,
                description: "varied".into(),
                affected_agents: vec!["agent-x".into()],
                state: st,
                created_timestamp: chrono::Utc::now(),
                acknowledged_timestamp: None,
                assigned_to: None,
                investigation_notes: None,
                root_cause: None,
                resolution: None,
                auto_resolved: false,
                escalation_count: 0,
                sla_window: None,
                source: "test".into(),
                external_ticket_id: None,
                mock: false,
            };
            state.alert_repo.create(&alert).await.unwrap();
        }
        let summary = summary_for(state, summary_params(None, None, None)).await;
        assert_eq!(summary.by_severity.get("critical"), Some(&1));
        assert_eq!(summary.by_severity.get("warning"), Some(&6));
        assert_eq!(summary.by_severity.get("info"), Some(&1));
        assert_eq!(summary.by_type.get("policy_violation"), Some(&1));
        assert_eq!(summary.by_type.get("pcr_change"), Some(&1));
        assert_eq!(summary.by_state.get("acknowledged"), Some(&1));
        assert_eq!(summary.by_state.get("dismissed"), Some(&1));
    }
}
