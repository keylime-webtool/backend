use axum::extract::{Path, Query, State};
use axum::Json;
use serde::Deserialize;
use uuid::Uuid;

use crate::api::response::{ApiResponse, PaginatedResponse};
use crate::api::ws;
use crate::error::{AppError, AppResult};
use crate::models::alert::{AlertSeverity, BulkMarkReadRequest, BulkMarkReadResponse};
use crate::models::notification::{
    KeylimeNotificationType, NotificationFilter, NotificationRecord,
};
use crate::state::AppState;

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
    broadcast_unread(&state).await;
    Ok(Json(ApiResponse::ok(record)))
}

/// PUT /api/alerts/notifications/read -- Bulk mark read (FR-124).
///
/// Two exclusive modes:
///   * `ids: [uuid, ...]` — explicit list, non-empty
///   * `all: true` with optional `filter` — same predicate as GET
///
/// Validation returns 400 BAD_REQUEST when both/neither modes are used
/// or `ids` is empty.
pub async fn bulk_mark_read(
    State(state): State<AppState>,
    Json(value): Json<serde_json::Value>,
) -> AppResult<Json<ApiResponse<BulkMarkReadResponse>>> {
    let body: BulkMarkReadRequest =
        serde_json::from_value(value).map_err(|e| AppError::BadRequest(e.to_string()))?;
    body.validate().map_err(AppError::BadRequest)?;

    let result = state.notification_repo.bulk_mark_read(&body).await?;

    broadcast_unread(&state).await;

    Ok(Json(ApiResponse::ok(result)))
}

async fn broadcast_unread(state: &AppState) {
    if let Ok(unread) = state.notification_repo.count_unread().await {
        ws::broadcast_unread_count(state, unread);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::KeylimeConfig;
    use crate::keylime::client::KeylimeClient;
    use crate::models::alert::NotificationFilter as BulkFilter;
    use crate::models::notification::{KeylimeNotificationType, NotificationSourceChannel};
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

    fn bulk_request_ids(ids: Vec<Uuid>) -> BulkMarkReadRequest {
        BulkMarkReadRequest {
            ids: Some(ids),
            all: false,
            filter: None,
        }
    }

    fn bulk_request_all(filter: Option<BulkFilter>) -> BulkMarkReadRequest {
        BulkMarkReadRequest {
            ids: None,
            all: true,
            filter,
        }
    }

    fn make_notification(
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
            source_channel: NotificationSourceChannel::Zeromq,
            event_time: "Thu Dec  3 09:00:00 2026".into(),
            received_at,
            signature_valid: true,
            dedup_key: format!("dedup-{id}"),
            read_at: None,
            severity,
        }
    }

    async fn state_with_many_notifications(total: usize) -> AppState {
        let state = test_state();
        for idx in 0..total {
            let id = format!("00000000-0000-4000-8000-{:012}", idx);
            let agent = if idx % 2 == 0 { "agent-1" } else { "agent-2" };
            let severity = if idx % 3 == 0 {
                AlertSeverity::Critical
            } else {
                AlertSeverity::Info
            };
            let keylime_type = if idx % 2 == 0 {
                KeylimeNotificationType::Revocation
            } else {
                KeylimeNotificationType::CommError
            };
            let record = make_notification(
                &id,
                agent,
                keylime_type,
                severity,
                chrono::Utc::now() - chrono::Duration::minutes(idx as i64),
            );
            state.notification_repo.insert(&record).await.unwrap();
        }
        state
    }

    #[test]
    fn bulk_request_validation_rejects_both_modes() {
        let req = BulkMarkReadRequest {
            ids: Some(vec![Uuid::nil()]),
            all: true,
            filter: None,
        };
        assert!(req.validate().is_err());
    }

    #[test]
    fn bulk_request_validation_rejects_neither_mode() {
        let req = BulkMarkReadRequest {
            ids: None,
            all: false,
            filter: None,
        };
        assert!(req.validate().is_err());
    }

    #[test]
    fn bulk_request_validation_rejects_empty_ids() {
        let req = BulkMarkReadRequest {
            ids: Some(vec![]),
            all: false,
            filter: None,
        };
        assert!(req.validate().is_err());
    }

    #[test]
    fn bulk_request_validation_rejects_filter_without_all() {
        let req = BulkMarkReadRequest {
            ids: None,
            all: false,
            filter: Some(BulkFilter::default()),
        };
        assert!(req.validate().is_err());
    }

    #[test]
    fn bulk_request_validation_accepts_ids_mode() {
        let req = bulk_request_ids(vec![Uuid::nil()]);
        assert!(req.validate().is_ok());
    }

    #[test]
    fn bulk_request_validation_accepts_all_mode() {
        let req = bulk_request_all(None);
        assert!(req.validate().is_ok());
    }

    #[test]
    fn bulk_request_validation_accepts_all_with_filter() {
        let req = bulk_request_all(Some(BulkFilter {
            severity: Some(AlertSeverity::Critical),
            ..Default::default()
        }));
        assert!(req.validate().is_ok());
    }

    #[tokio::test]
    async fn bulk_mark_read_by_ids_updates_only_requested() {
        let state = test_state();
        let id1 = Uuid::parse_str("00000000-0000-4000-8000-000000000001").unwrap();
        let now = chrono::Utc::now();
        state
            .notification_repo
            .insert(&make_notification(
                "00000000-0000-4000-8000-000000000001",
                "agent-1",
                KeylimeNotificationType::Revocation,
                AlertSeverity::Critical,
                now,
            ))
            .await
            .unwrap();
        state
            .notification_repo
            .insert(&make_notification(
                "00000000-0000-4000-8000-000000000002",
                "agent-2",
                KeylimeNotificationType::CommError,
                AlertSeverity::Warning,
                now,
            ))
            .await
            .unwrap();

        let req = bulk_request_ids(vec![id1]);
        let resp = state.notification_repo.bulk_mark_read(&req).await.unwrap();
        assert_eq!(resp.updated, 1);
        assert_eq!(resp.already_read, 0);

        let unread = state.notification_repo.count_unread().await.unwrap();
        assert_eq!(unread, 1);
    }

    #[tokio::test]
    async fn bulk_mark_read_is_idempotent() {
        let state = test_state();
        let id = Uuid::parse_str("00000000-0000-4000-8000-000000000001").unwrap();
        state
            .notification_repo
            .insert(&make_notification(
                "00000000-0000-4000-8000-000000000001",
                "agent-1",
                KeylimeNotificationType::Revocation,
                AlertSeverity::Critical,
                chrono::Utc::now(),
            ))
            .await
            .unwrap();

        let req = bulk_request_ids(vec![id]);
        let first = state.notification_repo.bulk_mark_read(&req).await.unwrap();
        assert_eq!(first.updated, 1);
        assert_eq!(first.already_read, 0);

        let second = state.notification_repo.bulk_mark_read(&req).await.unwrap();
        assert_eq!(second.updated, 0);
        assert_eq!(second.already_read, 1);
    }

    #[tokio::test]
    async fn bulk_mark_read_all_covers_pages() {
        let state = state_with_many_notifications(48).await;
        let req = bulk_request_all(None);
        let resp = state.notification_repo.bulk_mark_read(&req).await.unwrap();
        assert_eq!(resp.updated, 48);
        assert_eq!(resp.already_read, 0);

        let unread = state.notification_repo.count_unread().await.unwrap();
        assert_eq!(unread, 0);
    }

    #[tokio::test]
    async fn bulk_mark_read_all_with_filter_scoped() {
        let state = state_with_many_notifications(48).await;
        let filter = BulkFilter {
            severity: Some(AlertSeverity::Critical),
            ..Default::default()
        };
        let req = bulk_request_all(Some(filter));
        let resp = state.notification_repo.bulk_mark_read(&req).await.unwrap();
        // 48 total, every 3rd is Critical → 16
        assert_eq!(resp.updated, 16);
        assert_eq!(resp.already_read, 0);

        let unread = state.notification_repo.count_unread().await.unwrap();
        assert_eq!(unread, 32);
    }

    #[tokio::test]
    async fn bulk_handler_validates_and_returns_400() {
        let state = test_state();
        let bad = BulkMarkReadRequest {
            ids: Some(vec![]),
            all: false,
            filter: None,
        };
        let value = serde_json::to_value(bad).unwrap();
        let result = bulk_mark_read(State(state), Json(value)).await;
        assert!(matches!(result, Err(AppError::BadRequest(_))));
    }

    #[tokio::test]
    async fn bulk_handler_broadcasts_unread_count() {
        let state = test_state();
        let mut rx = state.events().subscribe();
        state
            .notification_repo
            .insert(&make_notification(
                "00000000-0000-4000-8000-000000000001",
                "agent-1",
                KeylimeNotificationType::Revocation,
                AlertSeverity::Critical,
                chrono::Utc::now(),
            ))
            .await
            .unwrap();

        let req = bulk_request_all(None);
        let value = serde_json::to_value(req).unwrap();
        let _ = bulk_mark_read(State(state.clone()), Json(value))
            .await
            .unwrap();

        let event = rx.recv().await.unwrap();
        assert_eq!(
            event.channel,
            crate::api::events::EventChannel::Notifications
        );
        assert_eq!(event.message["type"], "notifications.unread_count");
        assert_eq!(event.message["data"]["unread_count"], 0);
    }
}
