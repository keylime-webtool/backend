use std::sync::RwLock;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::error::{AppError, AppResult};
use crate::models::alert::{BulkMarkReadRequest, BulkMarkReadResponse};
use crate::models::notification::{NotificationFilter, NotificationRecord};

/// Persistence for ingested Keylime notification records (FR-096).
#[async_trait]
pub trait NotificationRepository: Send + Sync + 'static {
    /// Insert a new record. Fails when a record with the same
    /// `dedup_key` already exists, so callers can rely on the unique
    /// constraint for dedup.
    async fn insert(&self, record: &NotificationRecord) -> AppResult<()>;
    async fn get(&self, id: Uuid) -> AppResult<Option<NotificationRecord>>;
    async fn find_by_dedup_key(&self, dedup_key: &str) -> AppResult<Option<NotificationRecord>>;
    /// Filtered list ordered by `received_at` descending (newest first).
    async fn list(&self, filter: &NotificationFilter) -> AppResult<Vec<NotificationRecord>>;
    /// Set `read_at` to now; returns the updated record or `None` when
    /// the id is unknown.
    async fn mark_read(&self, id: Uuid) -> AppResult<Option<NotificationRecord>>;
    /// Count records received at or after `since` (24h KPI, FR-001).
    async fn count_since(&self, since: DateTime<Utc>) -> AppResult<u64>;
    /// Bulk mark read (FR-124): idempotent `all` with optional filter
    /// or explicit `ids` list; returns updated vs already_read counts.
    async fn bulk_mark_read(
        &self,
        request: &BulkMarkReadRequest,
    ) -> AppResult<BulkMarkReadResponse>;
    /// Count unread notifications (FR-100 broadcast).
    async fn count_unread(&self) -> AppResult<u64>;
}

pub struct InMemoryNotificationRepository {
    records: RwLock<Vec<NotificationRecord>>,
}

impl InMemoryNotificationRepository {
    pub fn new() -> Self {
        Self {
            records: RwLock::new(Vec::new()),
        }
    }
}

impl Default for InMemoryNotificationRepository {
    fn default() -> Self {
        Self::new()
    }
}

fn matches_filter(record: &NotificationRecord, filter: &NotificationFilter) -> bool {
    if let Some(ref agent_id) = filter.agent_id {
        if &record.agent_id != agent_id {
            return false;
        }
    }
    if let Some(keylime_type) = filter.keylime_type {
        if record.keylime_type != keylime_type {
            return false;
        }
    }
    if let Some(severity) = filter.severity {
        if record.severity != severity {
            return false;
        }
    }
    true
}

#[async_trait]
impl NotificationRepository for InMemoryNotificationRepository {
    async fn insert(&self, record: &NotificationRecord) -> AppResult<()> {
        let mut records = self.records.write().unwrap();
        if records.iter().any(|r| r.dedup_key == record.dedup_key) {
            return Err(AppError::Conflict(format!(
                "notification with dedup key {} already exists",
                record.dedup_key
            )));
        }
        records.push(record.clone());
        Ok(())
    }

    async fn get(&self, id: Uuid) -> AppResult<Option<NotificationRecord>> {
        let records = self.records.read().unwrap();
        Ok(records.iter().find(|r| r.id == id).cloned())
    }

    async fn find_by_dedup_key(&self, dedup_key: &str) -> AppResult<Option<NotificationRecord>> {
        let records = self.records.read().unwrap();
        Ok(records.iter().find(|r| r.dedup_key == dedup_key).cloned())
    }

    async fn list(&self, filter: &NotificationFilter) -> AppResult<Vec<NotificationRecord>> {
        let records = self.records.read().unwrap();
        let mut matching: Vec<NotificationRecord> = records
            .iter()
            .filter(|r| matches_filter(r, filter))
            .cloned()
            .collect();
        matching.sort_by_key(|r| std::cmp::Reverse(r.received_at));
        Ok(matching)
    }

    async fn mark_read(&self, id: Uuid) -> AppResult<Option<NotificationRecord>> {
        let mut records = self.records.write().unwrap();
        let record = records.iter_mut().find(|r| r.id == id);
        match record {
            Some(r) => {
                r.read_at = Some(Utc::now());
                Ok(Some(r.clone()))
            }
            None => Ok(None),
        }
    }

    async fn count_since(&self, since: DateTime<Utc>) -> AppResult<u64> {
        let records = self.records.read().unwrap();
        Ok(records.iter().filter(|r| r.received_at >= since).count() as u64)
    }

    async fn bulk_mark_read(
        &self,
        request: &BulkMarkReadRequest,
    ) -> AppResult<BulkMarkReadResponse> {
        let mut records = self.records.write().unwrap();
        let now = Utc::now();
        let mut updated = 0;
        let mut already_read = 0;

        if let Some(ids) = request.ids.as_ref() {
            for target in ids {
                if let Some(entry) = records.iter_mut().find(|r| &r.id == target) {
                    count_and_mark(entry, now, &mut updated, &mut already_read);
                }
            }
        } else if request.all {
            let storage_filter = request
                .filter
                .as_ref()
                .map(|f| f.to_storage_filter())
                .unwrap_or_default();
            for entry in records
                .iter_mut()
                .filter(|r| matches_filter(r, &storage_filter))
            {
                count_and_mark(entry, now, &mut updated, &mut already_read);
            }
        }

        Ok(BulkMarkReadResponse {
            updated,
            already_read,
        })
    }

    async fn count_unread(&self) -> AppResult<u64> {
        let records = self.records.read().unwrap();
        Ok(records.iter().filter(|r| r.read_at.is_none()).count() as u64)
    }
}

fn count_and_mark(
    record: &mut NotificationRecord,
    now: DateTime<Utc>,
    updated: &mut usize,
    already_read: &mut usize,
) {
    if record.read_at.is_none() {
        record.read_at = Some(now);
        *updated += 1;
    } else {
        *already_read += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::alert::AlertSeverity;
    use crate::models::notification::{KeylimeNotificationType, NotificationSourceChannel};

    fn make_record(id: &str, agent_id: &str, received_at: DateTime<Utc>) -> NotificationRecord {
        NotificationRecord {
            id: Uuid::parse_str(id).unwrap(),
            keylime_type: KeylimeNotificationType::Revocation,
            agent_id: agent_id.into(),
            event_id: Some("event-1".into()),
            severity_label: Some("critical".into()),
            context: None,
            meta_data: None,
            source_channel: NotificationSourceChannel::Zeromq,
            event_time: "Thu Dec  3 09:00:00 2026".into(),
            received_at,
            signature_valid: true,
            dedup_key: format!("dedup-{id}"),
            read_at: None,
            severity: AlertSeverity::Critical,
        }
    }

    fn time(minutes_ago: i64) -> DateTime<Utc> {
        Utc::now() - chrono::Duration::minutes(minutes_ago)
    }

    #[tokio::test]
    async fn insert_and_get_roundtrip() {
        let repo = InMemoryNotificationRepository::new();
        let record = make_record("00000000-0000-4000-8000-000000000001", "agent-1", time(5));
        repo.insert(&record).await.unwrap();

        let fetched = repo
            .get(Uuid::parse_str("00000000-0000-4000-8000-000000000001").unwrap())
            .await
            .unwrap();
        assert!(fetched.is_some());
        assert_eq!(fetched.unwrap().agent_id, "agent-1");
    }

    #[tokio::test]
    async fn duplicate_dedup_key_is_rejected() {
        let repo = InMemoryNotificationRepository::new();
        let mut record = make_record("00000000-0000-4000-8000-000000000001", "agent-1", time(5));
        repo.insert(&record).await.unwrap();

        record.id = Uuid::new_v4();
        let result = repo.insert(&record).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn list_orders_by_received_at_descending() {
        let repo = InMemoryNotificationRepository::new();
        repo.insert(&make_record(
            "00000000-0000-4000-8000-000000000001",
            "agent-1",
            time(30),
        ))
        .await
        .unwrap();
        repo.insert(&make_record(
            "00000000-0000-4000-8000-000000000002",
            "agent-2",
            time(5),
        ))
        .await
        .unwrap();
        repo.insert(&make_record(
            "00000000-0000-4000-8000-000000000003",
            "agent-3",
            time(15),
        ))
        .await
        .unwrap();

        let all = repo.list(&NotificationFilter::default()).await.unwrap();
        let order: Vec<&str> = all.iter().map(|r| r.agent_id.as_str()).collect();
        assert_eq!(order, vec!["agent-2", "agent-3", "agent-1"]);
    }

    #[tokio::test]
    async fn list_filters_by_agent_type_and_severity() {
        let repo = InMemoryNotificationRepository::new();
        let mut warning = make_record("00000000-0000-4000-8000-000000000001", "agent-1", time(5));
        warning.severity = AlertSeverity::Warning;
        warning.severity_label = Some("warning".into());
        repo.insert(&warning).await.unwrap();
        repo.insert(&make_record(
            "00000000-0000-4000-8000-000000000002",
            "agent-2",
            time(4),
        ))
        .await
        .unwrap();

        let by_agent = repo
            .list(&NotificationFilter {
                agent_id: Some("agent-1".into()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(by_agent.len(), 1);

        let by_severity = repo
            .list(&NotificationFilter {
                severity: Some(AlertSeverity::Critical),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(by_severity.len(), 1);
        assert_eq!(by_severity[0].agent_id, "agent-2");

        let by_type = repo
            .list(&NotificationFilter {
                keylime_type: Some(KeylimeNotificationType::CommError),
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(by_type.is_empty());
    }

    #[tokio::test]
    async fn mark_read_sets_timestamp() {
        let repo = InMemoryNotificationRepository::new();
        let id = Uuid::parse_str("00000000-0000-4000-8000-000000000001").unwrap();
        repo.insert(&make_record(
            "00000000-0000-4000-8000-000000000001",
            "agent-1",
            time(5),
        ))
        .await
        .unwrap();

        let updated = repo.mark_read(id).await.unwrap();
        assert!(updated.is_some());
        assert!(updated.unwrap().read_at.is_some());

        let missing = repo.mark_read(Uuid::nil()).await.unwrap();
        assert!(missing.is_none());
    }

    #[tokio::test]
    async fn count_since_only_counts_recent() {
        let repo = InMemoryNotificationRepository::new();
        repo.insert(&make_record(
            "00000000-0000-4000-8000-000000000001",
            "agent-1",
            time(60),
        ))
        .await
        .unwrap();
        repo.insert(&make_record(
            "00000000-0000-4000-8000-000000000002",
            "agent-2",
            time(10),
        ))
        .await
        .unwrap();

        let since_24h = repo
            .count_since(Utc::now() - chrono::Duration::hours(24))
            .await
            .unwrap();
        assert_eq!(since_24h, 2);

        let since_30m = repo
            .count_since(Utc::now() - chrono::Duration::minutes(30))
            .await
            .unwrap();
        assert_eq!(since_30m, 1);
    }
}
