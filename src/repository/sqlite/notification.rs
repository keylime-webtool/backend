use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::{AssertSqlSafe, Row, SqlitePool};
use uuid::Uuid;

use crate::error::AppResult;
use crate::models::alert::{BulkMarkReadRequest, BulkMarkReadResponse};
use crate::models::notification::{NotificationFilter, NotificationRecord};
use crate::repository::NotificationRepository;

pub struct SqliteNotificationRepository {
    pool: SqlitePool,
}

impl SqliteNotificationRepository {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }
}

fn serialize_enum<T: serde::Serialize>(val: &T) -> String {
    let json = serde_json::to_string(val).unwrap_or_default();
    json.trim_matches('"').to_string()
}

fn parse_enum<T: serde::de::DeserializeOwned>(raw: &str) -> Option<T> {
    let quoted = format!("\"{raw}\"");
    serde_json::from_str(&quoted).ok()
}

fn row_to_record(row: &sqlx::sqlite::SqliteRow) -> Option<NotificationRecord> {
    let keylime_type = parse_enum(row.get::<&str, _>("keylime_type"))?;
    let source_channel = parse_enum(row.get::<&str, _>("source_channel"))?;
    let severity = parse_enum(row.get::<&str, _>("severity"))?;
    let context: Option<String> = row.get("context");
    Some(NotificationRecord {
        id: Uuid::parse_str(row.get::<&str, _>("id")).ok()?,
        keylime_type,
        agent_id: row.get("agent_id"),
        event_id: row.get("event_id"),
        severity_label: row.get("severity_label"),
        context: context.and_then(|c| serde_json::from_str(&c).ok()),
        meta_data: row.get("meta_data"),
        source_channel,
        event_time: row.get("event_time"),
        received_at: row
            .get::<&str, _>("received_at")
            .parse::<DateTime<Utc>>()
            .ok()?,
        signature_valid: row.get::<i32, _>("signature_valid") != 0,
        dedup_key: row.get("dedup_key"),
        read_at: row
            .get::<Option<&str>, _>("read_at")
            .and_then(|ts| ts.parse::<DateTime<Utc>>().ok()),
        severity,
    })
}

#[async_trait]
impl NotificationRepository for SqliteNotificationRepository {
    async fn insert(&self, record: &NotificationRecord) -> AppResult<()> {
        let context = match &record.context {
            Some(value) => Some(serde_json::to_string(value)?),
            None => None,
        };
        sqlx::query(
            "INSERT INTO notifications (id, keylime_type, agent_id, event_id, \
             severity_label, context, meta_data, source_channel, event_time, received_at, \
             signature_valid, dedup_key, read_at, severity) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(record.id.to_string())
        .bind(serialize_enum(&record.keylime_type))
        .bind(&record.agent_id)
        .bind(&record.event_id)
        .bind(&record.severity_label)
        .bind(&context)
        .bind(&record.meta_data)
        .bind(serialize_enum(&record.source_channel))
        .bind(&record.event_time)
        .bind(record.received_at.to_rfc3339())
        .bind(record.signature_valid as i32)
        .bind(&record.dedup_key)
        .bind(record.read_at.map(|t| t.to_rfc3339()))
        .bind(serialize_enum(&record.severity))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get(&self, id: Uuid) -> AppResult<Option<NotificationRecord>> {
        let row = sqlx::query("SELECT * FROM notifications WHERE id = ?")
            .bind(id.to_string())
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.as_ref().and_then(row_to_record))
    }

    async fn find_by_dedup_key(&self, dedup_key: &str) -> AppResult<Option<NotificationRecord>> {
        let row = sqlx::query("SELECT * FROM notifications WHERE dedup_key = ?")
            .bind(dedup_key)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.as_ref().and_then(row_to_record))
    }

    async fn list(&self, filter: &NotificationFilter) -> AppResult<Vec<NotificationRecord>> {
        let (clause, binds) = filter_clause(filter);
        let sql = format!(
            "SELECT * FROM notifications WHERE 1=1{clause} ORDER BY received_at DESC, id DESC"
        );

        // Audited: `sql` is composed solely of static fragments; all
        // filter values are passed through `?` bind parameters below.
        let mut query = sqlx::query(AssertSqlSafe(sql));
        for bind in &binds {
            query = query.bind(bind);
        }

        let rows = query.fetch_all(&self.pool).await?;
        Ok(rows.iter().filter_map(row_to_record).collect())
    }

    async fn mark_read(&self, id: Uuid) -> AppResult<Option<NotificationRecord>> {
        let existing = self.get(id).await?;
        if existing.is_none() {
            return Ok(None);
        }
        sqlx::query("UPDATE notifications SET read_at = ? WHERE id = ?")
            .bind(Utc::now().to_rfc3339())
            .bind(id.to_string())
            .execute(&self.pool)
            .await?;
        self.get(id).await
    }

    async fn count_since(&self, since: DateTime<Utc>) -> AppResult<u64> {
        let row = sqlx::query("SELECT COUNT(*) AS n FROM notifications WHERE received_at >= ?")
            .bind(since.to_rfc3339())
            .fetch_one(&self.pool)
            .await?;
        Ok(row.get::<i64, _>("n") as u64)
    }

    async fn bulk_mark_read(
        &self,
        request: &BulkMarkReadRequest,
    ) -> AppResult<BulkMarkReadResponse> {
        if let Some(ids) = request.ids.as_ref() {
            return self.bulk_mark_read_by_ids(ids).await;
        }
        if request.all {
            let filter = request
                .filter
                .as_ref()
                .map(|f| f.to_storage_filter())
                .unwrap_or_default();
            return self.bulk_mark_read_by_filter(&filter).await;
        }
        Ok(BulkMarkReadResponse {
            updated: 0,
            already_read: 0,
        })
    }

    async fn count_unread(&self) -> AppResult<u64> {
        let row = sqlx::query("SELECT COUNT(*) AS n FROM notifications WHERE read_at IS NULL")
            .fetch_one(&self.pool)
            .await?;
        Ok(row.get::<i64, _>("n") as u64)
    }
}

impl SqliteNotificationRepository {
    async fn bulk_mark_read_by_ids(&self, ids: &[uuid::Uuid]) -> AppResult<BulkMarkReadResponse> {
        if ids.is_empty() {
            return Ok(BulkMarkReadResponse {
                updated: 0,
                already_read: 0,
            });
        }
        let placeholders = ids.iter().map(|_| "?").collect::<Vec<_>>().join(", ");
        let select_sql = format!(
            "SELECT COUNT(*) AS n FROM notifications WHERE id IN ({placeholders}) AND read_at IS NOT NULL"
        );
        // Audited: placeholders are static "?" fragments; ids are bound params.
        let mut query = sqlx::query(AssertSqlSafe(select_sql));
        for id in ids {
            query = query.bind(id.to_string());
        }
        let already_read = query.fetch_one(&self.pool).await?.get::<i64, _>("n") as usize;

        let update_sql = format!(
            "UPDATE notifications SET read_at = ? WHERE id IN ({placeholders}) AND read_at IS NULL"
        );
        let now = Utc::now().to_rfc3339();
        // Audited: same static construction as above.
        let mut query = sqlx::query(AssertSqlSafe(update_sql)).bind(&now);
        for id in ids {
            query = query.bind(id.to_string());
        }
        let result = query.execute(&self.pool).await?;
        let updated = result.rows_affected() as usize;

        Ok(BulkMarkReadResponse {
            updated,
            already_read,
        })
    }

    async fn bulk_mark_read_by_filter(
        &self,
        filter: &NotificationFilter,
    ) -> AppResult<BulkMarkReadResponse> {
        let (clause, binds) = filter_clause(filter);
        let count_sql =
            format!("SELECT COUNT(*) AS n FROM notifications WHERE read_at IS NOT NULL {clause}");
        // Audited: clause is composed solely of static fragments; values bound below.
        let mut query = sqlx::query(AssertSqlSafe(count_sql));
        for bind in &binds {
            query = query.bind(bind);
        }
        let already_read = query.fetch_one(&self.pool).await?.get::<i64, _>("n") as usize;

        let update_sql =
            format!("UPDATE notifications SET read_at = ? WHERE read_at IS NULL {clause}");
        let now = Utc::now().to_rfc3339();
        // Audited: same static construction.
        let mut query = sqlx::query(AssertSqlSafe(update_sql)).bind(&now);
        for bind in &binds {
            query = query.bind(bind);
        }
        let result = query.execute(&self.pool).await?;
        let updated = result.rows_affected() as usize;

        Ok(BulkMarkReadResponse {
            updated,
            already_read,
        })
    }
}

fn filter_clause(filter: &NotificationFilter) -> (String, Vec<String>) {
    let mut clause = String::new();
    let mut binds = Vec::new();
    if let Some(ref agent_id) = filter.agent_id {
        clause.push_str(" AND agent_id = ?");
        binds.push(agent_id.clone());
    }
    if let Some(keylime_type) = filter.keylime_type {
        clause.push_str(" AND keylime_type = ?");
        binds.push(serialize_enum(&keylime_type));
    }
    if let Some(severity) = filter.severity {
        clause.push_str(" AND severity = ?");
        binds.push(serialize_enum(&severity));
    }
    (clause, binds)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::alert::AlertSeverity;
    use crate::models::notification::{KeylimeNotificationType, NotificationSourceChannel};
    use crate::repository::sqlite::test_db;

    fn make_record(id: &str, agent_id: &str) -> NotificationRecord {
        NotificationRecord {
            id: Uuid::parse_str(id).unwrap(),
            keylime_type: KeylimeNotificationType::CommError,
            agent_id: agent_id.into(),
            event_id: Some("qoute_validation.quote_validation".into()),
            severity_label: Some("error".into()),
            context: Some(serde_json::json!({"message": "agent stopped responding"})),
            meta_data: Some("metadata".into()),
            source_channel: NotificationSourceChannel::Webhook,
            event_time: "Thu Dec  3 09:00:00 2026".into(),
            received_at: Utc::now(),
            signature_valid: false,
            dedup_key: format!("dedup-{id}"),
            read_at: None,
            severity: AlertSeverity::Warning,
        }
    }

    #[tokio::test]
    async fn sqlite_roundtrip_all_fields() {
        let db = test_db().await;
        let repo = db.notification_repo();
        let record = make_record("00000000-0000-4000-8000-000000000001", "agent-1");
        repo.insert(&record).await.unwrap();

        let fetched = repo.get(record.id).await.unwrap().unwrap();
        assert_eq!(fetched.agent_id, "agent-1");
        assert_eq!(fetched.keylime_type, KeylimeNotificationType::CommError);
        assert_eq!(fetched.source_channel, NotificationSourceChannel::Webhook);
        assert_eq!(
            fetched.event_id.as_deref(),
            Some("qoute_validation.quote_validation")
        );
        assert_eq!(
            fetched.context.unwrap()["message"],
            "agent stopped responding"
        );
        assert_eq!(fetched.meta_data.as_deref(), Some("metadata"));
        assert_eq!(fetched.event_time, "Thu Dec  3 09:00:00 2026");
        assert!(!fetched.signature_valid);
        assert!(fetched.read_at.is_none());
        assert_eq!(fetched.severity, AlertSeverity::Warning);
    }

    #[tokio::test]
    async fn sqlite_duplicate_dedup_key_fails() {
        let db = test_db().await;
        let repo = db.notification_repo();
        let record = make_record("00000000-0000-4000-8000-000000000001", "agent-1");
        repo.insert(&record).await.unwrap();

        let mut duplicate = record.clone();
        duplicate.id = Uuid::new_v4();
        assert!(repo.insert(&duplicate).await.is_err());
    }

    #[tokio::test]
    async fn sqlite_find_by_dedup_key() {
        let db = test_db().await;
        let repo = db.notification_repo();
        let record = make_record("00000000-0000-4000-8000-000000000001", "agent-1");
        repo.insert(&record).await.unwrap();

        let found = repo.find_by_dedup_key("dedup-00000000-0").await.unwrap();
        assert!(found.is_none());
        let found = repo
            .find_by_dedup_key(&record.dedup_key)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(found.id, record.id);
    }

    #[tokio::test]
    async fn sqlite_mark_read_and_404_case() {
        let db = test_db().await;
        let repo = db.notification_repo();
        let record = make_record("00000000-0000-4000-8000-000000000001", "agent-1");
        repo.insert(&record).await.unwrap();

        let updated = repo.mark_read(record.id).await.unwrap().unwrap();
        assert!(updated.read_at.is_some());

        let reread = repo.get(record.id).await.unwrap().unwrap();
        assert!(reread.read_at.is_some());

        assert!(repo.mark_read(Uuid::nil()).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn sqlite_count_since() {
        let db = test_db().await;
        let repo = db.notification_repo();
        repo.insert(&make_record(
            "00000000-0000-4000-8000-000000000001",
            "agent-1",
        ))
        .await
        .unwrap();

        let future = repo
            .count_since(Utc::now() + chrono::Duration::hours(1))
            .await
            .unwrap();
        assert_eq!(future, 0);

        let past = repo
            .count_since(Utc::now() - chrono::Duration::hours(24))
            .await
            .unwrap();
        assert_eq!(past, 1);
    }

    #[tokio::test]
    async fn sqlite_list_filters_and_orders_descending() {
        let db = test_db().await;
        let repo = db.notification_repo();
        let mut older = make_record("00000000-0000-4000-8000-000000000001", "agent-1");
        older.received_at = Utc::now() - chrono::Duration::minutes(10);
        let mut newer = make_record("00000000-0000-4000-8000-000000000002", "agent-2");
        newer.received_at = Utc::now();
        repo.insert(&older).await.unwrap();
        repo.insert(&newer).await.unwrap();

        let all = repo.list(&NotificationFilter::default()).await.unwrap();
        assert_eq!(all.len(), 2);
        assert!(all[0].received_at > all[1].received_at);

        let filtered = repo
            .list(&NotificationFilter {
                agent_id: Some("agent-1".into()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].agent_id, "agent-1");
    }
}
