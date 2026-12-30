use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::{QueryBuilder, Row, Sqlite, SqlitePool};
use uuid::Uuid;

use crate::api::response::PaginatedResponse;
use crate::error::{AppError, AppResult};
use crate::models::attestation::{
    AttestationFailure, AttestationResult, CorrelatedIncident, FailureResultFilter, FailureType,
    Incident, PipelineResult, TimelineBucket,
};
use crate::repository::attestation::{FailureFilter, IncidentFilter};
use crate::repository::AttestationRepository;

pub struct SqliteAttestationRepository {
    pool: SqlitePool,
}

impl SqliteAttestationRepository {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }
}

fn parse_enum<T: serde::de::DeserializeOwned>(raw: &str) -> T {
    let quoted = format!("\"{raw}\"");
    serde_json::from_str(&quoted).unwrap_or_else(|_| {
        panic!("failed to deserialize enum value: {raw}");
    })
}

fn serialize_enum<T: serde::Serialize>(val: &T) -> String {
    let json = serde_json::to_string(val).expect("enum serialization");
    json.trim_matches('"').to_string()
}

fn row_to_attestation_result(row: &sqlx::sqlite::SqliteRow) -> AttestationResult {
    AttestationResult {
        id: Uuid::parse_str(row.get::<&str, _>("id")).expect("valid uuid"),
        agent_id: Uuid::parse_str(row.get::<&str, _>("agent_id")).expect("valid uuid"),
        timestamp: row
            .get::<&str, _>("timestamp")
            .parse::<DateTime<Utc>>()
            .expect("valid timestamp"),
        success: row.get::<i32, _>("success") != 0,
        failure_type: row
            .get::<Option<&str>, _>("failure_type")
            .map(parse_enum::<FailureType>),
        failure_reason: row.get("failure_reason"),
        latency_ms: row.get::<i64, _>("latency_ms") as u64,
        verifier_id: row.get("verifier_id"),
    }
}

fn row_to_incident(row: &sqlx::sqlite::SqliteRow) -> Incident {
    // Backward compatibility: older DB rows may have only the legacy columns
    // (failure_ids, suggested_root_cause). New columns are optional and fall
    // back to defaults when missing or NULL.
    let severity = row
        .try_get::<Option<String>, _>("severity")
        .ok()
        .flatten()
        .unwrap_or_else(|| "high".to_string());

    let affected_agents: Vec<String> = row
        .try_get::<Option<String>, _>("affected_agents")
        .ok()
        .flatten()
        .and_then(|json| serde_json::from_str(&json).ok())
        .or_else(|| {
            row.try_get::<Option<String>, _>("failure_ids")
                .ok()
                .flatten()
                .and_then(|json| {
                    serde_json::from_str::<Vec<Uuid>>(&json)
                        .ok()
                        .map(|ids| ids.into_iter().map(|id| id.to_string()).collect())
                })
        })
        .unwrap_or_default();

    let failure_type = row
        .try_get::<Option<String>, _>("failure_type")
        .ok()
        .flatten()
        .map(|raw| parse_enum::<FailureType>(&raw))
        .unwrap_or(FailureType::Unknown);

    let created_at = row
        .get::<&str, _>("created_at")
        .parse::<DateTime<Utc>>()
        .expect("valid timestamp");

    let updated_at = row
        .try_get::<Option<String>, _>("updated_at")
        .ok()
        .flatten()
        .and_then(|raw| raw.parse::<DateTime<Utc>>().ok())
        .unwrap_or(created_at);

    let failure_count = row
        .try_get::<Option<i64>, _>("failure_count")
        .ok()
        .flatten()
        .map(|count| count as usize)
        .unwrap_or_else(|| {
            row.try_get::<Option<String>, _>("failure_ids")
                .ok()
                .flatten()
                .and_then(|json| serde_json::from_str::<Vec<Uuid>>(&json).ok())
                .map(|ids| ids.len().max(1))
                .unwrap_or(1)
        });

    let root_cause = row
        .try_get::<Option<String>, _>("root_cause")
        .ok()
        .flatten()
        .or_else(|| {
            row.try_get::<Option<String>, _>("suggested_root_cause")
                .ok()
                .flatten()
        });

    let recommended_action = row
        .try_get::<Option<String>, _>("recommended_action")
        .ok()
        .flatten();
    let audit_link = row
        .try_get::<Option<String>, _>("audit_link")
        .ok()
        .flatten();
    let status = row
        .try_get::<Option<String>, _>("status")
        .ok()
        .flatten()
        .unwrap_or_else(|| "open".to_string());

    // No orphan column yet (backward compat); when present, honor it.
    let orphan = row
        .try_get::<Option<i64>, _>("orphan")
        .ok()
        .flatten()
        .map(|value| value != 0)
        .unwrap_or(false);

    Incident {
        id: Uuid::parse_str(row.get::<&str, _>("id")).expect("valid uuid"),
        correlation_type: parse_enum(row.get::<&str, _>("correlation_type")),
        severity,
        affected_agents,
        failure_type,
        created_at,
        updated_at,
        failure_count,
        root_cause,
        recommended_action,
        audit_link,
        status,
        orphan,
    }
}

#[allow(dead_code)]
fn row_to_legacy_incident(row: &sqlx::sqlite::SqliteRow) -> CorrelatedIncident {
    let failure_ids_json: String = row.get("failure_ids");
    let failure_ids: Vec<Uuid> = serde_json::from_str(&failure_ids_json).unwrap_or_default();

    CorrelatedIncident {
        id: Uuid::parse_str(row.get::<&str, _>("id")).expect("valid uuid"),
        failure_ids,
        correlation_type: parse_enum(row.get::<&str, _>("correlation_type")),
        suggested_root_cause: row.get("suggested_root_cause"),
        recommended_action: row.get("recommended_action"),
        created_at: row
            .get::<&str, _>("created_at")
            .parse::<DateTime<Utc>>()
            .expect("valid timestamp"),
    }
}

/// Shared `WHERE` binds for the failure count and page queries: every
/// filter value is bound as a parameter, never interpolated (FR-112).
fn bind_failure_where(builder: &mut QueryBuilder<Sqlite>, filter: &FailureFilter) {
    builder.push(" AND timestamp >= ");
    builder.push_bind(filter.start.to_rfc3339());
    builder.push(" AND timestamp <= ");
    builder.push_bind(filter.end.to_rfc3339());
    match filter.result {
        Some(FailureResultFilter::Failed) => {
            builder.push(" AND (failure_type IS NULL OR failure_type != 'TIMEOUT')");
        }
        Some(FailureResultFilter::TimedOut) => {
            builder.push(" AND failure_type = 'TIMEOUT'");
        }
        None => {}
    }
}

fn failure_count_query(filter: &FailureFilter) -> QueryBuilder<Sqlite> {
    let mut builder =
        QueryBuilder::new("SELECT COUNT(*) FROM attestation_results WHERE success = 0");
    bind_failure_where(&mut builder, filter);
    builder
}

fn failure_page_query(filter: &FailureFilter) -> QueryBuilder<Sqlite> {
    let mut builder = QueryBuilder::new(
        "SELECT id, agent_id, timestamp, success, failure_type, failure_reason, \
         latency_ms, verifier_id FROM attestation_results WHERE success = 0",
    );
    bind_failure_where(&mut builder, filter);
    builder.push(" ORDER BY timestamp DESC, id ASC LIMIT ");
    builder.push_bind(filter.served_page_size() as i64);
    builder.push(" OFFSET ");
    builder.push_bind(filter.offset() as i64);
    builder
}

/// Shared `WHERE` binds for the incident count and page queries (FR-122).
fn bind_incident_where(builder: &mut QueryBuilder<Sqlite>, filter: &IncidentFilter) {
    if let Some(correlation_type) = filter.correlation_type {
        builder.push(" AND correlation_type = ");
        builder.push_bind(serialize_enum(&correlation_type));
    }
}

fn incident_count_query(filter: &IncidentFilter) -> QueryBuilder<Sqlite> {
    let mut builder = QueryBuilder::new("SELECT COUNT(*) FROM correlated_incidents WHERE 1=1");
    bind_incident_where(&mut builder, filter);
    builder
}

fn incident_page_query(filter: &IncidentFilter) -> QueryBuilder<Sqlite> {
    let mut builder = QueryBuilder::new("SELECT * FROM correlated_incidents WHERE 1=1");
    bind_incident_where(&mut builder, filter);
    builder.push(" ORDER BY created_at DESC, id ASC LIMIT ");
    builder.push_bind(filter.served_page_size() as i64);
    builder.push(" OFFSET ");
    builder.push_bind(filter.offset() as i64);
    builder
}

#[async_trait]
impl AttestationRepository for SqliteAttestationRepository {
    async fn store_result(&self, result: &AttestationResult) -> AppResult<()> {
        let failure_type = result.failure_type.as_ref().map(serialize_enum);

        sqlx::query(
            "INSERT INTO attestation_results (id, agent_id, timestamp, success, failure_type, \
             failure_reason, latency_ms, verifier_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(result.id.to_string())
        .bind(result.agent_id.to_string())
        .bind(result.timestamp.to_rfc3339())
        .bind(result.success as i32)
        .bind(&failure_type)
        .bind(&result.failure_reason)
        .bind(result.latency_ms as i64)
        .bind(&result.verifier_id)
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    async fn query_timeline(
        &self,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        total_successful: u64,
        total_failed: u64,
        total_timed_out: u64,
    ) -> AppResult<Vec<TimelineBucket>> {
        let rows = sqlx::query(
            "SELECT strftime('%Y-%m-%dT%H:00:00+00:00', timestamp) AS hour, \
             SUM(CASE WHEN success = 1 THEN 1 ELSE 0 END) AS successful, \
             SUM(CASE WHEN success = 0 AND (failure_type IS NULL OR failure_type != 'TIMEOUT') \
                 THEN 1 ELSE 0 END) AS failed, \
             SUM(CASE WHEN success = 0 AND failure_type = 'TIMEOUT' \
                 THEN 1 ELSE 0 END) AS timed_out \
             FROM attestation_results \
             WHERE timestamp >= ? AND timestamp <= ? \
             GROUP BY strftime('%Y-%m-%dT%H:00:00+00:00', timestamp) \
             ORDER BY hour ASC",
        )
        .bind(start.to_rfc3339())
        .bind(end.to_rfc3339())
        .fetch_all(&self.pool)
        .await?;

        if rows.is_empty() {
            let fallback = crate::repository::FallbackAttestationRepository::new();
            return fallback
                .query_timeline(start, end, total_successful, total_failed, total_timed_out)
                .await;
        }

        Ok(rows
            .iter()
            .map(|row| {
                let hour_str: &str = row.get("hour");
                TimelineBucket {
                    hour: hour_str
                        .parse::<DateTime<Utc>>()
                        .expect("valid hour timestamp"),
                    successful: row.get::<i64, _>("successful") as u64,
                    failed: row.get::<i64, _>("failed") as u64,
                    timed_out: row.get::<i64, _>("timed_out") as u64,
                }
            })
            .collect())
    }

    async fn get_pipeline(&self, _agent_id: Uuid) -> AppResult<Vec<PipelineResult>> {
        Err(AppError::Internal("not implemented".into()))
    }

    async fn list_failures(
        &self,
        filter: FailureFilter,
    ) -> AppResult<PaginatedResponse<AttestationFailure>> {
        let mut count_builder = failure_count_query(&filter);
        let total_items: i64 = count_builder
            .build_query_scalar()
            .fetch_one(&self.pool)
            .await?;

        let mut page_builder = failure_page_query(&filter);
        let rows: Vec<sqlx::sqlite::SqliteRow> = page_builder.build().fetch_all(&self.pool).await?;
        let items = rows
            .iter()
            .map(row_to_attestation_result)
            .map(|result| AttestationFailure::from(&result))
            .collect();

        Ok(filter.paginated(items, total_items.max(0) as u64))
    }

    async fn list_failure_results(
        &self,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> AppResult<Vec<AttestationResult>> {
        let rows = sqlx::query(
            "SELECT * FROM attestation_results WHERE success = 0 \
             AND timestamp >= ? AND timestamp <= ? ORDER BY timestamp DESC, id ASC",
        )
        .bind(start.to_rfc3339())
        .bind(end.to_rfc3339())
        .fetch_all(&self.pool)
        .await?;

        Ok(rows.iter().map(row_to_attestation_result).collect())
    }

    async fn correlate_incidents(
        &self,
        filter: IncidentFilter,
    ) -> AppResult<PaginatedResponse<Incident>> {
        let mut count_builder = incident_count_query(&filter);
        let total_items: i64 = count_builder
            .build_query_scalar()
            .fetch_one(&self.pool)
            .await?;

        let mut page_builder = incident_page_query(&filter);
        let rows: Vec<sqlx::sqlite::SqliteRow> = page_builder.build().fetch_all(&self.pool).await?;
        let items = rows.iter().map(row_to_incident).collect();

        Ok(filter.paginated(items, total_items.max(0) as u64))
    }

    async fn get_incident(&self, id: Uuid) -> AppResult<Option<Incident>> {
        let row = sqlx::query("SELECT * FROM correlated_incidents WHERE id = ?")
            .bind(id.to_string())
            .fetch_optional(&self.pool)
            .await?;

        Ok(row.as_ref().map(row_to_incident))
    }

    async fn query_counts(
        &self,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> AppResult<(u64, u64, u64)> {
        let row = sqlx::query(
            "SELECT \
             SUM(CASE WHEN success = 1 THEN 1 ELSE 0 END) AS successful, \
             SUM(CASE WHEN success = 0 AND (failure_type IS NULL OR failure_type != 'TIMEOUT') \
                 THEN 1 ELSE 0 END) AS failed, \
             SUM(CASE WHEN success = 0 AND failure_type = 'TIMEOUT' \
                 THEN 1 ELSE 0 END) AS timed_out \
             FROM attestation_results \
             WHERE timestamp >= ? AND timestamp <= ?",
        )
        .bind(start.to_rfc3339())
        .bind(end.to_rfc3339())
        .fetch_one(&self.pool)
        .await?;

        let successful = row.get::<Option<i64>, _>("successful").unwrap_or(0) as u64;
        let failed = row.get::<Option<i64>, _>("failed").unwrap_or(0) as u64;
        let timed_out = row.get::<Option<i64>, _>("timed_out").unwrap_or(0) as u64;
        Ok((successful, failed, timed_out))
    }

    async fn count_agent_failures(
        &self,
        agent_id: Uuid,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> AppResult<u64> {
        let row = sqlx::query(
            "SELECT COUNT(*) AS cnt FROM attestation_results \
             WHERE agent_id = ? AND success = 0 AND timestamp >= ? AND timestamp <= ?",
        )
        .bind(agent_id.to_string())
        .bind(start.to_rfc3339())
        .bind(end.to_rfc3339())
        .fetch_one(&self.pool)
        .await?;

        Ok(row.get::<i64, _>("cnt") as u64)
    }

    async fn seed_if_empty(&self) {
        let count: Result<(i64,), _> = sqlx::query_as("SELECT COUNT(*) FROM correlated_incidents")
            .fetch_one(&self.pool)
            .await;
        match count {
            Ok((0,)) => {
                tracing::info!("seeding correlated_incidents table with mock data");
                for incident in crate::repository::attestation::mock_incidents(200) {
                    if let Err(e) = self.insert_incident(&incident).await {
                        tracing::warn!("failed to seed incident {}: {e}", incident.id);
                    }
                }
            }
            Ok(_) => {}
            Err(e) => tracing::warn!("failed to check incidents count for seeding: {e}"),
        }
    }
}

impl SqliteAttestationRepository {
    async fn insert_incident(&self, incident: &Incident) -> AppResult<()> {
        let affected_agents_json =
            serde_json::to_string(&incident.affected_agents).unwrap_or_else(|_| "[]".into());
        let failure_type = serialize_enum(&incident.failure_type);
        let correlation_type = serialize_enum(&incident.correlation_type);
        sqlx::query(
            "INSERT INTO correlated_incidents (id, correlation_type, severity, \
             affected_agents, failure_type, created_at, updated_at, failure_count, \
             root_cause, recommended_action, audit_link, status) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(incident.id.to_string())
        .bind(correlation_type)
        .bind(&incident.severity)
        .bind(&affected_agents_json)
        .bind(failure_type)
        .bind(incident.created_at.to_rfc3339())
        .bind(incident.updated_at.to_rfc3339())
        .bind(incident.failure_count as i64)
        .bind(&incident.root_cause)
        .bind(&incident.recommended_action)
        .bind(&incident.audit_link)
        .bind(&incident.status)
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::attestation::CorrelationType;
    use crate::repository::sqlite::test_db;
    use chrono::Duration;

    fn make_result(success: bool) -> AttestationResult {
        AttestationResult {
            id: Uuid::new_v4(),
            agent_id: Uuid::new_v4(),
            timestamp: Utc::now(),
            success,
            failure_type: if success {
                None
            } else {
                Some(FailureType::QuoteInvalid)
            },
            failure_reason: if success {
                None
            } else {
                Some("invalid quote".into())
            },
            latency_ms: 42,
            verifier_id: "verifier-1".into(),
        }
    }

    #[tokio::test]
    async fn sqlite_store_and_list_failures() {
        let db = test_db().await;
        let repo = db.attestation_repo();

        repo.store_result(&make_result(true)).await.unwrap();
        repo.store_result(&make_result(false)).await.unwrap();
        repo.store_result(&make_result(false)).await.unwrap();

        let start = Utc::now() - Duration::hours(1);
        let end = Utc::now() + Duration::hours(1);
        let page = repo
            .list_failures(FailureFilter::new(start, end))
            .await
            .unwrap();
        assert_eq!(page.items.len(), 2);
        assert_eq!(page.total_items, 2);
        assert_eq!(page.total_pages, 1);
    }

    #[tokio::test]
    async fn sqlite_list_failures_paginates_with_limit_offset() {
        let db = test_db().await;
        let repo = db.attestation_repo();
        let now = Utc::now();
        for i in 0..33 {
            let mut failed = make_result(false);
            failed.timestamp = now - Duration::minutes(i);
            repo.store_result(&failed).await.unwrap();
        }
        for _ in 0..4 {
            repo.store_result(&make_timeout_result()).await.unwrap();
        }

        let start = now - Duration::hours(1);
        let end = now + Duration::hours(1);

        let mut filter = FailureFilter::new(start, end);
        filter.result = Some(FailureResultFilter::Failed);
        let page = repo.list_failures(filter.clone()).await.unwrap();
        assert_eq!(page.items.len(), 5);
        assert_eq!(page.total_items, 33);
        assert_eq!(page.total_pages, 7);

        filter.page = 2;
        let page = repo.list_failures(filter.clone()).await.unwrap();
        assert_eq!(page.items.len(), 5);
        assert_eq!(page.total_items, 33);

        filter.page = 99;
        let page = repo.list_failures(filter).await.unwrap();
        assert!(page.items.is_empty());
        assert_eq!(page.total_items, 33);
        assert_eq!(page.total_pages, 7);
    }

    #[tokio::test]
    async fn sqlite_query_timeline_with_data() {
        let db = test_db().await;
        let repo = db.attestation_repo();

        for _ in 0..5 {
            repo.store_result(&make_result(true)).await.unwrap();
        }
        for _ in 0..2 {
            repo.store_result(&make_result(false)).await.unwrap();
        }

        let start = Utc::now() - Duration::hours(1);
        let end = Utc::now() + Duration::hours(1);
        let buckets = repo.query_timeline(start, end, 0, 0, 0).await.unwrap();

        assert!(!buckets.is_empty());
        let total_success: u64 = buckets.iter().map(|b| b.successful).sum();
        let total_failed: u64 = buckets.iter().map(|b| b.failed).sum();
        assert_eq!(total_success, 5);
        assert_eq!(total_failed, 2);
    }

    #[tokio::test]
    async fn sqlite_query_timeline_falls_back_when_empty() {
        let db = test_db().await;
        let repo = db.attestation_repo();

        let start = Utc::now() - Duration::hours(24);
        let end = Utc::now();
        let buckets = repo.query_timeline(start, end, 100, 10, 0).await.unwrap();

        assert_eq!(buckets.len(), 24);
        let total_success: u64 = buckets.iter().map(|b| b.successful).sum();
        assert_eq!(total_success, 100);
    }

    #[tokio::test]
    async fn sqlite_store_and_get_incident() {
        let db = test_db().await;
        let repo = db.attestation_repo();

        let incident_id = Uuid::new_v4();
        let affected_agents = vec!["agent-1".to_string(), "agent-2".to_string()];
        let affected_agents_json = serde_json::to_string(&affected_agents).unwrap();
        let created_at = Utc::now();
        let updated_at = created_at;

        sqlx::query(
            "INSERT INTO correlated_incidents (id, correlation_type, severity, \
             affected_agents, failure_type, created_at, updated_at, failure_count, \
             root_cause, recommended_action, audit_link, status) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(incident_id.to_string())
        .bind("temporal")
        .bind("high")
        .bind(&affected_agents_json)
        .bind("QUOTE_INVALID")
        .bind(created_at.to_rfc3339())
        .bind(updated_at.to_rfc3339())
        .bind(2_i64)
        .bind("clock drift")
        .bind("sync NTP")
        .bind(Option::<String>::None)
        .bind("open")
        .execute(&db.pool)
        .await
        .unwrap();

        let incident = repo.get_incident(incident_id).await.unwrap().unwrap();
        assert_eq!(incident.affected_agents.len(), 2);
        assert_eq!(incident.correlation_type, CorrelationType::Temporal);
        assert_eq!(incident.root_cause.as_deref(), Some("clock drift"));
        assert_eq!(incident.failure_count, 2);
        assert_eq!(incident.failure_type, FailureType::QuoteInvalid);
    }

    #[tokio::test]
    async fn sqlite_correlate_incidents_returns_multiple() {
        let db = test_db().await;
        let repo = db.attestation_repo();

        for (i, cause) in ["clock drift", "network partition"].iter().enumerate() {
            let incident_id = Uuid::new_v4();
            let created_at = (Utc::now() + Duration::seconds(i as i64)).to_rfc3339();
            let affected_agents = serde_json::to_string(&vec![format!("agent-{}", i)]).unwrap();

            sqlx::query(
                "INSERT INTO correlated_incidents (id, correlation_type, severity, \
                 affected_agents, failure_type, created_at, updated_at, failure_count, \
                 root_cause, recommended_action, status) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(incident_id.to_string())
            .bind("temporal")
            .bind("high")
            .bind(&affected_agents)
            .bind("QUOTE_INVALID")
            .bind(&created_at)
            .bind(&created_at)
            .bind(1_i64)
            .bind(*cause)
            .bind("investigate")
            .bind("open")
            .execute(&db.pool)
            .await
            .unwrap();
        }

        let page = repo
            .correlate_incidents(IncidentFilter::new())
            .await
            .unwrap();
        assert_eq!(page.items.len(), 2);
        assert_eq!(page.total_items, 2);
        assert_eq!(
            page.items[0].root_cause.as_deref(),
            Some("network partition"),
            "should be ordered by created_at DESC"
        );
    }

    #[tokio::test]
    async fn sqlite_correlate_incidents_paginates_and_filters_by_correlation_type() {
        let db = test_db().await;
        let repo = db.attestation_repo();
        let now = Utc::now();
        for i in 0..33 {
            let incident_id = Uuid::new_v4();
            let created_at = (now - Duration::minutes(i)).to_rfc3339();
            let affected_agents = serde_json::to_string(&vec![format!("agent-{}", i)]).unwrap();
            sqlx::query(
                "INSERT INTO correlated_incidents (id, correlation_type, severity, \
                 affected_agents, failure_type, created_at, updated_at, failure_count, status) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(incident_id.to_string())
            .bind("temporal")
            .bind("high")
            .bind(&affected_agents)
            .bind("QUOTE_INVALID")
            .bind(&created_at)
            .bind(&created_at)
            .bind(1_i64)
            .bind("open")
            .execute(&db.pool)
            .await
            .unwrap();
        }
        for i in 33..40 {
            let incident_id = Uuid::new_v4();
            let created_at = (now - Duration::minutes(i)).to_rfc3339();
            let affected_agents = serde_json::to_string(&vec![format!("agent-{}", i)]).unwrap();
            sqlx::query(
                "INSERT INTO correlated_incidents (id, correlation_type, severity, \
                 affected_agents, failure_type, created_at, updated_at, failure_count, status) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(incident_id.to_string())
            .bind("causal")
            .bind("high")
            .bind(&affected_agents)
            .bind("QUOTE_INVALID")
            .bind(&created_at)
            .bind(&created_at)
            .bind(1_i64)
            .bind("open")
            .execute(&db.pool)
            .await
            .unwrap();
        }

        let mut filter = IncidentFilter::new();
        filter.correlation_type = Some(CorrelationType::Temporal);
        filter.page_size = 25;
        filter.max_page_size = 25;
        let page = repo.correlate_incidents(filter.clone()).await.unwrap();
        assert_eq!(page.items.len(), 25);
        assert_eq!(page.total_items, 33);
        assert_eq!(page.total_pages, 2);
        assert!(page
            .items
            .iter()
            .all(|inc| inc.correlation_type == CorrelationType::Temporal));

        filter.page = 2;
        let page = repo.correlate_incidents(filter.clone()).await.unwrap();
        assert_eq!(page.items.len(), 8);
        assert_eq!(page.total_items, 33);

        filter.page = 99;
        let page = repo.correlate_incidents(filter).await.unwrap();
        assert!(page.items.is_empty());
        assert_eq!(page.total_items, 33);
        assert_eq!(page.total_pages, 2);
    }

    #[tokio::test]
    async fn sqlite_correlate_incidents_clamps_page_size_and_beyond_last() {
        let db = test_db().await;
        let repo = db.attestation_repo();
        for i in 0..15 {
            let incident_id = Uuid::new_v4();
            let created_at = (Utc::now() - Duration::minutes(i)).to_rfc3339();
            let affected_agents = serde_json::to_string(&vec![format!("agent-{}", i)]).unwrap();
            sqlx::query(
                "INSERT INTO correlated_incidents (id, correlation_type, severity, \
                 affected_agents, failure_type, created_at, updated_at, failure_count, status) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(incident_id.to_string())
            .bind("temporal")
            .bind("high")
            .bind(&affected_agents)
            .bind("QUOTE_INVALID")
            .bind(&created_at)
            .bind(&created_at)
            .bind(1_i64)
            .bind("open")
            .execute(&db.pool)
            .await
            .unwrap();
        }

        let mut filter = IncidentFilter::new();
        filter.page_size = 5_000;
        filter.max_page_size = 10;
        let page = repo.correlate_incidents(filter).await.unwrap();
        assert_eq!(page.page_size, 10);
        assert_eq!(page.items.len(), 10);
        assert_eq!(page.total_items, 15);
        assert_eq!(page.total_pages, 2);
    }

    #[tokio::test]
    async fn sqlite_correlate_incidents_ordering_is_stable_across_pages() {
        let db = test_db().await;
        let repo = db.attestation_repo();
        let timestamp = Utc::now();
        let mut ids = Vec::new();
        for _ in 0..6 {
            let incident_id = Uuid::new_v4();
            ids.push(incident_id);
            let affected_agents = serde_json::to_string(&vec!["agent-1"]).unwrap();
            sqlx::query(
                "INSERT INTO correlated_incidents (id, correlation_type, severity, \
                 affected_agents, failure_type, created_at, updated_at, failure_count, status) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(incident_id.to_string())
            .bind("temporal")
            .bind("high")
            .bind(&affected_agents)
            .bind("QUOTE_INVALID")
            .bind(timestamp.to_rfc3339())
            .bind(timestamp.to_rfc3339())
            .bind(1_i64)
            .bind("open")
            .execute(&db.pool)
            .await
            .unwrap();
        }
        ids.sort();

        let mut seen = Vec::new();
        for page_number in 1..=3 {
            let mut filter = IncidentFilter::new();
            filter.page = page_number;
            filter.page_size = 2;
            filter.max_page_size = 100;
            let page = repo.correlate_incidents(filter).await.unwrap();
            assert_eq!(page.items.len(), 2);
            seen.extend(page.items.iter().map(|inc| inc.id));
        }
        assert_eq!(seen, ids, "same-timestamp rows must order by ID");
    }

    #[tokio::test]
    async fn sqlite_list_failures_empty_when_none_match() {
        let db = test_db().await;
        let repo = db.attestation_repo();

        repo.store_result(&make_result(true)).await.unwrap();
        repo.store_result(&make_result(true)).await.unwrap();

        let start = Utc::now() - Duration::hours(1);
        let end = Utc::now() + Duration::hours(1);
        let page = repo
            .list_failures(FailureFilter::new(start, end))
            .await
            .unwrap();
        assert!(page.items.is_empty());
        assert_eq!(page.total_items, 0);
        assert_eq!(page.total_pages, 0);
    }

    #[tokio::test]
    async fn sqlite_query_counts() {
        let db = test_db().await;
        let repo = db.attestation_repo();

        for _ in 0..5 {
            repo.store_result(&make_result(true)).await.unwrap();
        }
        for _ in 0..3 {
            repo.store_result(&make_result(false)).await.unwrap();
        }

        let start = Utc::now() - Duration::hours(1);
        let end = Utc::now() + Duration::hours(1);
        let (successful, failed, timed_out) = repo.query_counts(start, end).await.unwrap();
        assert_eq!(successful, 5);
        assert_eq!(failed, 3);
        assert_eq!(timed_out, 0);
    }

    #[tokio::test]
    async fn sqlite_query_counts_empty() {
        let db = test_db().await;
        let repo = db.attestation_repo();

        let start = Utc::now() - Duration::hours(1);
        let end = Utc::now() + Duration::hours(1);
        let (successful, failed, timed_out) = repo.query_counts(start, end).await.unwrap();
        assert_eq!(successful, 0);
        assert_eq!(failed, 0);
        assert_eq!(timed_out, 0);
    }

    #[tokio::test]
    async fn sqlite_count_agent_failures() {
        let db = test_db().await;
        let repo = db.attestation_repo();
        let agent_a = Uuid::new_v4();
        let agent_b = Uuid::new_v4();

        for _ in 0..4 {
            let mut r = make_result(false);
            r.agent_id = agent_a;
            repo.store_result(&r).await.unwrap();
        }
        for _ in 0..2 {
            let mut r = make_result(false);
            r.agent_id = agent_b;
            repo.store_result(&r).await.unwrap();
        }
        let mut r = make_result(true);
        r.agent_id = agent_a;
        repo.store_result(&r).await.unwrap();

        let start = Utc::now() - Duration::hours(1);
        let end = Utc::now() + Duration::hours(1);
        assert_eq!(
            repo.count_agent_failures(agent_a, start, end)
                .await
                .unwrap(),
            4
        );
        assert_eq!(
            repo.count_agent_failures(agent_b, start, end)
                .await
                .unwrap(),
            2
        );
    }

    #[tokio::test]
    async fn sqlite_count_agent_failures_empty() {
        let db = test_db().await;
        let repo = db.attestation_repo();

        let start = Utc::now() - Duration::hours(1);
        let end = Utc::now() + Duration::hours(1);
        assert_eq!(
            repo.count_agent_failures(Uuid::new_v4(), start, end)
                .await
                .unwrap(),
            0
        );
    }

    fn make_timeout_result() -> AttestationResult {
        AttestationResult {
            id: Uuid::new_v4(),
            agent_id: Uuid::new_v4(),
            timestamp: Utc::now(),
            success: false,
            failure_type: Some(FailureType::Timeout),
            failure_reason: Some("timeout".into()),
            latency_ms: 45,
            verifier_id: "verifier-1".into(),
        }
    }

    #[tokio::test]
    async fn sqlite_query_counts_separates_timeout_from_fail() {
        let db = test_db().await;
        let repo = db.attestation_repo();

        for _ in 0..5 {
            repo.store_result(&make_result(true)).await.unwrap();
        }
        for _ in 0..3 {
            repo.store_result(&make_result(false)).await.unwrap();
        }
        for _ in 0..2 {
            repo.store_result(&make_timeout_result()).await.unwrap();
        }

        let start = Utc::now() - Duration::hours(1);
        let end = Utc::now() + Duration::hours(1);
        let (successful, failed, timed_out) = repo.query_counts(start, end).await.unwrap();
        assert_eq!(successful, 5);
        assert_eq!(failed, 3);
        assert_eq!(timed_out, 2);
    }

    #[tokio::test]
    async fn sqlite_timeline_separates_timeout_from_fail() {
        let db = test_db().await;
        let repo = db.attestation_repo();

        for _ in 0..4 {
            repo.store_result(&make_result(true)).await.unwrap();
        }
        for _ in 0..2 {
            repo.store_result(&make_result(false)).await.unwrap();
        }
        for _ in 0..3 {
            repo.store_result(&make_timeout_result()).await.unwrap();
        }

        let start = Utc::now() - Duration::hours(1);
        let end = Utc::now() + Duration::hours(1);
        let buckets = repo.query_timeline(start, end, 0, 0, 0).await.unwrap();

        let total_success: u64 = buckets.iter().map(|b| b.successful).sum();
        let total_failed: u64 = buckets.iter().map(|b| b.failed).sum();
        let total_timed_out: u64 = buckets.iter().map(|b| b.timed_out).sum();
        assert_eq!(total_success, 4);
        assert_eq!(total_failed, 2);
        assert_eq!(total_timed_out, 3);
    }
}
