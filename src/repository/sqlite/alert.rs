use std::collections::BTreeMap;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::{AssertSqlSafe, QueryBuilder, Row, Sqlite, SqlitePool};
use uuid::Uuid;

use crate::api::response::PaginatedResponse;
use crate::error::AppResult;
use crate::models::alert::{seed_alerts, Alert, AlertSummary};
use crate::repository::alert::{AlertFilter, SummaryFilter};
use crate::repository::AlertRepository;

pub struct SqliteAlertRepository {
    pool: SqlitePool,
}

impl SqliteAlertRepository {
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

fn row_to_alert(row: &sqlx::sqlite::SqliteRow) -> Alert {
    let agents_json: String = row.get("affected_agents");
    let affected_agents: Vec<String> = serde_json::from_str(&agents_json).unwrap_or_default();

    Alert {
        id: Uuid::parse_str(row.get::<&str, _>("id")).expect("valid uuid"),
        alert_type: parse_enum(row.get::<&str, _>("alert_type")),
        severity: parse_enum(row.get::<&str, _>("severity")),
        description: row.get("description"),
        affected_agents,
        state: parse_enum(row.get::<&str, _>("state")),
        created_timestamp: row
            .get::<&str, _>("created_timestamp")
            .parse::<DateTime<Utc>>()
            .expect("valid timestamp"),
        acknowledged_timestamp: row
            .get::<Option<&str>, _>("acknowledged_timestamp")
            .map(|s| s.parse::<DateTime<Utc>>().expect("valid timestamp")),
        assigned_to: row.get("assigned_to"),
        investigation_notes: row.get("investigation_notes"),
        root_cause: row.get("root_cause"),
        resolution: row.get("resolution"),
        auto_resolved: row.get::<i32, _>("auto_resolved") != 0,
        escalation_count: row.get::<i32, _>("escalation_count") as u32,
        sla_window: row.get("sla_window"),
        source: row.get("source"),
        external_ticket_id: row.get("external_ticket_id"),
        mock: row.get::<i32, _>("mock") != 0,
    }
}

/// Shared `WHERE` binds for the alert count and page queries: every
/// filter value is bound as a parameter, never interpolated (FR-118).
fn bind_alert_where(builder: &mut QueryBuilder<Sqlite>, filter: &AlertFilter) {
    if !filter.include_mock {
        builder.push(" AND mock = 0");
    }
    if let Some(severity) = &filter.severity {
        builder.push(" AND severity = ");
        builder.push_bind(severity.clone());
    }
    if let Some(state) = &filter.state {
        builder.push(" AND state = ");
        builder.push_bind(state.clone());
    }
    if let Some(alert_type) = &filter.alert_type {
        builder.push(" AND alert_type = ");
        builder.push_bind(alert_type.clone());
    }
}

fn alert_count_query(filter: &AlertFilter) -> QueryBuilder<Sqlite> {
    let mut builder = QueryBuilder::new("SELECT COUNT(*) FROM alerts WHERE 1=1");
    bind_alert_where(&mut builder, filter);
    builder
}

fn alert_page_query(filter: &AlertFilter) -> QueryBuilder<Sqlite> {
    let mut builder = QueryBuilder::new("SELECT * FROM alerts WHERE 1=1");
    bind_alert_where(&mut builder, filter);
    builder.push(" ORDER BY created_timestamp DESC, id ASC LIMIT ");
    builder.push_bind(filter.served_page_size() as i64);
    builder.push(" OFFSET ");
    builder.push_bind(filter.offset() as i64);
    builder
}

/// Shared `WHERE` binds for the summary aggregations (FR-085): same
/// loose-string filters as the list, plus `include_mock` (FR-118).
fn bind_summary_where(builder: &mut QueryBuilder<Sqlite>, filter: &SummaryFilter) {
    if !filter.include_mock {
        builder.push(" AND mock = 0");
    }
    if let Some(severity) = &filter.severity {
        builder.push(" AND severity = ");
        builder.push_bind(severity.clone());
    }
    if let Some(state) = &filter.state {
        builder.push(" AND state = ");
        builder.push_bind(state.clone());
    }
    if let Some(alert_type) = &filter.alert_type {
        builder.push(" AND alert_type = ");
        builder.push_bind(alert_type.clone());
    }
}

#[async_trait]
impl AlertRepository for SqliteAlertRepository {
    async fn list(&self, filter: AlertFilter) -> AppResult<PaginatedResponse<Alert>> {
        let mut count_builder = alert_count_query(&filter);
        let total_items: i64 = count_builder
            .build_query_scalar()
            .fetch_one(&self.pool)
            .await?;

        let mut page_builder = alert_page_query(&filter);
        let rows = page_builder.build().fetch_all(&self.pool).await?;
        let items = rows.iter().map(row_to_alert).collect();

        Ok(filter.paginated(items, total_items.max(0) as u64))
    }

    async fn list_all(
        &self,
        severity: Option<&str>,
        state: Option<&str>,
        include_mock: bool,
    ) -> Vec<Alert> {
        let mut sql = "SELECT * FROM alerts WHERE 1=1".to_string();
        if !include_mock {
            sql.push_str(" AND mock = 0");
        }
        if severity.is_some() {
            sql.push_str(" AND severity = ?");
        }
        if state.is_some() {
            sql.push_str(" AND state = ?");
        }

        // Audited: `sql` is composed solely of static fragments; all user
        // input is passed through `?` bind parameters below.
        let mut query = sqlx::query(AssertSqlSafe(sql.clone()));
        if let Some(sev) = severity {
            query = query.bind(sev);
        }
        if let Some(st) = state {
            query = query.bind(st);
        }

        query
            .fetch_all(&self.pool)
            .await
            .unwrap_or_default()
            .iter()
            .map(row_to_alert)
            .collect()
    }

    async fn get(&self, id: Uuid) -> Option<Alert> {
        sqlx::query("SELECT * FROM alerts WHERE id = ?")
            .bind(id.to_string())
            .fetch_optional(&self.pool)
            .await
            .ok()
            .flatten()
            .map(|row| row_to_alert(&row))
    }

    async fn create(&self, alert: &Alert) -> Result<(), String> {
        insert_alert(&self.pool, alert)
            .await
            .map_err(|e| e.to_string())
    }

    async fn summary(&self, filter: SummaryFilter) -> AlertSummary {
        // Totals over the filtered set (FR-085/118): the FILTER clauses
        // mirror the in-memory counts; WHERE binds the loose-string
        // filters (unknown values → empty, not error).
        let mut totals_builder = QueryBuilder::new(
            "SELECT \
                 COUNT(*) FILTER (WHERE severity = 'critical') AS critical, \
                 COUNT(*) FILTER (WHERE severity = 'warning') AS warnings, \
                 COUNT(*) FILTER (WHERE severity = 'info') AS info, \
                 COUNT(*) FILTER (WHERE severity = 'critical' \
                     AND state NOT IN ('resolved', 'dismissed')) AS active_critical, \
                 COUNT(*) FILTER (WHERE severity = 'warning' \
                     AND state NOT IN ('resolved', 'dismissed')) AS active_warnings \
             FROM alerts WHERE 1=1",
        );
        bind_summary_where(&mut totals_builder, &filter);
        let totals_row = totals_builder.build().fetch_one(&self.pool).await;

        let (critical, warnings, info, active_critical, active_warnings) = match totals_row {
            Ok(r) => (
                r.get::<i64, _>("critical") as u64,
                r.get::<i64, _>("warnings") as u64,
                r.get::<i64, _>("info") as u64,
                r.get::<i64, _>("active_critical") as u64,
                r.get::<i64, _>("active_warnings") as u64,
            ),
            Err(_) => (0, 0, 0, 0, 0),
        };
        let active_alerts = active_critical + active_warnings;

        // Breakdowns: one GROUP BY per dimension (severity/type/state).
        // Each query re-binds the same WHERE so breakdowns reflect the
        // full filtered set, not a paginated slice.
        let mut by_severity: BTreeMap<String, u64> = BTreeMap::new();
        let mut by_type: BTreeMap<String, u64> = BTreeMap::new();
        let mut by_state: BTreeMap<String, u64> = BTreeMap::new();

        let mut sev_builder =
            QueryBuilder::new("SELECT severity as k, COUNT(*) as cnt FROM alerts WHERE 1=1");
        bind_summary_where(&mut sev_builder, &filter);
        sev_builder.push(" GROUP BY severity");
        if let Ok(rows) = sev_builder.build().fetch_all(&self.pool).await {
            for r in rows {
                let k: String = r.get("k");
                let cnt: i64 = r.get("cnt");
                by_severity.insert(k, cnt as u64);
            }
        }

        let mut type_builder =
            QueryBuilder::new("SELECT alert_type as k, COUNT(*) as cnt FROM alerts WHERE 1=1");
        bind_summary_where(&mut type_builder, &filter);
        type_builder.push(" GROUP BY alert_type");
        if let Ok(rows) = type_builder.build().fetch_all(&self.pool).await {
            for r in rows {
                let k: String = r.get("k");
                let cnt: i64 = r.get("cnt");
                by_type.insert(k, cnt as u64);
            }
        }

        let mut state_builder =
            QueryBuilder::new("SELECT state as k, COUNT(*) as cnt FROM alerts WHERE 1=1");
        bind_summary_where(&mut state_builder, &filter);
        state_builder.push(" GROUP BY state");
        if let Ok(rows) = state_builder.build().fetch_all(&self.pool).await {
            for r in rows {
                let k: String = r.get("k");
                let cnt: i64 = r.get("cnt");
                by_state.insert(k, cnt as u64);
            }
        }

        AlertSummary {
            critical,
            warnings,
            info,
            active_alerts,
            active_critical,
            active_warnings,
            by_severity,
            by_type,
            by_state,
        }
    }

    async fn acknowledge(&self, id: Uuid) -> Result<(), String> {
        let mut tx = self.pool.begin().await.map_err(|e| e.to_string())?;
        let id_str = id.to_string();

        let row = sqlx::query("SELECT state FROM alerts WHERE id = ?")
            .bind(&id_str)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("alert {id} not found"))?;

        let state: &str = row.get("state");
        if state != "new" {
            return Err(format!(
                "cannot acknowledge alert in {state} state \u{2014} must be New"
            ));
        }

        sqlx::query(
            "UPDATE alerts SET state = 'acknowledged', acknowledged_timestamp = ? WHERE id = ?",
        )
        .bind(Utc::now().to_rfc3339())
        .bind(&id_str)
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;

        tx.commit().await.map_err(|e| e.to_string())?;
        Ok(())
    }

    async fn investigate(&self, id: Uuid, assigned_to: Option<String>) -> Result<(), String> {
        let mut tx = self.pool.begin().await.map_err(|e| e.to_string())?;
        let id_str = id.to_string();

        let row = sqlx::query("SELECT state, acknowledged_timestamp FROM alerts WHERE id = ?")
            .bind(&id_str)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("alert {id} not found"))?;

        let state: &str = row.get("state");
        if state != "new" && state != "acknowledged" {
            return Err(format!(
                "cannot investigate alert in {state} state \u{2014} must be New or Acknowledged"
            ));
        }

        let ack_ts: Option<&str> = row.get("acknowledged_timestamp");
        let now = Utc::now().to_rfc3339();
        let ack_value = match ack_ts {
            Some(ts) => ts.to_string(),
            None => now.clone(),
        };

        sqlx::query(
            "UPDATE alerts SET state = 'under_investigation', \
             acknowledged_timestamp = ?, assigned_to = COALESCE(?, assigned_to) WHERE id = ?",
        )
        .bind(&ack_value)
        .bind(&assigned_to)
        .bind(&id_str)
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;

        tx.commit().await.map_err(|e| e.to_string())?;
        Ok(())
    }

    async fn resolve(&self, id: Uuid, resolution: Option<String>) -> Result<(), String> {
        resolve_alert(&self.pool, id, resolution, false).await
    }

    async fn resolve_auto(&self, id: Uuid, resolution: Option<String>) -> Result<(), String> {
        resolve_alert(&self.pool, id, resolution, true).await
    }

    async fn dismiss(&self, id: Uuid) -> Result<(), String> {
        let mut tx = self.pool.begin().await.map_err(|e| e.to_string())?;
        let id_str = id.to_string();

        let row = sqlx::query("SELECT state FROM alerts WHERE id = ?")
            .bind(&id_str)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("alert {id} not found"))?;

        let state: &str = row.get("state");
        if state == "resolved" || state == "dismissed" {
            return Err(format!("alert already in terminal state {state}"));
        }

        sqlx::query("UPDATE alerts SET state = 'dismissed' WHERE id = ?")
            .bind(&id_str)
            .execute(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;

        tx.commit().await.map_err(|e| e.to_string())?;
        Ok(())
    }

    async fn seed_if_empty(&self) {
        let count: Result<(i64,), _> = sqlx::query_as("SELECT COUNT(*) FROM alerts")
            .fetch_one(&self.pool)
            .await;
        match count {
            Ok((0,)) => {
                tracing::info!("seeding alerts table with mock data");
                for alert in seed_alerts() {
                    if let Err(e) = insert_alert(&self.pool, &alert).await {
                        tracing::warn!("failed to seed alert {}: {e}", alert.id);
                    }
                }
            }
            Ok(_) => {}
            Err(e) => tracing::warn!("failed to check alerts count for seeding: {e}"),
        }
    }

    async fn escalate(&self, id: Uuid) -> Result<(), String> {
        let mut tx = self.pool.begin().await.map_err(|e| e.to_string())?;
        let id_str = id.to_string();

        let row = sqlx::query("SELECT state FROM alerts WHERE id = ?")
            .bind(&id_str)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("alert {id} not found"))?;

        let state: &str = row.get("state");
        if state == "resolved" || state == "dismissed" {
            return Err(format!("cannot escalate alert in terminal state {state}"));
        }

        sqlx::query("UPDATE alerts SET escalation_count = escalation_count + 1 WHERE id = ?")
            .bind(&id_str)
            .execute(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;

        tx.commit().await.map_err(|e| e.to_string())?;
        Ok(())
    }
}

/// Shared resolve transition for the SQLite backend: manual resolves
/// leave `auto_resolved` untouched, automatic ones set it (FR-049).
async fn resolve_alert(
    pool: &SqlitePool,
    id: Uuid,
    resolution: Option<String>,
    auto_resolved: bool,
) -> Result<(), String> {
    let mut tx = pool.begin().await.map_err(|e| e.to_string())?;
    let id_str = id.to_string();

    let row = sqlx::query("SELECT state FROM alerts WHERE id = ?")
        .bind(&id_str)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("alert {id} not found"))?;

    let state: &str = row.get("state");
    if state == "resolved" || state == "dismissed" {
        return Err(format!("alert already in terminal state {state}"));
    }

    sqlx::query(
        "UPDATE alerts SET state = 'resolved', resolution = COALESCE(?, resolution), \
         auto_resolved = CASE WHEN ? THEN 1 ELSE auto_resolved END WHERE id = ?",
    )
    .bind(&resolution)
    .bind(auto_resolved as i32)
    .bind(&id_str)
    .execute(&mut *tx)
    .await
    .map_err(|e| e.to_string())?;

    tx.commit().await.map_err(|e| e.to_string())?;
    Ok(())
}

pub(crate) async fn insert_alert(pool: &SqlitePool, alert: &Alert) -> crate::error::AppResult<()> {
    let agents_json = serde_json::to_string(&alert.affected_agents)?;
    sqlx::query(
        "INSERT INTO alerts (id, alert_type, severity, description, affected_agents, state, \
         created_timestamp, acknowledged_timestamp, assigned_to, investigation_notes, \
         root_cause, resolution, auto_resolved, escalation_count, sla_window, source, \
         external_ticket_id, mock) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(alert.id.to_string())
    .bind(serialize_enum(&alert.alert_type))
    .bind(serialize_enum(&alert.severity))
    .bind(&alert.description)
    .bind(&agents_json)
    .bind(serialize_enum(&alert.state))
    .bind(alert.created_timestamp.to_rfc3339())
    .bind(alert.acknowledged_timestamp.map(|t| t.to_rfc3339()))
    .bind(&alert.assigned_to)
    .bind(&alert.investigation_notes)
    .bind(&alert.root_cause)
    .bind(&alert.resolution)
    .bind(alert.auto_resolved as i32)
    .bind(alert.escalation_count as i32)
    .bind(&alert.sla_window)
    .bind(&alert.source)
    .bind(&alert.external_ticket_id)
    .bind(alert.mock as i32)
    .execute(pool)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::alert::{AlertSeverity, AlertState, AlertType};
    use crate::repository::sqlite::test_db;
    use std::sync::Arc;

    fn make_alert(id: &str, severity: AlertSeverity, state: AlertState) -> Alert {
        Alert {
            id: Uuid::parse_str(id).unwrap(),
            alert_type: AlertType::AttestationFailure,
            severity,
            description: "test alert".into(),
            affected_agents: vec!["agent-1".into()],
            state,
            created_timestamp: Utc::now(),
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

    fn make_dated_alert(
        id: &str,
        created_timestamp: chrono::DateTime<Utc>,
        alert_type: AlertType,
    ) -> Alert {
        let mut alert = make_alert(id, AlertSeverity::Critical, AlertState::New);
        alert.alert_type = alert_type;
        alert.created_timestamp = created_timestamp;
        alert
    }

    async fn seeded_repo() -> (Arc<dyn AlertRepository>, Uuid, Uuid, Uuid) {
        let db = test_db().await;
        let repo = db.alert_repo();

        let id_new = Uuid::parse_str("a0000001-0000-4000-8000-000000000001").unwrap();
        let id_acked = Uuid::parse_str("a0000001-0000-4000-8000-000000000002").unwrap();
        let id_resolved = Uuid::parse_str("a0000001-0000-4000-8000-000000000003").unwrap();

        insert_alert(
            &db.pool,
            &make_alert(
                "a0000001-0000-4000-8000-000000000001",
                AlertSeverity::Critical,
                AlertState::New,
            ),
        )
        .await
        .unwrap();
        insert_alert(
            &db.pool,
            &make_alert(
                "a0000001-0000-4000-8000-000000000002",
                AlertSeverity::Warning,
                AlertState::Acknowledged,
            ),
        )
        .await
        .unwrap();
        insert_alert(
            &db.pool,
            &make_alert(
                "a0000001-0000-4000-8000-000000000003",
                AlertSeverity::Info,
                AlertState::Resolved,
            ),
        )
        .await
        .unwrap();

        (Arc::new(repo), id_new, id_acked, id_resolved)
    }

    #[tokio::test]
    async fn sqlite_list_all() {
        let (repo, _, _, _) = seeded_repo().await;
        let all = repo.list_all(None, None, true).await;
        assert_eq!(all.len(), 3);
    }

    #[tokio::test]
    async fn sqlite_filter_by_severity() {
        let (repo, _, _, _) = seeded_repo().await;
        let critical = repo.list_all(Some("critical"), None, true).await;
        assert_eq!(critical.len(), 1);
    }

    #[tokio::test]
    async fn sqlite_filter_by_state() {
        let (repo, _, _, _) = seeded_repo().await;
        let new = repo.list_all(None, Some("new"), true).await;
        assert_eq!(new.len(), 1);
    }

    async fn seed_dated_alerts(repo: &Arc<dyn AlertRepository>, now: chrono::DateTime<Utc>) {
        for i in 0..7 {
            let alert = make_dated_alert(
                &format!("e0000000-0000-4000-8000-00000000000{}", i + 1),
                now - chrono::Duration::minutes(i),
                if i % 2 == 0 {
                    AlertType::AttestationFailure
                } else {
                    AlertType::CertExpiry
                },
            );
            repo.create(&alert).await.unwrap();
        }
    }

    #[tokio::test]
    async fn sqlite_list_paginates_with_limit_offset() {
        let db = test_db().await;
        let repo: Arc<dyn AlertRepository> = Arc::new(db.alert_repo());
        let now = Utc::now();
        seed_dated_alerts(&repo, now).await;

        let first = repo.list(AlertFilter::new(true)).await.unwrap();
        assert_eq!(first.page, 1);
        assert_eq!(first.page_size, 5);
        assert_eq!(first.items.len(), 5);
        assert_eq!(first.total_items, 7);
        assert_eq!(first.total_pages, 2);

        let mut filter = AlertFilter::new(true);
        filter.page = 2;
        let second = repo.list(filter).await.unwrap();
        assert_eq!(second.items.len(), 2);
        assert_eq!(second.total_items, 7);

        let mut filter = AlertFilter::new(true);
        filter.page = 99;
        let beyond = repo.list(filter).await.unwrap();
        assert!(beyond.items.is_empty());
        assert_eq!(beyond.total_items, 7);
        assert_eq!(beyond.total_pages, 2);
    }

    #[tokio::test]
    async fn sqlite_list_orders_newest_first_with_id_tiebreak() {
        let db = test_db().await;
        let repo: Arc<dyn AlertRepository> = Arc::new(db.alert_repo());
        let timestamp = Utc::now();
        for (suffix, minutes_ago) in [("0a", 5), ("0b", 5), ("0c", 1)] {
            let alert = make_dated_alert(
                &format!("e0000000-0000-4000-8000-0000000000{suffix}"),
                timestamp - chrono::Duration::minutes(minutes_ago),
                AlertType::AttestationFailure,
            );
            repo.create(&alert).await.unwrap();
        }

        let mut filter = AlertFilter::new(true);
        filter.page_size = 10;
        filter.max_page_size = 10;
        let page = repo.list(filter).await.unwrap();

        let ids: Vec<String> = page.items.iter().map(|a| a.id.to_string()).collect();
        assert_eq!(
            ids,
            vec![
                "e0000000-0000-4000-8000-00000000000c",
                "e0000000-0000-4000-8000-00000000000a",
                "e0000000-0000-4000-8000-00000000000b",
            ],
            "same-timestamp rows must order by id ascending (FR-118)"
        );
    }

    #[tokio::test]
    async fn sqlite_list_filters_by_type() {
        let db = test_db().await;
        let repo: Arc<dyn AlertRepository> = Arc::new(db.alert_repo());
        seed_dated_alerts(&repo, Utc::now()).await;

        let mut filter = AlertFilter::new(true);
        filter.alert_type = Some("cert_expiry".into());
        filter.page_size = 10;
        filter.max_page_size = 10;
        let page = repo.list(filter).await.unwrap();
        assert_eq!(page.total_items, 3);
        assert!(page
            .items
            .iter()
            .all(|a| a.alert_type == AlertType::CertExpiry));

        let mut filter = AlertFilter::new(true);
        filter.alert_type = Some("no_such_type".into());
        let page = repo.list(filter).await.unwrap();
        assert_eq!(page.total_items, 0, "unknown type yields empty, not error");
    }

    #[tokio::test]
    async fn sqlite_list_clamps_page_size_to_cap() {
        let db = test_db().await;
        let repo: Arc<dyn AlertRepository> = Arc::new(db.alert_repo());
        seed_dated_alerts(&repo, Utc::now()).await;

        let mut filter = AlertFilter::new(true);
        filter.page_size = 5_000;
        let page = repo.list(filter).await.unwrap();
        assert_eq!(page.page_size, 100);
        assert_eq!(page.items.len(), 7);
        assert_eq!(page.total_pages, 1);
    }

    #[tokio::test]
    async fn sqlite_get_existing() {
        let (repo, id_new, _, _) = seeded_repo().await;
        let alert = repo.get(id_new).await;
        assert!(alert.is_some());
        assert_eq!(alert.unwrap().severity, AlertSeverity::Critical);
    }

    #[tokio::test]
    async fn sqlite_get_missing() {
        let (repo, _, _, _) = seeded_repo().await;
        let alert = repo.get(Uuid::nil()).await;
        assert!(alert.is_none());
    }

    #[tokio::test]
    async fn sqlite_acknowledge() {
        let (repo, id_new, _, _) = seeded_repo().await;
        repo.acknowledge(id_new).await.unwrap();
        let alert = repo.get(id_new).await.unwrap();
        assert_eq!(alert.state, AlertState::Acknowledged);
        assert!(alert.acknowledged_timestamp.is_some());
    }

    #[tokio::test]
    async fn sqlite_acknowledge_rejects_non_new() {
        let (repo, _, id_acked, _) = seeded_repo().await;
        let result = repo.acknowledge(id_acked).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn sqlite_investigate_sets_assignee() {
        let (repo, id_new, _, _) = seeded_repo().await;
        repo.investigate(id_new, Some("analyst@test.com".into()))
            .await
            .unwrap();
        let alert = repo.get(id_new).await.unwrap();
        assert_eq!(alert.state, AlertState::UnderInvestigation);
        assert_eq!(alert.assigned_to.as_deref(), Some("analyst@test.com"));
    }

    #[tokio::test]
    async fn sqlite_resolve() {
        let (repo, id_new, _, _) = seeded_repo().await;
        repo.resolve(id_new, Some("fixed".into())).await.unwrap();
        let alert = repo.get(id_new).await.unwrap();
        assert_eq!(alert.state, AlertState::Resolved);
        assert_eq!(alert.resolution.as_deref(), Some("fixed"));
    }

    #[tokio::test]
    async fn sqlite_manual_resolve_leaves_auto_resolved_false() {
        let (repo, id_new, _, _) = seeded_repo().await;
        repo.resolve(id_new, Some("fixed by operator".into()))
            .await
            .unwrap();
        let alert = repo.get(id_new).await.unwrap();
        assert_eq!(alert.state, AlertState::Resolved);
        assert!(!alert.auto_resolved);
    }

    #[tokio::test]
    async fn sqlite_resolve_auto_sets_auto_resolved_flag() {
        let (repo, id_new, _, _) = seeded_repo().await;
        repo.resolve_auto(id_new, Some("service recovered".into()))
            .await
            .unwrap();
        let alert = repo.get(id_new).await.unwrap();
        assert_eq!(alert.state, AlertState::Resolved);
        assert!(alert.auto_resolved, "FR-049 auto-resolve must set the flag");
        assert_eq!(alert.resolution.as_deref(), Some("service recovered"));
    }

    #[tokio::test]
    async fn sqlite_resolve_auto_rejects_terminal_state() {
        let (repo, _, _, id_resolved) = seeded_repo().await;
        let result = repo.resolve_auto(id_resolved, None).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn sqlite_resolve_rejects_terminal() {
        let (repo, _, _, id_resolved) = seeded_repo().await;
        let result = repo.resolve(id_resolved, None).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn sqlite_dismiss() {
        let (repo, id_new, _, _) = seeded_repo().await;
        repo.dismiss(id_new).await.unwrap();
        let alert = repo.get(id_new).await.unwrap();
        assert_eq!(alert.state, AlertState::Dismissed);
    }

    #[tokio::test]
    async fn sqlite_escalate() {
        let (repo, id_new, _, _) = seeded_repo().await;
        repo.escalate(id_new).await.unwrap();
        let alert = repo.get(id_new).await.unwrap();
        assert_eq!(alert.escalation_count, 1);
    }

    #[tokio::test]
    async fn sqlite_summary() {
        let (repo, _, _, _) = seeded_repo().await;
        let summary = repo.summary(SummaryFilter::new(true)).await;
        assert_eq!(summary.critical, 1);
        assert_eq!(summary.warnings, 1);
        assert_eq!(summary.info, 1);
        assert_eq!(summary.active_critical, 1);
        assert_eq!(summary.active_warnings, 1);
        assert_eq!(summary.active_alerts, 2);
        // Breakdowns (FR-085) must be populated even via SQLite
        assert_eq!(summary.by_severity.get("critical"), Some(&1));
        assert_eq!(summary.by_severity.get("warning"), Some(&1));
        assert_eq!(summary.by_severity.get("info"), Some(&1));
        assert_eq!(summary.by_state.get("new"), Some(&1));
        assert_eq!(summary.by_state.get("acknowledged"), Some(&1));
        assert_eq!(summary.by_state.get("resolved"), Some(&1));
    }

    #[tokio::test]
    async fn sqlite_summary_filtered_by_severity() {
        let (repo, _, _, _) = seeded_repo().await;
        let mut filter = SummaryFilter::new(true);
        filter.severity = Some("critical".into());
        let summary = repo.summary(filter).await;
        assert_eq!(summary.critical, 1);
        assert_eq!(summary.warnings, 0);
        assert_eq!(summary.by_severity.get("critical"), Some(&1));
        assert_eq!(summary.by_state.get("new"), Some(&1));
    }

    #[tokio::test]
    async fn sqlite_summary_filtered_by_state() {
        let (repo, _, _, _) = seeded_repo().await;
        let mut filter = SummaryFilter::new(true);
        filter.state = Some("resolved".into());
        let summary = repo.summary(filter).await;
        assert_eq!(summary.info, 1);
        assert_eq!(summary.by_state.get("resolved"), Some(&1));
        assert_eq!(summary.by_severity.get("info"), Some(&1));
    }

    #[tokio::test]
    async fn sqlite_summary_filtered_by_type() {
        let db = test_db().await;
        let repo: Arc<dyn AlertRepository> = Arc::new(db.alert_repo());
        insert_alert(
            &db.pool,
            &make_alert(
                "e0000001-0000-4000-8000-000000000001",
                AlertSeverity::Critical,
                AlertState::New,
            ),
        )
        .await
        .unwrap();
        let mut second = make_alert(
            "e0000001-0000-4000-8000-000000000002",
            AlertSeverity::Warning,
            AlertState::New,
        );
        second.alert_type = AlertType::CertExpiry;
        insert_alert(&db.pool, &second).await.unwrap();
        let mut filter = SummaryFilter::new(true);
        filter.alert_type = Some("cert_expiry".into());
        let summary = repo.summary(filter).await;
        assert_eq!(summary.warnings, 1);
        assert_eq!(summary.critical, 0);
        assert_eq!(summary.by_type.get("cert_expiry"), Some(&1));
    }

    #[tokio::test]
    async fn sqlite_summary_by_type_and_state_breakdowns() {
        let (repo, _, _, _) = seeded_repo().await;
        let summary = repo.summary(SummaryFilter::new(true)).await;
        assert_eq!(summary.by_type.get("attestation_failure"), Some(&3));
        assert_eq!(summary.by_state.get("acknowledged"), Some(&1));
    }

    #[tokio::test]
    async fn sqlite_summary_unknown_filter_yields_empty() {
        let (repo, _, _, _) = seeded_repo().await;
        let mut filter = SummaryFilter::new(true);
        filter.severity = Some("no_such".into());
        let summary = repo.summary(filter).await;
        assert_eq!(summary.critical, 0);
        assert!(summary.by_severity.is_empty());
        assert!(summary.by_type.is_empty());
        assert!(summary.by_state.is_empty());
    }

    #[tokio::test]
    async fn sqlite_summary_respects_include_mock() {
        let db = test_db().await;
        let repo: Arc<dyn AlertRepository> = Arc::new(db.alert_repo());
        // Insert non-mock + check mock flag filtering
        let mut alert = make_alert(
            "e0000001-0000-4000-8000-000000000010",
            AlertSeverity::Critical,
            AlertState::New,
        );
        alert.mock = true;
        insert_alert(&db.pool, &alert).await.unwrap();
        let summary_with = repo.summary(SummaryFilter::new(true)).await;
        assert_eq!(summary_with.critical, 1);
        let summary_without = repo.summary(SummaryFilter::new(false)).await;
        assert_eq!(summary_without.critical, 0);
        assert!(summary_without.by_severity.is_empty());
    }

    #[tokio::test]
    async fn sqlite_summary_filters_compose() {
        let (repo, _, _, _) = seeded_repo().await;
        let filter = SummaryFilter {
            severity: Some("critical".into()),
            state: Some("new".into()),
            alert_type: None,
            include_mock: true,
        };
        let summary = repo.summary(filter).await;
        assert_eq!(summary.critical, 1);
        assert_eq!(summary.by_severity.get("critical"), Some(&1));
        assert_eq!(summary.by_state.get("new"), Some(&1));
    }

    #[tokio::test]
    async fn sqlite_dismiss_rejects_already_dismissed() {
        let (repo, id_new, _, _) = seeded_repo().await;
        repo.dismiss(id_new).await.unwrap();
        let result = repo.dismiss(id_new).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn sqlite_escalate_rejects_terminal_state() {
        let (repo, _, _, id_resolved) = seeded_repo().await;
        let result = repo.escalate(id_resolved).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn sqlite_investigate_rejects_resolved() {
        let (repo, _, _, id_resolved) = seeded_repo().await;
        let result = repo.investigate(id_resolved, None).await;
        assert!(result.is_err());
    }
}
