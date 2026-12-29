mod alert;
mod attestation;
mod audit;
mod notification;
mod policy;

pub use alert::SqliteAlertRepository;
pub use attestation::SqliteAttestationRepository;
pub use audit::SqliteAuditRepository;
pub use notification::SqliteNotificationRepository;
pub use policy::SqlitePolicyRepository;

#[cfg(test)]
pub(crate) use alert::insert_alert;

use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::SqlitePool;
use std::str::FromStr;

use std::sync::Arc;

use crate::error::AppResult;
use crate::repository::Repositories;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS alerts (
    id TEXT PRIMARY KEY NOT NULL,
    alert_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    description TEXT NOT NULL,
    affected_agents TEXT NOT NULL DEFAULT '[]',
    state TEXT NOT NULL,
    created_timestamp TEXT NOT NULL,
    acknowledged_timestamp TEXT,
    assigned_to TEXT,
    investigation_notes TEXT,
    root_cause TEXT,
    resolution TEXT,
    auto_resolved INTEGER NOT NULL DEFAULT 0,
    escalation_count INTEGER NOT NULL DEFAULT 0,
    sla_window TEXT,
    source TEXT NOT NULL,
    external_ticket_id TEXT,
    mock INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS policies (
    id TEXT PRIMARY KEY NOT NULL,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    version INTEGER NOT NULL,
    checksum TEXT NOT NULL,
    entry_count INTEGER NOT NULL,
    assigned_agents INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    content TEXT
);

CREATE TABLE IF NOT EXISTS policy_changes (
    id TEXT PRIMARY KEY NOT NULL,
    policy_id TEXT NOT NULL,
    drafter TEXT NOT NULL,
    approver TEXT,
    status TEXT NOT NULL,
    previous_version INTEGER NOT NULL,
    proposed_version INTEGER NOT NULL,
    submitted_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    approved_at TEXT
);

CREATE TABLE IF NOT EXISTS policy_change_content (
    change_id TEXT PRIMARY KEY NOT NULL,
    content TEXT
);

CREATE TABLE IF NOT EXISTS policy_versions (
    policy_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    checksum TEXT NOT NULL,
    entry_count INTEGER NOT NULL,
    updated_by TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    content TEXT,
    PRIMARY KEY (policy_id, version)
);

CREATE TABLE IF NOT EXISTS audit_entries (
    id INTEGER PRIMARY KEY NOT NULL,
    timestamp TEXT NOT NULL,
    severity TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    resource TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    user_agent TEXT,
    result TEXT NOT NULL,
    previous_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS attestation_results (
    id TEXT PRIMARY KEY NOT NULL,
    agent_id TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    success INTEGER NOT NULL,
    failure_type TEXT,
    failure_reason TEXT,
    latency_ms INTEGER NOT NULL,
    verifier_id TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS correlated_incidents (
    id TEXT PRIMARY KEY NOT NULL,
    failure_ids TEXT NOT NULL DEFAULT '[]',
    correlation_type TEXT NOT NULL,
    suggested_root_cause TEXT,
    recommended_action TEXT,
    created_at TEXT NOT NULL,
    severity TEXT,
    affected_agents TEXT,
    failure_type TEXT,
    updated_at TEXT,
    failure_count INTEGER,
    root_cause TEXT,
    audit_link TEXT,
    status TEXT
);

CREATE TABLE IF NOT EXISTS notifications (
    id TEXT PRIMARY KEY NOT NULL,
    keylime_type TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    event_id TEXT,
    severity_label TEXT,
    context TEXT,
    meta_data TEXT,
    source_channel TEXT NOT NULL,
    event_time TEXT NOT NULL,
    received_at TEXT NOT NULL,
    signature_valid INTEGER NOT NULL DEFAULT 0,
    dedup_key TEXT NOT NULL UNIQUE,
    read_at TEXT,
    severity TEXT NOT NULL
);
";

pub struct SqliteDb {
    pub(crate) pool: SqlitePool,
}

impl SqliteDb {
    pub async fn connect(url: &str) -> AppResult<Self> {
        let options = SqliteConnectOptions::from_str(url)?.create_if_missing(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(5)
            .connect_with(options)
            .await?;

        sqlx::query("PRAGMA journal_mode=WAL")
            .execute(&pool)
            .await?;

        Ok(Self { pool })
    }

    pub async fn init_schema(&self) -> AppResult<()> {
        for statement in SCHEMA.split(';') {
            let trimmed = statement.trim();
            if !trimmed.is_empty() {
                sqlx::query(trimmed).execute(&self.pool).await?;
            }
        }
        // Migrate existing correlated_incidents tables that were created
        // before FR-121/FR-122 added the paginated Incident columns.
        for ddl in [
            "ALTER TABLE correlated_incidents ADD COLUMN severity TEXT",
            "ALTER TABLE correlated_incidents ADD COLUMN affected_agents TEXT",
            "ALTER TABLE correlated_incidents ADD COLUMN failure_type TEXT",
            "ALTER TABLE correlated_incidents ADD COLUMN updated_at TEXT",
            "ALTER TABLE correlated_incidents ADD COLUMN failure_count INTEGER",
            "ALTER TABLE correlated_incidents ADD COLUMN root_cause TEXT",
            "ALTER TABLE correlated_incidents ADD COLUMN audit_link TEXT",
            "ALTER TABLE correlated_incidents ADD COLUMN status TEXT",
        ] {
            let _ = sqlx::query(ddl).execute(&self.pool).await;
        }
        Ok(())
    }

    pub fn alert_repo(&self) -> SqliteAlertRepository {
        SqliteAlertRepository::new(self.pool.clone())
    }

    pub fn policy_repo(&self) -> SqlitePolicyRepository {
        SqlitePolicyRepository::new(self.pool.clone())
    }

    pub fn audit_repo(&self) -> SqliteAuditRepository {
        SqliteAuditRepository::new(self.pool.clone())
    }

    pub fn attestation_repo(&self) -> SqliteAttestationRepository {
        SqliteAttestationRepository::new(self.pool.clone())
    }

    pub fn notification_repo(&self) -> SqliteNotificationRepository {
        SqliteNotificationRepository::new(self.pool.clone())
    }

    pub fn repositories(&self) -> Repositories {
        Repositories {
            alert: Arc::new(self.alert_repo()),
            attestation: Arc::new(self.attestation_repo()),
            policy: Arc::new(self.policy_repo()),
            audit: Arc::new(self.audit_repo()),
            notification: Arc::new(self.notification_repo()),
        }
    }
}

#[cfg(test)]
pub(crate) async fn test_db() -> SqliteDb {
    let db = SqliteDb::connect("sqlite::memory:").await.unwrap();
    db.init_schema().await.unwrap();
    db
}
