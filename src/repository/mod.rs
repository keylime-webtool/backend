pub mod alert;
pub mod attestation;
pub mod audit;
pub mod cache;
pub mod notification;
pub mod policy;
pub mod sqlite;

#[cfg(test)]
mod repository_tests;

pub use alert::{
    AlertFilter, AlertRepository, InMemoryAlertRepository, SummaryFilter, DEFAULT_ALERTS_PAGE_SIZE,
    MAX_ALERTS_PAGE_SIZE,
};
pub use attestation::{
    AttestationRepository, FailureFilter, FallbackAttestationRepository, IncidentFilter,
    DEFAULT_FAILURES_PAGE_SIZE, DEFAULT_INCIDENTS_PAGE_SIZE, MAX_FAILURES_PAGE_SIZE,
    MAX_INCIDENTS_PAGE_SIZE,
};
pub use audit::{AuditFilter, AuditRepository, InMemoryAuditRepository};
pub use cache::{CacheBackend, InMemoryCacheBackend, RedisCacheBackend};
pub use notification::{InMemoryNotificationRepository, NotificationRepository};
pub use policy::{InMemoryPolicyRepository, PolicyRepository};
pub use sqlite::SqliteDb;

use std::sync::Arc;

pub struct Repositories {
    pub alert: Arc<dyn AlertRepository>,
    pub attestation: Arc<dyn AttestationRepository>,
    pub policy: Arc<dyn PolicyRepository>,
    pub audit: Arc<dyn AuditRepository>,
    pub notification: Arc<dyn NotificationRepository>,
}

impl Repositories {
    pub fn in_memory() -> Self {
        Self {
            alert: Arc::new(InMemoryAlertRepository::new_with_seed_data()),
            attestation: Arc::new(FallbackAttestationRepository::new_with_seed_data()),
            policy: Arc::new(InMemoryPolicyRepository::new()),
            audit: Arc::new(InMemoryAuditRepository::new()),
            notification: Arc::new(InMemoryNotificationRepository::new()),
        }
    }

    /// In-memory repositories without mock incident seeding (used by
    /// unit tests that expect an empty incident list).
    pub fn in_memory_empty() -> Self {
        Self {
            alert: Arc::new(InMemoryAlertRepository::new_with_seed_data()),
            attestation: Arc::new(FallbackAttestationRepository::new()),
            policy: Arc::new(InMemoryPolicyRepository::new()),
            audit: Arc::new(InMemoryAuditRepository::new()),
            notification: Arc::new(InMemoryNotificationRepository::new()),
        }
    }
}
