use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use rsa::RsaPublicKey;
use tokio::time::Instant;

use crate::api::events::EventBus;
use crate::audit::service::AuditService;
use crate::auth::service::{AuthService, AuthSettings};
use crate::config::{AttestationAlertConfig, NotificationsConfig, SiemConfig, SshConfig};
use crate::keylime::client::KeylimeClient;
use crate::repository::{
    AlertRepository, AttestationRepository, AuditRepository, CacheBackend, NotificationRepository,
    PolicyRepository,
};
use crate::services::notification_ingest::{ChannelHealth, NotificationQuarantine};
use crate::settings_store::{self, PersistedKeylime, PersistedSettings};

const DEDUP_INTERVAL: Duration = Duration::from_secs(30);

/// How long a dashboard-initiated delete suppresses external-removal
/// detection for the same agent (FR-101).
const RECENT_DELETE_TTL: Duration = Duration::from_secs(3600);

/// Bound on remembered dashboard deletes so the set cannot grow
/// without limit (FR-101).
const RECENT_DELETE_CAPACITY: usize = 1000;

struct AttestationSnapshot {
    success: bool,
    recorded_at: Instant,
}

/// Consecutive failed observations per agent (FR-011/047). Verifiers
/// report a consecutive-failure counter only for push-mode agents;
/// for pull-mode agents this streak is the only available signal.
struct AttestationStreaks {
    counts: HashMap<String, u64>,
}

impl AttestationStreaks {
    fn new() -> Self {
        Self {
            counts: HashMap::new(),
        }
    }

    /// Record one observation outcome and return the agent's current
    /// consecutive-failure streak. A successful observation resets it.
    fn observe(&mut self, agent_id: &str, failed: bool) -> u64 {
        if !failed {
            self.counts.remove(agent_id);
            return 0;
        }
        let streak = self
            .counts
            .get(agent_id)
            .map_or(1, |count| count.saturating_add(1));
        self.counts.insert(agent_id.to_string(), streak);
        streak
    }
}

/// Bounded, TTL-based memory of agents deleted through the dashboard,
/// used to distinguish external removals from our own deletes (FR-101).
#[derive(Default)]
pub struct RecentlyDeletedAgents {
    entries: Mutex<VecDeque<(String, std::time::Instant)>>,
}

impl RecentlyDeletedAgents {
    pub fn record(&self, agent_id: &str) {
        let mut entries = self.entries.lock().unwrap();
        if entries.len() >= RECENT_DELETE_CAPACITY {
            entries.pop_front();
        }
        entries.push_back((agent_id.to_string(), std::time::Instant::now()));
    }

    /// Whether `agent_id` was deleted via the dashboard within the TTL.
    pub fn contains(&self, agent_id: &str) -> bool {
        let mut entries = self.entries.lock().unwrap();
        let now = std::time::Instant::now();
        entries.retain(|(_, deleted_at)| now.duration_since(*deleted_at) < RECENT_DELETE_TTL);
        entries.iter().any(|(id, _)| id == agent_id)
    }
}

#[derive(Clone)]
pub struct AppState {
    keylime_inner: Arc<RwLock<Arc<KeylimeClient>>>,
    pub alert_repo: Arc<dyn AlertRepository>,
    pub attestation_repo: Arc<dyn AttestationRepository>,
    pub policy_repo: Arc<dyn PolicyRepository>,
    pub audit_repo: Arc<dyn AuditRepository>,
    pub notification_repo: Arc<dyn NotificationRepository>,
    pub audit: Arc<AuditService>,
    pub cache: Arc<dyn CacheBackend>,
    pub auth: Arc<AuthService>,
    config_path: Option<PathBuf>,
    seed_mock_data: Arc<AtomicBool>,
    ssh_config: Arc<SshConfig>,
    attestation_tracker: Arc<RwLock<HashMap<String, AttestationSnapshot>>>,
    attestation_streaks: Arc<RwLock<AttestationStreaks>>,
    notifications: NotificationsConfig,
    attestation_alerts: AttestationAlertConfig,
    siem: SiemConfig,
    revocation_key: Option<Arc<RsaPublicKey>>,
    events: EventBus,
    zmq_health: Arc<RwLock<ChannelHealth>>,
    quarantine: Arc<NotificationQuarantine>,
    recently_deleted_agents: Arc<RecentlyDeletedAgents>,
}

impl AppState {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        keylime: KeylimeClient,
        alert_repo: Arc<dyn AlertRepository>,
        attestation_repo: Arc<dyn AttestationRepository>,
        policy_repo: Arc<dyn PolicyRepository>,
        audit_repo: Arc<dyn AuditRepository>,
        cache: Arc<dyn CacheBackend>,
        config_path: Option<PathBuf>,
        seed_mock_data: bool,
    ) -> Self {
        Self {
            keylime_inner: Arc::new(RwLock::new(Arc::new(keylime))),
            alert_repo,
            attestation_repo,
            policy_repo,
            audit: Arc::new(AuditService::new(audit_repo.clone())),
            audit_repo,
            notification_repo: Arc::new(crate::repository::InMemoryNotificationRepository::new()),
            cache,
            auth: Arc::new(AuthService::new(AuthSettings::development())),
            config_path,
            seed_mock_data: Arc::new(AtomicBool::new(seed_mock_data)),
            ssh_config: Arc::new(SshConfig::default()),
            attestation_tracker: Arc::new(RwLock::new(HashMap::new())),
            attestation_streaks: Arc::new(RwLock::new(AttestationStreaks::new())),
            notifications: NotificationsConfig::default(),
            attestation_alerts: AttestationAlertConfig::default(),
            siem: SiemConfig::default(),
            revocation_key: None,
            events: EventBus::new(),
            zmq_health: Arc::new(RwLock::new(ChannelHealth::default())),
            quarantine: Arc::new(NotificationQuarantine::default()),
            recently_deleted_agents: Arc::new(RecentlyDeletedAgents::default()),
        }
    }

    pub fn with_ssh_config(mut self, ssh_config: SshConfig) -> Self {
        self.ssh_config = Arc::new(ssh_config);
        self
    }

    /// Replace the default development auth service with an
    /// environment-configured one (production startup).
    pub fn with_auth(mut self, auth: Arc<AuthService>) -> Self {
        self.auth = auth;
        self
    }

    /// Replace the default audit service with one resumed from the
    /// persisted chain tip (used at production startup).
    pub fn with_audit_service(mut self, service: Arc<AuditService>) -> Self {
        self.audit = service;
        self
    }

    /// Wire the notification persistence backend (SQLite in
    /// production; defaults to in-memory).
    pub fn with_notification_repo(mut self, repo: Arc<dyn NotificationRepository>) -> Self {
        self.notification_repo = repo;
        self
    }

    /// Wire notification-ingestion settings and the SR-031 revocation
    /// public key (production startup).
    pub fn with_notifications(
        mut self,
        config: NotificationsConfig,
        revocation_key: Option<RsaPublicKey>,
    ) -> Self {
        self.notifications = config;
        self.revocation_key = revocation_key.map(Arc::new);
        self
    }

    pub fn ssh_config(&self) -> &SshConfig {
        &self.ssh_config
    }

    /// Wire SIEM integration settings (FR-063); defaults keep the
    /// Prometheus scrape endpoint enabled.
    pub fn with_siem(mut self, siem: SiemConfig) -> Self {
        self.siem = siem;
        self
    }

    pub fn siem(&self) -> &SiemConfig {
        &self.siem
    }

    pub fn notifications(&self) -> &NotificationsConfig {
        &self.notifications
    }

    /// Wire consecutive-attestation-failure alert settings
    /// (FR-011/047, production startup); defaults raise at 3.
    pub fn with_attestation_alerts(mut self, config: AttestationAlertConfig) -> Self {
        self.attestation_alerts = config;
        self
    }

    pub fn attestation_alerts(&self) -> &AttestationAlertConfig {
        &self.attestation_alerts
    }

    pub fn revocation_key(&self) -> Option<Arc<RsaPublicKey>> {
        self.revocation_key.clone()
    }

    pub fn events(&self) -> &EventBus {
        &self.events
    }

    pub fn zmq_health(&self) -> Arc<RwLock<ChannelHealth>> {
        self.zmq_health.clone()
    }

    pub fn quarantine(&self) -> &NotificationQuarantine {
        &self.quarantine
    }

    pub fn recently_deleted_agents(&self) -> &RecentlyDeletedAgents {
        &self.recently_deleted_agents
    }

    pub fn keylime(&self) -> Arc<KeylimeClient> {
        self.keylime_inner.read().unwrap().clone()
    }

    pub fn swap_keylime(&self, new_client: KeylimeClient) {
        *self.keylime_inner.write().unwrap() = Arc::new(new_client);
    }

    pub fn seed_mock_data(&self) -> bool {
        self.seed_mock_data.load(Ordering::Relaxed)
    }

    pub fn set_seed_mock_data(&self, val: bool) {
        self.seed_mock_data.store(val, Ordering::Relaxed);
    }

    pub fn persist_settings(&self) {
        let Some(path) = self.config_path.clone() else {
            return;
        };
        let kl = self.keylime();
        let settings = PersistedSettings {
            keylime: Some(PersistedKeylime {
                verifier_url: kl.verifier_url().to_string(),
                registrar_url: kl.registrar_url().to_string(),
            }),
            mtls: kl.mtls_config().cloned(),
            seed_mock_data: if self.seed_mock_data() {
                Some(true)
            } else {
                None
            },
            notifications: Some(self.notifications.clone()),
        };
        tokio::spawn(settings_store::save_persisted_settings(path, settings));
    }

    pub fn should_record_attestation(&self, agent_id: &str, success: bool) -> bool {
        let tracker = self.attestation_tracker.read().unwrap();
        match tracker.get(agent_id) {
            None => true,
            Some(snapshot) => {
                if snapshot.success != success {
                    return true;
                }
                snapshot.recorded_at.elapsed() >= DEDUP_INTERVAL
            }
        }
    }

    pub fn tracked_agent_ids(&self) -> Vec<String> {
        let tracker = self.attestation_tracker.read().unwrap();
        tracker.keys().cloned().collect()
    }

    pub fn tracked_success(&self, agent_id: &str) -> Option<bool> {
        let tracker = self.attestation_tracker.read().unwrap();
        tracker.get(agent_id).map(|s| s.success)
    }

    pub fn mark_recorded(&self, agent_id: &str, success: bool) {
        let mut tracker = self.attestation_tracker.write().unwrap();
        tracker.insert(
            agent_id.to_string(),
            AttestationSnapshot {
                success,
                recorded_at: Instant::now(),
            },
        );
    }

    /// Record one attestation observation outcome per agent and return
    /// its current consecutive-failure streak (FR-011/047). Unlike the
    /// dedup tracker above, this counts *every* observation so failed
    /// agents cross the alert threshold even when the verifier reports
    /// no `consecutive_attestation_failures` counter (pull mode).
    pub fn record_attestation_outcome(&self, agent_id: &str, success: bool) -> u64 {
        self.attestation_streaks
            .write()
            .unwrap()
            .observe(agent_id, !success)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::KeylimeConfig;
    use crate::keylime::client::KeylimeClient;
    use crate::repository::{InMemoryCacheBackend, Repositories};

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

    #[test]
    fn dedup_tracker_records_new_agent() {
        let state = test_state();
        assert!(state.should_record_attestation("agent-1", true));
    }

    #[test]
    fn dedup_tracker_blocks_duplicate_within_interval() {
        let state = test_state();
        state.mark_recorded("agent-1", true);
        assert!(!state.should_record_attestation("agent-1", true));
    }

    #[test]
    fn dedup_tracker_allows_state_change() {
        let state = test_state();
        state.mark_recorded("agent-1", true);
        assert!(state.should_record_attestation("agent-1", false));
    }

    #[test]
    fn dedup_tracker_allows_after_interval() {
        let state = test_state();
        {
            let mut tracker = state.attestation_tracker.write().unwrap();
            tracker.insert(
                "agent-1".to_string(),
                AttestationSnapshot {
                    success: true,
                    recorded_at: Instant::now() - DEDUP_INTERVAL - Duration::from_secs(1),
                },
            );
        }
        assert!(state.should_record_attestation("agent-1", true));
    }

    #[test]
    fn recently_deleted_agents_records_membership() {
        let deleted = RecentlyDeletedAgents::default();
        assert!(!deleted.contains("agent-1"));
        deleted.record("agent-1");
        assert!(deleted.contains("agent-1"));
        assert!(!deleted.contains("agent-2"));
    }

    #[test]
    fn recently_deleted_agents_expires_after_ttl() {
        let deleted = RecentlyDeletedAgents::default();
        {
            let mut entries = deleted.entries.lock().unwrap();
            entries.push_back((
                "agent-1".to_string(),
                std::time::Instant::now() - RECENT_DELETE_TTL - Duration::from_secs(1),
            ));
        }
        assert!(
            !deleted.contains("agent-1"),
            "expired entries must be pruned on lookup"
        );
    }

    #[test]
    fn recently_deleted_agents_is_bounded() {
        let deleted = RecentlyDeletedAgents::default();
        for i in 0..(RECENT_DELETE_CAPACITY + 50) {
            deleted.record(&format!("agent-{i}"));
        }
        let count = deleted.entries.lock().unwrap().len();
        assert_eq!(count, RECENT_DELETE_CAPACITY);
    }

    #[test]
    fn attestation_streak_increments_per_failed_observation() {
        let state = test_state();
        assert_eq!(state.record_attestation_outcome("agent-1", false), 1);
        assert_eq!(state.record_attestation_outcome("agent-1", false), 2);
        assert_eq!(state.record_attestation_outcome("agent-1", false), 3);
    }

    #[test]
    fn attestation_streak_resets_on_success() {
        let state = test_state();
        state.record_attestation_outcome("agent-1", false);
        state.record_attestation_outcome("agent-1", false);
        assert_eq!(state.record_attestation_outcome("agent-1", true), 0);
        assert_eq!(state.record_attestation_outcome("agent-1", false), 1);
    }

    #[test]
    fn attestation_streaks_are_tracked_per_agent() {
        let state = test_state();
        state.record_attestation_outcome("agent-1", false);
        assert_eq!(
            state.record_attestation_outcome("agent-2", false),
            1,
            "agents must not share streaks"
        );
    }

    #[test]
    fn default_state_wires_notification_infrastructure() {
        let state = test_state();
        assert!(!state.notifications().allow_unsigned, "SR-031 default");
        assert!(state.notifications().enabled);
        assert!(state.revocation_key().is_none());
        assert!(state.quarantine().is_empty());
        assert!(!state.recently_deleted_agents().contains("any"));
    }
}
