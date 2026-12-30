use std::collections::BTreeMap;
use std::sync::RwLock;

use async_trait::async_trait;
use chrono::Utc;
use uuid::Uuid;

use crate::api::response::PaginatedResponse;
use crate::error::AppResult;
use crate::models::alert::{seed_alerts, Alert, AlertSeverity, AlertState, AlertSummary};

/// Default page size for the paginated alert list (FR-118), aligned
/// with the FR-111/FR-117 frontend entries-per-page default.
pub const DEFAULT_ALERTS_PAGE_SIZE: u64 = 5;

/// Default maximum page size for the paginated alert list (FR-118).
/// Deployments may lower or raise it via `AlertFilter::max_page_size`
/// (the handler resolves it from `ALERTS_MAX_PAGE_SIZE`).
pub const MAX_ALERTS_PAGE_SIZE: u64 = 100;

/// Filter carried through `AlertRepository::list` (FR-118): optional
/// severity/type/state filters, the `include_mock` flag, and the
/// requested page. Filter values are loose strings — an unknown value
/// yields an empty result set, not an error. Implementations filter
/// first, then slice exactly one page, so totals always describe the
/// filtered set. Ordering is deterministic — `created_timestamp`
/// descending with `id` ascending as the tie-break — so page
/// boundaries are stable.
#[derive(Debug, Clone, PartialEq)]
pub struct AlertFilter {
    pub severity: Option<String>,
    pub state: Option<String>,
    pub alert_type: Option<String>,
    pub include_mock: bool,
    pub page: u64,
    pub page_size: u64,
    pub max_page_size: u64,
}

impl AlertFilter {
    /// Unfiltered first page with the FR-118 defaults.
    pub fn new(include_mock: bool) -> Self {
        Self {
            severity: None,
            state: None,
            alert_type: None,
            include_mock,
            page: 1,
            page_size: DEFAULT_ALERTS_PAGE_SIZE,
            max_page_size: MAX_ALERTS_PAGE_SIZE,
        }
    }

    /// Page actually served (1-based; zero clamps to the first page).
    pub fn served_page(&self) -> u64 {
        self.page.max(1)
    }

    /// Page size actually served: never below 1, never above the cap.
    pub fn served_page_size(&self) -> u64 {
        self.page_size.clamp(1, self.max_page_size.max(1))
    }

    /// Offset of the served page within the filtered set.
    pub fn offset(&self) -> u64 {
        (self.served_page() - 1).saturating_mul(self.served_page_size())
    }

    /// Wrap one served page with pagination metadata computed over the
    /// filtered set (`total_items` counts every match, not this page).
    pub fn paginated(&self, items: Vec<Alert>, total_items: u64) -> PaginatedResponse<Alert> {
        let page_size = self.served_page_size();
        PaginatedResponse {
            items,
            page: self.served_page(),
            page_size,
            total_items,
            total_pages: total_items.div_ceil(page_size),
        }
    }
}

/// Loose-string match against a serde-serialized enum label: unknown
/// filter values simply match nothing (empty result, not an error),
/// keeping severity/type/state behavior consistent (FR-118).
fn enum_label_matches(value: &impl serde::Serialize, filter: &str) -> bool {
    serde_json::to_string(value)
        .map(|json| json.trim_matches('"') == filter)
        .unwrap_or(false)
}

/// Serialize an enum to its wire label (e.g. `Critical` → `"critical"`)
/// for use as a `by_*` map key.
fn enum_key(value: &impl serde::Serialize) -> String {
    serde_json::to_string(value)
        .map(|json| json.trim_matches('"').to_string())
        .unwrap_or_default()
}

/// Filter for `AlertRepository::summary` (FR-085): the three loose-string
/// filters plus `include_mock`, without pagination — totals describe the
/// full filtered set (FR-118 forbids unbounded `GET /api/alerts`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SummaryFilter {
    pub severity: Option<String>,
    pub state: Option<String>,
    pub alert_type: Option<String>,
    pub include_mock: bool,
}

impl SummaryFilter {
    /// Unfiltered summary (all severities/types/states).
    pub fn new(include_mock: bool) -> Self {
        Self {
            severity: None,
            state: None,
            alert_type: None,
            include_mock,
        }
    }
}

/// Shared predicate for the in-memory backend: mock visibility plus
/// the three loose-string filters.
fn alert_matches(
    alert: &Alert,
    severity: Option<&str>,
    state: Option<&str>,
    alert_type: Option<&str>,
    include_mock: bool,
) -> bool {
    if !include_mock && alert.mock {
        return false;
    }
    severity.map_or(true, |sev| enum_label_matches(&alert.severity, sev))
        && state.map_or(true, |st| enum_label_matches(&alert.state, st))
        && alert_type.map_or(true, |ty| enum_label_matches(&alert.alert_type, ty))
}

#[async_trait]
pub trait AlertRepository: Send + Sync + 'static {
    /// One page of alerts (FR-118). Filtering (severity/type/state)
    /// applies before slicing, `page_size` is capped at
    /// `filter.max_page_size`, and ordering is newest-first
    /// (`created_timestamp` descending, `id` ascending tie-break).
    /// Pages beyond the last return empty items with correct totals,
    /// never an error.
    async fn list(&self, filter: AlertFilter) -> AppResult<PaginatedResponse<Alert>>;
    /// Repository-internal unbounded read filtered by severity/state.
    /// Retained for background consumers (the metrics collector, the
    /// health monitor, alert generators) that must scan every alert.
    /// It MUST NOT back an HTTP handler: `GET /api/alerts` exposes no
    /// unbounded mode (FR-118; mirrors
    /// `AttestationRepository::list_failure_results`).
    async fn list_all(
        &self,
        severity: Option<&str>,
        state: Option<&str>,
        include_mock: bool,
    ) -> Vec<Alert>;
    async fn get(&self, id: Uuid) -> Option<Alert>;
    /// Insert a new runtime-generated alert (FR-049 automatic alert
    /// generation). The id must be pre-assigned by the caller.
    async fn create(&self, alert: &Alert) -> Result<(), String>;
    /// Aggregations over the full filtered set (FR-085): severity /
    /// type / state breakdowns plus the legacy `critical/warnings/info`
    /// counters and active counts — all derived from the same filtered
    /// slice, never paginated (FR-118).
    async fn summary(&self, filter: SummaryFilter) -> AlertSummary;
    async fn acknowledge(&self, id: Uuid) -> Result<(), String>;
    async fn investigate(&self, id: Uuid, assigned_to: Option<String>) -> Result<(), String>;
    async fn resolve(&self, id: Uuid, resolution: Option<String>) -> Result<(), String>;
    /// Auto-resolve an alert (FR-049): like `resolve`, but marks the
    /// alert `auto_resolved = true`. Used by background generators
    /// (e.g. the health monitor) when the underlying condition clears
    /// on its own. The default delegates to `resolve` so existing
    /// implementations keep compiling; the in-memory and SQLite
    /// backends override it to set the flag.
    async fn resolve_auto(&self, id: Uuid, resolution: Option<String>) -> Result<(), String> {
        self.resolve(id, resolution).await
    }
    async fn dismiss(&self, id: Uuid) -> Result<(), String>;
    async fn escalate(&self, id: Uuid) -> Result<(), String>;
    async fn seed_if_empty(&self) {}
}

pub struct InMemoryAlertRepository {
    alerts: RwLock<Vec<Alert>>,
}

impl InMemoryAlertRepository {
    pub fn new_with_seed_data() -> Self {
        Self {
            alerts: RwLock::new(seed_alerts()),
        }
    }
}

/// Shared resolve transition for the in-memory backend: manual
/// resolves leave `auto_resolved` untouched, automatic ones set it
/// (FR-049).
fn resolve_alert(
    alerts: &mut [Alert],
    id: Uuid,
    resolution: Option<String>,
    auto_resolved: bool,
) -> Result<(), String> {
    let alert = alerts
        .iter_mut()
        .find(|a| a.id == id)
        .ok_or_else(|| format!("alert {id} not found"))?;

    if matches!(alert.state, AlertState::Resolved | AlertState::Dismissed) {
        return Err(format!("alert already in terminal state {:?}", alert.state));
    }

    alert.state = AlertState::Resolved;
    if auto_resolved {
        alert.auto_resolved = true;
    }
    if let Some(reason) = resolution {
        alert.resolution = Some(reason);
    }
    Ok(())
}

#[async_trait]
impl AlertRepository for InMemoryAlertRepository {
    async fn list(&self, filter: AlertFilter) -> AppResult<PaginatedResponse<Alert>> {
        let alerts = self.alerts.read().unwrap();
        let mut matched: Vec<Alert> = alerts
            .iter()
            .filter(|a| {
                alert_matches(
                    a,
                    filter.severity.as_deref(),
                    filter.state.as_deref(),
                    filter.alert_type.as_deref(),
                    filter.include_mock,
                )
            })
            .cloned()
            .collect();
        // Deterministic newest-first ordering so page boundaries are
        // stable across requests (FR-118).
        matched.sort_by(|a, b| {
            b.created_timestamp
                .cmp(&a.created_timestamp)
                .then_with(|| a.id.cmp(&b.id))
        });

        let total_items = matched.len() as u64;
        let items = matched
            .into_iter()
            .skip(filter.offset() as usize)
            .take(filter.served_page_size() as usize)
            .collect();
        Ok(filter.paginated(items, total_items))
    }

    async fn list_all(
        &self,
        severity: Option<&str>,
        state: Option<&str>,
        include_mock: bool,
    ) -> Vec<Alert> {
        let alerts = self.alerts.read().unwrap();
        alerts
            .iter()
            .filter(|a| alert_matches(a, severity, state, None, include_mock))
            .cloned()
            .collect()
    }

    async fn get(&self, id: Uuid) -> Option<Alert> {
        let alerts = self.alerts.read().unwrap();
        alerts.iter().find(|a| a.id == id).cloned()
    }

    async fn create(&self, alert: &Alert) -> Result<(), String> {
        let mut alerts = self.alerts.write().unwrap();
        if alerts.iter().any(|a| a.id == alert.id) {
            return Err(format!("alert {} already exists", alert.id));
        }
        alerts.push(alert.clone());
        Ok(())
    }

    async fn summary(&self, filter: SummaryFilter) -> AlertSummary {
        let alerts = self.alerts.read().unwrap();
        let filtered: Vec<&Alert> = alerts
            .iter()
            .filter(|a| {
                alert_matches(
                    a,
                    filter.severity.as_deref(),
                    filter.state.as_deref(),
                    filter.alert_type.as_deref(),
                    filter.include_mock,
                )
            })
            .collect();

        let critical = filtered
            .iter()
            .filter(|a| a.severity == AlertSeverity::Critical)
            .count() as u64;

        let warnings = filtered
            .iter()
            .filter(|a| a.severity == AlertSeverity::Warning)
            .count() as u64;

        let info = filtered
            .iter()
            .filter(|a| a.severity == AlertSeverity::Info)
            .count() as u64;

        let is_active =
            |a: &&Alert| !matches!(a.state, AlertState::Resolved | AlertState::Dismissed);

        let active_critical = filtered
            .iter()
            .filter(|a| a.severity == AlertSeverity::Critical && is_active(a))
            .count() as u64;

        let active_warnings = filtered
            .iter()
            .filter(|a| a.severity == AlertSeverity::Warning && is_active(a))
            .count() as u64;

        let active_alerts = active_critical + active_warnings;

        let mut by_severity: BTreeMap<String, u64> = BTreeMap::new();
        let mut by_type: BTreeMap<String, u64> = BTreeMap::new();
        let mut by_state: BTreeMap<String, u64> = BTreeMap::new();
        for alert in &filtered {
            *by_severity.entry(enum_key(&alert.severity)).or_insert(0) += 1;
            *by_type.entry(enum_key(&alert.alert_type)).or_insert(0) += 1;
            *by_state.entry(enum_key(&alert.state)).or_insert(0) += 1;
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
        let mut alerts = self.alerts.write().unwrap();
        let alert = alerts
            .iter_mut()
            .find(|a| a.id == id)
            .ok_or_else(|| format!("alert {id} not found"))?;

        if alert.state != AlertState::New {
            return Err(format!(
                "cannot acknowledge alert in {:?} state — must be New",
                alert.state
            ));
        }

        alert.state = AlertState::Acknowledged;
        alert.acknowledged_timestamp = Some(Utc::now());
        Ok(())
    }

    async fn investigate(&self, id: Uuid, assigned_to: Option<String>) -> Result<(), String> {
        let mut alerts = self.alerts.write().unwrap();
        let alert = alerts
            .iter_mut()
            .find(|a| a.id == id)
            .ok_or_else(|| format!("alert {id} not found"))?;

        if !matches!(alert.state, AlertState::New | AlertState::Acknowledged) {
            return Err(format!(
                "cannot investigate alert in {:?} state — must be New or Acknowledged",
                alert.state
            ));
        }

        alert.state = AlertState::UnderInvestigation;
        if alert.acknowledged_timestamp.is_none() {
            alert.acknowledged_timestamp = Some(Utc::now());
        }
        if let Some(assignee) = assigned_to {
            alert.assigned_to = Some(assignee);
        }
        Ok(())
    }

    async fn resolve(&self, id: Uuid, resolution: Option<String>) -> Result<(), String> {
        let mut alerts = self.alerts.write().unwrap();
        resolve_alert(&mut alerts, id, resolution, false)
    }

    async fn resolve_auto(&self, id: Uuid, resolution: Option<String>) -> Result<(), String> {
        let mut alerts = self.alerts.write().unwrap();
        resolve_alert(&mut alerts, id, resolution, true)
    }

    async fn dismiss(&self, id: Uuid) -> Result<(), String> {
        let mut alerts = self.alerts.write().unwrap();
        let alert = alerts
            .iter_mut()
            .find(|a| a.id == id)
            .ok_or_else(|| format!("alert {id} not found"))?;

        if matches!(alert.state, AlertState::Resolved | AlertState::Dismissed) {
            return Err(format!("alert already in terminal state {:?}", alert.state));
        }

        alert.state = AlertState::Dismissed;
        Ok(())
    }

    async fn escalate(&self, id: Uuid) -> Result<(), String> {
        let mut alerts = self.alerts.write().unwrap();
        let alert = alerts
            .iter_mut()
            .find(|a| a.id == id)
            .ok_or_else(|| format!("alert {id} not found"))?;

        if matches!(alert.state, AlertState::Resolved | AlertState::Dismissed) {
            return Err(format!(
                "cannot escalate alert in terminal state {:?}",
                alert.state
            ));
        }

        alert.escalation_count += 1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn make_repo() -> Arc<dyn AlertRepository> {
        Arc::new(InMemoryAlertRepository::new_with_seed_data())
    }

    #[tokio::test]
    async fn seed_data_has_expected_alerts() {
        let repo = make_repo();
        let all = repo.list_all(None, None, true).await;
        assert_eq!(all.len(), 6);
    }

    #[tokio::test]
    async fn filter_by_severity() {
        let repo = make_repo();
        let critical = repo.list_all(Some("critical"), None, true).await;
        assert_eq!(critical.len(), 2);
        let info = repo.list_all(Some("info"), None, true).await;
        assert_eq!(info.len(), 2);
    }

    #[tokio::test]
    async fn filter_by_state() {
        let repo = make_repo();
        let new_alerts = repo.list_all(None, Some("new"), true).await;
        assert_eq!(new_alerts.len(), 2);
    }

    fn make_alert(id: &str, minutes_ago: i64, severity: AlertSeverity) -> Alert {
        make_alert_at(
            id,
            Utc::now() - chrono::Duration::minutes(minutes_ago),
            severity,
        )
    }

    fn make_alert_at(id: &str, created: chrono::DateTime<Utc>, severity: AlertSeverity) -> Alert {
        Alert {
            id: Uuid::parse_str(id).unwrap(),
            alert_type: crate::models::alert::AlertType::AttestationFailure,
            severity,
            description: "paginated test alert".into(),
            affected_agents: vec!["agent-1".into()],
            state: AlertState::New,
            created_timestamp: created,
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

    async fn repo_with_six_alerts() -> Arc<dyn AlertRepository> {
        let repo: Arc<dyn AlertRepository> = Arc::new(InMemoryAlertRepository {
            alerts: RwLock::new(Vec::new()),
        });
        for (i, severity) in [
            AlertSeverity::Critical,
            AlertSeverity::Warning,
            AlertSeverity::Info,
            AlertSeverity::Critical,
            AlertSeverity::Warning,
            AlertSeverity::Info,
        ]
        .into_iter()
        .enumerate()
        {
            let alert = make_alert(
                &format!("d0000000-0000-4000-8000-00000000000{}", i + 1),
                i as i64,
                severity,
            );
            repo.create(&alert).await.unwrap();
        }
        repo
    }

    #[tokio::test]
    async fn list_serves_requested_page_with_metadata() {
        let repo = repo_with_six_alerts().await;
        let mut filter = AlertFilter::new(true);
        filter.page = 2;
        filter.page_size = 2;
        filter.max_page_size = 10;

        let page = repo.list(filter).await.unwrap();

        assert_eq!(page.page, 2);
        assert_eq!(page.page_size, 2);
        assert_eq!(page.items.len(), 2);
        assert_eq!(page.total_items, 6);
        assert_eq!(page.total_pages, 3);
    }

    #[tokio::test]
    async fn list_orders_newest_first_with_id_tiebreak() {
        // A single base time so the first two alerts genuinely share a
        // timestamp and the id ascending tie-break decides.
        let base = Utc::now();
        let repo = InMemoryAlertRepository {
            alerts: RwLock::new(vec![
                make_alert_at(
                    "d0000000-0000-4000-8000-00000000000a",
                    base - chrono::Duration::minutes(5),
                    AlertSeverity::Info,
                ),
                make_alert_at(
                    "d0000000-0000-4000-8000-00000000000b",
                    base - chrono::Duration::minutes(5),
                    AlertSeverity::Info,
                ),
                make_alert_at(
                    "d0000000-0000-4000-8000-00000000000c",
                    base - chrono::Duration::minutes(1),
                    AlertSeverity::Info,
                ),
            ]),
        };
        let repo: Arc<dyn AlertRepository> = Arc::new(repo);
        let mut filter = AlertFilter::new(true);
        filter.page_size = 10;
        filter.max_page_size = 10;

        let page = repo.list(filter).await.unwrap();

        let ids: Vec<Uuid> = page.items.iter().map(|a| a.id).collect();
        let expected = vec![
            Uuid::parse_str("d0000000-0000-4000-8000-00000000000c").unwrap(),
            Uuid::parse_str("d0000000-0000-4000-8000-00000000000a").unwrap(),
            Uuid::parse_str("d0000000-0000-4000-8000-00000000000b").unwrap(),
        ];
        assert_eq!(
            ids, expected,
            "same-timestamp rows must order by id ascending (FR-118)"
        );
    }

    #[tokio::test]
    async fn list_filters_by_type() {
        let repo = make_repo();
        let mut filter = AlertFilter::new(true);
        filter.alert_type = Some("attestation_failure".into());
        filter.page_size = 10;
        filter.max_page_size = 10;

        let page = repo.list(filter).await.unwrap();
        assert_eq!(page.total_items, 2, "seed data has 2 attestation failures");

        let mut filter = AlertFilter::new(true);
        filter.alert_type = Some("no_such_type".into());
        let page = repo.list(filter).await.unwrap();
        assert!(page.items.is_empty());
        assert_eq!(page.total_items, 0, "unknown type yields empty, not error");
    }

    #[tokio::test]
    async fn list_page_beyond_last_is_empty_with_totals() {
        let repo = make_repo();
        let mut filter = AlertFilter::new(true);
        filter.page = 99;

        let page = repo.list(filter).await.unwrap();

        assert!(page.items.is_empty());
        assert_eq!(page.total_items, 6);
        assert_eq!(page.total_pages, 2);
    }

    #[tokio::test]
    async fn list_clamps_page_size_to_cap() {
        let repo = make_repo();
        let mut filter = AlertFilter::new(true);
        filter.page_size = 5_000;

        let page = repo.list(filter).await.unwrap();

        assert_eq!(page.page_size, MAX_ALERTS_PAGE_SIZE);
        assert_eq!(page.items.len(), 6);
        assert_eq!(page.total_pages, 1);
    }

    #[tokio::test]
    async fn list_excludes_mock_data_when_include_mock_is_false() {
        let repo = make_repo();
        let filter = AlertFilter::new(false);

        let page = repo.list(filter).await.unwrap();

        assert_eq!(page.total_items, 0, "seed alerts are all mock data");
    }

    #[tokio::test]
    async fn acknowledge_transitions_new_to_acknowledged() {
        let repo = make_repo();
        let new_alerts = repo.list_all(None, Some("new"), true).await;
        let id = new_alerts[0].id;

        repo.acknowledge(id).await.unwrap();

        let alert = repo.get(id).await.unwrap();
        assert_eq!(alert.state, AlertState::Acknowledged);
        assert!(alert.acknowledged_timestamp.is_some());
    }

    #[tokio::test]
    async fn acknowledge_rejects_non_new_state() {
        let repo = make_repo();
        let acked = repo.list_all(None, Some("acknowledged"), true).await;
        let id = acked[0].id;

        let result = repo.acknowledge(id).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn investigate_sets_assignee() {
        let repo = make_repo();
        let new_alerts = repo.list_all(None, Some("new"), true).await;
        let id = new_alerts[0].id;

        repo.investigate(id, Some("analyst@example.com".into()))
            .await
            .unwrap();

        let alert = repo.get(id).await.unwrap();
        assert_eq!(alert.state, AlertState::UnderInvestigation);
        assert_eq!(alert.assigned_to.as_deref(), Some("analyst@example.com"));
    }

    #[tokio::test]
    async fn resolve_sets_resolution_reason() {
        let repo = make_repo();
        let new_alerts = repo.list_all(None, Some("new"), true).await;
        let id = new_alerts[0].id;

        repo.resolve(id, Some("fixed the issue".into()))
            .await
            .unwrap();

        let alert = repo.get(id).await.unwrap();
        assert_eq!(alert.state, AlertState::Resolved);
        assert_eq!(alert.resolution.as_deref(), Some("fixed the issue"));
    }

    #[tokio::test]
    async fn dismiss_transitions_to_dismissed() {
        let repo = make_repo();
        let new_alerts = repo.list_all(None, Some("new"), true).await;
        let id = new_alerts[0].id;

        repo.dismiss(id).await.unwrap();

        let alert = repo.get(id).await.unwrap();
        assert_eq!(alert.state, AlertState::Dismissed);
    }

    #[tokio::test]
    async fn escalate_increments_count() {
        let repo = make_repo();
        let new_alerts = repo.list_all(None, Some("new"), true).await;
        let id = new_alerts[0].id;
        let before = repo.get(id).await.unwrap().escalation_count;

        repo.escalate(id).await.unwrap();

        let alert = repo.get(id).await.unwrap();
        assert_eq!(alert.escalation_count, before + 1);
    }

    #[tokio::test]
    async fn manual_resolve_leaves_auto_resolved_false() {
        let repo = make_repo();
        let new_alerts = repo.list_all(None, Some("new"), true).await;
        let id = new_alerts[0].id;

        repo.resolve(id, Some("fixed by operator".into()))
            .await
            .unwrap();

        let alert = repo.get(id).await.unwrap();
        assert_eq!(alert.state, AlertState::Resolved);
        assert!(!alert.auto_resolved);
    }

    #[tokio::test]
    async fn resolve_auto_sets_auto_resolved_flag() {
        let repo = make_repo();
        let new_alerts = repo.list_all(None, Some("new"), true).await;
        let id = new_alerts[0].id;

        repo.resolve_auto(id, Some("service recovered".into()))
            .await
            .unwrap();

        let alert = repo.get(id).await.unwrap();
        assert_eq!(alert.state, AlertState::Resolved);
        assert!(alert.auto_resolved, "FR-049 auto-resolve must set the flag");
        assert_eq!(alert.resolution.as_deref(), Some("service recovered"));
    }

    #[tokio::test]
    async fn resolve_auto_rejects_terminal_state() {
        let repo = make_repo();
        let resolved = repo.list_all(None, Some("resolved"), true).await;
        let id = resolved[0].id;

        let result = repo.resolve_auto(id, None).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn cannot_resolve_already_resolved() {
        let repo = make_repo();
        let resolved = repo.list_all(None, Some("resolved"), true).await;
        let id = resolved[0].id;

        let result = repo.resolve(id, None).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn summary_counts_active_alerts() {
        let repo = make_repo();
        let summary = repo.summary(SummaryFilter::new(true)).await;
        assert_eq!(summary.critical, 2);
        assert_eq!(summary.warnings, 2);
        assert_eq!(summary.info, 2);
        assert_eq!(summary.active_alerts, 4);
        assert_eq!(summary.active_critical, 2);
        assert_eq!(summary.active_warnings, 2);
        // By-dimension breakdowns (FR-085) reflect the full set, not a page.
        assert_eq!(summary.by_severity.get("critical"), Some(&2));
        assert_eq!(summary.by_severity.get("warning"), Some(&2));
        assert_eq!(summary.by_severity.get("info"), Some(&2));
        assert_eq!(summary.by_state.get("new"), Some(&2));
        assert_eq!(summary.by_state.get("resolved"), Some(&1));
        assert_eq!(summary.by_state.get("dismissed"), Some(&1));
        assert_eq!(summary.by_type.get("attestation_failure"), Some(&2));
        assert_eq!(summary.by_type.get("cert_expiry"), Some(&1));
    }

    #[tokio::test]
    async fn summary_filtered_by_severity() {
        let repo = make_repo();
        let mut filter = SummaryFilter::new(true);
        filter.severity = Some("warning".into());
        let summary = repo.summary(filter).await;
        assert_eq!(summary.critical, 0);
        assert_eq!(summary.warnings, 2);
        assert_eq!(summary.info, 0);
        assert_eq!(summary.by_severity.len(), 1);
        assert_eq!(summary.by_severity.get("warning"), Some(&2));
        // Totals still describe the filtered set.
        assert_eq!(summary.by_state.get("new"), Some(&1));
        assert_eq!(summary.by_state.get("acknowledged"), Some(&1));
    }

    #[tokio::test]
    async fn summary_filtered_by_state() {
        let repo = make_repo();
        let mut filter = SummaryFilter::new(true);
        filter.state = Some("resolved".into());
        let summary = repo.summary(filter).await;
        assert_eq!(summary.critical, 0);
        assert_eq!(summary.warnings, 0);
        assert_eq!(summary.info, 1);
        assert_eq!(summary.by_state.get("resolved"), Some(&1));
        assert_eq!(summary.by_type.get("pcr_change"), Some(&1));
        assert_eq!(summary.by_severity.get("info"), Some(&1));
    }

    #[tokio::test]
    async fn summary_filtered_by_type() {
        let repo = make_repo();
        let mut filter = SummaryFilter::new(true);
        filter.alert_type = Some("attestation_failure".into());
        let summary = repo.summary(filter).await;
        assert_eq!(summary.critical, 1);
        assert_eq!(summary.warnings, 1);
        assert_eq!(summary.info, 0);
        assert_eq!(summary.by_type.get("attestation_failure"), Some(&2));
    }

    #[tokio::test]
    async fn summary_by_type_and_state_breakdowns() {
        let repo = make_repo();
        let summary = repo.summary(SummaryFilter::new(true)).await;
        // by_type covers every distinct alert_type in seed data
        assert_eq!(summary.by_type.get("policy_violation"), Some(&1));
        assert_eq!(summary.by_type.get("pcr_change"), Some(&1));
        assert_eq!(summary.by_type.get("clock_skew"), Some(&1));
        // by_state covers every distinct lifecycle state
        assert_eq!(summary.by_state.get("new"), Some(&2));
        assert_eq!(summary.by_state.get("acknowledged"), Some(&1));
        assert_eq!(summary.by_state.get("under_investigation"), Some(&1));
    }

    #[tokio::test]
    async fn summary_unknown_filter_yields_empty() {
        let repo = make_repo();
        let mut filter = SummaryFilter::new(true);
        filter.severity = Some("no_such_severity".into());
        let summary = repo.summary(filter).await;
        assert_eq!(summary.critical, 0);
        assert_eq!(summary.warnings, 0);
        assert_eq!(summary.info, 0);
        assert_eq!(summary.active_alerts, 0);
        assert!(summary.by_severity.is_empty());
        assert!(summary.by_type.is_empty());
        assert!(summary.by_state.is_empty());
    }

    #[tokio::test]
    async fn summary_respects_include_mock_flag() {
        let repo = make_repo();
        // Seed data is all mock → include_mock=false yields empty
        let summary = repo.summary(SummaryFilter::new(false)).await;
        assert_eq!(summary.critical, 0);
        assert_eq!(summary.warnings, 0);
        assert_eq!(summary.info, 0);
        assert!(summary.by_severity.is_empty());
    }

    #[tokio::test]
    async fn summary_filters_compose() {
        let repo = make_repo();
        let filter = SummaryFilter {
            severity: Some("critical".into()),
            state: Some("new".into()),
            alert_type: None,
            include_mock: true,
        };
        let summary = repo.summary(filter).await;
        // Only a000...001 matches critical + new
        assert_eq!(summary.critical, 1);
        assert_eq!(summary.warnings, 0);
        assert_eq!(summary.by_severity.get("critical"), Some(&1));
        assert_eq!(summary.by_state.get("new"), Some(&1));
    }

    #[tokio::test]
    async fn concurrent_escalations_are_serialized() {
        let repo = make_repo();
        let new_alerts = repo.list_all(None, Some("new"), true).await;
        let id = new_alerts[0].id;
        let before = repo.get(id).await.unwrap().escalation_count;

        let n = 50u32;
        let mut handles = Vec::new();
        for _ in 0..n {
            let repo = repo.clone();
            handles.push(tokio::spawn(async move {
                repo.escalate(id).await.unwrap();
            }));
        }
        for h in handles {
            h.await.unwrap();
        }

        let alert = repo.get(id).await.unwrap();
        assert_eq!(alert.escalation_count, before + n);
    }

    #[tokio::test]
    async fn concurrent_reads_during_writes() {
        let repo = make_repo();
        let new_alerts = repo.list_all(None, Some("new"), true).await;
        let id = new_alerts[0].id;

        let mut handles = Vec::new();

        // Spawn readers
        for _ in 0..20 {
            let repo = repo.clone();
            handles.push(tokio::spawn(async move {
                let _ = repo.list_all(None, None, true).await;
                let _ = repo.get(id).await;
                let _ = repo.summary(SummaryFilter::new(true)).await;
            }));
        }

        // Spawn writers interleaved
        for _ in 0..10 {
            let repo = repo.clone();
            handles.push(tokio::spawn(async move {
                let _ = repo.escalate(id).await;
            }));
        }

        for h in handles {
            h.await.unwrap();
        }

        let alert = repo.get(id).await.unwrap();
        assert!(alert.escalation_count >= 10);
    }
}
