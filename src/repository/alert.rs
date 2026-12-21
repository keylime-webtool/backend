use std::sync::RwLock;

use async_trait::async_trait;
use chrono::Utc;
use uuid::Uuid;

use crate::models::alert::{seed_alerts, Alert, AlertSeverity, AlertState, AlertSummary};

#[async_trait]
pub trait AlertRepository: Send + Sync + 'static {
    async fn list(
        &self,
        severity: Option<&str>,
        state: Option<&str>,
        include_mock: bool,
    ) -> Vec<Alert>;
    async fn get(&self, id: Uuid) -> Option<Alert>;
    /// Insert a new runtime-generated alert (FR-049 automatic alert
    /// generation). The id must be pre-assigned by the caller.
    async fn create(&self, alert: &Alert) -> Result<(), String>;
    async fn summary(&self, include_mock: bool) -> AlertSummary;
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
    async fn list(
        &self,
        severity: Option<&str>,
        state: Option<&str>,
        include_mock: bool,
    ) -> Vec<Alert> {
        let alerts = self.alerts.read().unwrap();
        alerts
            .iter()
            .filter(|a| {
                if !include_mock && a.mock {
                    return false;
                }
                if let Some(sev) = severity {
                    let a_sev = serde_json::to_string(&a.severity).unwrap_or_default();
                    let a_sev = a_sev.trim_matches('"');
                    if a_sev != sev {
                        return false;
                    }
                }
                if let Some(st) = state {
                    let a_st = serde_json::to_string(&a.state).unwrap_or_default();
                    let a_st = a_st.trim_matches('"');
                    if a_st != st {
                        return false;
                    }
                }
                true
            })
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

    async fn summary(&self, include_mock: bool) -> AlertSummary {
        let alerts = self.alerts.read().unwrap();
        let visible = |a: &&Alert| include_mock || !a.mock;

        let critical = alerts
            .iter()
            .filter(visible)
            .filter(|a| a.severity == AlertSeverity::Critical)
            .count() as u64;

        let warnings = alerts
            .iter()
            .filter(visible)
            .filter(|a| a.severity == AlertSeverity::Warning)
            .count() as u64;

        let info = alerts
            .iter()
            .filter(visible)
            .filter(|a| a.severity == AlertSeverity::Info)
            .count() as u64;

        let is_active =
            |a: &&Alert| !matches!(a.state, AlertState::Resolved | AlertState::Dismissed);

        let active_critical = alerts
            .iter()
            .filter(visible)
            .filter(|a| a.severity == AlertSeverity::Critical && is_active(a))
            .count() as u64;

        let active_warnings = alerts
            .iter()
            .filter(visible)
            .filter(|a| a.severity == AlertSeverity::Warning && is_active(a))
            .count() as u64;

        let active_alerts = active_critical + active_warnings;

        AlertSummary {
            critical,
            warnings,
            info,
            active_alerts,
            active_critical,
            active_warnings,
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
        let all = repo.list(None, None, true).await;
        assert_eq!(all.len(), 6);
    }

    #[tokio::test]
    async fn filter_by_severity() {
        let repo = make_repo();
        let critical = repo.list(Some("critical"), None, true).await;
        assert_eq!(critical.len(), 2);
        let info = repo.list(Some("info"), None, true).await;
        assert_eq!(info.len(), 2);
    }

    #[tokio::test]
    async fn filter_by_state() {
        let repo = make_repo();
        let new_alerts = repo.list(None, Some("new"), true).await;
        assert_eq!(new_alerts.len(), 2);
    }

    #[tokio::test]
    async fn acknowledge_transitions_new_to_acknowledged() {
        let repo = make_repo();
        let new_alerts = repo.list(None, Some("new"), true).await;
        let id = new_alerts[0].id;

        repo.acknowledge(id).await.unwrap();

        let alert = repo.get(id).await.unwrap();
        assert_eq!(alert.state, AlertState::Acknowledged);
        assert!(alert.acknowledged_timestamp.is_some());
    }

    #[tokio::test]
    async fn acknowledge_rejects_non_new_state() {
        let repo = make_repo();
        let acked = repo.list(None, Some("acknowledged"), true).await;
        let id = acked[0].id;

        let result = repo.acknowledge(id).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn investigate_sets_assignee() {
        let repo = make_repo();
        let new_alerts = repo.list(None, Some("new"), true).await;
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
        let new_alerts = repo.list(None, Some("new"), true).await;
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
        let new_alerts = repo.list(None, Some("new"), true).await;
        let id = new_alerts[0].id;

        repo.dismiss(id).await.unwrap();

        let alert = repo.get(id).await.unwrap();
        assert_eq!(alert.state, AlertState::Dismissed);
    }

    #[tokio::test]
    async fn escalate_increments_count() {
        let repo = make_repo();
        let new_alerts = repo.list(None, Some("new"), true).await;
        let id = new_alerts[0].id;
        let before = repo.get(id).await.unwrap().escalation_count;

        repo.escalate(id).await.unwrap();

        let alert = repo.get(id).await.unwrap();
        assert_eq!(alert.escalation_count, before + 1);
    }

    #[tokio::test]
    async fn manual_resolve_leaves_auto_resolved_false() {
        let repo = make_repo();
        let new_alerts = repo.list(None, Some("new"), true).await;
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
        let new_alerts = repo.list(None, Some("new"), true).await;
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
        let resolved = repo.list(None, Some("resolved"), true).await;
        let id = resolved[0].id;

        let result = repo.resolve_auto(id, None).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn cannot_resolve_already_resolved() {
        let repo = make_repo();
        let resolved = repo.list(None, Some("resolved"), true).await;
        let id = resolved[0].id;

        let result = repo.resolve(id, None).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn summary_counts_active_alerts() {
        let repo = make_repo();
        let summary = repo.summary(true).await;
        assert_eq!(summary.critical, 2);
        assert_eq!(summary.warnings, 2);
        assert_eq!(summary.info, 2);
        assert_eq!(summary.active_alerts, 4);
        assert_eq!(summary.active_critical, 2);
        assert_eq!(summary.active_warnings, 2);
    }

    #[tokio::test]
    async fn concurrent_escalations_are_serialized() {
        let repo = make_repo();
        let new_alerts = repo.list(None, Some("new"), true).await;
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
        let new_alerts = repo.list(None, Some("new"), true).await;
        let id = new_alerts[0].id;

        let mut handles = Vec::new();

        // Spawn readers
        for _ in 0..20 {
            let repo = repo.clone();
            handles.push(tokio::spawn(async move {
                let _ = repo.list(None, None, true).await;
                let _ = repo.get(id).await;
                let _ = repo.summary(true).await;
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
