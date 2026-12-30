#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use chrono::{Duration, Utc};
    use uuid::Uuid;

    use crate::audit::logger::{AuditEntryParams, AuditLogger, AuditSeverity};
    use crate::models::alert::{Alert, AlertSeverity, AlertState, AlertType};
    use crate::models::attestation::{AttestationResult, FailureResultFilter, FailureType};
    use crate::models::notification::{
        KeylimeNotificationType, NotificationFilter, NotificationRecord, NotificationSourceChannel,
    };
    use crate::models::policy::{ApprovalStatus, Policy, PolicyChange, PolicyKind};
    use crate::repository::sqlite::{insert_alert, test_db};
    use crate::repository::{
        AlertFilter, AlertRepository, AttestationRepository, AuditRepository, FailureFilter,
        NotificationRepository, Repositories,
    };

    fn make_test_policy(id: &str, name: &str) -> Policy {
        let now = Utc::now();
        Policy {
            id: id.to_string(),
            name: name.to_string(),
            kind: PolicyKind::Ima,
            version: 1,
            checksum: "abc123".into(),
            entry_count: 10,
            assigned_agents: 0,
            created_at: now,
            updated_at: now,
            updated_by: "admin@example.com".into(),
            content: Some("policy content".into()),
        }
    }

    fn make_test_change(id: &str, policy_id: &str, drafter: &str) -> PolicyChange {
        let now = Utc::now();
        PolicyChange {
            id: id.to_string(),
            policy_id: policy_id.to_string(),
            drafter: drafter.to_string(),
            approver: None,
            status: ApprovalStatus::Draft,
            previous_version: 1,
            proposed_version: 2,
            submitted_at: now,
            expires_at: now + Duration::days(7),
            approved_at: None,
            staged_content: None,
        }
    }

    // ──────────────────────────────────────────────
    // 1. Factory wiring tests
    // ──────────────────────────────────────────────

    #[tokio::test]
    async fn in_memory_factory_creates_working_repos() {
        let repos = Repositories::in_memory();

        let alerts = repos.alert.list_all(None, None, true).await;
        assert!(
            !alerts.is_empty(),
            "in-memory alert repo should have seed data"
        );

        let summary = repos
            .alert
            .summary(crate::repository::SummaryFilter::new(true))
            .await;
        assert!(summary.critical > 0);

        let policies = repos.policy.list().await.unwrap();
        assert!(policies.is_empty(), "in-memory policy repo starts empty");

        let audit_entries = repos
            .audit
            .query(&crate::repository::AuditFilter::default())
            .await
            .unwrap();
        assert!(
            audit_entries.is_empty(),
            "in-memory audit repo starts empty"
        );

        assert!(repos.audit.verify_chain().await.is_ok());
    }

    #[tokio::test]
    async fn sqlite_factory_creates_working_repos() {
        let db = test_db().await;
        let repos = db.repositories();

        let alerts = repos.alert.list_all(None, None, true).await;
        assert!(alerts.is_empty(), "sqlite alert repo starts empty");

        let summary = repos
            .alert
            .summary(crate::repository::SummaryFilter::new(true))
            .await;
        assert_eq!(summary.critical, 0);
        assert_eq!(summary.active_alerts, 0);

        let policies = repos.policy.list().await.unwrap();
        assert!(policies.is_empty());

        let audit_entries = repos
            .audit
            .query(&crate::repository::AuditFilter::default())
            .await
            .unwrap();
        assert!(audit_entries.is_empty());

        assert!(repos.audit.verify_chain().await.is_ok());
    }

    // ──────────────────────────────────────────────
    // 2. Schema idempotency
    // ──────────────────────────────────────────────

    #[tokio::test]
    async fn schema_init_is_idempotent() {
        let db = test_db().await;

        let policy = make_test_policy("pol-1", "ima-prod");
        let repos = db.repositories();
        repos.policy.create(&policy).await.unwrap();

        db.init_schema().await.unwrap();

        let retrieved = repos.policy.get("pol-1").await.unwrap();
        assert!(
            retrieved.is_some(),
            "data should survive a second init_schema()"
        );
        assert_eq!(retrieved.unwrap().name, "ima-prod");
    }

    // ──────────────────────────────────────────────
    // 3. Behavioral equivalence: policy CRUD
    // ──────────────────────────────────────────────

    async fn assert_policy_crud_contract(repos: &Repositories, label: &str) {
        let empty = repos.policy.list().await.unwrap();
        assert!(empty.is_empty(), "[{label}] should start with no policies");

        let policy = make_test_policy("equiv-1", "equivalence-test");
        repos.policy.create(&policy).await.unwrap();

        let retrieved = repos.policy.get("equiv-1").await.unwrap();
        assert!(
            retrieved.is_some(),
            "[{label}] get after create should return policy"
        );
        let retrieved = retrieved.unwrap();
        assert_eq!(retrieved.id, "equiv-1");
        assert_eq!(retrieved.name, "equivalence-test");
        assert_eq!(retrieved.version, 1);

        repos
            .policy
            .create(&make_test_policy("equiv-2", "second"))
            .await
            .unwrap();
        let all = repos.policy.list().await.unwrap();
        assert_eq!(all.len(), 2, "[{label}] list should return both policies");

        let dup_result = repos.policy.create(&policy).await;
        assert!(
            dup_result.is_err(),
            "[{label}] duplicate create should fail"
        );

        let mut modified = policy.clone();
        modified.entry_count = 99;
        modified.updated_by = "operator@example.com".into();
        let updated = repos.policy.update("equiv-1", &modified).await.unwrap();
        assert_eq!(updated.version, 2, "[{label}] update should bump version");
        assert_eq!(updated.entry_count, 99);

        repos.policy.delete("equiv-1").await.unwrap();
        let gone = repos.policy.get("equiv-1").await.unwrap();
        assert!(
            gone.is_none(),
            "[{label}] get after delete should return None"
        );

        let delete_again = repos.policy.delete("equiv-1").await;
        assert!(
            delete_again.is_err(),
            "[{label}] deleting nonexistent should fail"
        );

        let get_missing = repos.policy.get("nonexistent").await.unwrap();
        assert!(
            get_missing.is_none(),
            "[{label}] get nonexistent should return None"
        );
    }

    #[tokio::test]
    async fn policy_crud_equivalence_in_memory() {
        let repos = Repositories::in_memory();
        assert_policy_crud_contract(&repos, "in-memory").await;
    }

    #[tokio::test]
    async fn policy_crud_equivalence_sqlite() {
        let db = test_db().await;
        let repos = db.repositories();
        assert_policy_crud_contract(&repos, "sqlite").await;
    }

    // ──────────────────────────────────────────────
    // 4. Behavioral equivalence: single-Admin approval
    // ──────────────────────────────────────────────

    async fn assert_approval_contract(repos: &Repositories, label: &str) {
        let change = make_test_change("chg-eq-1", "pol-1", "alice@example.com");

        let submitted = repos.policy.submit_for_approval(&change).await.unwrap();
        assert_eq!(
            submitted.status,
            ApprovalStatus::PendingApproval,
            "[{label}] submit should set status to PendingApproval"
        );

        let approved = repos
            .policy
            .approve("chg-eq-1", "alice@example.com")
            .await
            .unwrap();
        assert_eq!(approved.status, ApprovalStatus::Approved, "[{label}]");
        assert_eq!(
            approved.approver.as_deref(),
            Some("alice@example.com"),
            "[{label}] the drafter may approve their own change"
        );
        assert!(approved.approved_at.is_some(), "[{label}]");

        let double_approve = repos
            .policy
            .approve("chg-eq-1", "charlie@example.com")
            .await;
        assert!(
            double_approve.is_err(),
            "[{label}] approving an already-approved change should fail"
        );
    }

    #[tokio::test]
    async fn approval_equivalence_in_memory() {
        let repos = Repositories::in_memory();
        assert_approval_contract(&repos, "in-memory").await;
    }

    #[tokio::test]
    async fn approval_equivalence_sqlite() {
        let db = test_db().await;
        let repos = db.repositories();
        assert_approval_contract(&repos, "sqlite").await;
    }

    // ──────────────────────────────────────────────
    // 5. Behavioral equivalence: version history, diff, rollback
    // ──────────────────────────────────────────────

    async fn assert_versioning_contract(repos: &Repositories, label: &str) {
        let policy = make_test_policy("equiv-ver-1", "versioned");
        repos.policy.create(&policy).await.unwrap();

        let mut updated = policy.clone();
        updated.content = Some("policy content\nadded line\n".into());
        repos.policy.update("equiv-ver-1", &updated).await.unwrap();

        let history = repos.policy.list_versions("equiv-ver-1").await.unwrap();
        assert_eq!(
            history.len(),
            2,
            "[{label}] create+update yield two versions"
        );
        assert_eq!(
            history[0].version, 1,
            "[{label}] history is version-ordered"
        );
        assert_eq!(history[1].version, 2, "[{label}]");

        let diff = repos.policy.diff("equiv-ver-1", 1, 2).await.unwrap();
        assert!(
            diff.contains("+ added line"),
            "[{label}] diff reports added lines: {diff}"
        );

        let unknown_version = repos.policy.diff("equiv-ver-1", 1, 9).await;
        assert!(
            unknown_version.is_err(),
            "[{label}] diff against an unknown version must fail"
        );

        let restored = repos.policy.rollback("equiv-ver-1", 1).await.unwrap();
        assert_eq!(
            restored.version, 3,
            "[{label}] rollback creates a new version"
        );
        assert_eq!(
            restored.content.as_deref(),
            Some("policy content"),
            "[{label}] rollback restores the snapshot content"
        );

        let current = repos.policy.get("equiv-ver-1").await.unwrap().unwrap();
        assert_eq!(current.version, 3, "[{label}] rollback updates the policy");

        let unknown_rollback = repos.policy.rollback("equiv-ver-1", 9).await;
        assert!(
            unknown_rollback.is_err(),
            "[{label}] rollback to an unknown version must fail"
        );

        let change = make_test_change("chg-eq-ver-1", "equiv-ver-1", "alice@example.com");
        repos.policy.submit_for_approval(&change).await.unwrap();
        let found = repos.policy.get_change("chg-eq-ver-1").await.unwrap();
        assert!(
            found.is_some(),
            "[{label}] get_change finds submitted change"
        );
    }

    #[tokio::test]
    async fn versioning_equivalence_in_memory() {
        let repos = Repositories::in_memory();
        assert_versioning_contract(&repos, "in-memory").await;
    }

    #[tokio::test]
    async fn versioning_equivalence_sqlite() {
        let db = test_db().await;
        let repos = db.repositories();
        assert_versioning_contract(&repos, "sqlite").await;
    }

    // ──────────────────────────────────────────────
    // 6. Behavioral equivalence: audit hash chain
    // ──────────────────────────────────────────────

    async fn assert_audit_chain_contract(audit: &Arc<dyn AuditRepository>, label: &str) {
        assert!(
            audit.verify_chain().await.is_ok(),
            "[{label}] empty chain should verify"
        );

        let mut logger = AuditLogger::new(None, 1);

        let entry1 = logger.create_entry(AuditEntryParams {
            severity: AuditSeverity::Info,
            actor: "admin@example.com",
            action: "LOGIN",
            resource: "session",
            source_ip: "10.0.0.1",
            user_agent: None,
            result: "SUCCESS",
        });
        audit.append(entry1).await.unwrap();

        let entry2 = logger.create_entry(AuditEntryParams {
            severity: AuditSeverity::Warning,
            actor: "admin@example.com",
            action: "UPDATE_POLICY",
            resource: "policy-1",
            source_ip: "10.0.0.1",
            user_agent: Some("curl/8.0"),
            result: "SUCCESS",
        });
        audit.append(entry2).await.unwrap();

        assert!(
            audit.verify_chain().await.is_ok(),
            "[{label}] valid 2-entry chain should verify"
        );

        let results = audit
            .query(&crate::repository::AuditFilter::default())
            .await
            .unwrap();
        assert_eq!(results.len(), 2, "[{label}] should have 2 entries");
        assert_eq!(results[0].action, "LOGIN");
        assert_eq!(results[1].action, "UPDATE_POLICY");
        assert_eq!(
            results[1].user_agent.as_deref(),
            Some("curl/8.0"),
            "[{label}] user_agent should round-trip"
        );

        let mut rogue_logger = AuditLogger::new(Some("tampered_hash".into()), 3);
        let rogue = rogue_logger.create_entry(AuditEntryParams {
            severity: AuditSeverity::Critical,
            actor: "attacker",
            action: "DELETE",
            resource: "evidence",
            source_ip: "10.0.0.99",
            user_agent: None,
            result: "SUCCESS",
        });
        audit.append(rogue).await.unwrap();

        assert!(
            audit.verify_chain().await.is_err(),
            "[{label}] broken chain should fail verification"
        );
    }

    #[tokio::test]
    async fn audit_chain_equivalence_in_memory() {
        let repos = Repositories::in_memory();
        assert_audit_chain_contract(&repos.audit, "in-memory").await;
    }

    #[tokio::test]
    async fn audit_chain_equivalence_sqlite() {
        let db = test_db().await;
        let repos = db.repositories();
        assert_audit_chain_contract(&repos.audit, "sqlite").await;
    }

    // ──────────────────────────────────────────────
    // 6. Behavioral equivalence: attestation timeline
    // ──────────────────────────────────────────────

    async fn assert_timeline_contract(attestation: &Arc<dyn AttestationRepository>, label: &str) {
        let end = Utc::now();
        let start = end - Duration::hours(24);

        let buckets = attestation
            .query_timeline(start, end, 100, 10, 4)
            .await
            .unwrap();

        assert_eq!(buckets.len(), 24, "[{label}] should have 24 hourly buckets");

        let total_success: u64 = buckets.iter().map(|b| b.successful).sum();
        let total_failed: u64 = buckets.iter().map(|b| b.failed).sum();
        let total_timed_out: u64 = buckets.iter().map(|b| b.timed_out).sum();
        assert_eq!(
            total_success, 100,
            "[{label}] successful count must sum to requested total"
        );
        assert_eq!(
            total_failed, 10,
            "[{label}] failed count must sum to requested total"
        );
        assert_eq!(
            total_timed_out, 4,
            "[{label}] timed_out count must sum to requested total"
        );
    }

    #[tokio::test]
    async fn timeline_equivalence_in_memory() {
        let repos = Repositories::in_memory();
        assert_timeline_contract(&repos.attestation, "in-memory").await;
    }

    #[tokio::test]
    async fn timeline_equivalence_sqlite() {
        let db = test_db().await;
        let repos = db.repositories();
        assert_timeline_contract(&repos.attestation, "sqlite").await;
    }

    // ──────────────────────────────────────────────
    // 7. Behavioral equivalence: alert queries
    // ──────────────────────────────────────────────

    fn make_test_alert(id: &str, severity: AlertSeverity, state: AlertState) -> Alert {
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

    const SEED_IDS: [&str; 6] = [
        "a0000001-0000-4000-8000-000000000001",
        "a0000001-0000-4000-8000-000000000002",
        "a0000001-0000-4000-8000-000000000003",
        "a0000001-0000-4000-8000-000000000004",
        "a0000001-0000-4000-8000-000000000005",
        "a0000001-0000-4000-8000-000000000006",
    ];

    async fn assert_alert_query_contract(
        alert: &Arc<dyn AlertRepository>,
        expected_total: usize,
        expected_critical: usize,
        expected_new: usize,
        label: &str,
    ) {
        let all = alert.list_all(None, None, true).await;
        assert_eq!(all.len(), expected_total, "[{label}] total alert count");

        let critical = alert.list_all(Some("critical"), None, true).await;
        assert_eq!(
            critical.len(),
            expected_critical,
            "[{label}] critical count"
        );

        let new = alert.list_all(None, Some("new"), true).await;
        assert_eq!(new.len(), expected_new, "[{label}] new count");

        let known_id = Uuid::parse_str(SEED_IDS[0]).unwrap();
        let found = alert.get(known_id).await;
        assert!(found.is_some(), "[{label}] get known ID should return Some");

        let missing = alert.get(Uuid::nil()).await;
        assert!(
            missing.is_none(),
            "[{label}] get Uuid::nil should return None"
        );

        let summary = alert
            .summary(crate::repository::SummaryFilter::new(true))
            .await;
        assert!(
            summary.critical > 0 || expected_critical == 0,
            "[{label}] summary critical count"
        );
    }

    #[tokio::test]
    async fn alert_query_equivalence_in_memory() {
        let repos = Repositories::in_memory();
        assert_alert_query_contract(&repos.alert, 6, 2, 2, "in-memory").await;
    }

    #[tokio::test]
    async fn alert_query_equivalence_sqlite() {
        let db = test_db().await;
        insert_alert(
            &db.pool,
            &make_test_alert(SEED_IDS[0], AlertSeverity::Critical, AlertState::New),
        )
        .await
        .unwrap();
        insert_alert(
            &db.pool,
            &make_test_alert(
                SEED_IDS[1],
                AlertSeverity::Warning,
                AlertState::Acknowledged,
            ),
        )
        .await
        .unwrap();
        insert_alert(
            &db.pool,
            &make_test_alert(SEED_IDS[2], AlertSeverity::Warning, AlertState::New),
        )
        .await
        .unwrap();
        insert_alert(
            &db.pool,
            &make_test_alert(SEED_IDS[3], AlertSeverity::Info, AlertState::Resolved),
        )
        .await
        .unwrap();
        insert_alert(
            &db.pool,
            &make_test_alert(
                SEED_IDS[4],
                AlertSeverity::Critical,
                AlertState::UnderInvestigation,
            ),
        )
        .await
        .unwrap();
        insert_alert(
            &db.pool,
            &make_test_alert(SEED_IDS[5], AlertSeverity::Info, AlertState::Dismissed),
        )
        .await
        .unwrap();
        let repos = db.repositories();
        assert_alert_query_contract(&repos.alert, 6, 2, 2, "sqlite").await;
    }

    // ──────────────────────────────────────────────
    // 7b. Behavioral equivalence: alert pagination (FR-118)
    // ──────────────────────────────────────────────

    const PAGINATED_ALERT_IDS: [&str; 12] = [
        "d0000000-0000-4000-8000-000000000001",
        "d0000000-0000-4000-8000-000000000002",
        "d0000000-0000-4000-8000-000000000003",
        "d0000000-0000-4000-8000-000000000004",
        "d0000000-0000-4000-8000-000000000005",
        "d0000000-0000-4000-8000-000000000006",
        "d0000000-0000-4000-8000-000000000007",
        "d0000000-0000-4000-8000-000000000008",
        "d0000000-0000-4000-8000-000000000009",
        "d0000000-0000-4000-8000-00000000000a",
        "d0000000-0000-4000-8000-00000000000b",
        "d0000000-0000-4000-8000-00000000000c",
    ];

    fn make_paginated_alert(id: &str, minutes_ago: i64, base: chrono::DateTime<Utc>) -> Alert {
        let index = id
            .rsplit('-')
            .next()
            .and_then(|last| u32::from_str_radix(last, 16).ok())
            .unwrap_or_default();
        Alert {
            id: Uuid::parse_str(id).unwrap(),
            alert_type: if index % 2 == 0 {
                AlertType::CertExpiry
            } else {
                AlertType::AttestationFailure
            },
            severity: match index % 3 {
                0 => AlertSeverity::Critical,
                1 => AlertSeverity::Warning,
                _ => AlertSeverity::Info,
            },
            description: "pagination equivalence alert".into(),
            affected_agents: vec!["agent-1".into()],
            state: if index >= 11 {
                AlertState::Resolved
            } else {
                AlertState::New
            },
            created_timestamp: base - Duration::minutes(minutes_ago),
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

    /// Seed the 12 non-mock alerts both backends paginate over. A
    /// single base time keeps alerts 5 and 6 on the same timestamp so
    /// the `id` ascending tie-break is exercised (FR-118
    /// deterministic ordering).
    async fn seed_paginated_alerts(alert: &Arc<dyn AlertRepository>) {
        let base = Utc::now();
        for (position, id) in PAGINATED_ALERT_IDS.iter().enumerate() {
            let minutes_ago = if position == 5 { 4 } else { position as i64 };
            alert
                .create(&make_paginated_alert(id, minutes_ago, base))
                .await
                .unwrap();
        }
    }

    fn item_ids(page: &crate::api::response::PaginatedResponse<Alert>) -> Vec<String> {
        page.items.iter().map(|a| a.id.to_string()).collect()
    }

    async fn assert_alert_pagination_contract(alert: &Arc<dyn AlertRepository>, label: &str) {
        seed_paginated_alerts(alert).await;

        // Defaults: page 1 of 5, newest first with the id tie-break
        // (alert 6 shares alert 5's timestamp and sorts after it).
        let page = alert.list(AlertFilter::new(false)).await.unwrap();
        assert_eq!(page.page, 1, "[{label}] default page");
        assert_eq!(page.page_size, 5, "[{label}] default page_size");
        assert_eq!(page.total_items, 12, "[{label}] default total");
        assert_eq!(page.total_pages, 3, "[{label}] default pages");
        assert_eq!(
            item_ids(&page),
            PAGINATED_ALERT_IDS[0..5],
            "[{label}] page 1 must be newest-first"
        );

        // Last page holds the remainder, no overlap with page 1.
        let mut filter = AlertFilter::new(false);
        filter.page = 3;
        let last = alert.list(filter).await.unwrap();
        assert_eq!(
            item_ids(&last),
            PAGINATED_ALERT_IDS[10..12],
            "[{label}] page 3 items"
        );

        // Page beyond the last: empty items, correct totals, no error.
        let mut filter = AlertFilter::new(false);
        filter.page = 99;
        let beyond = alert.list(filter).await.unwrap();
        assert!(beyond.items.is_empty(), "[{label}] beyond-last items");
        assert_eq!(beyond.total_items, 12, "[{label}] beyond-last total");
        assert_eq!(beyond.total_pages, 3, "[{label}] beyond-last pages");

        // Severity filter composes with pagination (FR-118).
        let mut filter = AlertFilter::new(false);
        filter.severity = Some("critical".into());
        filter.page_size = 10;
        filter.max_page_size = 10;
        let critical = alert.list(filter).await.unwrap();
        assert_eq!(critical.total_items, 4, "[{label}] critical total");
        assert!(
            critical
                .items
                .iter()
                .all(|a| a.severity == AlertSeverity::Critical),
            "[{label}] critical filter must only return critical alerts"
        );
        assert_eq!(
            item_ids(&critical),
            vec![
                PAGINATED_ALERT_IDS[2].to_string(),
                PAGINATED_ALERT_IDS[5].to_string(),
                PAGINATED_ALERT_IDS[8].to_string(),
                PAGINATED_ALERT_IDS[11].to_string(),
            ],
            "[{label}] critical page order"
        );

        // Type filter composes with pagination (FR-118).
        let mut filter = AlertFilter::new(false);
        filter.alert_type = Some("cert_expiry".into());
        filter.page_size = 10;
        filter.max_page_size = 10;
        let cert_expiry = alert.list(filter).await.unwrap();
        assert_eq!(cert_expiry.total_items, 6, "[{label}] cert_expiry total");
        assert!(
            cert_expiry
                .items
                .iter()
                .all(|a| a.alert_type == AlertType::CertExpiry),
            "[{label}] type filter must only return matching alerts"
        );

        // State filter composes with pagination (FR-118).
        let mut filter = AlertFilter::new(false);
        filter.state = Some("new".into());
        let new_page = alert.list(filter).await.unwrap();
        assert_eq!(new_page.total_items, 10, "[{label}] new total");
        assert_eq!(new_page.total_pages, 2, "[{label}] new pages");

        // Unknown filter values yield an empty result, not an error.
        let mut filter = AlertFilter::new(false);
        filter.severity = Some("no_such_severity".into());
        let unknown = alert.list(filter).await.unwrap();
        assert_eq!(unknown.total_items, 0, "[{label}] unknown severity total");

        // Excessive page_size clamps to the cap and reports it served.
        let mut filter = AlertFilter::new(false);
        filter.page_size = 5_000;
        let clamped = alert.list(filter).await.unwrap();
        assert_eq!(clamped.page_size, 100, "[{label}] clamped page_size");
        assert_eq!(clamped.items.len(), 12, "[{label}] clamped items");
        assert_eq!(clamped.total_pages, 1, "[{label}] clamped pages");
    }

    #[tokio::test]
    async fn alert_pagination_equivalence_in_memory() {
        let repos = Repositories::in_memory();
        assert_alert_pagination_contract(&repos.alert, "in-memory").await;
    }

    #[tokio::test]
    async fn alert_pagination_equivalence_sqlite() {
        let db = test_db().await;
        let repos = db.repositories();
        assert_alert_pagination_contract(&repos.alert, "sqlite").await;
    }

    // ──────────────────────────────────────────────
    // 8. Behavioral equivalence: alert state transitions
    // ──────────────────────────────────────────────

    async fn assert_acknowledge_contract(
        alert: &Arc<dyn AlertRepository>,
        new_id: Uuid,
        non_new_id: Uuid,
        label: &str,
    ) {
        alert.acknowledge(new_id).await.unwrap();
        let acked = alert.get(new_id).await.unwrap();
        assert_eq!(
            acked.state,
            AlertState::Acknowledged,
            "[{label}] acknowledge should set Acknowledged"
        );
        assert!(
            acked.acknowledged_timestamp.is_some(),
            "[{label}] acknowledge should set timestamp"
        );

        let reject = alert.acknowledge(non_new_id).await;
        assert!(reject.is_err(), "[{label}] acknowledge non-New should fail");
    }

    #[tokio::test]
    async fn acknowledge_equivalence_in_memory() {
        let repos = Repositories::in_memory();
        let new_id = Uuid::parse_str(SEED_IDS[0]).unwrap();
        let acked_id = Uuid::parse_str(SEED_IDS[1]).unwrap();
        assert_acknowledge_contract(&repos.alert, new_id, acked_id, "in-memory").await;
    }

    #[tokio::test]
    async fn acknowledge_equivalence_sqlite() {
        let db = test_db().await;
        insert_alert(
            &db.pool,
            &make_test_alert(SEED_IDS[0], AlertSeverity::Critical, AlertState::New),
        )
        .await
        .unwrap();
        insert_alert(
            &db.pool,
            &make_test_alert(
                SEED_IDS[1],
                AlertSeverity::Warning,
                AlertState::Acknowledged,
            ),
        )
        .await
        .unwrap();
        let repos = db.repositories();
        let new_id = Uuid::parse_str(SEED_IDS[0]).unwrap();
        let acked_id = Uuid::parse_str(SEED_IDS[1]).unwrap();
        assert_acknowledge_contract(&repos.alert, new_id, acked_id, "sqlite").await;
    }

    async fn assert_investigate_contract(
        alert: &Arc<dyn AlertRepository>,
        new_id: Uuid,
        resolved_id: Uuid,
        label: &str,
    ) {
        alert
            .investigate(new_id, Some("analyst@example.com".into()))
            .await
            .unwrap();
        let investigated = alert.get(new_id).await.unwrap();
        assert_eq!(
            investigated.state,
            AlertState::UnderInvestigation,
            "[{label}] investigate should set UnderInvestigation"
        );
        assert_eq!(
            investigated.assigned_to.as_deref(),
            Some("analyst@example.com"),
            "[{label}] investigate should set assignee"
        );

        let reject = alert.investigate(resolved_id, None).await;
        assert!(
            reject.is_err(),
            "[{label}] investigate Resolved should fail"
        );
    }

    #[tokio::test]
    async fn investigate_equivalence_in_memory() {
        let repos = Repositories::in_memory();
        let new_id = Uuid::parse_str(SEED_IDS[0]).unwrap();
        let resolved_id = Uuid::parse_str(SEED_IDS[3]).unwrap();
        assert_investigate_contract(&repos.alert, new_id, resolved_id, "in-memory").await;
    }

    #[tokio::test]
    async fn investigate_equivalence_sqlite() {
        let db = test_db().await;
        insert_alert(
            &db.pool,
            &make_test_alert(SEED_IDS[0], AlertSeverity::Critical, AlertState::New),
        )
        .await
        .unwrap();
        insert_alert(
            &db.pool,
            &make_test_alert(SEED_IDS[3], AlertSeverity::Info, AlertState::Resolved),
        )
        .await
        .unwrap();
        let repos = db.repositories();
        let new_id = Uuid::parse_str(SEED_IDS[0]).unwrap();
        let resolved_id = Uuid::parse_str(SEED_IDS[3]).unwrap();
        assert_investigate_contract(&repos.alert, new_id, resolved_id, "sqlite").await;
    }

    async fn assert_resolve_contract(
        alert: &Arc<dyn AlertRepository>,
        new_id: Uuid,
        terminal_id: Uuid,
        label: &str,
    ) {
        alert
            .resolve(new_id, Some("root cause fixed".into()))
            .await
            .unwrap();
        let resolved = alert.get(new_id).await.unwrap();
        assert_eq!(
            resolved.state,
            AlertState::Resolved,
            "[{label}] resolve should set Resolved"
        );
        assert_eq!(
            resolved.resolution.as_deref(),
            Some("root cause fixed"),
            "[{label}] resolve should set resolution text"
        );
        assert!(
            !resolved.auto_resolved,
            "[{label}] manual resolve must leave auto_resolved false"
        );

        let reject = alert.resolve(terminal_id, None).await;
        assert!(reject.is_err(), "[{label}] resolve terminal should fail");
    }

    async fn assert_resolve_auto_contract(
        alert: &Arc<dyn AlertRepository>,
        new_id: Uuid,
        terminal_id: Uuid,
        label: &str,
    ) {
        alert
            .resolve_auto(new_id, Some("service recovered".into()))
            .await
            .unwrap();
        let resolved = alert.get(new_id).await.unwrap();
        assert_eq!(
            resolved.state,
            AlertState::Resolved,
            "[{label}] resolve_auto should set Resolved"
        );
        assert!(
            resolved.auto_resolved,
            "[{label}] resolve_auto must set auto_resolved (FR-049)"
        );
        assert_eq!(
            resolved.resolution.as_deref(),
            Some("service recovered"),
            "[{label}] resolve_auto should set resolution text"
        );

        let reject = alert.resolve_auto(terminal_id, None).await;
        assert!(
            reject.is_err(),
            "[{label}] resolve_auto terminal should fail"
        );
    }

    #[tokio::test]
    async fn resolve_equivalence_in_memory() {
        let repos = Repositories::in_memory();
        let new_id = Uuid::parse_str(SEED_IDS[2]).unwrap();
        let resolved_id = Uuid::parse_str(SEED_IDS[3]).unwrap();
        assert_resolve_contract(&repos.alert, new_id, resolved_id, "in-memory").await;
    }

    #[tokio::test]
    async fn resolve_equivalence_sqlite() {
        let db = test_db().await;
        insert_alert(
            &db.pool,
            &make_test_alert(SEED_IDS[2], AlertSeverity::Warning, AlertState::New),
        )
        .await
        .unwrap();
        insert_alert(
            &db.pool,
            &make_test_alert(SEED_IDS[3], AlertSeverity::Info, AlertState::Resolved),
        )
        .await
        .unwrap();
        let repos = db.repositories();
        let new_id = Uuid::parse_str(SEED_IDS[2]).unwrap();
        let resolved_id = Uuid::parse_str(SEED_IDS[3]).unwrap();
        assert_resolve_contract(&repos.alert, new_id, resolved_id, "sqlite").await;
    }

    #[tokio::test]
    async fn resolve_auto_equivalence_in_memory() {
        let repos = Repositories::in_memory();
        let new_id = Uuid::parse_str(SEED_IDS[0]).unwrap();
        let resolved_id = Uuid::parse_str(SEED_IDS[3]).unwrap();
        assert_resolve_auto_contract(&repos.alert, new_id, resolved_id, "in-memory").await;
    }

    #[tokio::test]
    async fn resolve_auto_equivalence_sqlite() {
        let db = test_db().await;
        insert_alert(
            &db.pool,
            &make_test_alert(SEED_IDS[0], AlertSeverity::Critical, AlertState::New),
        )
        .await
        .unwrap();
        insert_alert(
            &db.pool,
            &make_test_alert(SEED_IDS[3], AlertSeverity::Info, AlertState::Resolved),
        )
        .await
        .unwrap();
        let repos = db.repositories();
        let new_id = Uuid::parse_str(SEED_IDS[0]).unwrap();
        let resolved_id = Uuid::parse_str(SEED_IDS[3]).unwrap();
        assert_resolve_auto_contract(&repos.alert, new_id, resolved_id, "sqlite").await;
    }

    async fn assert_dismiss_contract(
        alert: &Arc<dyn AlertRepository>,
        new_id: Uuid,
        terminal_id: Uuid,
        label: &str,
    ) {
        alert.dismiss(new_id).await.unwrap();
        let dismissed = alert.get(new_id).await.unwrap();
        assert_eq!(
            dismissed.state,
            AlertState::Dismissed,
            "[{label}] dismiss should set Dismissed"
        );

        let reject = alert.dismiss(terminal_id).await;
        assert!(reject.is_err(), "[{label}] dismiss terminal should fail");
    }

    #[tokio::test]
    async fn dismiss_equivalence_in_memory() {
        let repos = Repositories::in_memory();
        let new_id = Uuid::parse_str(SEED_IDS[0]).unwrap();
        let dismissed_id = Uuid::parse_str(SEED_IDS[5]).unwrap();
        assert_dismiss_contract(&repos.alert, new_id, dismissed_id, "in-memory").await;
    }

    #[tokio::test]
    async fn dismiss_equivalence_sqlite() {
        let db = test_db().await;
        insert_alert(
            &db.pool,
            &make_test_alert(SEED_IDS[0], AlertSeverity::Critical, AlertState::New),
        )
        .await
        .unwrap();
        insert_alert(
            &db.pool,
            &make_test_alert(SEED_IDS[5], AlertSeverity::Info, AlertState::Dismissed),
        )
        .await
        .unwrap();
        let repos = db.repositories();
        let new_id = Uuid::parse_str(SEED_IDS[0]).unwrap();
        let dismissed_id = Uuid::parse_str(SEED_IDS[5]).unwrap();
        assert_dismiss_contract(&repos.alert, new_id, dismissed_id, "sqlite").await;
    }

    async fn assert_escalate_contract(
        alert: &Arc<dyn AlertRepository>,
        new_id: Uuid,
        terminal_id: Uuid,
        label: &str,
    ) {
        let before = alert.get(new_id).await.unwrap().escalation_count;
        alert.escalate(new_id).await.unwrap();
        let after = alert.get(new_id).await.unwrap();
        assert_eq!(
            after.escalation_count,
            before + 1,
            "[{label}] escalate should increment count"
        );

        let reject = alert.escalate(terminal_id).await;
        assert!(reject.is_err(), "[{label}] escalate terminal should fail");
    }

    #[tokio::test]
    async fn escalate_equivalence_in_memory() {
        let repos = Repositories::in_memory();
        let new_id = Uuid::parse_str(SEED_IDS[0]).unwrap();
        let resolved_id = Uuid::parse_str(SEED_IDS[3]).unwrap();
        assert_escalate_contract(&repos.alert, new_id, resolved_id, "in-memory").await;
    }

    #[tokio::test]
    async fn escalate_equivalence_sqlite() {
        let db = test_db().await;
        insert_alert(
            &db.pool,
            &make_test_alert(SEED_IDS[0], AlertSeverity::Critical, AlertState::New),
        )
        .await
        .unwrap();
        insert_alert(
            &db.pool,
            &make_test_alert(SEED_IDS[3], AlertSeverity::Info, AlertState::Resolved),
        )
        .await
        .unwrap();
        let repos = db.repositories();
        let new_id = Uuid::parse_str(SEED_IDS[0]).unwrap();
        let resolved_id = Uuid::parse_str(SEED_IDS[3]).unwrap();
        assert_escalate_contract(&repos.alert, new_id, resolved_id, "sqlite").await;
    }

    // ──────────────────────────────────────────────
    // 9. Behavioral equivalence: attestation query_counts
    // ──────────────────────────────────────────────

    fn make_attestation_result(success: bool) -> AttestationResult {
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
                Some("test failure".into())
            },
            latency_ms: 42,
            verifier_id: "verifier-1".into(),
        }
    }

    async fn assert_query_counts_contract(
        attestation: &Arc<dyn AttestationRepository>,
        label: &str,
    ) {
        let start = Utc::now() - Duration::hours(1);
        let end = Utc::now() + Duration::hours(1);

        let (s, f, t) = attestation.query_counts(start, end).await.unwrap();
        assert_eq!(s, 0, "[{label}] empty repo should have 0 successful");
        assert_eq!(f, 0, "[{label}] empty repo should have 0 failed");
        assert_eq!(t, 0, "[{label}] empty repo should have 0 timed_out");

        for _ in 0..5 {
            attestation
                .store_result(&make_attestation_result(true))
                .await
                .unwrap();
        }
        for _ in 0..3 {
            attestation
                .store_result(&make_attestation_result(false))
                .await
                .unwrap();
        }

        let (s, f, t) = attestation.query_counts(start, end).await.unwrap();
        assert_eq!(s, 5, "[{label}] should count 5 successful");
        assert_eq!(f, 3, "[{label}] should count 3 failed");
        assert_eq!(t, 0, "[{label}] should count 0 timed_out");

        let future_start = Utc::now() + Duration::hours(10);
        let future_end = Utc::now() + Duration::hours(11);
        let (s, f, t) = attestation
            .query_counts(future_start, future_end)
            .await
            .unwrap();
        assert_eq!(s, 0, "[{label}] out-of-range should return 0 successful");
        assert_eq!(f, 0, "[{label}] out-of-range should return 0 failed");
        assert_eq!(t, 0, "[{label}] out-of-range should return 0 timed_out");
    }

    #[tokio::test]
    async fn query_counts_equivalence_in_memory() {
        let repos = Repositories::in_memory();
        assert_query_counts_contract(&repos.attestation, "in-memory").await;
    }

    #[tokio::test]
    async fn query_counts_equivalence_sqlite() {
        let db = test_db().await;
        let repos = db.repositories();
        assert_query_counts_contract(&repos.attestation, "sqlite").await;
    }

    // ──────────────────────────────────────────────
    // 9b. Source consistency: summary KPIs vs timeline buckets
    // ──────────────────────────────────────────────

    async fn assert_summary_timeline_consistency_contract(
        attestation: &Arc<dyn AttestationRepository>,
        label: &str,
    ) {
        let start = Utc::now() - Duration::hours(6);
        let end = Utc::now() + Duration::hours(1);

        for _ in 0..7 {
            attestation
                .store_result(&make_attestation_result(true))
                .await
                .unwrap();
        }
        for _ in 0..4 {
            attestation
                .store_result(&make_attestation_result(false))
                .await
                .unwrap();
        }

        // The summary KPI counts (query_counts) and the timeline buckets are
        // fed by the same range-filtered source, so the bucket sums must
        // equal the summary totals for the same range.
        let (successful, failed, timed_out) = attestation.query_counts(start, end).await.unwrap();
        assert_eq!(successful, 7, "[{label}] should count 7 successful");
        assert_eq!(failed, 4, "[{label}] should count 4 failed");
        assert_eq!(timed_out, 0, "[{label}] should count 0 timed_out");

        let buckets = attestation
            .query_timeline(start, end, successful, failed, timed_out)
            .await
            .unwrap();

        let timeline_successful: u64 = buckets.iter().map(|b| b.successful).sum();
        let timeline_failed: u64 = buckets.iter().map(|b| b.failed).sum();
        let timeline_timed_out: u64 = buckets.iter().map(|b| b.timed_out).sum();

        assert_eq!(
            timeline_successful, successful,
            "[{label}] timeline successful sum must equal summary total_successful"
        );
        assert_eq!(
            timeline_failed, failed,
            "[{label}] timeline failed sum must equal summary total_failed"
        );
        assert_eq!(
            timeline_timed_out, timed_out,
            "[{label}] timeline timed_out sum must equal summary total_timed_out"
        );
    }

    #[tokio::test]
    async fn summary_timeline_consistency_in_memory() {
        let repos = Repositories::in_memory();
        assert_summary_timeline_consistency_contract(&repos.attestation, "in-memory").await;
    }

    #[tokio::test]
    async fn summary_timeline_consistency_sqlite() {
        let db = test_db().await;
        let repos = db.repositories();
        assert_summary_timeline_consistency_contract(&repos.attestation, "sqlite").await;
    }

    // ──────────────────────────────────────────────
    // 9c. Behavioral equivalence: list_failures honors the time range
    // ──────────────────────────────────────────────

    async fn assert_list_failures_range_contract(
        attestation: &Arc<dyn AttestationRepository>,
        label: &str,
    ) {
        let start = Utc::now() - Duration::hours(1);
        let end = Utc::now() + Duration::hours(1);

        let failures = attestation
            .list_failures(FailureFilter::new(start, end))
            .await
            .unwrap();
        assert!(
            failures.items.is_empty(),
            "[{label}] empty repo should list no failures"
        );
        assert_eq!(failures.total_items, 0);

        let mut in_range = make_attestation_result(false);
        in_range.timestamp = Utc::now();
        let mut out_of_range = make_attestation_result(false);
        out_of_range.timestamp = Utc::now() - Duration::days(40);
        attestation.store_result(&in_range).await.unwrap();
        attestation.store_result(&out_of_range).await.unwrap();
        // Successful records must never be listed as failures.
        attestation
            .store_result(&make_attestation_result(true))
            .await
            .unwrap();

        let failures = attestation
            .list_failures(FailureFilter::new(start, end))
            .await
            .unwrap();
        assert_eq!(
            failures.items.len(),
            1,
            "[{label}] only the in-range unsuccessful record should be listed"
        );
        assert_eq!(failures.total_items, 1);
        assert_eq!(failures.items[0].agent_id, in_range.agent_id);
        assert_eq!(failures.items[0].failure_type, FailureType::QuoteInvalid);

        let future_start = Utc::now() + Duration::hours(10);
        let future_end = Utc::now() + Duration::hours(11);
        let failures = attestation
            .list_failures(FailureFilter::new(future_start, future_end))
            .await
            .unwrap();
        assert!(
            failures.items.is_empty(),
            "[{label}] out-of-range window should list no failures"
        );
    }

    #[tokio::test]
    async fn list_failures_range_equivalence_in_memory() {
        let repos = Repositories::in_memory();
        assert_list_failures_range_contract(&repos.attestation, "in-memory").await;
    }

    #[tokio::test]
    async fn list_failures_range_equivalence_sqlite() {
        let db = test_db().await;
        let repos = db.repositories();
        assert_list_failures_range_contract(&repos.attestation, "sqlite").await;
    }

    // ──────────────────────────────────────────────
    // 9d. Behavioral equivalence: list_failures pagination (FR-112)
    // ──────────────────────────────────────────────

    async fn assert_list_failures_pagination_contract(
        attestation: &Arc<dyn AttestationRepository>,
        label: &str,
    ) {
        let now = Utc::now();
        let start = now - Duration::hours(1);
        let end = now + Duration::hours(1);

        for i in 0..33 {
            let mut failed = make_attestation_result(false);
            failed.timestamp = now - Duration::minutes(i);
            attestation.store_result(&failed).await.unwrap();
        }
        for i in 0..5 {
            let mut timeout = make_attestation_result(false);
            timeout.failure_type = Some(FailureType::Timeout);
            timeout.timestamp = now - Duration::minutes(40 + i);
            attestation.store_result(&timeout).await.unwrap();
        }
        attestation
            .store_result(&make_attestation_result(true))
            .await
            .unwrap();

        // Defaults: page 1 of 5 over the whole filtered set (FR-112).
        let page = attestation
            .list_failures(FailureFilter::new(start, end))
            .await
            .unwrap();
        assert_eq!(page.page, 1, "[{label}] default page");
        assert_eq!(page.page_size, 5, "[{label}] default page_size");
        assert_eq!(page.items.len(), 5, "[{label}] default items");
        assert_eq!(page.total_items, 38, "[{label}] unfiltered total");
        assert_eq!(page.total_pages, 8, "[{label}] unfiltered pages");

        // Newest first.
        assert!(
            page.items[0].timestamp >= page.items[4].timestamp,
            "[{label}] failures must be newest-first"
        );

        // Last page holds the remainder, no overlap with page 1.
        let mut filter = FailureFilter::new(start, end);
        filter.page = 8;
        let last = attestation.list_failures(filter.clone()).await.unwrap();
        assert_eq!(last.items.len(), 3, "[{label}] last page items");
        assert_eq!(last.total_items, 38, "[{label}] last page total");

        // FR-110 result filter composes with pagination + range.
        filter.page = 1;
        filter.result = Some(FailureResultFilter::Failed);
        let failed_page = attestation.list_failures(filter.clone()).await.unwrap();
        assert_eq!(failed_page.total_items, 33, "[{label}] failed total");
        assert_eq!(failed_page.total_pages, 7, "[{label}] failed pages");
        assert!(
            failed_page
                .items
                .iter()
                .all(|f| f.failure_type != FailureType::Timeout),
            "[{label}] failed filter must exclude TIMEOUT"
        );

        filter.result = Some(FailureResultFilter::TimedOut);
        let timeout_page = attestation.list_failures(filter.clone()).await.unwrap();
        assert_eq!(timeout_page.total_items, 5, "[{label}] timed_out total");
        assert!(
            timeout_page
                .items
                .iter()
                .all(|f| f.failure_type == FailureType::Timeout),
            "[{label}] timed_out filter must only return TIMEOUT"
        );

        // Page beyond the last: empty items, correct totals, no error.
        filter.result = Some(FailureResultFilter::Failed);
        filter.page = 99;
        let beyond = attestation.list_failures(filter.clone()).await.unwrap();
        assert!(beyond.items.is_empty(), "[{label}] beyond-last items");
        assert_eq!(beyond.total_items, 33, "[{label}] beyond-last total");
        assert_eq!(beyond.total_pages, 7, "[{label}] beyond-last pages");

        // Excessive page_size clamps to the cap and reports it served.
        let mut filter = FailureFilter::new(start, end);
        filter.page_size = 5_000;
        let clamped = attestation.list_failures(filter).await.unwrap();
        assert_eq!(clamped.page_size, 100, "[{label}] clamped page_size");
        assert_eq!(clamped.items.len(), 38, "[{label}] clamped items");
        assert_eq!(clamped.total_pages, 1, "[{label}] clamped pages");
    }

    #[tokio::test]
    async fn list_failures_pagination_equivalence_in_memory() {
        let repos = Repositories::in_memory();
        assert_list_failures_pagination_contract(&repos.attestation, "in-memory").await;
    }

    #[tokio::test]
    async fn list_failures_pagination_equivalence_sqlite() {
        let db = test_db().await;
        let repos = db.repositories();
        assert_list_failures_pagination_contract(&repos.attestation, "sqlite").await;
    }

    // ──────────────────────────────────────────────
    // 10. Behavioral equivalence: count_agent_failures
    // ──────────────────────────────────────────────

    async fn assert_count_agent_failures_contract(
        attestation: &Arc<dyn AttestationRepository>,
        label: &str,
    ) {
        let agent_a = Uuid::new_v4();
        let agent_b = Uuid::new_v4();
        let start = Utc::now() - Duration::hours(1);
        let end = Utc::now() + Duration::hours(1);

        let c = attestation
            .count_agent_failures(agent_a, start, end)
            .await
            .unwrap();
        assert_eq!(c, 0, "[{label}] empty repo should return 0");

        for _ in 0..3 {
            let mut r = make_attestation_result(false);
            r.agent_id = agent_a;
            attestation.store_result(&r).await.unwrap();
        }
        for _ in 0..2 {
            let mut r = make_attestation_result(false);
            r.agent_id = agent_b;
            attestation.store_result(&r).await.unwrap();
        }
        let mut r = make_attestation_result(true);
        r.agent_id = agent_a;
        attestation.store_result(&r).await.unwrap();

        let c = attestation
            .count_agent_failures(agent_a, start, end)
            .await
            .unwrap();
        assert_eq!(c, 3, "[{label}] agent_a should have 3 failures");

        let c = attestation
            .count_agent_failures(agent_b, start, end)
            .await
            .unwrap();
        assert_eq!(c, 2, "[{label}] agent_b should have 2 failures");

        let c = attestation
            .count_agent_failures(Uuid::new_v4(), start, end)
            .await
            .unwrap();
        assert_eq!(c, 0, "[{label}] unknown agent should return 0");
    }

    #[tokio::test]
    async fn count_agent_failures_equivalence_in_memory() {
        let repos = Repositories::in_memory();
        assert_count_agent_failures_contract(&repos.attestation, "in-memory").await;
    }

    #[tokio::test]
    async fn count_agent_failures_equivalence_sqlite() {
        let db = test_db().await;
        let repos = db.repositories();
        assert_count_agent_failures_contract(&repos.attestation, "sqlite").await;
    }

    // ──────────────────────────────────────────────
    // 11. Behavioral equivalence: alert create
    // ──────────────────────────────────────────────

    fn make_created_alert(id: &str) -> Alert {
        Alert {
            id: Uuid::parse_str(id).unwrap(),
            alert_type: AlertType::AgentUnresponsive,
            severity: AlertSeverity::Warning,
            description: "generated from a comm_error notification".into(),
            affected_agents: vec!["agent-9".into()],
            state: AlertState::New,
            created_timestamp: Utc::now(),
            acknowledged_timestamp: None,
            assigned_to: None,
            investigation_notes: None,
            root_cause: None,
            resolution: None,
            auto_resolved: false,
            escalation_count: 0,
            sla_window: None,
            source: "keylime-notification".into(),
            external_ticket_id: None,
            mock: false,
        }
    }

    async fn assert_alert_create_contract(alert: &Arc<dyn AlertRepository>, label: &str) {
        let created = make_created_alert("c0000001-0000-4000-8000-000000000001");
        alert.create(&created).await.unwrap();

        let fetched = alert.get(created.id).await;
        assert!(fetched.is_some(), "[{label}] get after create");
        let fetched = fetched.unwrap();
        assert_eq!(fetched.alert_type, AlertType::AgentUnresponsive);
        assert_eq!(fetched.source, "keylime-notification");
        assert_eq!(fetched.state, AlertState::New);

        let new_alerts = alert.list_all(None, Some("new"), true).await;
        assert!(
            new_alerts.iter().any(|a| a.id == created.id),
            "[{label}] created alert should appear in list"
        );

        let duplicate = alert.create(&created).await;
        assert!(
            duplicate.is_err(),
            "[{label}] creating the same id twice should fail"
        );

        // The created alert supports the full lifecycle.
        alert.acknowledge(created.id).await.unwrap();
        let acked = alert.get(created.id).await.unwrap();
        assert_eq!(acked.state, AlertState::Acknowledged);
    }

    #[tokio::test]
    async fn alert_create_equivalence_in_memory() {
        let repos = Repositories::in_memory();
        assert_alert_create_contract(&repos.alert, "in-memory").await;
    }

    #[tokio::test]
    async fn alert_create_equivalence_sqlite() {
        let db = test_db().await;
        let repos = db.repositories();
        assert_alert_create_contract(&repos.alert, "sqlite").await;
    }

    // ──────────────────────────────────────────────
    // 12. Behavioral equivalence: notification repository
    // ──────────────────────────────────────────────

    fn make_test_notification(
        id: &str,
        agent_id: &str,
        received_at: chrono::DateTime<Utc>,
    ) -> NotificationRecord {
        NotificationRecord {
            id: Uuid::parse_str(id).unwrap(),
            keylime_type: KeylimeNotificationType::Revocation,
            agent_id: agent_id.into(),
            event_id: Some("qoute_validation.quote_validation".into()),
            severity_label: Some("critical".into()),
            context: Some(serde_json::json!({"message": "quote validation failed"})),
            meta_data: Some("meta".into()),
            source_channel: NotificationSourceChannel::Zeromq,
            event_time: "Thu Dec  3 09:00:00 2026".into(),
            received_at,
            signature_valid: true,
            dedup_key: format!("dedup-{id}"),
            read_at: None,
            severity: AlertSeverity::Critical,
        }
    }

    async fn assert_notification_contract(
        notifications: &Arc<dyn NotificationRepository>,
        label: &str,
    ) {
        // Empty repository.
        assert!(
            notifications
                .list(&NotificationFilter::default())
                .await
                .unwrap()
                .is_empty(),
            "[{label}] starts empty"
        );

        // Insert + get round-trip with every field.
        let record = make_test_notification(
            "b0000001-0000-4000-8000-000000000001",
            "agent-1",
            Utc::now() - chrono::Duration::minutes(10),
        );
        notifications.insert(&record).await.unwrap();
        let fetched = notifications.get(record.id).await.unwrap();
        assert!(fetched.is_some(), "[{label}] get after insert");
        let fetched = fetched.unwrap();
        assert_eq!(fetched.agent_id, "agent-1");
        assert_eq!(fetched.keylime_type, KeylimeNotificationType::Revocation);
        assert_eq!(fetched.source_channel, NotificationSourceChannel::Zeromq);
        assert_eq!(
            fetched.event_id.as_deref(),
            Some("qoute_validation.quote_validation")
        );
        assert_eq!(fetched.severity, AlertSeverity::Critical);
        assert!(fetched.signature_valid);
        assert!(fetched.read_at.is_none());
        assert_eq!(
            fetched.context.unwrap()["message"],
            "quote validation failed"
        );

        // Dedup key uniqueness.
        let mut duplicate = record.clone();
        duplicate.id = Uuid::new_v4();
        assert!(
            notifications.insert(&duplicate).await.is_err(),
            "[{label}] duplicate dedup key must fail"
        );
        let found = notifications
            .find_by_dedup_key(&record.dedup_key)
            .await
            .unwrap();
        assert!(found.is_some(), "[{label}] find_by_dedup_key");

        // Second record with different agent: ordering + filters.
        let second = make_test_notification(
            "b0000001-0000-4000-8000-000000000002",
            "agent-2",
            Utc::now(),
        );
        notifications.insert(&second).await.unwrap();

        let all = notifications
            .list(&NotificationFilter::default())
            .await
            .unwrap();
        assert_eq!(all.len(), 2, "[{label}] list all");
        assert!(
            all[0].received_at >= all[1].received_at,
            "[{label}] newest first"
        );

        let by_agent = notifications
            .list(&NotificationFilter {
                agent_id: Some("agent-2".into()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(by_agent.len(), 1, "[{label}] filter by agent");

        let by_type = notifications
            .list(&NotificationFilter {
                keylime_type: Some(KeylimeNotificationType::CommError),
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(by_type.is_empty(), "[{label}] filter by type");

        let by_severity = notifications
            .list(&NotificationFilter {
                severity: Some(AlertSeverity::Critical),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(by_severity.len(), 2, "[{label}] filter by severity");

        // mark_read round-trip and 404 case.
        let updated = notifications.mark_read(second.id).await.unwrap();
        assert!(updated.is_some(), "[{label}] mark_read existing");
        assert!(updated.unwrap().read_at.is_some());
        let reread = notifications.get(second.id).await.unwrap().unwrap();
        assert!(reread.read_at.is_some(), "[{label}] read_at persisted");
        assert!(
            notifications
                .mark_read(Uuid::nil())
                .await
                .unwrap()
                .is_none(),
            "[{label}] mark_read unknown id"
        );

        // count_since window.
        let since_recent = notifications
            .count_since(Utc::now() - chrono::Duration::minutes(5))
            .await
            .unwrap();
        assert_eq!(since_recent, 1, "[{label}] count_since recent window");
        let since_old = notifications
            .count_since(Utc::now() - chrono::Duration::hours(24))
            .await
            .unwrap();
        assert_eq!(since_old, 2, "[{label}] count_since 24h window");
    }

    #[tokio::test]
    async fn notification_equivalence_in_memory() {
        let repos = Repositories::in_memory();
        assert_notification_contract(&repos.notification, "in-memory").await;
    }

    #[tokio::test]
    async fn notification_equivalence_sqlite() {
        let db = test_db().await;
        let repos = db.repositories();
        assert_notification_contract(&repos.notification, "sqlite").await;
    }
}
