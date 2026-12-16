use axum::extract::{Path, Query, State};
use axum::Extension;
use axum::Json;
use chrono::Utc;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::api::response::ApiResponse;
use crate::audit::logger::{AuditEntryParams, AuditSeverity};
use crate::auth::service::AuthIdentity;
use crate::error::{AppError, AppResult};
use crate::models::policy::{ImpactAnalysis, Policy, PolicyChange, PolicyKind};
use crate::state::AppState;

/// GET /api/policies -- List all policies (FR-033).
pub async fn list_policies(
    State(state): State<AppState>,
) -> AppResult<Json<ApiResponse<Vec<Policy>>>> {
    let ima_names = state.keylime().list_policies().await?;
    let mb_names = state.keylime().list_mb_policies().await.unwrap_or_default();

    // Fetch all agents once — avoids O(policies × agents) API calls.
    let agent_ids = state.keylime().list_verifier_agents().await?;
    let mut agents = Vec::new();
    for id in &agent_ids {
        if let Ok(agent) = state.keylime().get_verifier_agent(id).await {
            agents.push(agent);
        }
    }

    let mut policies = Vec::new();

    // IMA policies from GET /v2/allowlists/
    for name in &ima_names {
        let runtime = state.keylime().get_policy(name).await?;
        let assigned = count_assigned(&agents, name, PolicyKind::Ima);
        let entry_count = runtime
            .runtime_policy
            .as_ref()
            .and_then(|v| v.get("digests"))
            .and_then(|v| v.as_object())
            .map(|o| o.len() as u64)
            .unwrap_or(0);

        policies.push(Policy {
            id: name.clone(),
            name: name.clone(),
            kind: PolicyKind::Ima,
            version: 1,
            checksum: String::new(),
            entry_count,
            assigned_agents: assigned,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            updated_by: "system".into(),
            content: runtime.runtime_policy.map(|v| v.to_string()),
        });
    }

    // MB policies from GET /v2/mbpolicies/
    for name in &mb_names {
        let assigned = count_assigned(&agents, name, PolicyKind::MeasuredBoot);
        policies.push(Policy {
            id: name.clone(),
            name: name.clone(),
            kind: PolicyKind::MeasuredBoot,
            version: 1,
            checksum: String::new(),
            entry_count: 0,
            assigned_agents: assigned,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            updated_by: "system".into(),
            content: None,
        });
    }

    Ok(Json(ApiResponse::ok(policies)))
}

pub(crate) fn count_assigned(
    agents: &[crate::keylime::models::VerifierAgent],
    name: &str,
    kind: PolicyKind,
) -> u64 {
    agents
        .iter()
        .filter(|agent| match kind {
            PolicyKind::Ima => agent
                .effective_ima_policy()
                .map(|p| p == name)
                .unwrap_or_else(|| agent.has_runtime_policy == Some(1)),
            PolicyKind::MeasuredBoot => agent
                .effective_mb_policy()
                .map(|p| p == name)
                .unwrap_or_else(|| agent.has_mb_refstate == Some(1)),
        })
        .count() as u64
}

/// GET /api/policies/:id -- Policy detail.
pub async fn get_policy(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> AppResult<Json<ApiResponse<Policy>>> {
    let runtime = state.keylime().get_policy(&id).await?;

    let mb_names = state.keylime().list_mb_policies().await.unwrap_or_default();
    let kind = if mb_names.contains(&id) {
        PolicyKind::MeasuredBoot
    } else {
        PolicyKind::Ima
    };

    let entry_count = runtime
        .runtime_policy
        .as_ref()
        .and_then(|v| v.get("digests"))
        .and_then(|v| v.as_object())
        .map(|o| o.len() as u64)
        .unwrap_or(0);

    let policy = Policy {
        id: runtime.name.clone(),
        name: runtime.name,
        kind,
        version: 1,
        checksum: String::new(),
        entry_count,
        assigned_agents: 0,
        created_at: Utc::now(),
        updated_at: Utc::now(),
        updated_by: "system".into(),
        content: runtime.runtime_policy.map(|v| v.to_string()),
    };

    Ok(Json(ApiResponse::ok(policy)))
}

/// POST /api/policies -- Create a new policy (FR-034).
#[derive(Debug, Deserialize)]
pub struct CreatePolicyRequest {
    pub name: String,
    pub kind: String,
    pub content: String,
}

pub async fn create_policy(
    State(state): State<AppState>,
    Extension(identity): Extension<AuthIdentity>,
    Json(body): Json<CreatePolicyRequest>,
) -> AppResult<Json<ApiResponse<Policy>>> {
    let name = body.name.trim();
    if name.is_empty() {
        return Err(AppError::BadRequest("policy name must not be empty".into()));
    }
    let kind = parse_policy_kind(&body.kind)?;
    let actor = identity.actor().to_string();

    state
        .keylime()
        .create_policy(name, &keylime_payload(&body.content, kind))
        .await?;

    let policy = persist_new_policy(&state, name, kind, &body.content, &actor).await?;
    record_policy_action(&state, "policy_create", name, &actor, "CREATED").await;

    Ok(Json(ApiResponse::ok(policy)))
}

/// PUT /api/policies/:id -- Update a policy (FR-034).
///
/// Stages the change and returns it in `pending_approval` state. A
/// single Admin applies it by calling the approve endpoint; without
/// optional external change-management gating (FR-041) there is no
/// approval window.
#[derive(Debug, Deserialize)]
pub struct UpdatePolicyRequest {
    pub content: String,
}

pub async fn update_policy(
    State(state): State<AppState>,
    Extension(identity): Extension<AuthIdentity>,
    Path(id): Path<String>,
    Json(body): Json<UpdatePolicyRequest>,
) -> AppResult<Json<ApiResponse<PolicyChange>>> {
    let actor = identity.actor().to_string();
    let current = current_policy(&state, &id).await?;
    let proposed_version = current.version + 1;
    let submitted_at = Utc::now();

    let change = PolicyChange {
        id: Uuid::new_v4().to_string(),
        policy_id: id.clone(),
        drafter: actor.clone(),
        approver: None,
        status: crate::models::policy::ApprovalStatus::Draft,
        previous_version: current.version,
        proposed_version,
        submitted_at,
        // No approval window exists by default; the field is
        // reserved for optional FR-041 external gating.
        expires_at: submitted_at,
        approved_at: None,
        staged_content: Some(body.content),
    };

    let submitted = state.policy_repo.submit_for_approval(&change).await?;
    record_policy_action(
        &state,
        "policy_update_submitted",
        &id,
        &actor,
        "PENDING_APPROVAL",
    )
    .await;

    Ok(Json(ApiResponse::ok(submitted)))
}

/// DELETE /api/policies/:id -- Delete a policy (Admin only).
pub async fn delete_policy(
    State(state): State<AppState>,
    Extension(identity): Extension<AuthIdentity>,
    Path(id): Path<String>,
) -> AppResult<Json<ApiResponse<()>>> {
    let actor = identity.actor().to_string();
    let kind = policy_kind_for(&state, &id).await?;

    match kind {
        PolicyKind::Ima => state.keylime().delete_policy(&id).await?,
        PolicyKind::MeasuredBoot => state.keylime().delete_mb_policy(&id).await?,
    }

    if let Err(AppError::NotFound(_)) = state.policy_repo.delete(&id).await {
        // The policy may exist only in Keylime (created outside the
        // dashboard); the local mirror is already absent.
    }

    record_policy_action(&state, "policy_delete", &id, &actor, "DELETED").await;
    Ok(Json(ApiResponse::ok(())))
}

/// GET /api/policies/:id/versions -- Version history (FR-035).
pub async fn list_versions(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> AppResult<Json<ApiResponse<Vec<Policy>>>> {
    let versions = state.policy_repo.list_versions(&id).await?;
    Ok(Json(ApiResponse::ok(versions)))
}

/// GET /api/policies/:id/diff?v1=X&v2=Y -- Side-by-side version diff (FR-035).
#[derive(Debug, Deserialize)]
pub struct DiffVersionsQuery {
    pub v1: u32,
    pub v2: u32,
}

pub async fn diff_versions(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(query): Query<DiffVersionsQuery>,
) -> AppResult<Json<ApiResponse<String>>> {
    let diff = state.policy_repo.diff(&id, query.v1, query.v2).await?;
    Ok(Json(ApiResponse::ok(diff)))
}

/// POST /api/policies/:id/rollback/:version -- Rollback to previous version (FR-035).
pub async fn rollback_policy(
    State(state): State<AppState>,
    Extension(identity): Extension<AuthIdentity>,
    Path((id, version)): Path<(String, u32)>,
) -> AppResult<Json<ApiResponse<Policy>>> {
    let actor = identity.actor().to_string();
    let restored = state.policy_repo.rollback(&id, version).await?;
    let kind = restored.kind;
    let content = restored.content.clone().unwrap_or_default();

    match kind {
        PolicyKind::Ima => {
            state
                .keylime()
                .update_policy(&id, &keylime_payload(&content, kind))
                .await?
        }
        PolicyKind::MeasuredBoot => {
            state
                .keylime()
                .update_mb_policy(&id, &keylime_payload(&content, kind))
                .await?
        }
    }

    record_policy_action(
        &state,
        "policy_rollback",
        &id,
        &actor,
        &format!("ROLLED_BACK_TO_VERSION_{version}"),
    )
    .await;

    Ok(Json(ApiResponse::ok(restored)))
}

/// POST /api/policies/:id/impact -- Pre-update impact analysis (FR-038).
pub async fn impact_analysis(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> AppResult<Json<ApiResponse<ImpactAnalysis>>> {
    let mb_names = state.keylime().list_mb_policies().await.unwrap_or_default();
    let kind = if mb_names.contains(&id) {
        PolicyKind::MeasuredBoot
    } else {
        PolicyKind::Ima
    };

    let agent_ids = state.keylime().list_verifier_agents().await?;
    let mut affected: u64 = 0;
    let mut unaffected: u64 = 0;

    for aid in &agent_ids {
        if let Ok(agent) = state.keylime().get_verifier_agent(aid).await {
            // Check exact policy name first (mock data), fall back to
            // type-level flag (real Keylime v2 — approximate).
            let matches = match kind {
                PolicyKind::Ima => agent
                    .effective_ima_policy()
                    .map(|p| p == id.as_str())
                    .unwrap_or_else(|| agent.has_runtime_policy == Some(1)),
                PolicyKind::MeasuredBoot => agent
                    .effective_mb_policy()
                    .map(|p| p == id.as_str())
                    .unwrap_or_else(|| agent.has_mb_refstate == Some(1)),
            };
            if matches {
                affected += 1;
            } else {
                unaffected += 1;
            }
        }
    }

    let recommendation = if affected == 0 {
        "No agents use this policy — safe to update.".into()
    } else {
        format!("{affected} agent(s) will be re-evaluated after update. Review changes carefully.")
    };

    Ok(Json(ApiResponse::ok(ImpactAnalysis {
        policy_id: id,
        unaffected_agents: unaffected,
        affected_agents: affected,
        will_fail_agents: 0,
        hashes_added: 0,
        hashes_removed: 0,
        hashes_modified: 0,
        recommendation,
    })))
}

/// POST /api/policies/changes/:id/approve -- Apply a policy change (Admin only).
///
/// Approval is a single-Admin operation (SR-003/SR-021): the drafter
/// may approve their own change, and the approval is recorded in the
/// hash-chained audit log (FR-042/SR-015) before the staged content
/// is written through to Keylime, so a failed apply cannot leave an
/// unrecorded approval. The PendingApproval status check remains as
/// the hook for optional external change-management gating (FR-041).
pub async fn approve_change(
    State(state): State<AppState>,
    Extension(identity): Extension<AuthIdentity>,
    Path(id): Path<String>,
) -> AppResult<Json<ApiResponse<PolicyChange>>> {
    let actor = identity.actor().to_string();
    let approved = state.policy_repo.approve(&id, &actor).await?;

    record_policy_action(
        &state,
        "policy_change_approved",
        &approved.policy_id,
        &actor,
        "APPROVED",
    )
    .await;

    let content = approved
        .staged_content
        .clone()
        .ok_or_else(|| AppError::BadRequest(format!("change {id} has no staged content")))?;

    let policy_id = approved.policy_id.clone();
    let kind = policy_kind_for(&state, &policy_id).await?;
    match kind {
        PolicyKind::Ima => {
            state
                .keylime()
                .update_policy(&policy_id, &keylime_payload(&content, kind))
                .await?
        }
        PolicyKind::MeasuredBoot => {
            state
                .keylime()
                .update_mb_policy(&policy_id, &keylime_payload(&content, kind))
                .await?
        }
    }

    apply_policy_content(&state, &policy_id, kind, &content, &actor).await?;
    record_policy_action(
        &state,
        "policy_change_applied",
        &policy_id,
        &actor,
        "APPLIED",
    )
    .await;

    Ok(Json(ApiResponse::ok(approved)))
}

/// GET /api/policies/assignment-matrix -- Policy assignment matrix (FR-037).
pub async fn assignment_matrix(
    State(state): State<AppState>,
) -> AppResult<Json<ApiResponse<Vec<serde_json::Value>>>> {
    let agent_ids = state.keylime().list_verifier_agents().await?;
    let mut matrix = Vec::new();

    for aid in &agent_ids {
        if let Ok(agent) = state.keylime().get_verifier_agent(aid).await {
            matrix.push(serde_json::json!({
                "agent_id": agent.agent_id,
                "ip": agent.ip.clone().unwrap_or_default(),
                "ima_policy": agent.effective_ima_policy(),
                "mb_policy": agent.effective_mb_policy(),
                "has_runtime_policy": agent.has_runtime_policy,
                "has_mb_refstate": agent.has_mb_refstate,
            }));
        }
    }

    Ok(Json(ApiResponse::ok(matrix)))
}

/// Parse the policy kind requested by the frontend.
fn parse_policy_kind(raw: &str) -> AppResult<PolicyKind> {
    let normalized = raw.trim().to_lowercase();
    serde_json::from_value(serde_json::Value::String(normalized))
        .map_err(|_| AppError::BadRequest(format!("unknown policy kind: {raw}")))
}

/// Build the Keylime request body for a policy upload.
///
/// Structured (JSON object) content is forwarded as-is; plain-text
/// content is wrapped in the field the respective Keylime endpoint
/// expects (`allowlist` for IMA, `refstate` for measured boot).
fn keylime_payload(content: &str, kind: PolicyKind) -> serde_json::Value {
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(content) {
        if value.is_object() {
            return value;
        }
    }
    match kind {
        PolicyKind::Ima => serde_json::json!({ "allowlist": content }),
        PolicyKind::MeasuredBoot => serde_json::json!({ "refstate": content }),
    }
}

/// Classify a policy by asking Keylime which list contains it.
///
/// Measured boot policies are checked first; everything else is
/// treated as an IMA runtime policy.
async fn policy_kind_for(state: &AppState, name: &str) -> AppResult<PolicyKind> {
    let mb_names = state.keylime().list_mb_policies().await.unwrap_or_default();
    Ok(if mb_names.iter().any(|n| n == name) {
        PolicyKind::MeasuredBoot
    } else {
        PolicyKind::Ima
    })
}

/// The locally known state of a policy, used as the base for changes.
async fn current_policy(state: &AppState, id: &str) -> AppResult<Policy> {
    if let Some(policy) = state.policy_repo.get(id).await? {
        return Ok(policy);
    }
    Err(AppError::NotFound(format!(
        "policy {id} not found; create it before updating"
    )))
}

/// Persist a newly created policy in the local repository.
///
/// A conflict means the policy is already mirrored locally (created
/// outside this request); the existing record is returned instead.
async fn persist_new_policy(
    state: &AppState,
    name: &str,
    kind: PolicyKind,
    content: &str,
    actor: &str,
) -> AppResult<Policy> {
    let now = Utc::now();
    let policy = Policy {
        id: name.to_string(),
        name: name.to_string(),
        kind,
        version: 1,
        checksum: content_checksum(content),
        entry_count: content_entry_count(content),
        assigned_agents: 0,
        created_at: now,
        updated_at: now,
        updated_by: actor.to_string(),
        content: Some(content.to_string()),
    };

    match state.policy_repo.create(&policy).await {
        Ok(created) => Ok(created),
        Err(AppError::Conflict(_)) => state.policy_repo.get(name).await?.ok_or_else(|| {
            AppError::Internal(format!("policy {name} disappeared during creation"))
        }),
        Err(e) => Err(e),
    }
}

/// Apply approved content to the locally mirrored policy, bumping the
/// version. Unknown policies are recorded from scratch.
async fn apply_policy_content(
    state: &AppState,
    id: &str,
    kind: PolicyKind,
    content: &str,
    actor: &str,
) -> AppResult<Policy> {
    let existing = state.policy_repo.get(id).await?;
    let Some(mut updated) = existing else {
        return persist_new_policy(state, id, kind, content, actor).await;
    };

    updated.kind = kind;
    updated.checksum = content_checksum(content);
    updated.entry_count = content_entry_count(content);
    updated.content = Some(content.to_string());
    updated.updated_by = actor.to_string();
    state.policy_repo.update(id, &updated).await
}

/// SHA-256 digest of the policy content, hex-encoded.
fn content_checksum(content: &str) -> String {
    format!("{:x}", Sha256::digest(content.as_bytes()))
}

/// Entry count of the policy content.
///
/// Structured runtime policies count their digests; plain-text
/// allowlists count non-empty lines.
fn content_entry_count(content: &str) -> u64 {
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(content) {
        if let Some(digests) = value.get("digests").and_then(|v| v.as_object()) {
            return digests.len() as u64;
        }
    }
    content
        .lines()
        .filter(|line| !line.trim().is_empty())
        .count() as u64
}

/// Record a policy lifecycle action in the tamper-evident audit log.
///
/// Audit failures are logged but never fail the user-facing operation.
async fn record_policy_action(
    state: &AppState,
    action: &str,
    resource: &str,
    actor: &str,
    result: &str,
) {
    let params = AuditEntryParams::actor(actor, AuditSeverity::Info, action, resource, result);
    if let Err(e) = state.audit.record(params).await {
        tracing::warn!("failed to record audit entry for {resource}: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keylime::models::VerifierAgent;
    use crate::models::policy::ApprovalStatus;

    fn make_agent(ima: Option<&str>, mb: Option<&str>) -> VerifierAgent {
        let mut agent: VerifierAgent = serde_json::from_value(serde_json::json!({})).unwrap();
        if let Some(p) = ima {
            agent.ima_policy = Some(p.to_string());
        }
        if let Some(p) = mb {
            agent.mb_policy = Some(p.to_string());
        }
        agent
    }

    #[test]
    fn count_assigned_empty_agents() {
        let agents: Vec<VerifierAgent> = vec![];
        assert_eq!(count_assigned(&agents, "test", PolicyKind::Ima), 0);
    }

    #[test]
    fn count_assigned_ima_match() {
        let agents = vec![
            make_agent(Some("prod-v1"), None),
            make_agent(Some("staging"), None),
            make_agent(Some("prod-v1"), None),
        ];
        assert_eq!(count_assigned(&agents, "prod-v1", PolicyKind::Ima), 2);
    }

    #[test]
    fn count_assigned_mb_match() {
        let agents = vec![
            make_agent(None, Some("boot-v1")),
            make_agent(None, Some("boot-v2")),
        ];
        assert_eq!(
            count_assigned(&agents, "boot-v1", PolicyKind::MeasuredBoot),
            1
        );
    }

    #[test]
    fn count_assigned_fallback_flag() {
        let mut agent: VerifierAgent = serde_json::from_value(serde_json::json!({})).unwrap();
        agent.has_runtime_policy = Some(1);
        let agents = vec![agent];
        assert_eq!(count_assigned(&agents, "any-name", PolicyKind::Ima), 1);
    }

    #[test]
    fn count_assigned_no_match() {
        let agents = vec![make_agent(Some("other"), None)];
        assert_eq!(count_assigned(&agents, "prod-v1", PolicyKind::Ima), 0);
    }

    #[test]
    fn parse_policy_kind_accepts_known_kinds() {
        assert_eq!(parse_policy_kind("ima").unwrap(), PolicyKind::Ima);
        assert_eq!(
            parse_policy_kind("measured_boot").unwrap(),
            PolicyKind::MeasuredBoot
        );
        assert_eq!(parse_policy_kind("IMA").unwrap(), PolicyKind::Ima);
    }

    #[test]
    fn parse_policy_kind_rejects_unknown() {
        assert!(parse_policy_kind("bogus").is_err());
    }

    #[test]
    fn keylime_payload_forwards_json_objects() {
        let policy = r#"{"digests": {"sha256": ["abc"]}}"#;
        let payload = keylime_payload(policy, PolicyKind::Ima);
        assert!(payload.get("digests").is_some());
        assert!(payload.get("allowlist").is_none());
    }

    #[test]
    fn keylime_payload_wraps_plain_text() {
        let payload = keylime_payload("sha256:abc", PolicyKind::Ima);
        assert_eq!(payload["allowlist"], "sha256:abc");

        let payload = keylime_payload("boot log", PolicyKind::MeasuredBoot);
        assert_eq!(payload["refstate"], "boot log");
    }

    #[test]
    fn content_entry_count_prefers_digests() {
        let policy = r#"{"digests": {"sha256": ["a", "b", "c"], "sha1": ["d"]}}"#;
        assert_eq!(content_entry_count(policy), 2);
    }

    #[test]
    fn content_entry_count_counts_non_empty_lines() {
        assert_eq!(content_entry_count("a\n\nb\n \nc\n"), 3);
    }

    #[test]
    fn content_checksum_is_stable() {
        assert_eq!(content_checksum("abc"), content_checksum("abc"));
        assert_ne!(content_checksum("abc"), content_checksum("abd"));
        assert_eq!(content_checksum("abc").len(), 64);
    }

    // ──────────────────────────────────────────────
    // Single-Admin approval lifecycle (SDD 3.6.3)
    // ──────────────────────────────────────────────

    fn test_state() -> AppState {
        let config = crate::config::KeylimeConfig {
            verifier_url: "http://localhost:3000".into(),
            registrar_url: "http://localhost:3001".into(),
            mtls: None,
            timeout_secs: 1,
            observation_interval_secs: 30,
            circuit_breaker: Default::default(),
        };
        let client = crate::keylime::client::KeylimeClient::new(config).unwrap();
        let repos = crate::repository::Repositories::in_memory();
        AppState::new(
            client,
            repos.alert,
            repos.attestation,
            repos.policy,
            repos.audit,
            std::sync::Arc::new(crate::repository::InMemoryCacheBackend::new()),
            None,
            false,
        )
    }

    fn admin_identity(subject: &str) -> AuthIdentity {
        AuthIdentity::authenticated(crate::auth::jwt::Claims {
            sub: subject.to_string(),
            role: crate::auth::rbac::Role::Admin,
            iat: 0,
            exp: 0,
            session_id: "policy-test-session".to_string(),
            tenant_id: None,
        })
    }

    fn make_policy(id: &str) -> Policy {
        let now = Utc::now();
        Policy {
            id: id.to_string(),
            name: id.to_string(),
            kind: PolicyKind::Ima,
            version: 1,
            checksum: "abc123".into(),
            entry_count: 1,
            assigned_agents: 0,
            created_at: now,
            updated_at: now,
            updated_by: "seed".into(),
            content: Some("line-a\n".into()),
        }
    }

    async fn audit_entries(state: &AppState) -> Vec<crate::audit::logger::AuditEntry> {
        state
            .audit_repo
            .query(&crate::repository::AuditFilter::default())
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn update_policy_stages_change_without_approval_window() {
        let state = test_state();
        state
            .policy_repo
            .create(&make_policy("pol-1"))
            .await
            .unwrap();

        let response = update_policy(
            State(state.clone()),
            Extension(admin_identity("admin@corp.example")),
            Path("pol-1".to_string()),
            Json(UpdatePolicyRequest {
                content: "line-a\nline-b\n".into(),
            }),
        )
        .await
        .unwrap()
        .0
        .data
        .expect("staged change");

        assert_eq!(response.status, ApprovalStatus::PendingApproval);
        assert_eq!(
            response.expires_at, response.submitted_at,
            "no approval window exists unless FR-041 gating sets one"
        );

        let entries = audit_entries(&state).await;
        let submitted = entries
            .iter()
            .find(|entry| entry.action == "policy_update_submitted")
            .expect("submission must be audited (FR-042/SR-015)");
        assert_eq!(submitted.actor, "admin@corp.example");
        assert_eq!(submitted.resource, "pol-1");
    }

    #[tokio::test]
    async fn drafter_can_self_approve_and_it_is_audited() {
        let state = test_state();
        state
            .policy_repo
            .create(&make_policy("pol-1"))
            .await
            .unwrap();

        let staged = update_policy(
            State(state.clone()),
            Extension(admin_identity("admin@corp.example")),
            Path("pol-1".to_string()),
            Json(UpdatePolicyRequest {
                content: "line-a\nline-b\n".into(),
            }),
        )
        .await
        .unwrap()
        .0
        .data
        .expect("staged change");

        // The Keylime mock is unreachable in unit tests, so the
        // write-through after approval fails; the approval itself —
        // including a self-approval — must still be audited
        // (FR-042/SR-015).
        let _ = approve_change(
            State(state.clone()),
            Extension(admin_identity("admin@corp.example")),
            Path(staged.id.clone()),
        )
        .await;

        let entries = audit_entries(&state).await;
        let approved = entries
            .iter()
            .find(|entry| entry.action == "policy_change_approved")
            .expect("self-approval must be audited (FR-042/SR-015)");
        assert_eq!(approved.actor, "admin@corp.example");
        assert_eq!(approved.resource, "pol-1");
        assert_eq!(approved.result, "APPROVED");
    }

    #[tokio::test]
    async fn create_policy_rejects_blank_name() {
        let state = test_state();
        let result = create_policy(
            State(state.clone()),
            Extension(admin_identity("admin@corp.example")),
            Json(CreatePolicyRequest {
                name: "   ".into(),
                kind: "ima".into(),
                content: "line-a\n".into(),
            }),
        )
        .await;

        assert!(matches!(result, Err(AppError::BadRequest(_))));
        let stored = state.policy_repo.get("   ").await.unwrap();
        assert!(stored.is_none(), "nothing must be persisted on rejection");
    }

    #[tokio::test]
    async fn create_policy_rejects_unknown_kind() {
        let state = test_state();
        let result = create_policy(
            State(state),
            Extension(admin_identity("admin@corp.example")),
            Json(CreatePolicyRequest {
                name: "pol-x".into(),
                kind: "bogus".into(),
                content: "line-a\n".into(),
            }),
        )
        .await;

        assert!(matches!(result, Err(AppError::BadRequest(_))));
    }

    #[tokio::test]
    async fn update_policy_unknown_policy_returns_not_found() {
        let state = test_state();
        let result = update_policy(
            State(state),
            Extension(admin_identity("admin@corp.example")),
            Path("ghost-policy".to_string()),
            Json(UpdatePolicyRequest {
                content: "line-a\n".into(),
            }),
        )
        .await;

        assert!(matches!(result, Err(AppError::NotFound(_))));
    }

    #[tokio::test]
    async fn list_versions_returns_ordered_history() {
        let state = test_state();
        state
            .policy_repo
            .create(&make_policy("pol-1"))
            .await
            .unwrap();

        let mut updated = make_policy("pol-1");
        updated.content = Some("line-a\nline-b\n".into());
        state.policy_repo.update("pol-1", &updated).await.unwrap();

        let response = list_versions(State(state), Path("pol-1".to_string()))
            .await
            .unwrap()
            .0
            .data
            .expect("history");

        assert_eq!(response.len(), 2);
        assert_eq!(response[0].version, 1);
        assert_eq!(response[1].version, 2);
    }

    #[tokio::test]
    async fn diff_versions_returns_added_lines() {
        let state = test_state();
        state
            .policy_repo
            .create(&make_policy("pol-1"))
            .await
            .unwrap();

        let mut updated = make_policy("pol-1");
        updated.content = Some("line-a\nline-b\n".into());
        state.policy_repo.update("pol-1", &updated).await.unwrap();

        let response = diff_versions(
            State(state),
            Path("pol-1".to_string()),
            Query(DiffVersionsQuery { v1: 1, v2: 2 }),
        )
        .await
        .unwrap()
        .0
        .data
        .expect("diff");

        assert!(response.contains("+ line-b"), "diff: {response}");
    }

    #[tokio::test]
    async fn approve_change_unknown_change_returns_not_found() {
        let state = test_state();
        let result = approve_change(
            State(state),
            Extension(admin_identity("admin@corp.example")),
            Path("chg-ghost".to_string()),
        )
        .await;

        assert!(matches!(result, Err(AppError::NotFound(_))));
    }

    #[tokio::test]
    async fn approve_change_without_staged_content_is_rejected() {
        let state = test_state();
        state
            .policy_repo
            .create(&make_policy("pol-1"))
            .await
            .unwrap();

        let now = Utc::now();
        state
            .policy_repo
            .submit_for_approval(&PolicyChange {
                id: "chg-no-content".to_string(),
                policy_id: "pol-1".to_string(),
                drafter: "admin@corp.example".to_string(),
                approver: None,
                status: ApprovalStatus::Draft,
                previous_version: 1,
                proposed_version: 2,
                submitted_at: now,
                expires_at: now,
                approved_at: None,
                staged_content: None,
            })
            .await
            .unwrap();

        let result = approve_change(
            State(state),
            Extension(admin_identity("admin@corp.example")),
            Path("chg-no-content".to_string()),
        )
        .await;

        assert!(matches!(result, Err(AppError::BadRequest(_))));
    }
}
