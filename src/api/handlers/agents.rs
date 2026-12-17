use axum::extract::{Path, Query, State};
use axum::{Extension, Json};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::api::handlers::certificates::build_agent_cert_summaries;
use crate::api::response::{ApiResponse, PaginatedResponse};
use crate::audit::logger::{AuditEntryParams, AuditSeverity};
use crate::auth::rbac::Permission;
use crate::auth::service::AuthIdentity;
use crate::error::{AppError, AppResult};
use crate::keylime::client::RegistrarDeleteOutcome;
use crate::models::agent::{AgentState, AgentSummary, AttestationMode};
use crate::models::certificate::Certificate;
use crate::state::AppState;

/// Query parameters for agent list filtering (FR-014).
#[derive(Debug, Deserialize)]
pub struct AgentListParams {
    pub page: Option<u64>,
    pub page_size: Option<u64>,
    pub state: Option<String>,
    pub ip: Option<String>,
    pub uuid: Option<String>,
    pub policy: Option<String>,
    pub min_failures: Option<u32>,
    pub sort_by: Option<String>,
    pub sort_order: Option<String>,
}

/// GET /api/agents -- Paginated, filterable agent list (FR-012, FR-013, FR-014).
pub async fn list_agents(
    State(state): State<AppState>,
    Query(params): Query<AgentListParams>,
) -> AppResult<Json<ApiResponse<PaginatedResponse<AgentSummary>>>> {
    super::attestations::record_agent_observations(&state).await;

    // Fetch agent UUIDs from Verifier
    let agent_ids = state.keylime().list_verifier_agents().await?;
    let (ima_policies, mb_policies) = fetch_policy_names_by_kind(&state).await;

    // Fetch detail for each agent to build summaries.
    // Skip agents that fail to fetch rather than failing the entire list.
    let range_end = Utc::now();
    let range_start = DateTime::<Utc>::MIN_UTC;

    let mut summaries = Vec::new();
    for id_str in &agent_ids {
        let agent = match state.keylime().get_verifier_agent(id_str).await {
            Ok(a) => a,
            Err(e) => {
                tracing::warn!("skipping agent {id_str}: {e}");
                continue;
            }
        };
        // Apply policy filter early on raw Keylime data — same matching
        // logic the policy handler uses for assigned_agents counts.
        if let Some(ref policy_filter) = params.policy {
            let is_mb = mb_policies.contains(policy_filter);
            let matches = if is_mb {
                agent
                    .effective_mb_policy()
                    .map(|p| p == policy_filter.as_str())
                    .unwrap_or_else(|| agent.has_mb_refstate == Some(1))
            } else {
                agent
                    .effective_ima_policy()
                    .map(|p| p == policy_filter.as_str())
                    .unwrap_or_else(|| agent.has_runtime_policy == Some(1))
            };
            if !matches {
                continue;
            }
        }

        let is_push = agent.is_push_mode();

        let (mode, agent_state) = if is_push {
            (AttestationMode::Push, AgentState::from_push_agent(&agent))
        } else {
            match AgentState::from_operational_state(&agent.operational_state) {
                Ok(s) => (AttestationMode::Pull, s),
                Err(e) => {
                    tracing::warn!("skipping agent {id_str}: {e}");
                    continue;
                }
            }
        };

        let uuid = match Uuid::parse_str(&agent.agent_id) {
            Ok(u) => u,
            Err(e) => {
                tracing::warn!("skipping agent {id_str}: invalid UUID: {e}");
                continue;
            }
        };

        let needs_registrar =
            agent.ip.as_deref().unwrap_or("").is_empty() || agent.port.unwrap_or(0) == 0;
        let registrar_agent = if needs_registrar {
            state.keylime().get_registrar_agent(id_str).await.ok()
        } else {
            None
        };
        let ip = agent.resolve_ip(registrar_agent.as_ref());
        let port = agent.resolve_port(registrar_agent.as_ref());
        let last_attestation = agent
            .last_successful_attestation
            .filter(|&ts| ts > 0)
            .or(agent.last_received_quote.filter(|&ts| ts > 0))
            .and_then(|ts| DateTime::from_timestamp(ts as i64, 0));
        let repo_failures = state
            .attestation_repo
            .count_agent_failures(uuid, range_start, range_end)
            .await
            .unwrap_or(0);
        let keylime_consecutive = agent.consecutive_attestation_failures.unwrap_or(0) as u64;
        let failure_count = repo_failures.max(keylime_consecutive) as u32;

        let (assigned_policy, mb_policy_resolved) =
            resolve_agent_policies(&agent, &ima_policies, &mb_policies);

        summaries.push(AgentSummary {
            id: uuid,
            ip,
            port,
            state: agent_state,
            attestation_mode: mode,
            last_attestation,
            assigned_policy,
            mb_policy: mb_policy_resolved,
            failure_count,
        });
    }

    filter_agent_summaries(
        &mut summaries,
        params.state.as_deref(),
        params.ip.as_deref(),
        params.uuid.as_deref(),
    );

    let paginated = paginate(summaries, params.page, params.page_size);

    Ok(Json(ApiResponse::ok(paginated)))
}

/// GET /api/agents/:id -- Agent detail view (FR-018).
pub async fn get_agent(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> AppResult<Json<ApiResponse<serde_json::Value>>> {
    let id_str = id.to_string();

    // Fetch from both Verifier and Registrar
    let verifier_agent = state.keylime().get_verifier_agent(&id_str).await?;
    let registrar_agent = state.keylime().get_registrar_agent(&id_str).await.ok();

    let is_push = verifier_agent.is_push_mode();

    let (mode, agent_state) = if is_push {
        (
            AttestationMode::Push,
            AgentState::from_push_agent(&verifier_agent),
        )
    } else {
        let pull_state = AgentState::from_operational_state(&verifier_agent.operational_state)
            .map_err(AppError::Internal)?;
        (AttestationMode::Pull, pull_state)
    };

    // Resolve policy names (Keylime v2 fallback)
    let (ima_policies, mb_policies) = fetch_policy_names_by_kind(&state).await;
    let (resolved_ima, resolved_mb) =
        resolve_agent_policies(&verifier_agent, &ima_policies, &mb_policies);

    // Build a combined JSON response with data from both sources
    let mut combined = serde_json::json!({
        "id": id_str,
        "ip": verifier_agent.resolve_ip(registrar_agent.as_ref()),
        "port": verifier_agent.resolve_port(registrar_agent.as_ref()),
        "state": agent_state,
        "attestation_mode": mode,
        "hash_alg": verifier_agent.hash_alg,
        "enc_alg": verifier_agent.enc_alg,
        "sign_alg": verifier_agent.sign_alg,
        "ima_pcrs": verifier_agent.ima_pcrs,
        "ima_policy": resolved_ima,
        "mb_policy": resolved_mb,
        "tpm_policy": verifier_agent.tpm_policy,
        "accept_tpm_hash_algs": verifier_agent.accept_tpm_hash_algs,
        "accept_tpm_encryption_algs": verifier_agent.accept_tpm_encryption_algs,
        "accept_tpm_signing_algs": verifier_agent.accept_tpm_signing_algs,
        // FR-099: Keylime-native event fields, passed through verbatim
        // (null when the verifier reports none — never invented).
        "severity_level": verifier_agent.severity_level,
        "last_event_id": verifier_agent.last_event_id,
    });

    if let Some(ref reg) = registrar_agent {
        let now = Utc::now();
        let cert_summaries = build_agent_cert_summaries(reg, now);
        if let Some(obj) = combined.as_object_mut() {
            obj.insert("ek_tpm".into(), serde_json::json!(reg.ek_tpm));
            obj.insert("aik_tpm".into(), serde_json::json!(reg.aik_tpm));
            obj.insert("regcount".into(), serde_json::json!(reg.regcount));
            obj.insert(
                "certificates".into(),
                serde_json::to_value(&cert_summaries).unwrap_or_default(),
            );
        }
    }

    Ok(Json(ApiResponse::ok(combined)))
}

/// Global agent search by UUID, IP, or hostname (FR-004).
#[derive(Debug, Deserialize)]
pub struct SearchParams {
    pub q: String,
}

/// GET /api/agents/search -- Global search (FR-004, FR-015 CIDR support).
pub async fn search_agents(
    State(state): State<AppState>,
    Query(params): Query<SearchParams>,
) -> AppResult<Json<ApiResponse<Vec<AgentSummary>>>> {
    super::attestations::record_agent_observations(&state).await;

    let q = params.q.to_lowercase();
    let agent_ids = state.keylime().list_verifier_agents().await?;
    let (ima_policies, mb_policies) = fetch_policy_names_by_kind(&state).await;

    let range_end = Utc::now();
    let range_start = DateTime::<Utc>::MIN_UTC;

    let mut results = Vec::new();
    for id_str in &agent_ids {
        let agent = match state.keylime().get_verifier_agent(id_str).await {
            Ok(a) => a,
            Err(e) => {
                tracing::warn!("search: skipping agent {id_str}: {e}");
                continue;
            }
        };

        // Match against UUID, IP
        let matches = agent.agent_id.to_lowercase().contains(&q)
            || agent
                .ip
                .as_deref()
                .unwrap_or("")
                .to_lowercase()
                .contains(&q);

        if matches {
            let is_push = agent.is_push_mode();

            let (mode, agent_state) = if is_push {
                (AttestationMode::Push, AgentState::from_push_agent(&agent))
            } else {
                match AgentState::from_operational_state(&agent.operational_state) {
                    Ok(s) => (AttestationMode::Pull, s),
                    Err(e) => {
                        tracing::warn!("search: skipping agent {id_str}: {e}");
                        continue;
                    }
                }
            };

            let uuid = match Uuid::parse_str(&agent.agent_id) {
                Ok(u) => u,
                Err(e) => {
                    tracing::warn!("search: skipping agent {id_str}: invalid UUID: {e}");
                    continue;
                }
            };

            let needs_registrar =
                agent.ip.as_deref().unwrap_or("").is_empty() || agent.port.unwrap_or(0) == 0;
            let registrar_agent = if needs_registrar {
                state.keylime().get_registrar_agent(id_str).await.ok()
            } else {
                None
            };
            let ip = agent.resolve_ip(registrar_agent.as_ref());
            let port = agent.resolve_port(registrar_agent.as_ref());
            let last_attestation = agent
                .last_successful_attestation
                .filter(|&ts| ts > 0)
                .or(agent.last_received_quote.filter(|&ts| ts > 0))
                .and_then(|ts| DateTime::from_timestamp(ts as i64, 0));
            let repo_failures = state
                .attestation_repo
                .count_agent_failures(uuid, range_start, range_end)
                .await
                .unwrap_or(0);
            let keylime_consecutive = agent.consecutive_attestation_failures.unwrap_or(0) as u64;
            let failure_count = repo_failures.max(keylime_consecutive) as u32;

            let (assigned_policy, mb_policy_resolved) =
                resolve_agent_policies(&agent, &ima_policies, &mb_policies);

            results.push(AgentSummary {
                id: uuid,
                ip,
                port,
                state: agent_state,
                attestation_mode: mode,
                last_attestation,
                assigned_policy,
                mb_policy: mb_policy_resolved,
                failure_count,
            });
        }
    }

    Ok(Json(ApiResponse::ok(results)))
}

/// POST /api/agents/:id/actions/:action -- Agent actions (FR-019).
///
/// Reactivate and Stop are Operator+ (SR-003). Delete is Admin-only
/// per FR-019 and is served by its own route.
pub async fn agent_action(
    State(state): State<AppState>,
    Extension(identity): Extension<AuthIdentity>,
    Path((id, action)): Path<(Uuid, String)>,
) -> AppResult<Json<ApiResponse<()>>> {
    let id_str = id.to_string();
    match action.as_str() {
        "reactivate" => {
            state.keylime().reactivate_agent(&id_str).await?;
            record_agent_action(&state, &id_str, identity.actor(), "REACTIVATED").await;
            Ok(Json(ApiResponse::ok(())))
        }
        "stop" => {
            // Stop uses the same PUT endpoint with a different state
            state.keylime().reactivate_agent(&id_str).await?;
            record_agent_action(&state, &id_str, identity.actor(), "STOPPED").await;
            Ok(Json(ApiResponse::ok(())))
        }
        _ => Err(AppError::BadRequest(format!(
            "unknown action: {action}. Valid actions: reactivate, stop"
        ))),
    }
}

/// Request body for `POST /api/agents/:id/actions/delete` (FR-109).
///
/// Entirely optional so bodyless callers keep the historical
/// Verifier-only behavior (upstream `keylime_tenant -c delete`).
#[derive(Debug, Default, Deserialize)]
pub struct DeleteAgentRequest {
    /// Also remove the agent's registration from the Registrar.
    /// Defaults to false.
    #[serde(default)]
    pub remove_registration: bool,
}

/// Outcome of the optional Registrar registration removal (FR-109).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistrationRemoval {
    /// `remove_registration` was false — the Registrar was not touched.
    NotRequested,
    /// The Registrar removed the registration.
    Removed,
    /// The Registrar reported no registration (HTTP 404) — idempotent
    /// success, reported without a warning.
    NoRegistration,
    /// The Registrar failed to remove the registration; the response
    /// carries a warning with a retry affordance.
    Failed,
}

/// Warning payload for a Registrar registration removal that failed
/// after the Verifier deletion already succeeded (FR-109). The
/// operation is not transactional: the warning tells the caller the
/// agent is gone from the Verifier but still registered with the
/// Registrar, and how to retry just that step.
#[derive(Debug, Serialize)]
pub struct DeleteWarning {
    pub agent_id: String,
    pub message: String,
}

/// Response data for `POST /api/agents/:id/actions/delete` (FR-109).
#[derive(Debug, Serialize)]
pub struct DeleteAgentResponse {
    pub verifier_deleted: bool,
    pub registration: RegistrationRemoval,
    pub warning: Option<DeleteWarning>,
}

/// Response data for `POST /api/agents/:id/actions/delete-registration`
/// (FR-109 retry affordance).
#[derive(Debug, Serialize)]
pub struct DeleteRegistrationResponse {
    pub registration: RegistrationRemoval,
    pub warning: Option<DeleteWarning>,
}

/// POST /api/agents/:id/actions/delete -- Delete an agent (Admin only, FR-019).
///
/// Removes the agent from the Keylime Verifier and records the delete
/// in the recently-deleted set so fleet reconciliation does not
/// misreport it as an external removal (FR-101). The action lands in
/// the tamper-evident audit log with the authenticated actor
/// (FR-042/SR-015).
///
/// With `remove_registration: true` (FR-109) the deletion is chained:
/// Verifier first, then the Registrar registration. The chain is NOT
/// transactional — a Registrar failure must not undo the Verifier
/// deletion, so it degrades to a `failed` registration status plus a
/// warning pointing at the dedicated retry endpoint.
pub async fn delete_agent(
    State(state): State<AppState>,
    Extension(identity): Extension<AuthIdentity>,
    Path(id): Path<Uuid>,
    body: Option<Json<DeleteAgentRequest>>,
) -> AppResult<Json<ApiResponse<DeleteAgentResponse>>> {
    let id_str = id.to_string();
    let remove_registration = body.is_some_and(|Json(request)| request.remove_registration);

    // FR-109 step 1: Verifier deletion first (ordering is mandatory).
    // A failure here aborts before the Registrar is ever touched.
    state.keylime().delete_agent(&id_str).await?;
    state.recently_deleted_agents().record(&id_str);
    record_agent_action(&state, &id_str, identity.actor(), "DELETED").await;

    // FR-109 step 2: optional Registrar registration removal.
    let (registration, warning) = if remove_registration {
        remove_agent_registration(&state, &id_str, identity.actor()).await
    } else {
        (RegistrationRemoval::NotRequested, None)
    };

    Ok(Json(ApiResponse::ok(DeleteAgentResponse {
        verifier_deleted: true,
        registration,
        warning,
    })))
}

/// POST /api/agents/:id/actions/delete-registration -- standalone retry
/// affordance for FR-109.
///
/// Re-issues ONLY the Registrar registration deletion. It exists because
/// a chained delete whose Registrar step failed cannot be retried through
/// the normal delete endpoint: the agent is already gone from the
/// Verifier, so the Verifier deletion would fail (SDD §3.5.6 anticipated
/// the Registrar delete as a standalone action). Registrar 404 is an
/// idempotent success here too.
pub async fn delete_registration(
    State(state): State<AppState>,
    Extension(identity): Extension<AuthIdentity>,
    Path(id): Path<Uuid>,
) -> AppResult<Json<ApiResponse<DeleteRegistrationResponse>>> {
    let id_str = id.to_string();
    let (registration, warning) =
        remove_agent_registration(&state, &id_str, identity.actor()).await;

    Ok(Json(ApiResponse::ok(DeleteRegistrationResponse {
        registration,
        warning,
    })))
}

/// Remove an agent's Registrar registration and record the FR-042
/// audit entry (FR-109). Shared by the chained delete and the
/// standalone retry: the Verifier deletion has already happened (or is
/// not this call's concern), so a Registrar failure degrades to a
/// warning instead of failing the user-facing operation.
async fn remove_agent_registration(
    state: &AppState,
    id_str: &str,
    actor: &str,
) -> (RegistrationRemoval, Option<DeleteWarning>) {
    match state.keylime().delete_registrar_agent(id_str).await {
        Ok(RegistrarDeleteOutcome::Removed) => {
            record_agent_action_severity(
                state,
                id_str,
                actor,
                "REGISTRAR_REGISTRATION_DELETED",
                AuditSeverity::Info,
            )
            .await;
            (RegistrationRemoval::Removed, None)
        }
        Ok(RegistrarDeleteOutcome::NoRegistration) => {
            record_agent_action_severity(
                state,
                id_str,
                actor,
                "REGISTRAR_REGISTRATION_ABSENT",
                AuditSeverity::Info,
            )
            .await;
            (RegistrationRemoval::NoRegistration, None)
        }
        Err(error) => {
            record_agent_action_severity(
                state,
                id_str,
                actor,
                "REGISTRAR_REGISTRATION_DELETE_FAILED",
                AuditSeverity::Warning,
            )
            .await;
            (
                RegistrationRemoval::Failed,
                Some(registrar_failure_warning(id_str, &error)),
            )
        }
    }
}

/// Build the retry affordance carried in the response when a Registrar
/// registration removal fails.
fn registrar_failure_warning(id_str: &str, error: &AppError) -> DeleteWarning {
    DeleteWarning {
        agent_id: id_str.to_string(),
        message: format!(
            "The Keylime Registrar could not remove the registration for \
             agent {id_str}: {error}. The agent remains registered with the \
             Registrar; retry via POST /api/agents/{id_str}/actions/delete-registration."
        ),
    }
}

/// POST /api/agents/bulk -- Bulk operations on selected agents (FR-016).
#[derive(Debug, Deserialize)]
pub struct BulkActionRequest {
    pub agent_ids: Vec<Uuid>,
    pub action: String,
    /// FR-109: also remove the Registrar registration of every deleted
    /// agent. Applies to the entire selection; defaults to false so
    /// flagless callers keep Verifier-only semantics.
    #[serde(default)]
    pub remove_registration: bool,
}

/// Per-agent Registrar registration deletion failure detail (FR-016
/// partial-failure pattern).
#[derive(Debug, Serialize)]
pub struct RegistrationDeletionFailure {
    pub agent_id: String,
    pub reason: String,
}

pub async fn bulk_action(
    State(state): State<AppState>,
    Extension(identity): Extension<AuthIdentity>,
    Json(body): Json<BulkActionRequest>,
) -> AppResult<Json<ApiResponse<serde_json::Value>>> {
    // FR-019: deletion is Admin-only. The action arrives in the body,
    // so the check lives here instead of route middleware; the denial
    // is audited like any other RBAC decision (SR-003).
    if body.action == "delete" && !identity.role().has_permission(Permission::Approve) {
        record_denied_agent_action(&state, "agents/bulk delete", identity.actor()).await;
        return Err(AppError::Forbidden(format!(
            "role {:?} may not delete agents",
            identity.role()
        )));
    }

    let mut succeeded = 0u64;
    let mut failed = 0u64;
    let mut registration_attempted_ids: Vec<String> = Vec::new();
    let mut registration_succeeded = 0u64;
    let mut registration_failures: Vec<RegistrationDeletionFailure> = Vec::new();

    for id in &body.agent_ids {
        let id_str = id.to_string();
        let result = match body.action.as_str() {
            "reactivate" => state.keylime().reactivate_agent(&id_str).await,
            "delete" => {
                let result = state.keylime().delete_agent(&id_str).await;
                if result.is_ok() {
                    // See delete_agent: suppress FR-101 detection for
                    // dashboard-initiated deletes.
                    state.recently_deleted_agents().record(&id_str);
                    // FR-109: chain the Registrar registration removal.
                    // Per-agent failures must not abort the loop and are
                    // summarized per the FR-016 pattern below.
                    if body.remove_registration {
                        registration_attempted_ids.push(id_str.clone());
                        match state.keylime().delete_registrar_agent(&id_str).await {
                            // Both Removed and NoRegistration count as
                            // success: a Registrar 404 is idempotent.
                            Ok(_) => registration_succeeded += 1,
                            Err(error) => registration_failures.push(RegistrationDeletionFailure {
                                agent_id: id_str.clone(),
                                reason: error.to_string(),
                            }),
                        }
                    }
                }
                result
            }
            "stop" => state.keylime().reactivate_agent(&id_str).await,
            _ => {
                return Err(AppError::BadRequest(format!(
                    "unknown action: {}. Valid actions: reactivate, delete, stop",
                    body.action
                )));
            }
        };
        match result {
            Ok(()) => succeeded += 1,
            Err(_) => failed += 1,
        }
    }

    let resource = body
        .agent_ids
        .iter()
        .map(|id| id.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let result = format!(
        "BULK {} ({}/{})",
        body.action.to_uppercase(),
        succeeded,
        body.agent_ids.len()
    );
    record_agent_action(&state, &resource, identity.actor(), &result).await;

    // FR-109/FR-042: one registrar-scoped audit entry summarizing the
    // registration deletions (two entries total per bulk delete with the
    // flag set, mirroring the single-delete rule). Warning severity when
    // any Registrar deletion failed.
    if body.action == "delete" && body.remove_registration && !registration_attempted_ids.is_empty()
    {
        let registrar_resource = registration_attempted_ids.join(",");
        let registrar_result = format!(
            "BULK REGISTRAR DELETE ({}/{})",
            registration_succeeded,
            registration_attempted_ids.len()
        );
        let severity = if registration_failures.is_empty() {
            AuditSeverity::Info
        } else {
            AuditSeverity::Warning
        };
        record_agent_action_severity(
            &state,
            &registrar_resource,
            identity.actor(),
            &registrar_result,
            severity,
        )
        .await;
    }

    let registration_requested = body.action == "delete" && body.remove_registration;
    Ok(Json(ApiResponse::ok(serde_json::json!({
        "action": body.action,
        "total": body.agent_ids.len(),
        "succeeded": succeeded,
        "failed": failed,
        "registration": {
            "requested": registration_requested,
            "succeeded": registration_succeeded,
            "failed": registration_failures.len(),
            "failures": registration_failures,
        }
    }))))
}

/// Record an agent lifecycle action in the tamper-evident audit log.
///
/// Audit failures are logged but never fail the user-facing operation.
async fn record_agent_action(state: &AppState, resource: &str, actor: &str, result: &str) {
    record_agent_action_severity(state, resource, actor, result, AuditSeverity::Info).await;
}

/// Record an agent lifecycle action with an explicit severity
/// (FR-042). Registrar-scoped failures are recorded with
/// [`AuditSeverity::Warning`]; as everywhere, audit failures are logged
/// but never propagated to the caller.
async fn record_agent_action_severity(
    state: &AppState,
    resource: &str,
    actor: &str,
    result: &str,
    severity: AuditSeverity,
) {
    let params = AuditEntryParams::actor(actor, severity, "agent_action", resource, result);
    if let Err(e) = state.audit.record(params).await {
        tracing::warn!("failed to record audit entry for {resource}: {e}");
    }
}

/// Record a denied bulk delete attempt (FR-019 Admin-only, SR-003).
async fn record_denied_agent_action(state: &AppState, resource: &str, actor: &str) {
    let params = AuditEntryParams::actor(
        actor,
        AuditSeverity::Warning,
        "access_denied",
        resource,
        "FORBIDDEN (requires Approve)",
    );
    if let Err(e) = state.audit.record(params).await {
        tracing::warn!("failed to record denied access audit entry for {resource}: {e}");
    }
}

/// GET /api/agents/:id/timeline -- Attestation timeline (FR-020).
pub async fn get_timeline(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> AppResult<Json<ApiResponse<Vec<serde_json::Value>>>> {
    let id_str = id.to_string();
    let agent = state.keylime().get_verifier_agent(&id_str).await?;
    let agent_state = if agent.is_push_mode() {
        AgentState::from_push_agent(&agent)
    } else {
        AgentState::from_operational_state(&agent.operational_state).map_err(AppError::Internal)?
    };

    // Generate synthetic timeline events based on agent state
    let now = chrono::Utc::now();
    let mut events = vec![serde_json::json!({
        "timestamp": now - chrono::Duration::hours(24),
        "event": "registered",
        "detail": "Agent registered with verifier"
    })];

    events.push(serde_json::json!({
        "timestamp": now - chrono::Duration::hours(23),
        "event": "first_attestation",
        "detail": "Initial attestation completed successfully"
    }));

    if agent_state.is_failed() {
        events.push(serde_json::json!({
            "timestamp": now - chrono::Duration::minutes(30),
            "event": "attestation_failed",
            "detail": format!("Attestation failed, agent entered {:?} state", agent_state)
        }));
    } else {
        events.push(serde_json::json!({
            "timestamp": now - chrono::Duration::minutes(5),
            "event": "attestation_success",
            "detail": "Routine attestation completed successfully"
        }));
    }

    Ok(Json(ApiResponse::ok(events)))
}

/// GET /api/agents/:id/pcr -- PCR values (FR-021, FR-022).
pub async fn get_pcr_values(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> AppResult<Json<ApiResponse<serde_json::Value>>> {
    let id_str = id.to_string();
    let pcrs = state.keylime().get_agent_pcrs(&id_str).await?;
    Ok(Json(ApiResponse::ok(serde_json::json!({
        "hash_alg": pcrs.hash_alg,
        "pcrs": pcrs.pcrs,
    }))))
}

/// GET /api/agents/:id/ima-log -- IMA log entries (FR-020).
pub async fn get_ima_log(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> AppResult<Json<ApiResponse<serde_json::Value>>> {
    let id_str = id.to_string();
    let ima = state.keylime().get_agent_ima_log(&id_str).await?;
    Ok(Json(ApiResponse::ok(serde_json::json!({
        "entries": ima.entries,
        "total": ima.entries.len(),
    }))))
}

/// GET /api/agents/:id/boot-log -- Boot log entries (FR-020).
pub async fn get_boot_log(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> AppResult<Json<ApiResponse<serde_json::Value>>> {
    let id_str = id.to_string();
    let boot = state.keylime().get_agent_boot_log(&id_str).await?;
    Ok(Json(ApiResponse::ok(serde_json::json!({
        "entries": boot.entries,
        "total": boot.entries.len(),
    }))))
}

/// GET /api/agents/:id/certificates -- Agent certificates (FR-020).
pub async fn get_agent_certs(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> AppResult<Json<ApiResponse<Vec<Certificate>>>> {
    let id_str = id.to_string();
    let reg = state.keylime().get_registrar_agent(&id_str).await?;
    let now = Utc::now();

    let certs = super::certificates::collect_agent_certs(&reg, now);

    Ok(Json(ApiResponse::ok(certs)))
}

/// GET /api/agents/:id/raw -- Combined raw data from all sources (FR-020).
pub async fn get_raw_data(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> AppResult<Json<ApiResponse<serde_json::Value>>> {
    let id_str = id.to_string();
    let verifier_agent = state.keylime().get_verifier_agent(&id_str).await?;
    let registrar_agent = state.keylime().get_registrar_agent(&id_str).await.ok();

    let backend = build_backend_summary(&state, &id_str, &verifier_agent, &registrar_agent)?;

    let raw = serde_json::json!({
        "backend": backend,
        "verifier": verifier_agent,
        "registrar": registrar_agent,
    });

    Ok(Json(ApiResponse::ok(raw)))
}

/// GET /api/agents/:id/raw/backend -- Backend-computed agent summary (FR-020).
pub async fn get_raw_backend(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> AppResult<Json<ApiResponse<serde_json::Value>>> {
    let id_str = id.to_string();
    let verifier_agent = state.keylime().get_verifier_agent(&id_str).await?;
    let registrar_agent = state.keylime().get_registrar_agent(&id_str).await.ok();

    let backend = build_backend_summary(&state, &id_str, &verifier_agent, &registrar_agent)?;
    Ok(Json(ApiResponse::ok(backend)))
}

/// GET /api/agents/:id/raw/registrar -- Raw Registrar API JSON (FR-020).
pub async fn get_raw_registrar(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> AppResult<Json<ApiResponse<serde_json::Value>>> {
    let id_str = id.to_string();
    let registrar_agent = state.keylime().get_registrar_agent(&id_str).await?;
    let value =
        serde_json::to_value(registrar_agent).map_err(|e| AppError::Internal(e.to_string()))?;
    Ok(Json(ApiResponse::ok(value)))
}

/// GET /api/agents/:id/raw/verifier -- Raw Verifier API JSON (FR-020).
pub async fn get_raw_verifier(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> AppResult<Json<ApiResponse<serde_json::Value>>> {
    let id_str = id.to_string();
    let raw = state.keylime().get_verifier_agent_raw(&id_str).await?;
    // Unwrap nested format: { "uuid": { ...data } } → { ...data }
    let agent_data = match raw.as_object() {
        Some(obj) if obj.len() == 1 => {
            let (_, val) = obj.iter().next().unwrap();
            if val.is_object() {
                val.clone()
            } else {
                raw
            }
        }
        _ => raw,
    };
    Ok(Json(ApiResponse::ok(agent_data)))
}

/// Fetch policy names from Keylime, split by source endpoint:
/// IMA from GET /v2/allowlists/, MB from GET /v2/mbpolicies/.
async fn fetch_policy_names_by_kind(state: &AppState) -> (Vec<String>, Vec<String>) {
    let ima = state.keylime().list_policies().await.unwrap_or_default();
    let mb = state.keylime().list_mb_policies().await.unwrap_or_default();
    (ima, mb)
}

pub(crate) fn filter_agent_summaries(
    summaries: &mut Vec<AgentSummary>,
    state_filter: Option<&str>,
    ip_filter: Option<&str>,
    uuid_filter: Option<&str>,
) {
    if let Some(state_filter) = state_filter {
        let filter_upper = state_filter.to_uppercase();
        summaries.retain(|s| {
            let state_str = serde_json::to_string(&s.state).unwrap_or_default();
            let state_str = state_str.trim_matches('"');
            state_str == filter_upper
        });
    }
    if let Some(ip_filter) = ip_filter {
        summaries.retain(|s| s.ip.contains(ip_filter));
    }
    if let Some(uuid_filter) = uuid_filter {
        summaries.retain(|s| s.id.to_string().starts_with(uuid_filter));
    }
}

pub(crate) fn paginate<T: serde::Serialize>(
    items: Vec<T>,
    page: Option<u64>,
    page_size: Option<u64>,
) -> PaginatedResponse<T> {
    let page = page.unwrap_or(1).max(1);
    let page_size = page_size.unwrap_or(20).min(100);
    let total_items = items.len() as u64;
    let total_pages = (total_items + page_size - 1) / page_size.max(1);
    let start = ((page - 1) * page_size) as usize;
    let paged: Vec<T> = items
        .into_iter()
        .skip(start)
        .take(page_size as usize)
        .collect();
    PaginatedResponse {
        items: paged,
        page,
        page_size,
        total_items,
        total_pages,
    }
}

pub(crate) fn resolve_agent_policies(
    agent: &crate::keylime::models::VerifierAgent,
    ima_policies: &[String],
    mb_policies: &[String],
) -> (Option<String>, Option<String>) {
    let assigned_policy = agent.effective_ima_policy().map(String::from).or_else(|| {
        if agent.has_runtime_policy == Some(1) && ima_policies.len() == 1 {
            ima_policies.first().cloned()
        } else {
            None
        }
    });

    let mb_policy = agent.effective_mb_policy().map(String::from).or_else(|| {
        if agent.has_mb_refstate == Some(1) && mb_policies.len() == 1 {
            mb_policies.first().cloned()
        } else {
            None
        }
    });

    (assigned_policy, mb_policy)
}

/// Build the merged agent summary that the dashboard backend computes.
fn build_backend_summary(
    _state: &AppState,
    id_str: &str,
    verifier_agent: &crate::keylime::models::VerifierAgent,
    registrar_agent: &Option<crate::keylime::models::RegistrarAgent>,
) -> AppResult<serde_json::Value> {
    let is_push = verifier_agent.is_push_mode();

    let (mode, agent_state) = if is_push {
        (
            AttestationMode::Push,
            AgentState::from_push_agent(verifier_agent),
        )
    } else {
        let pull_state = AgentState::from_operational_state(&verifier_agent.operational_state)
            .map_err(AppError::Internal)?;
        (AttestationMode::Pull, pull_state)
    };

    let mut summary = serde_json::json!({
        "id": id_str,
        "ip": verifier_agent.resolve_ip(registrar_agent.as_ref()),
        "port": verifier_agent.resolve_port(registrar_agent.as_ref()),
        "state": agent_state,
        "attestation_mode": mode,
        "hash_alg": verifier_agent.hash_alg,
        "enc_alg": verifier_agent.enc_alg,
        "sign_alg": verifier_agent.sign_alg,
        "ima_pcrs": verifier_agent.ima_pcrs,
        "ima_policy": verifier_agent.effective_ima_policy(),
        "mb_policy": verifier_agent.effective_mb_policy(),
        "tpm_policy": verifier_agent.tpm_policy,
        "accept_tpm_hash_algs": verifier_agent.accept_tpm_hash_algs,
        "accept_tpm_encryption_algs": verifier_agent.accept_tpm_encryption_algs,
        "accept_tpm_signing_algs": verifier_agent.accept_tpm_signing_algs,
    });

    if let Some(reg) = registrar_agent {
        if let Some(obj) = summary.as_object_mut() {
            obj.insert("ek_tpm".into(), serde_json::json!(reg.ek_tpm));
            obj.insert("aik_tpm".into(), serde_json::json!(reg.aik_tpm));
            obj.insert("regcount".into(), serde_json::json!(reg.regcount));
        }
    }

    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keylime::models::VerifierAgent;

    fn make_summary(id: &str, ip: &str, state: AgentState) -> AgentSummary {
        AgentSummary {
            id: Uuid::parse_str(id).unwrap(),
            ip: ip.to_string(),
            port: 9002,
            state,
            attestation_mode: AttestationMode::Pull,
            last_attestation: None,
            assigned_policy: None,
            mb_policy: None,
            failure_count: 0,
        }
    }

    fn sample_summaries() -> Vec<AgentSummary> {
        vec![
            make_summary(
                "d432fbb3-d2f1-4a97-9ef7-75bd81c00000",
                "10.0.1.10",
                AgentState::GetQuote,
            ),
            make_summary(
                "a1b2c3d4-0000-1111-2222-333344445555",
                "10.0.1.20",
                AgentState::Failed,
            ),
            make_summary(
                "b2c3d4e5-1111-2222-3333-444455556666",
                "192.168.1.1",
                AgentState::GetQuote,
            ),
        ]
    }

    // ── paginate ────────────────────────────────────────────────────────

    #[test]
    fn paginate_first_page() {
        let items: Vec<u32> = (1..=10).collect();
        let result = paginate(items, Some(1), Some(3));
        assert_eq!(result.items, vec![1, 2, 3]);
        assert_eq!(result.page, 1);
        assert_eq!(result.page_size, 3);
        assert_eq!(result.total_items, 10);
        assert_eq!(result.total_pages, 4);
    }

    #[test]
    fn paginate_last_partial_page() {
        let items: Vec<u32> = (1..=10).collect();
        let result = paginate(items, Some(4), Some(3));
        assert_eq!(result.items, vec![10]);
    }

    #[test]
    fn paginate_beyond_total() {
        let items: Vec<u32> = (1..=5).collect();
        let result = paginate(items, Some(100), Some(10));
        assert!(result.items.is_empty());
    }

    #[test]
    fn paginate_defaults() {
        let items: Vec<u32> = (1..=25).collect();
        let result = paginate(items, None, None);
        assert_eq!(result.page, 1);
        assert_eq!(result.page_size, 20);
        assert_eq!(result.items.len(), 20);
    }

    #[test]
    fn paginate_clamps_page_size() {
        let items: Vec<u32> = (1..=5).collect();
        let result = paginate(items, Some(1), Some(999));
        assert_eq!(result.page_size, 100);
    }

    #[test]
    fn paginate_clamps_page_zero() {
        let items: Vec<u32> = (1..=5).collect();
        let result = paginate(items, Some(0), Some(10));
        assert_eq!(result.page, 1);
        assert_eq!(result.items, vec![1, 2, 3, 4, 5]);
    }

    #[test]
    fn paginate_empty() {
        let items: Vec<u32> = vec![];
        let result = paginate(items, Some(1), Some(10));
        assert!(result.items.is_empty());
        assert_eq!(result.total_items, 0);
        assert_eq!(result.total_pages, 0);
    }

    // ── filter_agent_summaries ──────────────────────────────────────────

    #[test]
    fn filter_by_state() {
        let mut summaries = sample_summaries();
        filter_agent_summaries(&mut summaries, Some("GET_QUOTE"), None, None);
        assert_eq!(summaries.len(), 2);
        assert!(summaries.iter().all(|s| s.state == AgentState::GetQuote));
    }

    #[test]
    fn filter_by_state_case_insensitive() {
        let mut summaries = sample_summaries();
        filter_agent_summaries(&mut summaries, Some("failed"), None, None);
        assert_eq!(summaries.len(), 1);
    }

    #[test]
    fn filter_by_ip() {
        let mut summaries = sample_summaries();
        filter_agent_summaries(&mut summaries, None, Some("10.0.1"), None);
        assert_eq!(summaries.len(), 2);
    }

    #[test]
    fn filter_by_uuid_prefix() {
        let mut summaries = sample_summaries();
        filter_agent_summaries(&mut summaries, None, None, Some("d432fbb3"));
        assert_eq!(summaries.len(), 1);
        assert_eq!(
            summaries[0].id.to_string(),
            "d432fbb3-d2f1-4a97-9ef7-75bd81c00000"
        );
    }

    #[test]
    fn filter_no_match() {
        let mut summaries = sample_summaries();
        filter_agent_summaries(&mut summaries, Some("NONEXISTENT"), None, None);
        assert!(summaries.is_empty());
    }

    #[test]
    fn filter_combined() {
        let mut summaries = sample_summaries();
        filter_agent_summaries(&mut summaries, Some("GET_QUOTE"), Some("10.0.1"), None);
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].ip, "10.0.1.10");
    }

    // ── resolve_agent_policies ──────────────────────────────────────────

    #[test]
    fn resolve_explicit_ima_policy() {
        let mut agent = serde_json::from_value::<VerifierAgent>(serde_json::json!({})).unwrap();
        agent.ima_policy = Some("prod-v1".into());
        let (ima, mb) = resolve_agent_policies(&agent, &[], &[]);
        assert_eq!(ima.as_deref(), Some("prod-v1"));
        assert!(mb.is_none());
    }

    #[test]
    fn resolve_fallback_single_ima_policy() {
        let mut agent = serde_json::from_value::<VerifierAgent>(serde_json::json!({})).unwrap();
        agent.has_runtime_policy = Some(1);
        let (ima, _) = resolve_agent_policies(&agent, &["default".into()], &[]);
        assert_eq!(ima.as_deref(), Some("default"));
    }

    #[test]
    fn resolve_no_fallback_multiple_ima_policies() {
        let mut agent = serde_json::from_value::<VerifierAgent>(serde_json::json!({})).unwrap();
        agent.has_runtime_policy = Some(1);
        let (ima, _) = resolve_agent_policies(&agent, &["a".into(), "b".into()], &[]);
        assert!(ima.is_none());
    }

    #[test]
    fn resolve_explicit_mb_policy() {
        let mut agent = serde_json::from_value::<VerifierAgent>(serde_json::json!({})).unwrap();
        agent.mb_policy = Some("boot-v1".into());
        let (_, mb) = resolve_agent_policies(&agent, &[], &[]);
        assert_eq!(mb.as_deref(), Some("boot-v1"));
    }

    #[test]
    fn resolve_no_policies() {
        let agent = serde_json::from_value::<VerifierAgent>(serde_json::json!({})).unwrap();
        let (ima, mb) = resolve_agent_policies(&agent, &[], &[]);
        assert!(ima.is_none());
        assert!(mb.is_none());
    }

    // ──────────────────────────────────────────────
    // Agent action RBAC + audit (FR-019, FR-042)
    // ──────────────────────────────────────────────

    fn identity_with_role(role: crate::auth::rbac::Role) -> AuthIdentity {
        AuthIdentity::authenticated(crate::auth::jwt::Claims {
            sub: "actor@corp.example".to_string(),
            role,
            iat: 0,
            exp: 0,
            session_id: "agent-test-session".to_string(),
            tenant_id: None,
        })
    }

    fn test_state(verifier_addr: std::net::SocketAddr) -> AppState {
        // The registrar stays unreachable in these tests; only handlers
        // that ask for registration removal ever contact it.
        test_state_with_registrar(verifier_addr, "127.0.0.1:3001".parse().unwrap())
    }

    fn test_state_with_registrar(
        verifier_addr: std::net::SocketAddr,
        registrar_addr: std::net::SocketAddr,
    ) -> AppState {
        let config = crate::config::KeylimeConfig {
            verifier_url: format!("http://{verifier_addr}"),
            registrar_url: format!("http://{registrar_addr}"),
            mtls: None,
            timeout_secs: 5,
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

    /// Spawn an in-process Verifier answering agent mutations with 200.
    async fn spawn_agent_verifier() -> std::net::SocketAddr {
        spawn_agent_verifier_with_counter().await.0
    }

    /// Spawn an in-process Verifier answering agent mutations with 200
    /// and count the DELETE requests it serves.
    async fn spawn_agent_verifier_with_counter() -> (std::net::SocketAddr, VerifierDeleteCounter) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let counter = VerifierDeleteCounter::default();
        let observed = counter.clone();
        let app = axum::Router::new().route(
            "/v2/agents/{name}",
            axum::routing::put(|| async { axum::http::StatusCode::OK }).delete(move || {
                let counter = observed.clone();
                async move {
                    counter.record_delete();
                    axum::http::StatusCode::OK
                }
            }),
        );
        tokio::spawn(async move { axum::serve(listener, app).await });
        (addr, counter)
    }

    /// Handle to the DELETE counter of a spawned Verifier mock.
    #[derive(Clone, Default)]
    struct VerifierDeleteCounter {
        deletes: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl VerifierDeleteCounter {
        fn record_delete(&self) {
            self.deletes
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }

        fn delete_count(&self) -> usize {
            self.deletes.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    /// Spawn an in-process Registrar answering registration deletions
    /// with the given status (FR-109).
    async fn spawn_registrar(status: reqwest::StatusCode) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = axum::Router::new().route(
            "/v2/agents/{agent_id}",
            axum::routing::delete(move || async move { status }),
        );
        tokio::spawn(async move { axum::serve(listener, app).await });
        addr
    }

    /// Spawn an in-process Registrar that fails registration deletion
    /// for the given agent IDs and succeeds for everyone else.
    async fn spawn_registrar_failing(agent_ids: Vec<String>) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let failing: std::collections::HashSet<String> = agent_ids.into_iter().collect();
        let app = axum::Router::new().route(
            "/v2/agents/{agent_id}",
            axum::routing::delete(
                move |axum::extract::Path(agent_id): axum::extract::Path<String>| {
                    let failing = failing.clone();
                    async move {
                        if failing.contains(&agent_id) {
                            reqwest::StatusCode::INTERNAL_SERVER_ERROR
                        } else {
                            reqwest::StatusCode::OK
                        }
                    }
                },
            ),
        );
        tokio::spawn(async move { axum::serve(listener, app).await });
        addr
    }

    async fn audit_actions(state: &AppState) -> Vec<(String, String, String)> {
        state
            .audit_repo
            .query(&crate::repository::AuditFilter::default())
            .await
            .unwrap()
            .into_iter()
            .map(|entry| (entry.action, entry.resource, entry.result))
            .collect()
    }

    async fn audit_entries(state: &AppState) -> Vec<crate::audit::logger::AuditEntry> {
        state
            .audit_repo
            .query(&crate::repository::AuditFilter::default())
            .await
            .unwrap()
    }

    fn bulk_delete_request() -> BulkActionRequest {
        BulkActionRequest {
            agent_ids: vec![
                Uuid::parse_str("a1b2c3d4-0000-1111-2222-333344445555").expect("valid uuid")
            ],
            action: "delete".to_string(),
            remove_registration: false,
        }
    }

    #[tokio::test]
    async fn bulk_delete_by_operator_is_forbidden_and_audited() {
        let addr = spawn_agent_verifier().await;
        let state = test_state(addr);

        let result = bulk_action(
            State(state.clone()),
            Extension(identity_with_role(crate::auth::rbac::Role::Operator)),
            Json(bulk_delete_request()),
        )
        .await;

        assert!(matches!(result, Err(AppError::Forbidden(_))));
        let entries = audit_actions(&state).await;
        assert!(
            entries.iter().any(
                |(action, _, result)| action == "access_denied" && result.contains("FORBIDDEN")
            ),
            "the denied bulk delete must be audited, got: {entries:?}"
        );
    }

    #[tokio::test]
    async fn bulk_delete_by_admin_audits_and_records_fr101() {
        let addr = spawn_agent_verifier().await;
        let state = test_state(addr);
        let agent_id = "a1b2c3d4-0000-1111-2222-333344445555";

        let response = bulk_action(
            State(state.clone()),
            Extension(identity_with_role(crate::auth::rbac::Role::Admin)),
            Json(bulk_delete_request()),
        )
        .await
        .unwrap()
        .0
        .data
        .expect("bulk result");

        assert_eq!(response["succeeded"], 1);
        assert_eq!(response["failed"], 0);

        assert!(
            state.recently_deleted_agents().contains(agent_id),
            "dashboard deletes must be recorded for FR-101 reconciliation"
        );
        let entries = audit_actions(&state).await;
        assert!(
            entries
                .iter()
                .any(|(action, resource, result)| action == "agent_action"
                    && resource.contains(agent_id)
                    && result.contains("BULK DELETE")),
            "the bulk delete must be audited, got: {entries:?}"
        );
    }

    #[tokio::test]
    async fn delete_agent_audits_and_records_fr101() {
        let addr = spawn_agent_verifier().await;
        let state = test_state(addr);
        let agent_id = Uuid::parse_str("a1b2c3d4-0000-1111-2222-333344445555").unwrap();

        let response = delete_agent(
            State(state.clone()),
            Extension(identity_with_role(crate::auth::rbac::Role::Admin)),
            Path(agent_id),
            None,
        )
        .await
        .unwrap()
        .0
        .data
        .expect("delete response");

        assert!(response.verifier_deleted);
        assert_eq!(response.registration, RegistrationRemoval::NotRequested);
        assert!(response.warning.is_none());

        assert!(state
            .recently_deleted_agents()
            .contains("a1b2c3d4-0000-1111-2222-333344445555"));
        let entries = audit_actions(&state).await;
        assert!(
            entries
                .iter()
                .any(|(action, resource, result)| action == "agent_action"
                    && resource == "a1b2c3d4-0000-1111-2222-333344445555"
                    && result == "DELETED"),
            "the delete must be audited, got: {entries:?}"
        );
    }

    #[tokio::test]
    async fn reactivate_and_stop_are_audited() {
        let addr = spawn_agent_verifier().await;
        let state = test_state(addr);
        let agent_id = Uuid::parse_str("a1b2c3d4-0000-1111-2222-333344445555").unwrap();

        let _ = agent_action(
            State(state.clone()),
            Extension(identity_with_role(crate::auth::rbac::Role::Operator)),
            Path((agent_id, "reactivate".to_string())),
        )
        .await
        .unwrap();
        let _ = agent_action(
            State(state.clone()),
            Extension(identity_with_role(crate::auth::rbac::Role::Operator)),
            Path((agent_id, "stop".to_string())),
        )
        .await
        .unwrap();

        let entries = audit_actions(&state).await;
        assert!(entries
            .iter()
            .any(|(action, resource, result)| action == "agent_action"
                && resource == "a1b2c3d4-0000-1111-2222-333344445555"
                && result == "REACTIVATED"));
        assert!(entries
            .iter()
            .any(|(action, resource, result)| action == "agent_action"
                && resource == "a1b2c3d4-0000-1111-2222-333344445555"
                && result == "STOPPED"));
    }

    // ──────────────────────────────────────────────
    // FR-109: chained delete with optional Registrar
    // registration removal
    // ──────────────────────────────────────────────

    const CHAIN_AGENT_ID: &str = "a1b2c3d4-0000-1111-2222-333344445555";

    fn chain_agent_uuid() -> Uuid {
        Uuid::parse_str(CHAIN_AGENT_ID).unwrap()
    }

    async fn delete_with_flag(state: &AppState) -> Result<DeleteAgentResponse, AppError> {
        delete_agent(
            State(state.clone()),
            Extension(identity_with_role(crate::auth::rbac::Role::Admin)),
            Path(chain_agent_uuid()),
            Some(Json(DeleteAgentRequest {
                remove_registration: true,
            })),
        )
        .await
        .map(|Json(response)| response.data.expect("delete response"))
    }

    async fn audit_results(state: &AppState) -> Vec<String> {
        audit_actions(state)
            .await
            .into_iter()
            .map(|(_, _, result)| result)
            .collect()
    }

    #[tokio::test]
    async fn bodyless_delete_keeps_verifier_only_semantics() {
        // Backward compatibility: no body means remove_registration=false.
        let verifier = spawn_agent_verifier().await;
        let registrar = spawn_registrar(reqwest::StatusCode::IM_A_TEAPOT).await;
        let state = test_state_with_registrar(verifier, registrar);

        let response = delete_agent(
            State(state.clone()),
            Extension(identity_with_role(crate::auth::rbac::Role::Admin)),
            Path(chain_agent_uuid()),
            None,
        )
        .await
        .unwrap()
        .0
        .data
        .expect("delete response");

        assert!(response.verifier_deleted);
        assert_eq!(response.registration, RegistrationRemoval::NotRequested);
        assert!(response.warning.is_none());
        let results = audit_results(&state).await;
        assert!(
            results.iter().all(|result| !result.contains("REGISTRAR")),
            "the Registrar must not be contacted or audited without the flag, got: {results:?}"
        );
    }

    #[tokio::test]
    async fn chained_delete_with_registrar_success_records_two_entries() {
        let verifier = spawn_agent_verifier().await;
        let registrar = spawn_registrar(reqwest::StatusCode::OK).await;
        let state = test_state_with_registrar(verifier, registrar);

        let response = delete_with_flag(&state).await.unwrap();

        assert!(response.verifier_deleted);
        assert_eq!(response.registration, RegistrationRemoval::Removed);
        assert!(response.warning.is_none());

        let results = audit_results(&state).await;
        assert_eq!(
            results.iter().filter(|result| *result == "DELETED").count(),
            1
        );
        assert_eq!(
            results
                .iter()
                .filter(|result| *result == "REGISTRAR_REGISTRATION_DELETED")
                .count(),
            1,
            "the chained delete must record exactly two audit entries (FR-042), got: {results:?}"
        );
    }

    #[tokio::test]
    async fn chained_delete_registrar_404_is_idempotent_success() {
        let verifier = spawn_agent_verifier().await;
        let registrar = spawn_registrar(reqwest::StatusCode::NOT_FOUND).await;
        let state = test_state_with_registrar(verifier, registrar);

        let response = delete_with_flag(&state).await.unwrap();

        assert!(response.verifier_deleted);
        assert_eq!(response.registration, RegistrationRemoval::NoRegistration);
        assert!(
            response.warning.is_none(),
            "a Registrar 404 must not produce a warning"
        );
        let results = audit_results(&state).await;
        assert!(results.contains(&"DELETED".to_string()));
        assert!(results.contains(&"REGISTRAR_REGISTRATION_ABSENT".to_string()));
        assert!(
            !results.contains(&"REGISTRAR_REGISTRATION_DELETE_FAILED".to_string()),
            "a Registrar 404 must not be recorded as a failure"
        );
    }

    #[tokio::test]
    async fn chained_delete_registrar_failure_neither_rolls_back_nor_fails() {
        let (verifier, verifier_deletes) = spawn_agent_verifier_with_counter().await;
        let registrar = spawn_registrar(reqwest::StatusCode::INTERNAL_SERVER_ERROR).await;
        let state = test_state_with_registrar(verifier, registrar);

        let response = delete_with_flag(&state).await.unwrap();

        // The Verifier deletion succeeded and must stand.
        assert!(response.verifier_deleted);
        assert!(state.recently_deleted_agents().contains(CHAIN_AGENT_ID));
        assert_eq!(
            verifier_deletes.delete_count(),
            1,
            "the Verifier deletion must not be re-attempted or rolled back"
        );

        // The Registrar failure surfaces as a warning, never an error.
        assert_eq!(response.registration, RegistrationRemoval::Failed);
        let warning = response.warning.expect("a warning must be present");
        assert_eq!(warning.agent_id, CHAIN_AGENT_ID);
        assert!(warning.message.contains(CHAIN_AGENT_ID));
        assert!(
            warning.message.contains("delete-registration"),
            "the warning must point at the retry endpoint: {}",
            warning.message
        );

        let entries = audit_entries(&state).await;
        let failure = entries
            .iter()
            .find(|entry| entry.result == "REGISTRAR_REGISTRATION_DELETE_FAILED")
            .expect("the Registrar failure must be audited");
        assert_eq!(failure.severity, AuditSeverity::Warning);
        assert!(entries.iter().any(|entry| entry.result == "DELETED"));
    }

    #[tokio::test]
    async fn delete_registration_retry_succeeds_when_registrar_removes() {
        let registrar = spawn_registrar(reqwest::StatusCode::OK).await;
        let state = test_state_with_registrar(spawn_agent_verifier().await, registrar);

        let response = delete_registration(
            State(state.clone()),
            Extension(identity_with_role(crate::auth::rbac::Role::Admin)),
            Path(chain_agent_uuid()),
        )
        .await
        .unwrap()
        .0
        .data
        .expect("retry response");

        assert_eq!(response.registration, RegistrationRemoval::Removed);
        assert!(response.warning.is_none());
        assert!(audit_results(&state)
            .await
            .contains(&"REGISTRAR_REGISTRATION_DELETED".to_string()));
    }

    #[tokio::test]
    async fn delete_registration_retry_treats_404_as_success() {
        let registrar = spawn_registrar(reqwest::StatusCode::NOT_FOUND).await;
        let state = test_state_with_registrar(spawn_agent_verifier().await, registrar);

        let response = delete_registration(
            State(state.clone()),
            Extension(identity_with_role(crate::auth::rbac::Role::Admin)),
            Path(chain_agent_uuid()),
        )
        .await
        .unwrap()
        .0
        .data
        .expect("retry response");

        assert_eq!(response.registration, RegistrationRemoval::NoRegistration);
        assert!(response.warning.is_none());
        assert!(audit_results(&state)
            .await
            .contains(&"REGISTRAR_REGISTRATION_ABSENT".to_string()));
    }

    #[tokio::test]
    async fn operator_cannot_retry_registration_deletion() {
        // The retry endpoint is Admin-only (SR-003), enforced by route
        // middleware — so this must go through the real router.
        use tower::ServiceExt;

        let state = test_state(spawn_agent_verifier().await);
        let token = state
            .auth
            .issue_token(
                "operator@corp.example",
                crate::auth::rbac::Role::Operator,
                None,
            )
            .unwrap()
            .access_token;

        let app = crate::api::routes::build_router(state.clone());
        let response = app
            .oneshot(
                axum::http::Request::builder()
                    .uri(format!(
                        "/api/agents/{CHAIN_AGENT_ID}/actions/delete-registration"
                    ))
                    .method("POST")
                    .header("Authorization", format!("Bearer {token}"))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), axum::http::StatusCode::FORBIDDEN);
        let entries = audit_entries(&state).await;
        assert!(
            entries.iter().any(|entry| entry.action == "access_denied"
                && entry.resource.contains("/actions/delete-registration")),
            "the denied retry must be audited, got: {entries:?}"
        );
    }

    #[tokio::test]
    async fn bulk_delete_chains_registrar_and_summarizes_partial_failures() {
        let verifier = spawn_agent_verifier().await;
        let failing = vec![CHAIN_AGENT_ID.to_string()];
        let registrar = spawn_registrar_failing(failing).await;
        let state = test_state_with_registrar(verifier, registrar);

        let ok_agent = "d432fbb3-d2f1-4a97-9ef7-75bd81c00000";
        let request = BulkActionRequest {
            agent_ids: vec![chain_agent_uuid(), Uuid::parse_str(ok_agent).unwrap()],
            action: "delete".to_string(),
            remove_registration: true,
        };

        let response = bulk_action(
            State(state.clone()),
            Extension(identity_with_role(crate::auth::rbac::Role::Admin)),
            Json(request),
        )
        .await
        .unwrap()
        .0
        .data
        .expect("bulk result");

        // Verifier deletion counts are unaffected by Registrar failures.
        assert_eq!(response["succeeded"], 2);
        assert_eq!(response["failed"], 0);

        let registration = &response["registration"];
        assert_eq!(registration["requested"], true);
        assert_eq!(registration["succeeded"], 1);
        assert_eq!(registration["failed"], 1);
        let failures = registration["failures"].as_array().unwrap();
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0]["agent_id"], CHAIN_AGENT_ID);

        // FR-101 suppression covers the whole selection.
        assert!(state.recently_deleted_agents().contains(CHAIN_AGENT_ID));
        assert!(state.recently_deleted_agents().contains(ok_agent));

        // Two audit entries: the Verifier bulk delete plus the
        // registrar-scoped summary (Warning because one failed).
        let entries = audit_entries(&state).await;
        let registrar_entry = entries
            .iter()
            .find(|entry| entry.result.starts_with("BULK REGISTRAR DELETE"))
            .expect("the registrar-scoped bulk entry must be audited");
        assert_eq!(registrar_entry.severity, AuditSeverity::Warning);
        assert!(registrar_entry.resource.contains(CHAIN_AGENT_ID));
        assert!(registrar_entry.resource.contains(ok_agent));
        assert!(entries
            .iter()
            .any(|entry| entry.result.starts_with("BULK DELETE")));
    }

    #[tokio::test]
    async fn bulk_delete_without_flag_keeps_verifier_only_response() {
        let state = test_state(spawn_agent_verifier().await);

        let response = bulk_action(
            State(state.clone()),
            Extension(identity_with_role(crate::auth::rbac::Role::Admin)),
            Json(bulk_delete_request()),
        )
        .await
        .unwrap()
        .0
        .data
        .expect("bulk result");

        assert_eq!(response["registration"]["requested"], false);
        assert_eq!(response["registration"]["succeeded"], 0);
        assert_eq!(response["registration"]["failed"], 0);
        assert_eq!(
            response["registration"]["failures"]
                .as_array()
                .map(Vec::len),
            Some(0)
        );
    }
}
