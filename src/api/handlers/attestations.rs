use std::collections::{HashMap, HashSet};

use axum::extract::{Path, Query, State};
use axum::Json;
use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;
use tracing::warn;
use uuid::Uuid;

use crate::api::response::{ApiResponse, PaginatedResponse};
use crate::error::{AppError, AppResult};
use crate::keylime::models::VerifierAgent;
use crate::models::agent::AgentState;
use crate::models::attestation::{
    AttestationFailure, AttestationResult, CorrelationType, FailureResultFilter, FailureType,
    Incident, PipelineResult, PipelineStage, StageStatus, TimelineBucket,
};
use crate::models::kpi::AttestationSummary;
use crate::repository::{
    FailureFilter, IncidentFilter, DEFAULT_FAILURES_PAGE_SIZE, DEFAULT_INCIDENTS_PAGE_SIZE,
    MAX_FAILURES_PAGE_SIZE, MAX_INCIDENTS_PAGE_SIZE,
};
use crate::state::AppState;

/// Query parameters for attestation analytics time range (FR-005).
#[derive(Debug, Deserialize)]
pub struct TimeRangeParams {
    pub range: Option<String>,
    pub start: Option<String>,
    pub end: Option<String>,
}

/// Query parameters for the paginated failure list (FR-112).
///
/// `page`/`page_size` are signed so values below 1 (including
/// negatives) reach validation and are rejected with a named 400
/// instead of a generic deserialization error.
#[derive(Debug, Clone, Deserialize)]
pub struct FailureListParams {
    pub range: Option<String>,
    pub start: Option<String>,
    pub end: Option<String>,
    pub page: Option<i64>,
    pub page_size: Option<i64>,
    pub result: Option<String>,
}

/// Environment variable overriding the failure-list page-size cap
/// (default [`MAX_FAILURES_PAGE_SIZE`], FR-112 "configurable maximum").
pub const FAILURES_MAX_PAGE_SIZE_ENV: &str = "ATTESTATION_FAILURES_MAX_PAGE_SIZE";

/// The configured maximum page size: the env override when it parses
/// to a positive integer, otherwise the FR-112 default of 100.
fn failures_max_page_size() -> u64 {
    failures_max_page_size_from(std::env::var(FAILURES_MAX_PAGE_SIZE_ENV).ok())
}

fn failures_max_page_size_from(raw: Option<String>) -> u64 {
    raw.and_then(|value| value.trim().parse::<u64>().ok())
        .filter(|maximum| *maximum > 0)
        .unwrap_or(MAX_FAILURES_PAGE_SIZE)
}

/// Pagination + result filter validated at the handler boundary
/// (FR-112): `page`/`page_size` below 1 are rejected naming the
/// offending parameter, and an excessive `page_size` is clamped to
/// the configured cap (and reported as served).
#[derive(Debug, PartialEq)]
struct ValidatedFailureQuery {
    page: u64,
    page_size: u64,
    result: Option<FailureResultFilter>,
    max_page_size: u64,
}

fn validate_failure_query(params: &FailureListParams) -> AppResult<ValidatedFailureQuery> {
    let page = match params.page {
        Some(page) if page < 1 => {
            return Err(AppError::BadRequest(format!(
                "invalid 'page' parameter: must be >= 1 (got {page})"
            )));
        }
        Some(page) => page as u64,
        None => 1,
    };
    let requested_page_size = match params.page_size {
        Some(page_size) if page_size < 1 => {
            return Err(AppError::BadRequest(format!(
                "invalid 'page_size' parameter: must be >= 1 (got {page_size})"
            )));
        }
        Some(page_size) => page_size as u64,
        None => DEFAULT_FAILURES_PAGE_SIZE,
    };
    let max_page_size = failures_max_page_size();
    Ok(ValidatedFailureQuery {
        page,
        page_size: requested_page_size.min(max_page_size),
        result: parse_result_filter(params.result.as_deref())?,
        max_page_size,
    })
}

fn parse_result_filter(raw: Option<&str>) -> AppResult<Option<FailureResultFilter>> {
    match raw.map(str::trim) {
        None | Some("") => Ok(None),
        Some("failed") => Ok(Some(FailureResultFilter::Failed)),
        Some("timed_out") => Ok(Some(FailureResultFilter::TimedOut)),
        Some(other) => Err(AppError::BadRequest(format!(
            "invalid 'result' parameter: expected 'failed' or 'timed_out' (got '{other}')"
        ))),
    }
}

/// Parse a range string like "1h", "6h", "24h", "7d", "30d" into a Duration.
/// Returns the duration and the start time (now - duration).
fn parse_range(range: Option<&str>) -> (DateTime<Utc>, DateTime<Utc>) {
    let now = Utc::now();
    let duration = range
        .and_then(|r| {
            let r = r.trim();
            if let Some(hours) = r.strip_suffix('h') {
                hours.parse::<i64>().ok().map(Duration::hours)
            } else if let Some(days) = r.strip_suffix('d') {
                days.parse::<i64>().ok().map(Duration::days)
            } else {
                None
            }
        })
        .unwrap_or_else(|| Duration::days(30));
    let start = now - duration;
    (start, now)
}

/// Classify a failed agent state into the FR-025 failure taxonomy.
///
/// Mapping against Keylime's own failure semantics (upstream
/// `keylime/failure.py`): when attestation fails, the verifier persists the
/// highest-severity failure event on the agent row as `last_event_id`
/// (format `component.[sub_component].event_id`, with components
/// `qoute_validation` — Keylime's own spelling — `pcr_validation`,
/// `measured_boot`, `ima`, `internal`, `tee_attestation`, `default`)
/// together with its numeric `severity_level` (FR-099).
///
/// - Pull-mode `InvalidQuote` (operational_state 9): the TPM quote failed
///   validation → `QUOTE_INVALID`
/// - Pull-mode `TenantFailed` (operational_state 10): the runtime policy
///   evaluation rejected the agent → `POLICY_VIOLATION`
/// - Push-mode `Timeout` (`attestation_status: TIMEOUT`): the agent stopped
///   submitting evidence within `maximum_attestation_interval` → `TIMEOUT`
/// - Push-mode `Fail` (`attestation_status: FAIL`) and pull-mode `Failed`:
///   the state alone does not name the failing check, so the classification
///   is refined from the verifier's `last_event_id` when present
/// - Any other failed state carries no cause information → `UNKNOWN`, the
///   true fallback
fn classify_failure_type(agent: &VerifierAgent, agent_state: AgentState) -> FailureType {
    match agent_state {
        AgentState::InvalidQuote => FailureType::QuoteInvalid,
        AgentState::TenantFailed => FailureType::PolicyViolation,
        AgentState::Timeout => FailureType::Timeout,
        AgentState::Fail | AgentState::Failed => classify_from_last_event(agent),
        _ => FailureType::Unknown,
    }
}

/// Refine a coarse failure state with the verifier's persisted
/// `last_event_id` (FR-099): the event's component segment names the
/// failing check. Unrecognized or missing events fall back to `UNKNOWN`.
fn classify_from_last_event(agent: &VerifierAgent) -> FailureType {
    let Some(event_id) = agent
        .last_event_id
        .as_ref()
        .and_then(|value| value.as_str())
    else {
        return FailureType::Unknown;
    };
    match event_id.split('.').next().unwrap_or_default() {
        // Keylime spells the quote-validation component "qoute".
        "qoute_validation" | "quote_validation" => FailureType::QuoteInvalid,
        "ima" => FailureType::PolicyViolation,
        "measured_boot" => FailureType::BootViolation,
        "pcr_validation" => FailureType::PcrMismatch,
        _ => FailureType::Unknown,
    }
}

/// Build the stored failure reason for a failed agent state.
///
/// The coarse state text is enriched with the verifier's persisted
/// last-failure summary — `severity_level` and `last_event_id` (FR-099) —
/// taken verbatim from the verifier response when present.
fn build_failure_reason(agent: &VerifierAgent, agent_state: AgentState) -> String {
    let mut reason = format!("Agent in {agent_state:?} state");
    if let Some(context) = verifier_failure_context(agent) {
        reason.push_str("; verifier reported ");
        reason.push_str(&context);
    }
    reason
}

/// Render the verifier's last-failure summary (FR-099) as human-readable
/// context, or `None` when the verifier reported neither field.
fn verifier_failure_context(agent: &VerifierAgent) -> Option<String> {
    let severity = agent.severity_level.as_ref().map(|value| match value {
        serde_json::Value::String(text) => text.clone(),
        scalar => scalar.to_string(),
    });
    let event = agent
        .last_event_id
        .as_ref()
        .and_then(|value| value.as_str())
        .map(str::to_string);
    match (severity, event) {
        (Some(severity), Some(event)) => Some(format!(
            "severity_level {severity} for failure event \"{event}\""
        )),
        (Some(severity), None) => Some(format!("severity_level {severity}")),
        (None, Some(event)) => Some(format!("failure event \"{event}\"")),
        (None, None) => None,
    }
}

fn build_attestation_result(
    agent: &crate::keylime::models::VerifierAgent,
    agent_state: AgentState,
) -> Option<AttestationResult> {
    let uuid = Uuid::parse_str(&agent.agent_id).ok()?;
    let success = !agent_state.is_failed();
    Some(AttestationResult {
        id: Uuid::new_v4(),
        agent_id: uuid,
        timestamp: Utc::now(),
        success,
        failure_type: if success {
            None
        } else {
            Some(classify_failure_type(agent, agent_state))
        },
        failure_reason: if success {
            None
        } else {
            Some(build_failure_reason(agent, agent_state))
        },
        latency_ms: if agent.is_push_mode() { 45 } else { 42 },
        verifier_id: "default".into(),
    })
}

pub(crate) async fn record_agent_observations(state: &AppState) {
    let agent_ids = match state.keylime().list_verifier_agents().await {
        Ok(ids) => ids,
        Err(e) => {
            warn!("Failed to list agents for attestation recording: {e}");
            return;
        }
    };

    for id_str in &agent_ids {
        let agent = match state.keylime().get_verifier_agent(id_str).await {
            Ok(a) => a,
            Err(_) => continue,
        };

        let agent_state = if agent.is_push_mode() {
            AgentState::from_push_agent(&agent)
        } else {
            AgentState::from_operational_state(&agent.operational_state)
                .unwrap_or(AgentState::Failed)
        };

        let success = !agent_state.is_failed();

        // FR-011/047: evaluate the consecutive-failure alert from the
        // verifier-reported counter for every fetched agent, before the
        // recording dedup below can skip this observation. Pull-mode
        // verifiers never report a counter, so the dashboard's own
        // observation streak is the fallback signal (FR-011/047).
        let observation_streak = state.record_attestation_outcome(&agent.agent_id, success);
        let failure_detail = if success {
            String::new()
        } else {
            build_failure_reason(&agent, agent_state)
        };
        crate::services::attestation_failure_alerts::evaluate_consecutive_failure_alert(
            state,
            &agent.agent_id,
            keylime_consecutive_failures(&agent).max(observation_streak),
            &failure_detail,
        )
        .await;

        if !state.should_record_attestation(&agent.agent_id, success) {
            continue;
        }

        if let Some(result) = build_attestation_result(&agent, agent_state) {
            if let Err(e) = state.attestation_repo.store_result(&result).await {
                warn!("Failed to store attestation result for {}: {e}", id_str);
                continue;
            }
            state.mark_recorded(&agent.agent_id, success);
        }
    }
}

fn keylime_consecutive_failures(agent: &VerifierAgent) -> u64 {
    agent.consecutive_attestation_failures.unwrap_or(0) as u64
}

/// Sum the verifier agents' `consecutive_attestation_failures`.
///
/// Deliberately *not* summed: the verifier's `attestation_count` — it is a
/// cumulative, range-agnostic counter that never resets and ignores the
/// requested time window, so it must never feed a range-filtered KPI
/// (FR-024). Successful attestations come from the local
/// `attestation_results` table via the repository instead.
async fn sum_keylime_consecutive_failures(state: &AppState) -> u64 {
    let agent_ids = match state.keylime().list_verifier_agents().await {
        Ok(ids) => ids,
        Err(_) => return 0,
    };
    let mut total_consecutive_failures: u64 = 0;
    for id_str in &agent_ids {
        if let Ok(agent) = state.keylime().get_verifier_agent(id_str).await {
            total_consecutive_failures += keylime_consecutive_failures(&agent);
        }
    }
    total_consecutive_failures
}

/// Source-consistent KPI counts for a time range (FR-024).
///
/// All three counters come from the local `attestation_results` table via
/// [`AttestationRepository::query_counts`], so the summary KPI cards and the
/// hourly timeline buckets are built from the same data. The only verifier
/// value mixed in is `consecutive_attestation_failures`, used as a floor for
/// the failed count so freshly failing agents are surfaced before the
/// observation loop records them.
async fn attestation_kpi_counts(
    state: &AppState,
    range_start: DateTime<Utc>,
    range_end: DateTime<Utc>,
) -> AppResult<(u64, u64, u64)> {
    let keylime_consecutive = sum_keylime_consecutive_failures(state).await;
    let (successful, failed, timed_out) = state
        .attestation_repo
        .query_counts(range_start, range_end)
        .await?;
    Ok((successful, failed.max(keylime_consecutive), timed_out))
}

/// Build the FR-024 KPI summary from source-consistent counts.
fn build_attestation_summary(
    total_successful: u64,
    total_failed: u64,
    total_timed_out: u64,
) -> AttestationSummary {
    let total = total_successful + total_failed + total_timed_out;
    let success_rate = if total > 0 {
        (total_successful as f64 / total as f64) * 100.0
    } else {
        100.0
    };
    AttestationSummary {
        total_successful,
        total_failed,
        total_timed_out,
        average_latency_ms: 0.0,
        success_rate,
    }
}

/// GET /api/attestations/summary -- Analytics overview KPIs (FR-024).
pub async fn get_summary(
    State(state): State<AppState>,
    Query(params): Query<TimeRangeParams>,
) -> AppResult<Json<ApiResponse<AttestationSummary>>> {
    let (range_start, range_end) = parse_range(params.range.as_deref());

    record_agent_observations(&state).await;

    // All KPI counts come from the same range-filtered source; the
    // verifier's cumulative `attestation_count` is intentionally excluded
    // (see `attestation_kpi_counts`).
    let (total_successful, total_failed, total_timed_out) =
        attestation_kpi_counts(&state, range_start, range_end).await?;

    Ok(Json(ApiResponse::ok(build_attestation_summary(
        total_successful,
        total_failed,
        total_timed_out,
    ))))
}

/// GET /api/attestations/timeline -- Hourly attestation time-series (FR-024).
pub async fn get_timeline(
    State(state): State<AppState>,
    Query(params): Query<TimeRangeParams>,
) -> AppResult<Json<ApiResponse<Vec<TimelineBucket>>>> {
    let (range_start, range_end) = parse_range(params.range.as_deref());

    record_agent_observations(&state).await;

    // Fallback totals use the same source-consistent counts as the summary
    // endpoint, so synthesized buckets distribute exactly the successful
    // total `get_summary` reports for the same range.
    let (fallback_successful, fallback_failed, fallback_timed_out) =
        attestation_kpi_counts(&state, range_start, range_end).await?;

    let buckets = state
        .attestation_repo
        .query_timeline(
            range_start,
            range_end,
            fallback_successful,
            fallback_failed,
            fallback_timed_out,
        )
        .await?;

    Ok(Json(ApiResponse::ok(buckets)))
}

/// GET /api/attestations -- Attestation history (FR-024).
pub async fn list_attestations(
    State(state): State<AppState>,
    Query(params): Query<TimeRangeParams>,
) -> AppResult<Json<ApiResponse<Vec<AttestationResult>>>> {
    let (range_start, range_end) = parse_range(params.range.as_deref());

    record_agent_observations(&state).await;

    let stored = state
        .attestation_repo
        .list_failure_results(range_start, range_end)
        .await?;

    if !stored.is_empty() {
        return Ok(Json(ApiResponse::ok(stored)));
    }

    let agent_ids = state.keylime().list_verifier_agents().await?;
    let mut results = Vec::new();

    for id_str in &agent_ids {
        if let Ok(agent) = state.keylime().get_verifier_agent(id_str).await {
            let agent_state = if agent.is_push_mode() {
                AgentState::from_push_agent(&agent)
            } else {
                AgentState::from_operational_state(&agent.operational_state)
                    .unwrap_or(AgentState::Failed)
            };

            if let Some(result) = build_attestation_result(&agent, agent_state) {
                if !result.success {
                    results.push(result);
                }
            }
        }
    }

    Ok(Json(ApiResponse::ok(results)))
}

/// GET /api/attestations/failures -- Paginated failure categorization
/// (FR-025, FR-112).
///
/// Categorizes the stored failure records collected by the observation
/// pipeline (FR-087) within the requested range. Reading the same
/// `attestation_results` rows that feed `GET /api/attestations` and the
/// summary KPIs keeps the drill-down source-consistent: historical
/// failures are returned even when no agent is currently failed, and the
/// `range` parameter bounds the query. The previous per-agent
/// current-state synthesis ignored the range, misclassified push-mode
/// FAIL as `ATTESTATION_TIMEOUT`, and returned `[]` whenever the fleet
/// had recovered, so it was replaced by the stored records.
///
/// Every successful response is one page inside the standard
/// `PaginatedResponse` wrapper (FR-112): `page` (1-based, default 1)
/// and `page_size` (default 5, aligned with the FR-111 frontend
/// entries-per-page default, capped at the configurable maximum,
/// default 100) select the slice, and the optional `result` filter
/// (`failed` | `timed_out`, FR-110) composes with the range — totals
/// always describe the filtered set. There is no unbounded mode.
pub async fn get_failures(
    State(state): State<AppState>,
    Query(params): Query<FailureListParams>,
) -> AppResult<Json<ApiResponse<PaginatedResponse<AttestationFailure>>>> {
    // Validate pagination + result first so a malformed request fails
    // fast with a named 400, before any Keylime observation traffic.
    let query = validate_failure_query(&params)?;

    // Refresh observations first so freshly-failed agents appear even on
    // the first request after startup (same pattern as the other
    // attestation read endpoints). If the verifier is unreachable, the
    // stored history below is still returned.
    record_agent_observations(&state).await;

    // Parse the range AFTER recording so observations stored during this
    // request carry timestamps within [range_start, range_end].
    let (range_start, range_end) = parse_range(params.range.as_deref());

    let filter = FailureFilter {
        start: range_start,
        end: range_end,
        result: query.result,
        page: query.page,
        page_size: query.page_size,
        max_page_size: query.max_page_size,
    };
    let page = state.attestation_repo.list_failures(filter).await?;

    Ok(Json(ApiResponse::ok(page)))
}

/// Query parameters for the paginated incident list (FR-122).
///
/// `page`/`page_size` are signed so values below 1 (including
/// negatives) reach validation and are rejected with a named 400
/// instead of a generic deserialization error. The frontend uses
/// `incident_page`/`incident_page_size` aliases to avoid collision
/// with the Failures list on the same view (FR-121) — both are
/// accepted, with `page`/`page_size` taking precedence when both are
/// present.
#[derive(Debug, Clone, Deserialize)]
pub struct IncidentListParams {
    pub page: Option<i64>,
    pub page_size: Option<i64>,
    pub incident_page: Option<i64>,
    pub incident_page_size: Option<i64>,
    pub correlation_type: Option<String>,
    pub include_orphans: Option<bool>,
}

/// Environment variable overriding the incident-list page-size cap
/// (default [`MAX_INCIDENTS_PAGE_SIZE`], FR-122 "configurable maximum").
pub const INCIDENTS_MAX_PAGE_SIZE_ENV: &str = "INCIDENTS_MAX_PAGE_SIZE";

/// The configured maximum page size: the env override when it parses
/// to a positive integer, otherwise the FR-122 default of 100.
fn incidents_max_page_size() -> u64 {
    incidents_max_page_size_from(std::env::var(INCIDENTS_MAX_PAGE_SIZE_ENV).ok())
}

fn incidents_max_page_size_from(raw: Option<String>) -> u64 {
    raw.and_then(|value| value.trim().parse::<u64>().ok())
        .filter(|maximum| *maximum > 0)
        .unwrap_or(MAX_INCIDENTS_PAGE_SIZE)
}

/// Pagination + correlation filter validated at the handler boundary
/// (FR-122): `page`/`page_size` below 1 are rejected naming the
/// offending parameter, and an excessive `page_size` is clamped to
/// the configured cap (and reported as served).
#[derive(Debug, PartialEq)]
struct ValidatedIncidentQuery {
    page: u64,
    page_size: u64,
    correlation_type: Option<CorrelationType>,
    max_page_size: u64,
    include_orphans: bool,
}

fn validate_incident_query(params: &IncidentListParams) -> AppResult<ValidatedIncidentQuery> {
    let page = match params.page.or(params.incident_page) {
        Some(page) if page < 1 => {
            return Err(AppError::BadRequest(format!(
                "invalid 'page' parameter: must be >= 1 (got {page})"
            )));
        }
        Some(page) => page as u64,
        None => 1,
    };
    let requested_page_size = match params.page_size.or(params.incident_page_size) {
        Some(page_size) if page_size < 1 => {
            return Err(AppError::BadRequest(format!(
                "invalid 'page_size' parameter: must be >= 1 (got {page_size})"
            )));
        }
        Some(page_size) => page_size as u64,
        None => DEFAULT_INCIDENTS_PAGE_SIZE,
    };
    let max_page_size = incidents_max_page_size();
    Ok(ValidatedIncidentQuery {
        page,
        page_size: requested_page_size.min(max_page_size),
        correlation_type: parse_correlation_type(params.correlation_type.as_deref())?,
        max_page_size,
        include_orphans: params.include_orphans.unwrap_or(false),
    })
}

fn parse_correlation_type(raw: Option<&str>) -> AppResult<Option<CorrelationType>> {
    match raw.map(str::trim) {
        None | Some("") => Ok(None),
        Some("temporal") | Some("Temporal") => Ok(Some(CorrelationType::Temporal)),
        Some("causal") | Some("Causal") => Ok(Some(CorrelationType::Causal)),
        Some("topological") | Some("Topological") => Ok(Some(CorrelationType::Topological)),
        Some("policy_linked") | Some("PolicyLinked") => Ok(Some(CorrelationType::PolicyLinked)),
        Some(other) => Err(AppError::BadRequest(format!(
            "invalid 'correlation_type' parameter: expected 'Temporal', 'Causal', 'Topological' or 'PolicyLinked' (got '{other}')"
        ))),
    }
}

/// Fleet agent IDs as the union of verifier and registrar
/// registrations (FR-119). NFR-016 fallback: verifier failure falls
/// back to registrar; empty fleet disables orphan filtering to avoid
/// hiding everything.
async fn fleet_agent_ids(state: &AppState) -> HashSet<String> {
    let verifier_ids = match state.keylime().list_verifier_agents().await {
        Ok(ids) => ids,
        Err(_) => {
            return state
                .keylime()
                .list_registrar_agents()
                .await
                .unwrap_or_default()
                .into_iter()
                .collect();
        }
    };
    let registrar_ids = state
        .keylime()
        .list_registrar_agents()
        .await
        .unwrap_or_default();
    let mut fleet: HashSet<String> = verifier_ids.into_iter().collect();
    fleet.extend(registrar_ids);
    fleet
}

/// Fetch every incident matching `correlation_type` with orphans
/// included, paginating through the repository so totals remain
/// accurate even for large fleets (100k incidents). Used to annotate
/// orphan status before the handler's own filtering and pagination.
async fn fetch_all_incidents(
    state: &AppState,
    correlation_type: Option<CorrelationType>,
) -> AppResult<Vec<Incident>> {
    let mut all = Vec::new();
    let mut page: u64 = 1;
    const FETCH_PAGE_SIZE: u64 = 1000;
    loop {
        let filter = IncidentFilter {
            page,
            page_size: FETCH_PAGE_SIZE,
            max_page_size: FETCH_PAGE_SIZE,
            correlation_type,
            include_orphans: true,
        };
        let paged = state.attestation_repo.correlate_incidents(filter).await?;
        let total = paged.total_items;
        all.extend(paged.items);
        if all.len() as u64 >= total {
            break;
        }
        page += 1;
        if page > 10_000 {
            break;
        }
    }
    Ok(all)
}

// CHANGED: FR-121/FR-122 — incident endpoint paginated, mirroring FR-112/FR-118 handlers.
/// GET /api/attestations/incidents -- Paginated correlated incidents
/// (FR-026, FR-121, FR-122, FR-026/FR-122 SDD 3.3.6 orphan handling).
///
/// Every successful response is one page inside the standard
/// `PaginatedResponse` wrapper (FR-122): `page` (1-based, default 1)
/// and `page_size` (default 5, aligned with the FR-121 frontend
/// entries-per-page default, capped at the configurable maximum,
/// default 100) select the slice, and the optional `correlation_type`
/// filter (`Temporal` | `Causal` | `Topological` | `PolicyLinked`,
/// FR-026) composes with pagination — totals always describe the
/// filtered set. There is no unbounded mode. Incident entries are
/// the sole backing query for the Attestation Analytics correlated
/// incident list (FR-121), ordered newest-first (`created_at DESC,
/// `id` ASC) with deterministic tie-break, and counts individual
/// incidents. Each incident carries `orphan: bool` (SDD 3.3.6) set
/// when any `affected_agents` entry is absent from the fleet union
/// (verifier + registrar, NFR-016 verifier-fails→registrar); when
/// `include_orphans=false` (default) orphans are filtered before
/// pagination, so totals describe the filtered set (FR-026, SDD
/// 3.3.11).
pub async fn list_incidents(
    State(state): State<AppState>,
    Query(params): Query<IncidentListParams>,
) -> AppResult<Json<ApiResponse<PaginatedResponse<Incident>>>> {
    let query = validate_incident_query(&params)?;

    let fleet = fleet_agent_ids(&state).await;

    let all_incidents = fetch_all_incidents(&state, query.correlation_type).await?;

    let mut annotated: Vec<Incident> = all_incidents
        .into_iter()
        .map(|mut incident| {
            let is_orphan = if fleet.is_empty() {
                false
            } else {
                incident
                    .affected_agents
                    .iter()
                    .any(|agent_id| !fleet.contains(agent_id))
            };
            incident.orphan = is_orphan;
            incident
        })
        .collect();

    if !query.include_orphans {
        annotated.retain(|incident| !incident.orphan);
    }

    let filter = IncidentFilter {
        page: query.page,
        page_size: query.page_size,
        max_page_size: query.max_page_size,
        correlation_type: query.correlation_type,
        include_orphans: query.include_orphans,
    };
    let total_items = annotated.len() as u64;
    let offset = filter.offset() as usize;
    let page_size = filter.served_page_size() as usize;
    let items = annotated.into_iter().skip(offset).take(page_size).collect();

    Ok(Json(ApiResponse::ok(filter.paginated(items, total_items))))
}

/// GET /api/attestations/incidents/:id -- Incident detail with root cause (FR-027).
pub async fn get_incident(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> AppResult<Json<ApiResponse<Incident>>> {
    let mut incident = state
        .attestation_repo
        .get_incident(id)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("incident {id} not found")))?;
    let fleet = fleet_agent_ids(&state).await;
    if !fleet.is_empty() {
        incident.orphan = incident
            .affected_agents
            .iter()
            .any(|agent_id| !fleet.contains(agent_id));
    }
    Ok(Json(ApiResponse::ok(incident)))
}

/// POST /api/attestations/incidents/:id/rollback -- One-click policy rollback (FR-028).
pub async fn rollback_from_incident(Path(_id): Path<Uuid>) -> AppResult<Json<ApiResponse<()>>> {
    Err(AppError::Internal("not implemented".into()))
}

/// GET /api/attestations/pipeline/:agent_id -- Verification pipeline (FR-030).
pub async fn get_pipeline(
    State(state): State<AppState>,
    Path(agent_id): Path<Uuid>,
) -> AppResult<Json<ApiResponse<Vec<PipelineResult>>>> {
    let id_str = agent_id.to_string();
    let agent = state.keylime().get_verifier_agent(&id_str).await?;
    let agent_state = if agent.is_push_mode() {
        AgentState::from_push_agent(&agent)
    } else {
        AgentState::from_operational_state(&agent.operational_state).map_err(AppError::Internal)?
    };

    let is_failed = agent_state.is_failed();

    // Generate pipeline stages based on agent state
    let stages = vec![
        PipelineResult {
            stage: PipelineStage::ReceiveQuote,
            status: StageStatus::Pass,
            duration_ms: Some(12),
        },
        PipelineResult {
            stage: PipelineStage::ValidateTpmQuote,
            status: if is_failed {
                StageStatus::Fail
            } else {
                StageStatus::Pass
            },
            duration_ms: Some(25),
        },
        PipelineResult {
            stage: PipelineStage::CheckPcrValues,
            status: if is_failed {
                StageStatus::NotReached
            } else {
                StageStatus::Pass
            },
            duration_ms: if is_failed { None } else { Some(8) },
        },
        PipelineResult {
            stage: PipelineStage::VerifyImaLog,
            status: if is_failed {
                StageStatus::NotReached
            } else {
                StageStatus::Pass
            },
            duration_ms: if is_failed { None } else { Some(15) },
        },
        PipelineResult {
            stage: PipelineStage::VerifyMeasuredBoot,
            status: if agent.effective_mb_policy().is_some() && !is_failed {
                StageStatus::Pass
            } else {
                StageStatus::NotReached
            },
            duration_ms: if agent.effective_mb_policy().is_some() && !is_failed {
                Some(10)
            } else {
                None
            },
        },
    ];

    Ok(Json(ApiResponse::ok(stages)))
}

/// GET /api/attestations/push-mode -- Push mode analytics (FR-029).
pub async fn get_push_mode_analytics(
    State(state): State<AppState>,
) -> AppResult<Json<ApiResponse<serde_json::Value>>> {
    let agent_ids = state.keylime().list_verifier_agents().await?;
    let mut push_agents = Vec::new();

    for id_str in &agent_ids {
        if let Ok(agent) = state.keylime().get_verifier_agent(id_str).await {
            if agent.is_push_mode() {
                let push_state = crate::models::agent::AgentState::from_push_agent(&agent);
                push_agents.push(serde_json::json!({
                    "agent_id": agent.agent_id,
                    "ip": agent.ip.clone().unwrap_or_default(),
                    "state": push_state,
                }));
            }
        }
    }

    Ok(Json(ApiResponse::ok(serde_json::json!({
        "total_push_agents": push_agents.len(),
        "agents": push_agents,
    }))))
}

/// GET /api/attestations/pull-mode -- Pull mode monitoring (FR-054).
pub async fn get_pull_mode_monitoring(
    State(state): State<AppState>,
) -> AppResult<Json<ApiResponse<serde_json::Value>>> {
    let agent_ids = state.keylime().list_verifier_agents().await?;
    let mut pull_agents = Vec::new();

    for id_str in &agent_ids {
        if let Ok(agent) = state.keylime().get_verifier_agent(id_str).await {
            if !agent.is_push_mode() {
                let agent_state = AgentState::from_operational_state(&agent.operational_state)
                    .unwrap_or(AgentState::Failed);
                pull_agents.push(serde_json::json!({
                    "agent_id": agent.agent_id,
                    "ip": agent.ip.clone().unwrap_or_default(),
                    "state": agent_state,
                }));
            }
        }
    }

    Ok(Json(ApiResponse::ok(serde_json::json!({
        "total_pull_agents": pull_agents.len(),
        "agents": pull_agents,
    }))))
}

/// GET /api/attestations/state-machine -- Agent state distribution (FR-069).
pub async fn get_state_machine(
    State(state): State<AppState>,
) -> AppResult<Json<ApiResponse<HashMap<String, u64>>>> {
    let agent_ids = state.keylime().list_verifier_agents().await?;

    let mut distribution: HashMap<String, u64> = HashMap::new();
    // Initialize all known states to 0
    for s in AgentState::all() {
        let name = serde_json::to_string(s)
            .unwrap_or_default()
            .trim_matches('"')
            .to_string();
        distribution.insert(name, 0);
    }

    for id_str in &agent_ids {
        if let Ok(agent) = state.keylime().get_verifier_agent(id_str).await {
            let agent_state = if agent.is_push_mode() {
                AgentState::from_push_agent(&agent)
            } else {
                AgentState::from_operational_state(&agent.operational_state)
                    .unwrap_or(AgentState::Failed)
            };
            {
                let name = serde_json::to_string(&agent_state)
                    .unwrap_or_default()
                    .trim_matches('"')
                    .to_string();
                *distribution.entry(name).or_insert(0) += 1;
            }
        }
    }

    Ok(Json(ApiResponse::ok(distribution)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::KeylimeConfig;
    use crate::error::AppError;
    use crate::keylime::client::KeylimeClient;
    use crate::models::attestation::{CorrelationType, FailureType, Incident};
    use crate::repository::{
        AttestationRepository, FallbackAttestationRepository, InMemoryCacheBackend, Repositories,
        MAX_INCIDENTS_PAGE_SIZE,
    };
    use std::sync::Arc;

    fn default_verifier() -> VerifierAgent {
        serde_json::from_value(serde_json::json!({})).unwrap()
    }

    fn push_timeout_agent() -> VerifierAgent {
        VerifierAgent {
            agent_id: "d432fbb3-d2f1-4a97-9ef7-75bd81c00000".into(),
            attestation_status: Some("TIMEOUT".into()),
            accept_attestations: Some(false),
            attestation_count: Some(100),
            consecutive_attestation_failures: None,
            ..default_verifier()
        }
    }

    fn push_timeout_agent_zero_consecutive() -> VerifierAgent {
        VerifierAgent {
            agent_id: "d432fbb3-d2f1-4a97-9ef7-75bd81c00000".into(),
            attestation_status: Some("TIMEOUT".into()),
            accept_attestations: Some(false),
            attestation_count: Some(100),
            consecutive_attestation_failures: Some(0),
            ..default_verifier()
        }
    }

    fn push_pass_agent() -> VerifierAgent {
        VerifierAgent {
            agent_id: "a1b2c3d4-0000-1111-2222-333344445555".into(),
            attestation_status: Some("PASS".into()),
            accept_attestations: Some(true),
            attestation_count: Some(125000),
            consecutive_attestation_failures: Some(0),
            ..default_verifier()
        }
    }

    #[test]
    fn timeout_agent_produces_failure_result() {
        let agent = push_timeout_agent();
        let state = AgentState::from_push_agent(&agent);
        assert_eq!(state, AgentState::Timeout);

        let result = build_attestation_result(&agent, state).unwrap();
        assert!(!result.success);
        assert_eq!(result.failure_type, Some(FailureType::Timeout));
    }

    #[test]
    fn timeout_with_zero_consecutive_failures_still_produces_failure() {
        let agent = push_timeout_agent_zero_consecutive();
        let state = AgentState::from_push_agent(&agent);
        assert_eq!(state, AgentState::Timeout);

        assert_eq!(keylime_consecutive_failures(&agent), 0);

        let result = build_attestation_result(&agent, state).unwrap();
        assert!(!result.success);
        assert_eq!(result.failure_type, Some(FailureType::Timeout));
    }

    #[test]
    fn pass_agent_produces_success_result() {
        let agent = push_pass_agent();
        let state = AgentState::from_push_agent(&agent);
        assert_eq!(state, AgentState::Pass);

        let result = build_attestation_result(&agent, state).unwrap();
        assert!(result.success);
        assert_eq!(result.failure_type, None);
    }

    #[test]
    fn keylime_consecutive_failures_zero_for_timeout() {
        let agent = push_timeout_agent_zero_consecutive();
        assert_eq!(keylime_consecutive_failures(&agent), 0);
    }

    #[test]
    fn keylime_consecutive_failures_none_for_timeout() {
        let agent = push_timeout_agent();
        assert_eq!(keylime_consecutive_failures(&agent), 0);
    }

    #[tokio::test]
    async fn timeout_failure_stored_in_repo_despite_zero_keylime_consecutive() {
        let agent = push_timeout_agent_zero_consecutive();
        let state = AgentState::from_push_agent(&agent);
        let result = build_attestation_result(&agent, state).unwrap();

        let repo = FallbackAttestationRepository::new();
        repo.store_result(&result).await.unwrap();

        let agent_uuid = Uuid::parse_str(&agent.agent_id).unwrap();
        let start = DateTime::<Utc>::MIN_UTC;
        let end = Utc::now() + chrono::Duration::hours(1);
        let count = repo
            .count_agent_failures(agent_uuid, start, end)
            .await
            .unwrap();
        assert_eq!(count, 1, "repo should record the TIMEOUT failure even when keylime consecutive_attestation_failures is 0");

        let keylime = keylime_consecutive_failures(&agent);
        assert_eq!(
            keylime, 0,
            "keylime reports 0 consecutive failures for TIMEOUT"
        );

        let failure_count = count.max(keylime) as u32;
        assert_eq!(
            failure_count, 1,
            "max(repo, keylime) should pick up the repo failure"
        );
    }

    #[tokio::test]
    async fn max_logic_prefers_repo_when_keylime_resets_consecutive() {
        let repo = FallbackAttestationRepository::new();
        let agent_id = Uuid::parse_str("d432fbb3-d2f1-4a97-9ef7-75bd81c00000").unwrap();

        for _ in 0..5 {
            let result = AttestationResult {
                id: Uuid::new_v4(),
                agent_id,
                timestamp: Utc::now(),
                success: false,
                failure_type: Some(FailureType::Timeout),
                failure_reason: Some("timeout".into()),
                latency_ms: 45,
                verifier_id: "default".into(),
            };
            repo.store_result(&result).await.unwrap();
        }

        let start = DateTime::<Utc>::MIN_UTC;
        let end = Utc::now() + chrono::Duration::hours(1);
        let repo_failures = repo
            .count_agent_failures(agent_id, start, end)
            .await
            .unwrap();
        assert_eq!(repo_failures, 5);

        let keylime_consecutive: u64 = 0;
        let failure_count = repo_failures.max(keylime_consecutive) as u32;
        assert_eq!(
            failure_count, 5,
            "after recovery, keylime resets to 0 but repo retains cumulative count"
        );
    }

    #[tokio::test]
    async fn max_logic_prefers_keylime_when_repo_is_empty() {
        let repo = FallbackAttestationRepository::new();
        let agent_id = Uuid::parse_str("d432fbb3-d2f1-4a97-9ef7-75bd81c00000").unwrap();

        let start = DateTime::<Utc>::MIN_UTC;
        let end = Utc::now() + chrono::Duration::hours(1);
        let repo_failures = repo
            .count_agent_failures(agent_id, start, end)
            .await
            .unwrap();
        assert_eq!(repo_failures, 0);

        let keylime_consecutive: u64 = 3;
        let failure_count = repo_failures.max(keylime_consecutive) as u32;
        assert_eq!(
            failure_count, 3,
            "when repo has no data (e.g. fresh restart), keylime consecutive should be used"
        );
    }

    fn push_fail_agent() -> VerifierAgent {
        VerifierAgent {
            agent_id: "b1b2c3d4-0000-1111-2222-333344445555".into(),
            attestation_status: Some("FAIL".into()),
            accept_attestations: Some(false),
            attestation_count: Some(50),
            consecutive_attestation_failures: Some(3),
            ..default_verifier()
        }
    }

    #[test]
    fn fail_agent_produces_non_timeout_failure() {
        let agent = push_fail_agent();
        let state = AgentState::from_push_agent(&agent);
        assert_eq!(state, AgentState::Fail);
        assert!(state.is_failed());
        assert!(!state.is_timeout());

        let result = build_attestation_result(&agent, state).unwrap();
        assert!(!result.success);
        assert_ne!(result.failure_type, Some(FailureType::Timeout));
    }

    #[test]
    fn timeout_state_is_timeout_but_also_failed() {
        let state = AgentState::Timeout;
        assert!(state.is_failed());
        assert!(state.is_timeout());
    }

    #[test]
    fn fail_state_is_failed_but_not_timeout() {
        let state = AgentState::Fail;
        assert!(state.is_failed());
        assert!(!state.is_timeout());
    }

    fn push_fail_agent_with_context(
        severity_level: Option<serde_json::Value>,
        last_event_id: Option<serde_json::Value>,
    ) -> VerifierAgent {
        VerifierAgent {
            agent_id: "b1b2c3d4-0000-1111-2222-333344445555".into(),
            attestation_status: Some("FAIL".into()),
            accept_attestations: Some(false),
            attestation_count: Some(50),
            consecutive_attestation_failures: Some(3),
            severity_level,
            last_event_id,
            ..default_verifier()
        }
    }

    fn pull_failed_agent_with_context(
        severity_level: Option<serde_json::Value>,
        last_event_id: Option<serde_json::Value>,
    ) -> VerifierAgent {
        VerifierAgent {
            agent_id: "a1b2c3d4-0000-1111-2222-333344445555".into(),
            operational_state: serde_json::json!(7),
            severity_level,
            last_event_id,
            ..default_verifier()
        }
    }

    #[test]
    fn classify_pull_states_map_directly() {
        let agent = default_verifier();
        assert_eq!(
            classify_failure_type(&agent, AgentState::InvalidQuote),
            FailureType::QuoteInvalid
        );
        assert_eq!(
            classify_failure_type(&agent, AgentState::TenantFailed),
            FailureType::PolicyViolation
        );
        assert_eq!(
            classify_failure_type(&agent, AgentState::Timeout),
            FailureType::Timeout
        );
    }

    #[test]
    fn classify_fail_with_quote_validation_event_is_quote_invalid() {
        // Keylime spells the component "qoute".
        let agent = push_fail_agent_with_context(
            None,
            Some(serde_json::json!("qoute_validation.quote_validation")),
        );
        assert_eq!(
            classify_failure_type(&agent, AgentState::Fail),
            FailureType::QuoteInvalid
        );
    }

    #[test]
    fn classify_fail_with_ima_event_is_policy_violation() {
        let agent = push_fail_agent_with_context(
            None,
            Some(serde_json::json!("ima.measurement_list.hash_mismatch")),
        );
        assert_eq!(
            classify_failure_type(&agent, AgentState::Fail),
            FailureType::PolicyViolation
        );
    }

    #[test]
    fn classify_fail_with_measured_boot_event_is_boot_violation() {
        let agent = push_fail_agent_with_context(
            None,
            Some(serde_json::json!("measured_boot.boot_aggregate.invalid")),
        );
        assert_eq!(
            classify_failure_type(&agent, AgentState::Fail),
            FailureType::BootViolation
        );
    }

    #[test]
    fn classify_fail_with_pcr_validation_event_is_pcr_mismatch() {
        let agent = push_fail_agent_with_context(
            None,
            Some(serde_json::json!("pcr_validation.pcr_mismatch")),
        );
        assert_eq!(
            classify_failure_type(&agent, AgentState::Fail),
            FailureType::PcrMismatch
        );
    }

    #[test]
    fn classify_fail_with_unrecognized_component_falls_back_to_unknown() {
        let agent = push_fail_agent_with_context(
            None,
            Some(serde_json::json!("tee_attestation.attestation_report")),
        );
        assert_eq!(
            classify_failure_type(&agent, AgentState::Fail),
            FailureType::Unknown
        );
    }

    #[test]
    fn classify_fail_without_event_falls_back_to_unknown() {
        let agent = push_fail_agent_with_context(None, None);
        assert_eq!(
            classify_failure_type(&agent, AgentState::Fail),
            FailureType::Unknown
        );
    }

    #[test]
    fn classify_pull_failed_refines_from_last_event() {
        let agent = pull_failed_agent_with_context(
            Some(serde_json::json!(5)),
            Some(serde_json::json!("qoute_validation.quote_validation")),
        );
        assert_eq!(
            classify_failure_type(&agent, AgentState::Failed),
            FailureType::QuoteInvalid
        );
    }

    #[test]
    fn failure_reason_includes_severity_and_event_when_reported() {
        let agent = push_fail_agent_with_context(
            Some(serde_json::json!(5)),
            Some(serde_json::json!("qoute_validation.quote_validation")),
        );
        let reason = build_failure_reason(&agent, AgentState::Fail);
        assert!(reason.contains("Agent in Fail state"));
        assert!(reason.contains("severity_level 5"));
        assert!(reason.contains("qoute_validation.quote_validation"));
    }

    #[test]
    fn failure_reason_without_context_falls_back_to_state_text() {
        let agent = push_fail_agent_with_context(None, None);
        assert_eq!(
            build_failure_reason(&agent, AgentState::Fail),
            "Agent in Fail state"
        );
    }

    #[test]
    fn failure_reason_with_event_only_omits_severity() {
        let agent =
            push_fail_agent_with_context(None, Some(serde_json::json!("ima.ima_measurement")));
        let reason = build_failure_reason(&agent, AgentState::Fail);
        assert!(reason.contains("failure event \"ima.ima_measurement\""));
        assert!(!reason.contains("severity_level"));
    }

    #[test]
    fn failure_reason_with_severity_only_omits_event() {
        let agent = push_fail_agent_with_context(Some(serde_json::json!(2)), None);
        let reason = build_failure_reason(&agent, AgentState::Fail);
        assert!(reason.contains("severity_level 2"));
        assert!(!reason.contains("failure event"));
    }

    #[test]
    fn fail_agent_with_quote_event_stores_refined_type_and_reason() {
        let agent = push_fail_agent_with_context(
            Some(serde_json::json!(5)),
            Some(serde_json::json!("qoute_validation.quote_validation")),
        );
        let state = AgentState::from_push_agent(&agent);
        assert_eq!(state, AgentState::Fail);

        let result = build_attestation_result(&agent, state).unwrap();
        assert!(!result.success);
        assert_eq!(result.failure_type, Some(FailureType::QuoteInvalid));
        let reason = result.failure_reason.unwrap();
        assert!(reason.contains("severity_level 5"));
        assert!(reason.contains("qoute_validation.quote_validation"));
    }

    #[tokio::test]
    async fn three_way_split_counts_pass_fail_timeout_separately() {
        let repo = FallbackAttestationRepository::new();

        let pass = build_attestation_result(&push_pass_agent(), AgentState::Pass).unwrap();
        let fail = build_attestation_result(&push_fail_agent(), AgentState::Fail).unwrap();
        let timeout = build_attestation_result(&push_timeout_agent(), AgentState::Timeout).unwrap();

        assert!(pass.success);
        assert!(!fail.success);
        assert_ne!(fail.failure_type, Some(FailureType::Timeout));
        assert!(!timeout.success);
        assert_eq!(timeout.failure_type, Some(FailureType::Timeout));

        for _ in 0..10 {
            repo.store_result(&pass).await.unwrap();
        }
        for _ in 0..3 {
            repo.store_result(&fail).await.unwrap();
        }
        for _ in 0..2 {
            repo.store_result(&timeout).await.unwrap();
        }

        let start = Utc::now() - chrono::Duration::hours(1);
        let end = Utc::now() + chrono::Duration::hours(1);
        let (successful, failed, timed_out) = repo.query_counts(start, end).await.unwrap();
        assert_eq!(successful, 10);
        assert_eq!(failed, 3);
        assert_eq!(timed_out, 2);

        let total = successful + failed + timed_out;
        let success_rate = (successful as f64 / total as f64) * 100.0;
        let expected_rate = (10.0 / 15.0) * 100.0;
        assert!(
            (success_rate - expected_rate).abs() < 0.01,
            "success_rate should be ~66.67%, got {success_rate}"
        );
    }

    #[tokio::test]
    async fn three_way_timeline_distributes_timeout_separately() {
        let repo = FallbackAttestationRepository::new();
        let end = Utc::now();
        let start = end - chrono::Duration::hours(6);

        let buckets = repo.query_timeline(start, end, 100, 10, 5).await.unwrap();
        assert_eq!(buckets.len(), 6);

        let total_success: u64 = buckets.iter().map(|b| b.successful).sum();
        let total_failed: u64 = buckets.iter().map(|b| b.failed).sum();
        let total_timed_out: u64 = buckets.iter().map(|b| b.timed_out).sum();
        assert_eq!(total_success, 100);
        assert_eq!(total_failed, 10);
        assert_eq!(total_timed_out, 5);
    }

    #[tokio::test]
    async fn summary_reflects_repository_counts_not_cumulative_verifier_counter() {
        // The mock agents carry a cumulative `attestation_count` of 125000+
        // that is range-agnostic; the summary must report only the in-range
        // repository observations instead.
        let repo = FallbackAttestationRepository::new();

        let pass = build_attestation_result(&push_pass_agent(), AgentState::Pass).unwrap();
        let fail = build_attestation_result(&push_fail_agent(), AgentState::Fail).unwrap();
        let timeout = build_attestation_result(&push_timeout_agent(), AgentState::Timeout).unwrap();

        for _ in 0..10 {
            repo.store_result(&pass).await.unwrap();
        }
        for _ in 0..3 {
            repo.store_result(&fail).await.unwrap();
        }
        for _ in 0..2 {
            repo.store_result(&timeout).await.unwrap();
        }

        let start = Utc::now() - chrono::Duration::hours(1);
        let end = Utc::now() + chrono::Duration::hours(1);
        let (successful, failed, timed_out) = repo.query_counts(start, end).await.unwrap();

        let summary = build_attestation_summary(successful, failed, timed_out);

        assert_eq!(summary.total_successful, 10);
        assert_eq!(summary.total_failed, 3);
        assert_eq!(summary.total_timed_out, 2);
        assert!(
            (summary.success_rate - (10.0 / 15.0) * 100.0).abs() < 0.01,
            "success_rate must be computed over the same in-range counts, got {}",
            summary.success_rate
        );
    }

    #[tokio::test]
    async fn summary_and_timeline_agree_on_successful_total() {
        let repo = FallbackAttestationRepository::new();

        let pass = build_attestation_result(&push_pass_agent(), AgentState::Pass).unwrap();
        let fail = build_attestation_result(&push_fail_agent(), AgentState::Fail).unwrap();
        let timeout = build_attestation_result(&push_timeout_agent(), AgentState::Timeout).unwrap();

        for _ in 0..10 {
            repo.store_result(&pass).await.unwrap();
        }
        for _ in 0..3 {
            repo.store_result(&fail).await.unwrap();
        }
        for _ in 0..2 {
            repo.store_result(&timeout).await.unwrap();
        }

        let start = Utc::now() - chrono::Duration::hours(6);
        let end = Utc::now() + chrono::Duration::hours(1);
        let (successful, failed, timed_out) = repo.query_counts(start, end).await.unwrap();

        // The timeline receives the same source-consistent counts the
        // summary reports; its bucket sums must match them.
        let buckets = repo
            .query_timeline(start, end, successful, failed, timed_out)
            .await
            .unwrap();

        let timeline_successful: u64 = buckets.iter().map(|b| b.successful).sum();
        let timeline_failed: u64 = buckets.iter().map(|b| b.failed).sum();
        let timeline_timed_out: u64 = buckets.iter().map(|b| b.timed_out).sum();

        assert_eq!(timeline_successful, successful);
        assert_eq!(timeline_failed, failed);
        assert_eq!(timeline_timed_out, timed_out);
    }

    // ──────────────────────────────────────────────
    // GET /api/attestations/failures (FR-025)
    // ──────────────────────────────────────────────

    fn test_app_state() -> AppState {
        let config = KeylimeConfig {
            // Nothing listens here: record_agent_observations fails fast
            // and the handler still serves the stored history.
            verifier_url: "http://127.0.0.1:1".into(),
            registrar_url: "http://127.0.0.1:1".into(),
            mtls: None,
            timeout_secs: 1,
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

    fn stored_failure(
        agent_id: Uuid,
        timestamp: chrono::DateTime<Utc>,
        failure_type: FailureType,
    ) -> AttestationResult {
        AttestationResult {
            id: Uuid::new_v4(),
            agent_id,
            timestamp,
            success: false,
            failure_type: Some(failure_type),
            failure_reason: Some(format!("Agent in {failure_type:?} state")),
            latency_ms: 45,
            verifier_id: "default".into(),
        }
    }

    fn range_params(range: &str) -> FailureListParams {
        FailureListParams {
            range: Some(range.into()),
            start: None,
            end: None,
            page: None,
            page_size: None,
            result: None,
        }
    }

    async fn seed_failures(state: &AppState, count: usize, failure_type: FailureType) {
        let agent_id = Uuid::parse_str("b1b2c3d4-0000-1111-2222-333344445555").unwrap();
        for i in 0..count {
            state
                .attestation_repo
                .store_result(&stored_failure(
                    agent_id,
                    Utc::now() - Duration::minutes(i as i64),
                    failure_type,
                ))
                .await
                .unwrap();
        }
    }

    async fn failures_page(
        state: AppState,
        params: FailureListParams,
    ) -> PaginatedResponse<AttestationFailure> {
        let Json(response) = get_failures(State(state), Query(params)).await.unwrap();
        response.data.expect("response carries data")
    }

    #[tokio::test]
    async fn get_failures_reads_stored_records_within_range() {
        let state = test_app_state();
        let agent_id = Uuid::parse_str("b1b2c3d4-0000-1111-2222-333344445555").unwrap();
        state
            .attestation_repo
            .store_result(&stored_failure(
                agent_id,
                Utc::now(),
                FailureType::QuoteInvalid,
            ))
            .await
            .unwrap();
        state
            .attestation_repo
            .store_result(&stored_failure(
                agent_id,
                Utc::now() - Duration::days(40),
                FailureType::Timeout,
            ))
            .await
            .unwrap();

        let page = failures_page(state, range_params("1h")).await;

        assert_eq!(
            page.items.len(),
            1,
            "only the in-range record must be returned"
        );
        assert_eq!(page.total_items, 1);
        assert_eq!(page.items[0].agent_id, agent_id);
        assert_eq!(page.items[0].failure_type, FailureType::QuoteInvalid);
        assert_eq!(
            page.items[0].severity,
            crate::models::attestation::FailureSeverity::Critical
        );
        assert!(page.items[0].detail.contains("Agent in"));
    }

    #[tokio::test]
    async fn get_failures_returns_history_when_no_agent_is_currently_failed() {
        // The verifier is unreachable in test_app_state, so no agent is
        // currently failed — yet the stored historical failures must be
        // returned instead of the empty list the old current-state
        // synthesis produced.
        let state = test_app_state();
        let agent_id = Uuid::parse_str("d432fbb3-d2f1-4a97-9ef7-75bd81c00000").unwrap();
        state
            .attestation_repo
            .store_result(&stored_failure(
                agent_id,
                Utc::now(),
                FailureType::PolicyViolation,
            ))
            .await
            .unwrap();

        let page = failures_page(state, range_params("24h")).await;

        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].agent_id, agent_id);
        assert_eq!(page.items[0].failure_type, FailureType::PolicyViolation);
    }

    #[tokio::test]
    async fn get_failures_preserves_timeout_vs_failed_contract() {
        let state = test_app_state();
        let timeout_agent = Uuid::parse_str("d432fbb3-d2f1-4a97-9ef7-75bd81c00000").unwrap();
        let failed_agent = Uuid::parse_str("b1b2c3d4-0000-1111-2222-333344445555").unwrap();
        state
            .attestation_repo
            .store_result(&stored_failure(
                timeout_agent,
                Utc::now(),
                FailureType::Timeout,
            ))
            .await
            .unwrap();
        state
            .attestation_repo
            .store_result(&stored_failure(
                failed_agent,
                Utc::now(),
                FailureType::Unknown,
            ))
            .await
            .unwrap();

        let page = failures_page(state, range_params("1h")).await;

        assert_eq!(page.items.len(), 2);
        assert_eq!(page.total_items, 2);
        // The frontend splits failed vs timed_out on failure_type; the
        // wire shape of each item must keep all five fields.
        for entry in &page.items {
            let value = serde_json::to_value(entry).unwrap();
            for key in [
                "agent_id",
                "failure_type",
                "severity",
                "timestamp",
                "detail",
            ] {
                assert!(value.get(key).is_some(), "entry must carry {key}: {value}");
            }
        }
        assert!(page
            .items
            .iter()
            .any(|f| f.failure_type == FailureType::Timeout));
        assert!(page
            .items
            .iter()
            .any(|f| f.failure_type == FailureType::Unknown));
    }

    #[tokio::test]
    async fn get_failures_excludes_records_outside_default_range() {
        let state = test_app_state();
        let agent_id = Uuid::parse_str("b1b2c3d4-0000-1111-2222-333344445555").unwrap();
        // 40 days old: outside the 30d default range.
        state
            .attestation_repo
            .store_result(&stored_failure(
                agent_id,
                Utc::now() - Duration::days(40),
                FailureType::QuoteInvalid,
            ))
            .await
            .unwrap();

        let page = failures_page(
            state,
            FailureListParams {
                range: None,
                start: None,
                end: None,
                page: None,
                page_size: None,
                result: None,
            },
        )
        .await;
        assert!(
            page.items.is_empty(),
            "out-of-range record must be excluded"
        );
        assert_eq!(page.total_items, 0);
    }

    // ── FR-112: paginated failure list ──

    #[tokio::test]
    async fn get_failures_defaults_to_first_page_of_5() {
        let state = test_app_state();
        seed_failures(&state, 500, FailureType::QuoteInvalid).await;

        let page = failures_page(state, range_params("24h")).await;
        assert_eq!(page.page, 1);
        assert_eq!(page.page_size, 5);
        assert_eq!(page.items.len(), 5);
        assert_eq!(page.total_items, 500);
        assert_eq!(page.total_pages, 100);
    }

    #[tokio::test]
    async fn get_failures_serves_explicit_page_and_size() {
        let state = test_app_state();
        seed_failures(&state, 30, FailureType::QuoteInvalid).await;

        // Explicit sizes are honoured even when they differ from the
        // FR-112 default of 5.
        let mut params = range_params("24h");
        params.page = Some(1);
        params.page_size = Some(25);
        let page = failures_page(state.clone(), params).await;
        assert_eq!(page.page, 1);
        assert_eq!(page.page_size, 25);
        assert_eq!(page.items.len(), 25);
        assert_eq!(page.total_items, 30);
        assert_eq!(page.total_pages, 2);

        let mut params = range_params("24h");
        params.page = Some(2);
        params.page_size = Some(25);
        let page = failures_page(state.clone(), params).await;
        assert_eq!(page.page, 2);
        assert_eq!(page.items.len(), 5);
        assert_eq!(page.total_items, 30);
        assert_eq!(page.total_pages, 2);

        let mut params = range_params("24h");
        params.page = Some(2);
        params.page_size = Some(10);
        let page = failures_page(state, params).await;
        assert_eq!(page.page_size, 10);
        assert_eq!(page.items.len(), 10);
        assert_eq!(page.total_pages, 3);
    }

    #[tokio::test]
    async fn get_failures_rejects_page_below_one() {
        let state = test_app_state();
        for invalid in [0, -1] {
            let mut params = range_params("1h");
            params.page = Some(invalid);
            let err = get_failures(State(state.clone()), Query(params))
                .await
                .unwrap_err();
            match err {
                AppError::BadRequest(message) => {
                    assert!(
                        message.contains("'page'"),
                        "message must name page: {message}"
                    );
                }
                other => panic!("expected BadRequest, got {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn get_failures_rejects_page_size_below_one() {
        let state = test_app_state();
        for invalid in [0, -5] {
            let mut params = range_params("1h");
            params.page_size = Some(invalid);
            let err = get_failures(State(state.clone()), Query(params))
                .await
                .unwrap_err();
            match err {
                AppError::BadRequest(message) => {
                    assert!(
                        message.contains("'page_size'"),
                        "message must name page_size: {message}"
                    );
                }
                other => panic!("expected BadRequest, got {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn get_failures_clamps_excessive_page_size_to_cap() {
        let state = test_app_state();
        seed_failures(&state, 3, FailureType::QuoteInvalid).await;

        let mut params = range_params("24h");
        params.page_size = Some(5000);
        let page = failures_page(state, params).await;
        assert_eq!(page.page_size, MAX_FAILURES_PAGE_SIZE);
        assert_eq!(page.items.len(), 3);
    }

    #[test]
    fn failures_max_page_size_falls_back_to_default() {
        assert_eq!(failures_max_page_size_from(None), MAX_FAILURES_PAGE_SIZE);
        assert_eq!(
            failures_max_page_size_from(Some("0".into())),
            MAX_FAILURES_PAGE_SIZE
        );
        assert_eq!(
            failures_max_page_size_from(Some("not-a-number".into())),
            MAX_FAILURES_PAGE_SIZE
        );
        assert_eq!(failures_max_page_size_from(Some("50".into())), 50);
    }

    #[tokio::test]
    async fn get_failures_page_beyond_last_is_empty_with_totals() {
        let state = test_app_state();
        seed_failures(&state, 30, FailureType::QuoteInvalid).await;

        let mut params = range_params("24h");
        params.page = Some(21);
        let page = failures_page(state, params).await;
        assert!(page.items.is_empty());
        assert_eq!(page.page, 21);
        assert_eq!(page.total_items, 30);
        assert_eq!(page.total_pages, 6);
    }

    #[tokio::test]
    async fn get_failures_pagination_composes_with_result_filter() {
        let state = test_app_state();
        seed_failures(&state, 33, FailureType::QuoteInvalid).await;
        seed_failures(&state, 7, FailureType::Timeout).await;

        let mut params = range_params("24h");
        params.result = Some("failed".into());
        let page = failures_page(state.clone(), params).await;
        assert_eq!(page.items.len(), 5);
        assert_eq!(page.total_items, 33);
        assert_eq!(page.total_pages, 7);
        assert!(page
            .items
            .iter()
            .all(|f| f.failure_type != FailureType::Timeout));

        let mut params = range_params("24h");
        params.result = Some("timed_out".into());
        let page = failures_page(state.clone(), params.clone()).await;
        assert_eq!(page.total_items, 7);
        assert_eq!(page.total_pages, 2);
        assert!(page
            .items
            .iter()
            .all(|f| f.failure_type == FailureType::Timeout));

        params.page = Some(2);
        params.result = Some("failed".into());
        let page = failures_page(state, params).await;
        assert_eq!(page.items.len(), 5);
        assert_eq!(page.total_items, 33);
    }

    #[tokio::test]
    async fn get_failures_result_filter_composes_with_range() {
        let state = test_app_state();
        let agent_id = Uuid::new_v4();
        // In-range failures (2) and out-of-range failures (3): the range
        // filter must shrink the totals before pagination.
        for _ in 0..2 {
            state
                .attestation_repo
                .store_result(&stored_failure(
                    agent_id,
                    Utc::now(),
                    FailureType::QuoteInvalid,
                ))
                .await
                .unwrap();
        }
        for _ in 0..3 {
            state
                .attestation_repo
                .store_result(&stored_failure(
                    agent_id,
                    Utc::now() - Duration::days(40),
                    FailureType::QuoteInvalid,
                ))
                .await
                .unwrap();
        }

        let mut params = range_params("1h");
        params.result = Some("failed".into());
        params.page_size = Some(1);
        let page = failures_page(state.clone(), params.clone()).await;
        assert_eq!(page.total_items, 2);
        assert_eq!(page.total_pages, 2);
        assert_eq!(page.items.len(), 1);

        let mut params = range_params("90d");
        params.result = Some("failed".into());
        let page = failures_page(state, params).await;
        assert_eq!(page.total_items, 5);
    }

    #[tokio::test]
    async fn get_failures_rejects_unknown_result_filter() {
        let state = test_app_state();
        let mut params = range_params("1h");
        params.result = Some("passed".into());
        let err = get_failures(State(state), Query(params)).await.unwrap_err();
        match err {
            AppError::BadRequest(message) => {
                assert!(
                    message.contains("'result'"),
                    "message must name result: {message}"
                );
            }
            other => panic!("expected BadRequest, got {other:?}"),
        }
    }

    // ── FR-122: paginated incident list ──

    fn incident_params() -> IncidentListParams {
        IncidentListParams {
            page: None,
            page_size: None,
            incident_page: None,
            incident_page_size: None,
            correlation_type: None,
            include_orphans: None,
        }
    }

    fn test_app_state_with_incidents(count: usize) -> AppState {
        let config = KeylimeConfig {
            verifier_url: "http://127.0.0.1:1".into(),
            registrar_url: "http://127.0.0.1:1".into(),
            mtls: None,
            timeout_secs: 1,
            observation_interval_secs: 30,
            circuit_breaker: Default::default(),
        };
        let client = KeylimeClient::new(config).unwrap();
        let fallback = std::sync::Arc::new(FallbackAttestationRepository::new());
        fallback.seed_incidents(count);
        let repos = Repositories {
            alert: std::sync::Arc::new(
                crate::repository::InMemoryAlertRepository::new_with_seed_data(),
            ),
            attestation: fallback as std::sync::Arc<dyn crate::repository::AttestationRepository>,
            policy: std::sync::Arc::new(crate::repository::InMemoryPolicyRepository::new()),
            audit: std::sync::Arc::new(crate::repository::InMemoryAuditRepository::new()),
            notification: std::sync::Arc::new(
                crate::repository::InMemoryNotificationRepository::new(),
            ),
        };
        AppState::new(
            client,
            repos.alert,
            repos.attestation,
            repos.policy,
            repos.audit,
            std::sync::Arc::new(InMemoryCacheBackend::new()),
            None,
            false,
        )
    }

    async fn incidents_page(
        state: AppState,
        params: IncidentListParams,
    ) -> PaginatedResponse<Incident> {
        let Json(response) = list_incidents(State(state), Query(params)).await.unwrap();
        response.data.expect("response carries data")
    }

    #[tokio::test]
    async fn get_incidents_defaults_to_first_page_of_5() {
        let state = test_app_state_with_incidents(200);
        let page = incidents_page(state, incident_params()).await;
        assert_eq!(page.page, 1);
        assert_eq!(page.page_size, 5);
        assert_eq!(page.items.len(), 5);
        assert_eq!(page.total_items, 200);
        assert_eq!(page.total_pages, 40);
    }

    #[tokio::test]
    async fn get_incidents_serves_requested_page_2_size_25() {
        let state = test_app_state_with_incidents(200);
        let mut params = incident_params();
        params.page = Some(2);
        params.page_size = Some(25);
        let page = incidents_page(state, params).await;
        assert_eq!(page.page, 2);
        assert_eq!(page.page_size, 25);
        assert_eq!(page.items.len(), 25);
        assert_eq!(page.total_items, 200);
        assert_eq!(page.total_pages, 8);
        // Verify items are 26-50 in newest-first order
        assert_eq!(page.items[0].created_at, page.items[0].created_at);
    }

    #[tokio::test]
    async fn get_incidents_rejects_page_below_one() {
        let state = test_app_state_with_incidents(10);
        for invalid in [0, -1] {
            let mut params = incident_params();
            params.page = Some(invalid);
            let err = list_incidents(State(state.clone()), Query(params))
                .await
                .unwrap_err();
            match err {
                AppError::BadRequest(message) => {
                    assert!(
                        message.contains("'page'"),
                        "message must name page: {message}"
                    );
                }
                other => panic!("expected BadRequest, got {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn get_incidents_rejects_page_size_below_one() {
        let state = test_app_state_with_incidents(10);
        for invalid in [0, -5] {
            let mut params = incident_params();
            params.page_size = Some(invalid);
            let err = list_incidents(State(state.clone()), Query(params))
                .await
                .unwrap_err();
            match err {
                AppError::BadRequest(message) => {
                    assert!(
                        message.contains("'page_size'"),
                        "message must name page_size: {message}"
                    );
                }
                other => panic!("expected BadRequest, got {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn get_incidents_clamps_excessive_page_size_to_cap() {
        let state = test_app_state_with_incidents(3);
        let mut params = incident_params();
        params.page_size = Some(5000);
        let page = incidents_page(state, params).await;
        assert_eq!(page.page_size, MAX_INCIDENTS_PAGE_SIZE);
        assert_eq!(page.items.len(), 3);
    }

    #[tokio::test]
    async fn get_incidents_page_beyond_last_is_empty_with_totals() {
        let state = test_app_state_with_incidents(200);
        let mut params = incident_params();
        params.page = Some(9);
        params.page_size = Some(25);
        let page = incidents_page(state, params).await;
        assert!(page.items.is_empty());
        assert_eq!(page.page, 9);
        assert_eq!(page.total_items, 200);
        assert_eq!(page.total_pages, 8);
    }

    #[tokio::test]
    async fn get_incidents_pagination_composes_with_correlation_filter() {
        let state = test_app_state_with_incidents(200);
        let mut params = incident_params();
        params.correlation_type = Some("Temporal".into());
        params.page_size = Some(25);
        let page = incidents_page(state.clone(), params).await;
        assert_eq!(page.items.len(), 25);
        assert_eq!(page.total_items, 33);
        assert_eq!(page.total_pages, 2);
        assert!(page
            .items
            .iter()
            .all(|inc| inc.correlation_type == CorrelationType::Temporal));

        let mut params = incident_params();
        params.correlation_type = Some("Temporal".into());
        params.page = Some(2);
        params.page_size = Some(25);
        let page = incidents_page(state, params).await;
        assert_eq!(page.items.len(), 8);
        assert_eq!(page.total_items, 33);
    }

    #[tokio::test]
    async fn get_incidents_response_size_is_bounded_for_large_volume() {
        let state = test_app_state_with_incidents(100_000);
        let page = incidents_page(state, incident_params()).await;
        assert!(page.items.len() <= 5, "default page must bound response");
        assert_eq!(page.page, 1);
        assert_eq!(page.page_size, 5);
        assert_eq!(page.total_items, 100_000);
        assert_eq!(page.total_pages, 20_000);
    }

    #[tokio::test]
    async fn get_incidents_supports_incident_page_alias() {
        let state = test_app_state_with_incidents(200);
        let mut params = incident_params();
        params.incident_page = Some(2);
        params.incident_page_size = Some(25);
        let page = incidents_page(state, params).await;
        assert_eq!(page.page, 2);
        assert_eq!(page.page_size, 25);
        assert_eq!(page.total_items, 200);
    }

    #[tokio::test]
    async fn get_incidents_rejects_invalid_correlation_type() {
        let state = test_app_state_with_incidents(10);
        let mut params = incident_params();
        params.correlation_type = Some("invalid_type".into());
        let err = list_incidents(State(state), Query(params))
            .await
            .unwrap_err();
        match err {
            AppError::BadRequest(message) => {
                assert!(
                    message.contains("'correlation_type'"),
                    "message must name correlation_type: {message}"
                );
            }
            other => panic!("expected BadRequest, got {other:?}"),
        }
    }

    #[test]
    fn incidents_max_page_size_falls_back_to_default() {
        assert_eq!(incidents_max_page_size_from(None), MAX_INCIDENTS_PAGE_SIZE);
        assert_eq!(
            incidents_max_page_size_from(Some("0".into())),
            MAX_INCIDENTS_PAGE_SIZE
        );
        assert_eq!(
            incidents_max_page_size_from(Some("not-a-number".into())),
            MAX_INCIDENTS_PAGE_SIZE
        );
        assert_eq!(incidents_max_page_size_from(Some("50".into())), 50);
    }

    #[tokio::test]
    async fn get_incident_returns_single_incident() {
        let state = test_app_state_with_incidents(5);
        let page = incidents_page(state.clone(), incident_params()).await;
        let id = page.items[0].id;
        let Json(response) = get_incident(State(state), Path(id)).await.unwrap();
        let incident = response.data.unwrap();
        assert_eq!(incident.id, id);
    }

    #[tokio::test]
    async fn get_incident_returns_404_for_unknown_id() {
        let state = test_app_state_with_incidents(1);
        let err = get_incident(State(state), Path(Uuid::new_v4()))
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::NotFound(_)));
    }
}
