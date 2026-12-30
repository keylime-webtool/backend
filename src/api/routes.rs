use axum::middleware;
use axum::routing::{delete, get, post, put};
use axum::Router;

use crate::state::AppState;

use super::handlers;
use super::middleware::{
    optional_auth, require_admin, require_auth, require_export, require_write,
};
use super::ws;

/// Build the complete API router with all route groups.
#[cfg(not(tarpaulin_include))]
pub fn build_router(state: AppState) -> Router {
    Router::new()
        .nest("/api", api_routes(state.clone()))
        // WebSocket: the handler authenticates the connection itself via
        // the ?token= query parameter (full JWT + session-revocation
        // check), because browsers cannot send Authorization headers on
        // an upgrade request — so this route must NOT sit behind the
        // optional_auth group layer, which would 401 it in strict mode
        // (FR-100, SR-001).
        .route("/ws/events", get(ws::ws_handler))
        // Prometheus scrape endpoint (FR-063): outside the /api nest
        // and its optional_auth layer on purpose — scrapers cannot
        // perform OIDC login. Exposure is gated by
        // SiemConfig::prometheus_enabled inside the handler; see its
        // doc comment for the security trade-off.
        .route("/metrics", get(handlers::metrics::prometheus_metrics))
        .with_state(state)
    // TODO: add CORS, tracing, rate limiting layers
}

#[cfg(not(tarpaulin_include))]
fn api_routes(state: AppState) -> Router<AppState> {
    // Every route group below except /auth resolves the request identity
    // first (optional_auth): an authenticated caller gets their JWT role,
    // an anonymous caller gets the read-only Viewer role when anonymous
    // viewer mode is enabled, and strict mode rejects with 401 (SR-001).
    // Individual routes then enforce the SR-003 permission matrix on top
    // (require_write / require_admin / require_export).
    //
    // Note: layers are applied per group rather than to a merged router --
    // merging routers that carry group-level layers breaks sibling routes
    // in axum 0.8.9.
    let anonymous = middleware::from_fn_with_state(state.clone(), optional_auth);

    Router::new()
        // The auth endpoints manage authentication themselves: login and
        // callback are unauthenticated entry points, refresh requires a
        // bearer token, and logout is idempotent for any caller.
        .nest("/auth", auth_routes(state.clone()))
        .nest("/kpis", kpi_routes().layer(anonymous.clone()))
        .nest(
            "/agents",
            agent_routes(state.clone()).layer(anonymous.clone()),
        )
        .nest(
            "/attestations",
            attestation_routes(state.clone()).layer(anonymous.clone()),
        )
        .nest(
            "/policies",
            policy_routes(state.clone()).layer(anonymous.clone()),
        )
        .nest(
            "/certificates",
            certificate_routes(state.clone()).layer(anonymous.clone()),
        )
        .nest(
            "/alerts",
            alert_routes(state.clone()).layer(anonymous.clone()),
        )
        .nest(
            "/audit-log",
            audit_routes(state.clone()).layer(anonymous.clone()),
        )
        .nest(
            "/compliance",
            compliance_routes(state.clone()).layer(anonymous.clone()),
        )
        .nest(
            "/integrations",
            integration_routes(state.clone()).layer(anonymous.clone()),
        )
        .nest(
            "/performance",
            performance_routes().layer(anonymous.clone()),
        )
        .nest("/settings", settings_routes(state).layer(anonymous))
}

#[cfg(not(tarpaulin_include))]
fn auth_routes(state: AppState) -> Router<AppState> {
    Router::new()
        .route("/login", post(handlers::auth::login))
        .route("/callback", post(handlers::auth::callback))
        .route(
            "/refresh",
            post(handlers::auth::refresh_token)
                .layer(middleware::from_fn_with_state(state, require_auth)),
        )
        .route("/logout", post(handlers::auth::logout))
}

#[cfg(not(tarpaulin_include))]
fn kpi_routes() -> Router<AppState> {
    Router::new().route("/", get(handlers::kpis::get_kpis))
}

#[cfg(not(tarpaulin_include))]
fn agent_routes(state: AppState) -> Router<AppState> {
    Router::new()
        .route("/", get(handlers::agents::list_agents))
        .route("/search", get(handlers::agents::search_agents))
        // Agent actions (reactivate/stop) and bulk operations are
        // Operator+ (SR-003 matrix).
        .route(
            "/bulk",
            post(handlers::agents::bulk_action)
                .layer(middleware::from_fn_with_state(state.clone(), require_write)),
        )
        .route("/{id}", get(handlers::agents::get_agent))
        // Agent actions: reactivate and stop are Operator+ (SR-003);
        // delete is Admin-only (FR-019: "Delete" MUST NOT be available
        // to the Operator role). The static /actions/delete route takes
        // precedence over the generic /actions/{action} route.
        .route(
            "/{id}/actions/delete",
            post(handlers::agents::delete_agent)
                .layer(middleware::from_fn_with_state(state.clone(), require_admin)),
        )
        // FR-109 retry affordance: re-issues ONLY the Registrar
        // registration deletion (the agent is already gone from the
        // Verifier, so the normal delete endpoint cannot retry it).
        // Static route, shadows /actions/{action}; Admin-only, same
        // gating as Delete (SR-003).
        .route(
            "/{id}/actions/delete-registration",
            post(handlers::agents::delete_registration)
                .layer(middleware::from_fn_with_state(state.clone(), require_admin)),
        )
        .route(
            "/{id}/actions/{action}",
            post(handlers::agents::agent_action)
                .layer(middleware::from_fn_with_state(state.clone(), require_write)),
        )
        .route("/{id}/timeline", get(handlers::agents::get_timeline))
        .route("/{id}/pcr", get(handlers::agents::get_pcr_values))
        .route("/{id}/ima-log", get(handlers::agents::get_ima_log))
        .route("/{id}/boot-log", get(handlers::agents::get_boot_log))
        .route("/{id}/certificates", get(handlers::agents::get_agent_certs))
        // Raw agent data exposes TPM key material (EK/AK, IMA verification
        // keys) -- Admin only per the SR-003 matrix.
        .route(
            "/{id}/raw",
            get(handlers::agents::get_raw_data)
                .layer(middleware::from_fn_with_state(state.clone(), require_admin)),
        )
        .route(
            "/{id}/raw/backend",
            get(handlers::agents::get_raw_backend)
                .layer(middleware::from_fn_with_state(state.clone(), require_admin)),
        )
        .route(
            "/{id}/raw/registrar",
            get(handlers::agents::get_raw_registrar)
                .layer(middleware::from_fn_with_state(state.clone(), require_admin)),
        )
        .route(
            "/{id}/raw/verifier",
            get(handlers::agents::get_raw_verifier)
                .layer(middleware::from_fn_with_state(state.clone(), require_admin)),
        )
}

#[cfg(not(tarpaulin_include))]
fn attestation_routes(state: AppState) -> Router<AppState> {
    Router::new()
        .route("/", get(handlers::attestations::list_attestations))
        .route("/summary", get(handlers::attestations::get_summary))
        .route("/timeline", get(handlers::attestations::get_timeline))
        .route("/failures", get(handlers::attestations::get_failures))
        .route("/incidents", get(handlers::attestations::list_incidents))
        .route("/incidents/{id}", get(handlers::attestations::get_incident))
        .route(
            "/incidents/{id}/rollback",
            // Rolling back from an incident is a policy change (Admin).
            post(handlers::attestations::rollback_from_incident)
                .layer(middleware::from_fn_with_state(state, require_admin)),
        )
        .route(
            "/pipeline/{agent_id}",
            get(handlers::attestations::get_pipeline),
        )
        .route(
            "/push-mode",
            get(handlers::attestations::get_push_mode_analytics),
        )
        .route(
            "/pull-mode",
            get(handlers::attestations::get_pull_mode_monitoring),
        )
        .route(
            "/state-machine",
            get(handlers::attestations::get_state_machine),
        )
}

#[cfg(not(tarpaulin_include))]
fn policy_routes(state: AppState) -> Router<AppState> {
    Router::new()
        .route("/", get(handlers::policies::list_policies))
        // Policy create/edit/delete/approve/rollback is Admin only
        // (SR-003 matrix).
        .route(
            "/",
            post(handlers::policies::create_policy)
                .layer(middleware::from_fn_with_state(state.clone(), require_admin)),
        )
        .route(
            "/assignment-matrix",
            get(handlers::policies::assignment_matrix),
        )
        .route(
            "/changes/{id}/approve",
            post(handlers::policies::approve_change)
                .layer(middleware::from_fn_with_state(state.clone(), require_admin)),
        )
        .route("/{id}", get(handlers::policies::get_policy))
        .route(
            "/{id}",
            put(handlers::policies::update_policy)
                .layer(middleware::from_fn_with_state(state.clone(), require_admin)),
        )
        .route(
            "/{id}",
            delete(handlers::policies::delete_policy)
                .layer(middleware::from_fn_with_state(state.clone(), require_admin)),
        )
        .route("/{id}/versions", get(handlers::policies::list_versions))
        .route("/{id}/diff", get(handlers::policies::diff_versions))
        .route(
            "/{id}/rollback/{version}",
            post(handlers::policies::rollback_policy)
                .layer(middleware::from_fn_with_state(state.clone(), require_admin)),
        )
        // Impact analysis is a read-only what-if computation (FR-038).
        .route("/{id}/impact", post(handlers::policies::impact_analysis))
}

#[cfg(not(tarpaulin_include))]
fn certificate_routes(state: AppState) -> Router<AppState> {
    Router::new()
        .route("/", get(handlers::certificates::list_certificates))
        .route("/expiry", get(handlers::certificates::expiry_summary))
        .route(
            "/expiry-summary",
            get(handlers::certificates::expiry_summary),
        )
        .route("/timeline", get(handlers::certificates::timeline))
        .route("/{id}", get(handlers::certificates::get_certificate))
        // PEM/DER downloads export TPM key material -- Admin only (SR-003).
        .route(
            "/{id}/download/pem",
            get(handlers::certificates::download_pem)
                .layer(middleware::from_fn_with_state(state.clone(), require_admin)),
        )
        .route(
            "/{id}/download/der",
            get(handlers::certificates::download_der)
                .layer(middleware::from_fn_with_state(state.clone(), require_admin)),
        )
}

#[cfg(not(tarpaulin_include))]
fn alert_routes(state: AppState) -> Router<AppState> {
    Router::new()
        .route("/", get(handlers::alerts::list_alerts))
        .route("/summary", get(handlers::alerts::get_summary))
        // Configuring alert thresholds is Admin only (SR-003 matrix).
        .route(
            "/thresholds",
            put(handlers::alerts::update_thresholds)
                .layer(middleware::from_fn_with_state(state.clone(), require_admin)),
        )
        .route(
            "/notifications",
            get(handlers::notifications::list_notifications),
        )
        .route(
            "/notifications/read",
            put(handlers::notifications::bulk_mark_read)
                .layer(middleware::from_fn_with_state(state.clone(), require_write)),
        )
        .route(
            "/notifications/{id}/read",
            // Marking a notification read mutates shared state —
            // Operator+ (SR-003 matrix, same tier as alert lifecycle).
            put(handlers::notifications::mark_notification_read)
                .layer(middleware::from_fn_with_state(state.clone(), require_write)),
        )
        .route("/{id}", get(handlers::alerts::get_alert))
        // Alert lifecycle management is Operator+ (SR-003 matrix).
        .route(
            "/{id}/acknowledge",
            post(handlers::alerts::acknowledge_alert)
                .layer(middleware::from_fn_with_state(state.clone(), require_write)),
        )
        .route(
            "/{id}/investigate",
            post(handlers::alerts::investigate_alert)
                .layer(middleware::from_fn_with_state(state.clone(), require_write)),
        )
        .route(
            "/{id}/resolve",
            post(handlers::alerts::resolve_alert)
                .layer(middleware::from_fn_with_state(state.clone(), require_write)),
        )
        .route(
            "/{id}/dismiss",
            post(handlers::alerts::dismiss_alert)
                .layer(middleware::from_fn_with_state(state.clone(), require_write)),
        )
        .route(
            "/{id}/escalate",
            post(handlers::alerts::escalate_alert)
                .layer(middleware::from_fn_with_state(state, require_write)),
        )
}

#[cfg(not(tarpaulin_include))]
fn audit_routes(state: AppState) -> Router<AppState> {
    Router::new()
        .route("/", get(handlers::audit::list_audit_events))
        .route("/verify", get(handlers::audit::verify_chain))
        // Exports are Operator+ (SR-003 matrix).
        .route(
            "/export",
            get(handlers::audit::export_audit_log)
                .layer(middleware::from_fn_with_state(state, require_export)),
        )
}

#[cfg(not(tarpaulin_include))]
fn compliance_routes(state: AppState) -> Router<AppState> {
    Router::new()
        .route("/frameworks", get(handlers::compliance::list_frameworks))
        .route(
            "/reports/{framework}",
            get(handlers::compliance::get_report),
        )
        .route(
            "/reports/{framework}/export",
            post(handlers::compliance::export_report)
                .layer(middleware::from_fn_with_state(state, require_export)),
        )
}

#[cfg(not(tarpaulin_include))]
fn integration_routes(state: AppState) -> Router<AppState> {
    Router::new()
        .route("/status", get(handlers::integrations::connectivity_status))
        .route("/durable", get(handlers::integrations::durable_backends))
        .route(
            "/revocation-channels",
            get(handlers::integrations::revocation_channels),
        )
        // Keylime verifier webhook receiver (FR-097): the verifier
        // cannot authenticate via OIDC, so the route relies on SR-031
        // signature verification inside the ingestion pipeline instead.
        .route(
            "/notifications/revocation",
            post(handlers::integrations::receive_revocation_webhook),
        )
        .route("/siem", get(handlers::integrations::siem_status))
        .route(
            "/ssh-check/{service_name}",
            // SSH reachability probe requires Operator+ (SR-003 matrix).
            get(handlers::integrations::ssh_check)
                .layer(middleware::from_fn_with_state(state, require_write)),
        )
}

#[cfg(not(tarpaulin_include))]
fn performance_routes() -> Router<AppState> {
    Router::new()
        .route("/summary", get(handlers::performance::performance_summary))
        .route("/verifiers", get(handlers::performance::verifier_metrics))
        .route("/database", get(handlers::performance::database_metrics))
        .route(
            "/api-response-times",
            get(handlers::performance::api_response_times),
        )
        .route("/config", get(handlers::performance::config_drift))
        .route("/capacity", get(handlers::performance::capacity_planning))
}

#[cfg(not(tarpaulin_include))]
fn settings_routes(state: AppState) -> Router<AppState> {
    Router::new()
        .route("/keylime", get(handlers::settings::get_keylime))
        // Runtime settings updates are Operator+ (SR-003 matrix).
        .route(
            "/keylime",
            put(handlers::settings::update_keylime)
                .layer(middleware::from_fn_with_state(state.clone(), require_write)),
        )
        .route("/certificates", get(handlers::settings::get_certificates))
        .route(
            "/certificates",
            put(handlers::settings::update_certificates)
                .layer(middleware::from_fn_with_state(state, require_write)),
        )
}
