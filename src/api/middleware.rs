use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::Response;

use crate::audit::logger::{AuditEntryParams, AuditSeverity};
use crate::auth::rbac::{Permission, Role};
use crate::auth::service::{bearer_token, AuthIdentity};
use crate::error::AppError;
use crate::state::AppState;

/// Resolve the request identity for read-only routes (SR-001).
///
/// - A valid, non-revoked bearer token yields the authenticated identity.
/// - Without a token, anonymous viewer mode (`anonymous_viewer = true`,
///   the default) grants the read-only Viewer role.
/// - Without a token in strict mode (`anonymous_viewer = false`), or with
///   an invalid/expired/revoked token, the request is rejected with 401.
pub async fn optional_auth(
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> Result<Response, AppError> {
    let auth = state.auth.clone();
    let identity = match bearer_token(req.headers()) {
        Some(token) => auth.authenticate(token).await?,
        None if auth.settings().anonymous_viewer => auth.anonymous_identity(),
        None => return Err(AppError::Unauthorized("authentication required".into())),
    };

    req.extensions_mut().insert(identity);
    Ok(next.run(req).await)
}

/// Require a valid bearer token with a live session (SR-010, SR-011).
pub async fn require_auth(
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> Result<Response, AppError> {
    let token = bearer_token(req.headers())
        .ok_or_else(|| AppError::Unauthorized("missing bearer token".into()))?;
    let identity = state.auth.authenticate(token).await?;

    req.extensions_mut().insert(identity);
    Ok(next.run(req).await)
}

/// Require at least the Operator role (SR-003).
pub async fn require_write(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Result<Response, AppError> {
    enforce_permission(state, req, next, Permission::Write).await
}

/// Require the Admin role (SR-003).
pub async fn require_admin(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Result<Response, AppError> {
    enforce_permission(state, req, next, Permission::Approve).await
}

/// Require permission to export reports (SR-003: Operator and Admin only).
pub async fn require_export(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Result<Response, AppError> {
    enforce_permission(state, req, next, Permission::Export).await
}

/// Enforce a minimum permission level against the request identity.
///
/// Unauthenticated (anonymous viewer) requests are rejected with 401 —
/// privileged operations always require authentication (SR-001).
/// Authenticated requests whose role lacks the permission are rejected
/// with 403 and the denial is recorded in the audit log (SR-003).
async fn enforce_permission(
    state: AppState,
    req: Request,
    next: Next,
    permission: Permission,
) -> Result<Response, AppError> {
    let Some(identity) = req.extensions().get::<AuthIdentity>().cloned() else {
        return Err(AppError::Unauthorized(
            "no authenticated identity on request".into(),
        ));
    };

    if !identity.is_authenticated() {
        return Err(AppError::Unauthorized(
            "authentication required for privileged operations".into(),
        ));
    }

    if !identity.role().has_permission(permission) {
        let resource = format!("{} {}", req.method(), full_request_path(&req));
        record_denied_access(&state, identity.actor(), resource, permission).await;
        return Err(AppError::Forbidden(format!(
            "role {:?} may not perform this operation",
            identity.role()
        )));
    }

    Ok(next.run(req).await)
}

/// Record a denied privileged access attempt (SR-003).
///
/// Audit failures are logged but never change the authorization decision.
async fn record_denied_access(
    state: &AppState,
    actor: &str,
    resource: String,
    permission: Permission,
) {
    let result = format!("FORBIDDEN (requires {permission:?})");
    let params = AuditEntryParams::actor(
        actor,
        AuditSeverity::Warning,
        "access_denied",
        &resource,
        &result,
    );
    if let Err(e) = state.audit.record(params).await {
        tracing::warn!("failed to record denied access audit entry: {e}");
    }
}

/// The full request path, even inside nested routers where the matched
/// prefix is stripped (SR-003 audit entries record what the user called).
fn full_request_path(req: &Request) -> String {
    req.extensions()
        .get::<axum::extract::OriginalUri>()
        .map(|uri| uri.path().to_string())
        .unwrap_or_else(|| req.uri().path().to_string())
}

impl From<&crate::auth::jwt::Claims> for Role {
    fn from(claims: &crate::auth::jwt::Claims) -> Self {
        claims.role
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::jwt;
    use crate::auth::rbac::Role;
    use crate::auth::service::{AuthService, AuthSettings};
    use crate::config::KeylimeConfig;
    use crate::keylime::client::KeylimeClient;
    use crate::repository::audit::AuditFilter;
    use crate::repository::{InMemoryCacheBackend, Repositories};
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use std::sync::Arc;
    use tower::ServiceExt;

    fn test_state(anonymous_viewer: bool) -> AppState {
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
        let settings = AuthSettings::development()
            .with_jwt_secret("middleware-test-secret-32-bytes!!")
            .with_anonymous_viewer(anonymous_viewer);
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
        .with_auth(Arc::new(AuthService::new(settings)))
    }

    async fn token_for(state: &AppState, role: Role) -> String {
        state
            .auth
            .issue_token("tester", role, None)
            .unwrap()
            .access_token
    }

    async fn get_status(state: AppState, uri: &str, token: Option<String>) -> StatusCode {
        let mut builder = Request::builder().uri(uri).method("GET");
        if let Some(token) = token {
            builder = builder.header("Authorization", format!("Bearer {token}"));
        }
        let app = crate::api::routes::build_router(state);
        let response = app
            .oneshot(builder.body(Body::empty()).unwrap())
            .await
            .unwrap();
        response.status()
    }

    async fn post_status(state: AppState, uri: &str, token: Option<String>) -> StatusCode {
        let mut builder = Request::builder().uri(uri).method("POST");
        if let Some(token) = token {
            builder = builder.header("Authorization", format!("Bearer {token}"));
        }
        let app = crate::api::routes::build_router(state);
        let response = app
            .oneshot(builder.body(Body::empty()).unwrap())
            .await
            .unwrap();
        response.status()
    }

    async fn put_status(state: AppState, uri: &str, token: Option<String>) -> StatusCode {
        let mut builder = Request::builder()
            .uri(uri)
            .method("PUT")
            .header("Content-Type", "application/json");
        if let Some(token) = token {
            builder = builder.header("Authorization", format!("Bearer {token}"));
        }
        let app = crate::api::routes::build_router(state);
        let response = app
            .oneshot(builder.body(Body::empty()).unwrap())
            .await
            .unwrap();
        response.status()
    }

    #[tokio::test]
    async fn anonymous_read_is_allowed_in_anonymous_viewer_mode() {
        let state = test_state(true);
        // The alert summary is served from the in-memory repository, so no
        // Keylime backend is needed to observe the read going through.
        let status = get_status(state, "/api/alerts/summary", None).await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn strict_mode_rejects_unauthenticated_reads() {
        let state = test_state(false);
        let status = get_status(state, "/api/alerts/summary", None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn privileged_anonymous_request_is_unauthorized() {
        let state = test_state(true);
        // PUT /api/settings/keylime requires Operator+
        let status = put_status(state, "/api/settings/keylime", None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn invalid_token_is_rejected_even_in_anonymous_mode() {
        let state = test_state(true);
        let status = get_status(state, "/api/kpis", Some("garbage.token".into())).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn revoked_session_is_rejected() {
        let state = test_state(true);
        let issued = state
            .auth
            .issue_token("revoked-user", Role::Admin, None)
            .unwrap();
        state.auth.revoke_session(&issued.session_id).await;

        let status = get_status(state, "/api/kpis", Some(issued.access_token)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn viewer_role_violation_is_forbidden_and_audited() {
        let state = test_state(true);
        let token = token_for(&state, Role::Viewer).await;

        // POST /api/agents/bulk requires Operator+
        let status = post_status(state.clone(), "/api/agents/bulk", Some(token)).await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        let entries = state
            .audit_repo
            .query(&AuditFilter::default())
            .await
            .unwrap();
        let denial = entries
            .iter()
            .find(|entry| entry.action == "access_denied")
            .expect("denied access must be audited (SR-003)");
        assert_eq!(denial.actor, "tester");
        assert_eq!(denial.severity, AuditSeverity::Warning);
        assert!(denial.resource.contains("/api/agents/bulk"));
    }

    #[tokio::test]
    async fn operator_role_violation_on_admin_route_is_forbidden() {
        let state = test_state(true);
        let token = token_for(&state, Role::Operator).await;

        // DELETE /api/policies/{id} requires Admin
        let app = crate::api::routes::build_router(state);
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/api/policies/some-policy")
                    .method("DELETE")
                    .header("Authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn non_admin_cannot_approve_policy_change() {
        let state = test_state(true);
        let token = token_for(&state, Role::Operator).await;

        // POST /api/policies/changes/{id}/approve requires Admin
        // (SR-003/SR-021) — the single-Admin rule does not weaken RBAC.
        let app = crate::api::routes::build_router(state.clone());
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/api/policies/changes/chg-1/approve")
                    .method("POST")
                    .header("Authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        let entries = state
            .audit_repo
            .query(&AuditFilter::default())
            .await
            .unwrap();
        assert!(
            entries.iter().any(|entry| entry.action == "access_denied"
                && entry
                    .resource
                    .contains("/api/policies/changes/chg-1/approve")),
            "the denied approval attempt must be audited (SR-003/SR-015)"
        );
    }

    #[tokio::test]
    async fn operator_cannot_delete_agent() {
        let state = test_state(true);
        let token = token_for(&state, Role::Operator).await;

        // POST /api/agents/{id}/actions/delete requires Admin
        // (FR-019: the Delete action must not be available to the
        // Operator role).
        let app = crate::api::routes::build_router(state.clone());
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/api/agents/a1b2c3d4-0000-1111-2222-333344445555/actions/delete")
                    .method("POST")
                    .header("Authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        let entries = state
            .audit_repo
            .query(&AuditFilter::default())
            .await
            .unwrap();
        assert!(
            entries.iter().any(|entry| entry.action == "access_denied"
                && entry.resource.contains("/actions/delete")),
            "the denied agent deletion must be audited (SR-003/SR-015)"
        );
    }

    #[tokio::test]
    async fn operator_can_perform_write_operations() {
        let state = test_state(true);
        let token = token_for(&state, Role::Operator).await;

        let status = post_status(state, "/api/agents/bulk", Some(token)).await;
        // The request passes the middleware; the handler may still fail on
        // body validation, but must not be 401/403.
        assert_ne!(status, StatusCode::UNAUTHORIZED);
        assert_ne!(status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn admin_can_perform_admin_operations() {
        let state = test_state(true);
        let token = token_for(&state, Role::Admin).await;

        let status = post_status(state, "/api/agents/bulk", Some(token)).await;
        assert_ne!(status, StatusCode::UNAUTHORIZED);
        assert_ne!(status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn viewer_cannot_export_audit_log() {
        let state = test_state(true);
        let token = token_for(&state, Role::Viewer).await;

        let status = get_status(state, "/api/audit-log/export", Some(token)).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn operator_can_export_audit_log() {
        let state = test_state(true);
        let token = token_for(&state, Role::Operator).await;

        let status = get_status(state, "/api/audit-log/export", Some(token)).await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn anonymous_cannot_view_tpm_key_material() {
        let state = test_state(true);
        // Raw verifier data (EK/AK key material) requires Admin
        let status = get_status(
            state,
            "/api/agents/d432fbb3-d2f1-4a97-9ef7-75bd81c00000/raw/verifier",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn refresh_requires_authentication() {
        let state = test_state(true);
        let status = post_status(state, "/api/auth/refresh", None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn refresh_with_valid_token_succeeds() {
        let state = test_state(true);
        let token = token_for(&state, Role::Viewer).await;
        let status = post_status(state, "/api/auth/refresh", Some(token)).await;
        assert_eq!(status, StatusCode::OK);
    }

    #[test]
    fn extract_bearer_valid() {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            axum::http::HeaderValue::from_static("Bearer my-token-123"),
        );
        assert_eq!(bearer_token(&headers), Some("my-token-123"));
    }

    #[test]
    fn extract_bearer_missing_prefix() {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            axum::http::HeaderValue::from_static("Basic abc"),
        );
        assert_eq!(bearer_token(&headers), None);
    }

    #[test]
    fn extract_bearer_none() {
        assert_eq!(bearer_token(&axum::http::HeaderMap::new()), None);
    }

    #[test]
    fn role_from_claims() {
        let claims = jwt::Claims {
            sub: "user".into(),
            role: Role::Operator,
            iat: 0,
            exp: 0,
            session_id: "s".into(),
            tenant_id: None,
        };
        let role: Role = Role::from(&claims);
        assert_eq!(role, Role::Operator);
    }
}
