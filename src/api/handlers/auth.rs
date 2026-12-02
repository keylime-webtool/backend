use axum::extract::State;
use axum::http::HeaderMap;
use axum::Json;
use serde::Deserialize;

use crate::api::response::ApiResponse;
use crate::audit::logger::{AuditEntryParams, AuditSeverity};
use crate::auth::service::AuthIdentity;
use crate::error::AppResult;
use crate::state::AppState;

/// POST /api/auth/login -- Initiate OIDC login flow (SR-001).
///
/// Returns the provider authorization URL (with CSRF state and PKCE
/// challenge). The browser is redirected there and returns to the SPA
/// `/auth/callback` route, which POSTs the code and state to
/// `/api/auth/callback`.
pub async fn login(State(state): State<AppState>) -> AppResult<Json<ApiResponse<LoginResponse>>> {
    let redirect_url = state.auth.begin_login().await?;
    Ok(Json(ApiResponse::ok(LoginResponse { redirect_url })))
}

#[derive(Debug, serde::Serialize)]
pub struct LoginResponse {
    pub redirect_url: String,
}

/// GET /api/auth/callback -- OIDC callback handler.
#[derive(Debug, Deserialize)]
pub struct CallbackParams {
    pub code: String,
    pub state: String,
}

/// POST /api/auth/callback -- Exchange auth code for JWT (SR-001, SR-010).
///
/// Validates the CSRF state, exchanges the code (PKCE), fully validates
/// the ID token, maps the role server-side (SR-002), creates the session,
/// and mints the JWT.
pub async fn callback(
    State(state): State<AppState>,
    Json(params): Json<CallbackParams>,
) -> AppResult<Json<ApiResponse<TokenResponse>>> {
    let login = state
        .auth
        .complete_login(&params.code, &params.state)
        .await?;

    record_login(&state, &login.claims.sub).await;

    Ok(Json(ApiResponse::ok(TokenResponse {
        access_token: login.token.access_token,
        expires_in: login.token.expires_in,
    })))
}

#[derive(Debug, serde::Serialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub expires_in: i64,
}

/// POST /api/auth/refresh -- Refresh JWT (SR-010).
///
/// Requires a valid bearer token with a live session. The session is
/// rotated: a new session ID is minted and the previous one revoked, so
/// a stolen token stops working as soon as the legitimate client
/// refreshes.
pub async fn refresh_token(
    State(state): State<AppState>,
    axum::Extension(identity): axum::Extension<AuthIdentity>,
) -> AppResult<Json<ApiResponse<TokenResponse>>> {
    let issued = state.auth.refresh_session(&identity).await?;
    Ok(Json(ApiResponse::ok(TokenResponse {
        access_token: issued.access_token,
        expires_in: issued.expires_in,
    })))
}

/// POST /api/auth/logout -- Revoke session (SR-011).
///
/// Idempotent: a missing, invalid, expired, or unknown token still
/// succeeds, since the outcome (no live session) is already true.
pub async fn logout(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<Json<ApiResponse<()>>> {
    if let Some(identity) = state.auth.try_authenticate(&headers).await {
        let session_id = identity
            .session_id()
            .expect("authenticated identity always has a session")
            .to_string();
        state.auth.revoke_session(&session_id).await;
        record_logout(&state, identity.actor()).await;
    }
    Ok(Json(ApiResponse::ok(())))
}

/// Record a successful login in the audit log.
///
/// Audit failures are logged but never fail the user-facing operation.
async fn record_login(state: &AppState, actor: &str) {
    let params = AuditEntryParams::actor(
        actor,
        AuditSeverity::Info,
        "auth_login",
        "session",
        "SUCCESS",
    );
    if let Err(e) = state.audit.record(params).await {
        tracing::warn!("failed to record login audit entry: {e}");
    }
}

/// Record a logout in the audit log.
async fn record_logout(state: &AppState, actor: &str) {
    let params = AuditEntryParams::actor(
        actor,
        AuditSeverity::Info,
        "auth_logout",
        "session",
        "SUCCESS",
    );
    if let Err(e) = state.audit.record(params).await {
        tracing::warn!("failed to record logout audit entry: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::service::{AuthService, AuthSettings};
    use crate::config::KeylimeConfig;
    use crate::keylime::client::KeylimeClient;
    use crate::repository::audit::AuditFilter;
    use crate::repository::{InMemoryCacheBackend, Repositories};
    use std::sync::Arc;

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

    fn state_with_auth() -> AppState {
        let settings = AuthSettings::development().with_jwt_secret("auth-handler-test-secret!");
        test_state().with_auth(Arc::new(AuthService::new(settings)))
    }

    fn bearer_headers(token: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            axum::http::HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
        );
        headers
    }

    #[tokio::test]
    async fn login_without_oidc_returns_service_unavailable() {
        let state = state_with_auth();
        let result = login(State(state)).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn callback_with_bogus_state_returns_bad_request() {
        let state = state_with_auth();
        let result = callback(
            State(state),
            Json(CallbackParams {
                code: "code".into(),
                state: "bogus".into(),
            }),
        )
        .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn refresh_returns_rotated_token() {
        let state = state_with_auth();
        let issued = state
            .auth
            .issue_token("refresh-user", crate::auth::rbac::Role::Viewer, None)
            .unwrap();
        let identity = state.auth.authenticate(&issued.access_token).await.unwrap();

        let response = refresh_token(State(state.clone()), axum::Extension(identity))
            .await
            .unwrap()
            .0;
        let token = response.data.expect("token present");

        assert_eq!(token.expires_in, 900);
        assert_ne!(token.access_token, issued.access_token);

        // The old token's session was revoked on rotation.
        let err = state
            .auth
            .authenticate(&issued.access_token)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("revoked"));
    }

    #[tokio::test]
    async fn logout_revokes_session_and_is_audited() {
        let state = state_with_auth();
        let issued = state
            .auth
            .issue_token("logging-out", crate::auth::rbac::Role::Admin, None)
            .unwrap();

        let response = logout(State(state.clone()), bearer_headers(&issued.access_token))
            .await
            .unwrap()
            .0;
        assert!(response.success);

        let err = state
            .auth
            .authenticate(&issued.access_token)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("revoked"));

        let entries = state
            .audit_repo
            .query(&AuditFilter::default())
            .await
            .unwrap();
        assert!(entries.iter().any(|entry| entry.action == "auth_logout"));
    }

    #[tokio::test]
    async fn logout_without_token_still_succeeds() {
        let state = state_with_auth();
        let response = logout(State(state), HeaderMap::new()).await.unwrap().0;
        assert!(response.success);
    }

    #[tokio::test]
    async fn logout_with_garbage_token_still_succeeds() {
        let state = state_with_auth();
        let response = logout(State(state), bearer_headers("garbage"))
            .await
            .unwrap()
            .0;
        assert!(response.success);
    }

    #[tokio::test]
    async fn logout_with_revoked_session_is_idempotent() {
        let state = state_with_auth();
        let issued = state
            .auth
            .issue_token("double-logout", crate::auth::rbac::Role::Viewer, None)
            .unwrap();
        state.auth.revoke_session(&issued.session_id).await;

        let response = logout(State(state), bearer_headers(&issued.access_token))
            .await
            .unwrap()
            .0;
        assert!(response.success);
    }
}
