use std::sync::Arc;

use axum::http::HeaderMap;

use crate::auth::jwt::{self, Claims, DEFAULT_TENANT_ID, SESSION_TOKEN_TTL_SECS};
use crate::auth::oidc::OidcClient;
use crate::auth::pending_auth::{PendingAuthStore, DEFAULT_PENDING_AUTH_TTL};
use crate::auth::rbac::Role;
use crate::auth::role_mapping::{self, ValidatedIdTokenClaims};
use crate::auth::session::{new_session_id, SessionStore};
use crate::config::{MfaClaimConfig, OidcConfig, RoleMappingMode};
use crate::error::{AppError, AppResult};

/// Runtime authentication settings resolved from configuration and the
/// environment (SR-001, SR-002, SR-010).
#[derive(Debug, Clone)]
pub struct AuthSettings {
    /// HMAC secret for signing session JWTs. From `JWT_SECRET`; never
    /// committed to the repository.
    pub jwt_secret: Vec<u8>,
    /// Whether unauthenticated requests get the read-only Viewer role
    /// (SR-001, default `true` for internal deployments).
    pub anonymous_viewer: bool,
    pub role_mapping: RoleMappingMode,
    pub mfa_claim: MfaClaimConfig,
    pub token_ttl_secs: i64,
}

impl AuthSettings {
    /// Resolve settings from environment variables.
    ///
    /// Fails fast when `JWT_SECRET` is unset in release builds; in dev
    /// builds an ephemeral random secret is generated with a warning, so
    /// sessions do not survive restarts but everything else works.
    pub fn from_env() -> AppResult<Self> {
        Ok(Self {
            jwt_secret: resolve_jwt_secret()?,
            anonymous_viewer: env_flag("ANONYMOUS_VIEWER", true),
            role_mapping: env_enum("ROLE_MAPPING", RoleMappingMode::Bootstrap),
            mfa_claim: MfaClaimConfig {
                claim: env_string("OIDC_MFA_CLAIM", "acr"),
                accepted_values: env_list("OIDC_MFA_VALUES", &["1"]),
            },
            token_ttl_secs: SESSION_TOKEN_TTL_SECS,
        })
    }

    /// Permissive development defaults: ephemeral signing secret and
    /// anonymous viewer mode enabled.
    pub fn development() -> Self {
        Self {
            jwt_secret: ephemeral_secret(),
            anonymous_viewer: true,
            role_mapping: RoleMappingMode::Bootstrap,
            mfa_claim: MfaClaimConfig::default(),
            token_ttl_secs: SESSION_TOKEN_TTL_SECS,
        }
    }

    pub fn with_jwt_secret(mut self, secret: impl Into<Vec<u8>>) -> Self {
        self.jwt_secret = secret.into();
        self
    }

    pub fn with_anonymous_viewer(mut self, anonymous_viewer: bool) -> Self {
        self.anonymous_viewer = anonymous_viewer;
        self
    }
}

/// The authenticated (or anonymous) identity attached to a request.
///
/// Anonymous identities exist only when anonymous viewer mode is enabled
/// and always carry the read-only Viewer role (SR-001).
#[derive(Debug, Clone)]
pub struct AuthIdentity {
    claims: Claims,
    authenticated: bool,
}

impl AuthIdentity {
    /// Identity for a user whose JWT validated and whose session is alive.
    pub fn authenticated(claims: Claims) -> Self {
        Self {
            claims,
            authenticated: true,
        }
    }

    /// Read-only identity for an unauthenticated request (SR-001).
    pub fn anonymous() -> Self {
        let now = chrono::Utc::now();
        Self {
            claims: Claims {
                sub: "anonymous".to_string(),
                role: Role::Viewer,
                iat: now.timestamp(),
                exp: now.timestamp(),
                session_id: String::new(),
                tenant_id: None,
            },
            authenticated: false,
        }
    }

    pub fn claims(&self) -> &Claims {
        &self.claims
    }

    pub fn is_authenticated(&self) -> bool {
        self.authenticated
    }

    /// Audit actor for this identity: the OIDC subject when authenticated,
    /// `anonymous` otherwise.
    pub fn actor(&self) -> &str {
        &self.claims.sub
    }

    pub fn role(&self) -> Role {
        self.claims.role
    }

    pub fn session_id(&self) -> Option<&str> {
        if self.authenticated {
            Some(&self.claims.session_id)
        } else {
            None
        }
    }
}

/// A freshly minted session token (SR-010).
#[derive(Debug, Clone)]
pub struct IssuedToken {
    pub access_token: String,
    pub expires_in: i64,
    pub session_id: String,
}

/// Everything the callback handler needs after a successful OIDC exchange.
#[derive(Debug)]
pub struct AuthenticatedLogin {
    pub claims: ValidatedIdTokenClaims,
    pub role: Role,
    pub token: IssuedToken,
}

/// Whether the login flow can run, and — when it cannot — the operator-
/// facing reason that is reported in the 503 response (SR-001).
#[derive(Clone)]
enum OidcStatus {
    Ready(Arc<OidcClient>),
    Unavailable(Arc<str>),
}

impl OidcStatus {
    fn not_configured() -> Self {
        Self::Unavailable(
            "no OIDC provider configured — set OIDC_ISSUER_URL, \
             OIDC_CLIENT_ID, OIDC_CLIENT_SECRET, and OIDC_REDIRECT_URI, \
             then restart the backend"
                .into(),
        )
    }

    fn ready_client(&self) -> AppResult<&Arc<OidcClient>> {
        match self {
            Self::Ready(client) => Ok(client),
            Self::Unavailable(reason) => Err(AppError::ServiceUnavailable(format!(
                "authentication service unavailable: {reason}"
            ))),
        }
    }
}

/// Facade over the OIDC client, session store, and role mapping that backs
/// the auth handlers and middleware (SR-001/002/003/010/011).
pub struct AuthService {
    settings: AuthSettings,
    sessions: SessionStore,
    pending: PendingAuthStore,
    oidc: OidcStatus,
}

impl AuthService {
    pub fn new(settings: AuthSettings) -> Self {
        Self {
            settings,
            sessions: SessionStore::new(),
            pending: PendingAuthStore::new(DEFAULT_PENDING_AUTH_TTL),
            oidc: OidcStatus::not_configured(),
        }
    }

    /// Attach a discovered OIDC provider, enabling the login flow.
    pub fn with_oidc(mut self, client: Arc<OidcClient>) -> Self {
        self.oidc = OidcStatus::Ready(client);
        self
    }

    /// Disable the login flow with an operator-facing reason (used when
    /// provider discovery failed at startup).
    pub fn with_oidc_unavailable(mut self, reason: impl Into<Arc<str>>) -> Self {
        self.oidc = OidcStatus::Unavailable(reason.into());
        self
    }

    pub fn settings(&self) -> &AuthSettings {
        &self.settings
    }

    pub fn sessions(&self) -> &SessionStore {
        &self.sessions
    }

    pub fn has_oidc(&self) -> bool {
        matches!(self.oidc, OidcStatus::Ready(_))
    }

    /// Start the OIDC authorization-code flow: returns the provider
    /// authorization URL and remembers the CSRF state server-side (SR-001).
    pub async fn begin_login(&self) -> AppResult<String> {
        let oidc = self.oidc.ready_client()?;
        let (url, pending) = oidc.authorization_request();
        self.pending.insert(pending).await;
        Ok(url.to_string())
    }

    /// Complete the login flow: consume the CSRF state, exchange the code,
    /// validate the ID token, map the role, and mint the session JWT
    /// (SR-001, SR-002, SR-010).
    pub async fn complete_login(&self, code: &str, state: &str) -> AppResult<AuthenticatedLogin> {
        // The CSRF state is validated first: it is a server-side check and
        // must reject unknown/replayed states regardless of provider
        // availability.
        let pending = self.pending.take(state).await.ok_or_else(|| {
            AppError::BadRequest("invalid, expired, or already used state parameter".into())
        })?;
        let oidc = self.oidc.ready_client()?;

        let claims = oidc.exchange_code(code, pending).await?;
        let role = role_mapping::map_role(
            &claims,
            self.settings.role_mapping,
            &self.settings.mfa_claim,
        );

        let token = self.issue_token(&claims.sub, role, None)?;
        Ok(AuthenticatedLogin {
            claims,
            role,
            token,
        })
    }

    /// Mint a session token for an authenticated subject (SR-010).
    pub fn issue_token(
        &self,
        subject: &str,
        role: Role,
        tenant_id: Option<&str>,
    ) -> AppResult<IssuedToken> {
        let session_id = new_session_id();
        let tenant = tenant_id.unwrap_or(DEFAULT_TENANT_ID);
        let access_token = jwt::encode_token(
            subject,
            role,
            &session_id,
            Some(tenant),
            &self.settings.jwt_secret,
            self.settings.token_ttl_secs,
        )?;

        Ok(IssuedToken {
            access_token,
            expires_in: self.settings.token_ttl_secs,
            session_id,
        })
    }

    /// Rotate a session: mint a token with a new session ID and revoke the
    /// previous one, so a stolen token stops working as soon as the legitimate
    /// client refreshes (SR-010 refresh rotation).
    pub async fn refresh_session(&self, identity: &AuthIdentity) -> AppResult<IssuedToken> {
        let claims = identity.claims();
        self.sessions.revoke(&claims.session_id).await;
        self.issue_token(&claims.sub, claims.role, claims.tenant_id.as_deref())
    }

    /// Revoke a session server-side; its JWT is rejected immediately even
    /// before expiry (SR-011).
    pub async fn revoke_session(&self, session_id: &str) {
        self.sessions.revoke(session_id).await;
    }

    /// Validate a bearer token: check the signature and expiry, then the
    /// server-side session revocation list (SR-010, SR-011).
    pub async fn authenticate(&self, token: &str) -> AppResult<AuthIdentity> {
        let claims = jwt::decode_token(token, &self.settings.jwt_secret)?;
        if self.sessions.is_revoked(&claims.session_id).await {
            return Err(AppError::Unauthorized("session has been revoked".into()));
        }
        Ok(AuthIdentity::authenticated(claims))
    }

    /// Best-effort authentication used by idempotent endpoints (logout):
    /// any invalid, expired, or revoked token simply yields no identity.
    pub async fn try_authenticate(&self, headers: &HeaderMap) -> Option<AuthIdentity> {
        let token = bearer_token(headers)?;
        self.authenticate(token).await.ok()
    }

    /// The identity granted to unauthenticated requests when anonymous
    /// viewer mode is enabled (SR-001).
    pub fn anonymous_identity(&self) -> AuthIdentity {
        AuthIdentity::anonymous()
    }
}

pub(crate) fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
}

fn resolve_jwt_secret() -> AppResult<Vec<u8>> {
    match std::env::var("JWT_SECRET") {
        Ok(secret) if !secret.is_empty() => Ok(secret.into_bytes()),
        _ => {
            if cfg!(debug_assertions) {
                tracing::warn!(
                    "JWT_SECRET not set — using an ephemeral random secret; \
                     sessions will not survive a restart"
                );
                Ok(ephemeral_secret())
            } else {
                Err(AppError::Internal(
                    "JWT_SECRET must be set (refusing to start without a signing \
                     secret in release builds)"
                        .into(),
                ))
            }
        }
    }
}

/// 32 random bytes derived from two v4 UUIDs (both use a CSPRNG).
fn ephemeral_secret() -> Vec<u8> {
    let (a, b) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
    let mut secret = a.into_bytes().to_vec();
    secret.extend_from_slice(b.as_bytes());
    secret
}

fn env_string(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_string())
}

fn env_flag(name: &str, default: bool) -> bool {
    std::env::var(name)
        .ok()
        .and_then(|value| match value.to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" | "on" => Some(true),
            "false" | "0" | "no" | "off" => Some(false),
            _ => None,
        })
        .unwrap_or(default)
}

fn env_list(name: &str, default: &[&str]) -> Vec<String> {
    match std::env::var(name) {
        Ok(value) => {
            let items: Vec<String> = value
                .split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(String::from)
                .collect();
            if items.is_empty() {
                default.iter().map(|item| item.to_string()).collect()
            } else {
                items
            }
        }
        Err(_) => default.iter().map(|item| item.to_string()).collect(),
    }
}

fn env_enum(name: &str, default: RoleMappingMode) -> RoleMappingMode {
    match std::env::var(name).as_deref() {
        Ok("groups") => RoleMappingMode::Groups,
        Ok("bootstrap") => RoleMappingMode::Bootstrap,
        _ => default,
    }
}

/// Build an [AuthService] with a discovered OIDC client.
///
/// The three failure modes each leave the server running for anonymous
/// viewer traffic while `/api/auth/login` returns 503 with the matching
/// reason (SR-001):
///
/// - no `OIDC_ISSUER_URL` set — provider not configured;
/// - issuer set but client id / redirect URI missing — incomplete config;
/// - provider unreachable at startup — discovery failed (retrying needs a
///   restart; re-discovery without restart is a tracked follow-up).
pub async fn auth_service_from_env() -> AppResult<AuthService> {
    let mut service = AuthService::new(AuthSettings::from_env()?);
    match OidcConfig::from_env() {
        Some(config) if config.is_complete() => {
            let http = reqwest::Client::builder().build().map_err(|e| {
                AppError::Internal(format!("failed to build OIDC HTTP client: {e}"))
            })?;
            match OidcClient::discover(&config, http).await {
                Ok(client) => {
                    tracing::info!(
                        "OIDC provider configured: {} (client '{}', redirect URI {})",
                        config.issuer,
                        config.client_id,
                        config.redirect_uri
                    );
                    if config.is_public_client() {
                        tracing::info!(
                            "OIDC public client: no OIDC_CLIENT_SECRET set — the code \
                             exchange relies on PKCE S256"
                        );
                    }
                    service = service.with_oidc(Arc::new(client));
                }
                Err(e) => {
                    let reason: Arc<str> = format!(
                        "OIDC discovery failed for {}: {e} — login stays unavailable \
                         until the provider is reachable and the backend restarts",
                        config.issuer
                    )
                    .into();
                    tracing::warn!("{reason}");
                    service = service.with_oidc_unavailable(reason);
                }
            }
        }
        // `OIDC_ISSUER_URL` is set but empty — the only incomplete case
        // left now that client id, secret, and redirect URI all have
        // defaults.
        Some(_) => {
            let reason: Arc<str> = format!(
                "incomplete OIDC configuration — OIDC_ISSUER_URL must be a non-empty \
                 issuer URL (client id defaults to '{}', redirect URI defaults to '{}')",
                crate::config::DEFAULT_OIDC_CLIENT_ID,
                crate::config::DEFAULT_OIDC_REDIRECT_URI
            )
            .into();
            tracing::warn!("{reason}");
            service = service.with_oidc_unavailable(reason);
        }
        None => {
            tracing::info!(
                "no OIDC issuer configured (OIDC_ISSUER_URL unset) — anonymous \
                 viewer only; POST /api/auth/login will return 503"
            );
        }
    }
    Ok(service)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::pending_auth::PendingAuthorization;
    use openidconnect::Nonce;
    use openidconnect::PkceCodeVerifier;

    fn settings() -> AuthSettings {
        AuthSettings::development().with_jwt_secret("test-secret-32-bytes-long!!!!")
    }

    fn service() -> AuthService {
        AuthService::new(settings())
    }

    #[test]
    fn issue_and_authenticate_roundtrip() {
        let service = service();
        let issued = service.issue_token("alice", Role::Admin, None).unwrap();

        let rt = tokio::runtime::Runtime::new().unwrap();
        let identity = rt
            .block_on(service.authenticate(&issued.access_token))
            .unwrap();

        assert!(identity.is_authenticated());
        assert_eq!(identity.actor(), "alice");
        assert_eq!(identity.role(), Role::Admin);
        assert_eq!(identity.session_id(), Some(issued.session_id.as_str()));
    }

    #[test]
    fn anonymous_identity_is_read_only() {
        let identity = AuthIdentity::anonymous();
        assert!(!identity.is_authenticated());
        assert_eq!(identity.actor(), "anonymous");
        assert_eq!(identity.role(), Role::Viewer);
        assert_eq!(identity.session_id(), None);
    }

    #[tokio::test]
    async fn revoked_session_is_rejected() {
        let service = service();
        let issued = service.issue_token("bob", Role::Viewer, None).unwrap();

        service.revoke_session(&issued.session_id).await;

        let err = service
            .authenticate(&issued.access_token)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("revoked"));
    }

    #[tokio::test]
    async fn refresh_rotates_session_id_and_kills_old_token() {
        let service = service();
        let first = service.issue_token("carol", Role::Admin, None).unwrap();

        let identity = service.authenticate(&first.access_token).await.unwrap();
        let second = service.refresh_session(&identity).await.unwrap();

        assert_ne!(first.session_id, second.session_id);
        assert_eq!(identity.actor(), "carol");

        let err = service.authenticate(&first.access_token).await.unwrap_err();
        assert!(err.to_string().contains("revoked"));

        let refreshed = service.authenticate(&second.access_token).await.unwrap();
        assert_eq!(refreshed.role(), Role::Admin);
    }

    #[tokio::test]
    async fn refresh_preserves_role_and_tenant() {
        let service = service();
        let first = service
            .issue_token("dave", Role::Viewer, Some("tenant-7"))
            .unwrap();

        let identity = service.authenticate(&first.access_token).await.unwrap();
        let second = service.refresh_session(&identity).await.unwrap();

        let refreshed = service.authenticate(&second.access_token).await.unwrap();
        assert_eq!(refreshed.role(), Role::Viewer);
        assert_eq!(refreshed.claims().tenant_id.as_deref(), Some("tenant-7"));
    }

    #[tokio::test]
    async fn try_authenticate_returns_none_for_garbage() {
        let service = service();
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            axum::http::HeaderValue::from_static("Bearer not-a-jwt"),
        );
        assert!(service.try_authenticate(&headers).await.is_none());
    }

    #[tokio::test]
    async fn begin_login_without_oidc_returns_service_unavailable() {
        let service = service();
        let err = service.begin_login().await.unwrap_err();
        assert!(matches!(err, AppError::ServiceUnavailable(_)));
        assert!(
            err.to_string().contains("no OIDC provider configured"),
            "message should name the missing configuration: {err}"
        );
        assert!(
            err.to_string().contains("OIDC_ISSUER_URL"),
            "message should name the env var to set: {err}"
        );
    }

    #[tokio::test]
    async fn begin_login_reports_discovery_failure_reason() {
        let service = service().with_oidc_unavailable(
            "OIDC discovery failed for https://idp.example.com: connection refused",
        );
        let err = service.begin_login().await.unwrap_err();
        assert!(matches!(err, AppError::ServiceUnavailable(_)));
        assert!(err.to_string().contains("discovery failed"));
        assert!(err.to_string().contains("idp.example.com"));
        assert!(!service.has_oidc());
    }

    #[tokio::test]
    async fn complete_login_without_oidc_returns_service_unavailable() {
        let service = service();
        // A state that the login flow actually issued.
        service
            .pending
            .insert(PendingAuthorization {
                state: "issued-state".to_string(),
                nonce: Nonce::new("nonce".to_string()),
                pkce_verifier: PkceCodeVerifier::new("verifier".to_string()),
            })
            .await;

        let err = service
            .complete_login("code", "issued-state")
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::ServiceUnavailable(_)));
    }

    #[tokio::test]
    async fn complete_login_rejects_unknown_state() {
        let service = service();
        let err = service.complete_login("code", "bogus").await.unwrap_err();
        assert!(matches!(err, AppError::BadRequest(_)));
    }

    #[tokio::test]
    async fn complete_login_rejects_consumed_state() {
        let service = service();
        service
            .pending
            .insert(PendingAuthorization {
                state: "issued-state".to_string(),
                nonce: Nonce::new("nonce".to_string()),
                pkce_verifier: PkceCodeVerifier::new("verifier".to_string()),
            })
            .await;

        // First attempt fails on the missing OIDC provider but still
        // consumes the state...
        let _ = service.complete_login("code", "issued-state").await;
        // ... so a replay of the same state is rejected as invalid.
        let err = service
            .complete_login("code", "issued-state")
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::BadRequest(_)));
    }

    #[test]
    fn issued_tokens_carry_default_tenant() {
        let service = service();
        let issued = service.issue_token("erin", Role::Viewer, None).unwrap();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let identity = rt
            .block_on(service.authenticate(&issued.access_token))
            .unwrap();
        assert_eq!(
            identity.claims().tenant_id.as_deref(),
            Some(DEFAULT_TENANT_ID)
        );
    }

    #[test]
    fn bearer_token_extracts_value() {
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            axum::http::HeaderValue::from_static("Bearer abc"),
        );
        assert_eq!(bearer_token(&headers), Some("abc"));
    }

    #[test]
    fn bearer_token_missing_header() {
        assert_eq!(bearer_token(&HeaderMap::new()), None);
    }

    #[test]
    fn env_flag_parses_common_forms() {
        std::env::set_var("TEST_AUTH_FLAG_A", "TRUE");
        std::env::set_var("TEST_AUTH_FLAG_B", "0");
        assert!(env_flag("TEST_AUTH_FLAG_A", false));
        assert!(!env_flag("TEST_AUTH_FLAG_B", true));
        assert!(env_flag("TEST_AUTH_FLAG_UNSET", true));
        std::env::remove_var("TEST_AUTH_FLAG_A");
        std::env::remove_var("TEST_AUTH_FLAG_B");
    }

    #[test]
    fn ephemeral_secrets_differ_per_call() {
        assert_ne!(ephemeral_secret(), ephemeral_secret());
    }
}
