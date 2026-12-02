use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Top-level application configuration.
#[derive(Debug, Deserialize)]
pub struct AppConfig {
    pub server: ServerConfig,
    pub keylime: KeylimeConfig,
    pub database: DatabaseConfig,
    pub cache: CacheConfig,
    pub auth: AuthConfig,
    pub audit: AuditConfig,
    #[serde(default)]
    pub integrations: IntegrationsConfig,
    #[serde(default)]
    pub ssh: SshConfig,
}

#[derive(Debug, Deserialize)]
pub struct ServerConfig {
    #[serde(default = "default_host")]
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct KeylimeConfig {
    pub verifier_url: String,
    pub registrar_url: String,
    pub mtls: Option<MtlsConfig>,
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
    #[serde(default = "default_observation_interval_secs")]
    pub observation_interval_secs: u64,
    #[serde(default)]
    pub circuit_breaker: CircuitBreakerConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MtlsConfig {
    pub cert: PathBuf,
    /// Path to private key or HSM/Vault URI (SR-005, SR-006).
    pub key: String,
    pub ca_cert: PathBuf,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CircuitBreakerConfig {
    #[serde(default = "default_failure_threshold")]
    pub failure_threshold: u32,
    #[serde(default = "default_reset_timeout_secs")]
    pub reset_timeout_secs: u64,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            failure_threshold: default_failure_threshold(),
            reset_timeout_secs: default_reset_timeout_secs(),
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct DatabaseConfig {
    pub url: String,
    #[serde(default = "default_pool_size")]
    pub pool_size: u32,
    #[serde(default = "default_connect_timeout_secs")]
    pub connect_timeout_secs: u64,
}

#[derive(Debug, Deserialize)]
pub struct CacheConfig {
    pub redis_url: String,
    #[serde(default = "default_ttl_agent_list")]
    pub ttl_agent_list_secs: u64,
    #[serde(default = "default_ttl_agent_detail")]
    pub ttl_agent_detail_secs: u64,
    #[serde(default = "default_ttl_policies")]
    pub ttl_policies_secs: u64,
    #[serde(default = "default_ttl_certs")]
    pub ttl_certs_secs: u64,
}

impl CacheConfig {
    pub fn with_url(redis_url: String) -> Self {
        Self {
            redis_url,
            ttl_agent_list_secs: default_ttl_agent_list(),
            ttl_agent_detail_secs: default_ttl_agent_detail(),
            ttl_policies_secs: default_ttl_policies(),
            ttl_certs_secs: default_ttl_certs(),
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct AuthConfig {
    pub oidc: OidcConfig,
    pub jwt_secret: String,
    #[serde(default = "default_session_timeout_secs")]
    pub session_timeout_secs: u64,
    #[serde(default = "default_true")]
    pub mfa_required_for_admin: bool,
    /// When true, unauthenticated requests get the read-only Viewer role
    /// (SR-001, anonymous viewer mode).
    #[serde(default = "default_true")]
    pub anonymous_viewer: bool,
    /// How OIDC claims map to dashboard roles (SDD 3.5.3, IR-024).
    #[serde(default)]
    pub role_mapping: RoleMappingMode,
    /// Which ID-token claim carries the MFA signal (SR-002).
    #[serde(default)]
    pub mfa_claim: MfaClaimConfig,
}

#[derive(Debug, Deserialize)]
pub struct OidcConfig {
    pub issuer: String,
    /// Client id sent in every authorization request. Defaults to the
    /// dashboard's conventional registration name.
    #[serde(default = "default_oidc_client_id")]
    pub client_id: String,
    /// Empty for a public client: the code exchange is protected by
    /// PKCE S256 instead of a shared secret (RFC 7636).
    #[serde(default)]
    pub client_secret: String,
    #[serde(default = "default_oidc_redirect_uri")]
    pub redirect_uri: String,
}

/// The client name this dashboard registers with the IdP. Convention, not
/// a secret: the IdP must have a client with this id (public access type,
/// the dashboard's redirect URI, PKCE enabled) unless `OIDC_CLIENT_ID`
/// says otherwise.
pub const DEFAULT_OIDC_CLIENT_ID: &str = "keylime-dashboard";

/// Where the IdP sends the user back after login: the SPA callback route.
/// The default matches a local Vite dev server; a deployment behind
/// another origin must set `OIDC_REDIRECT_URI` (and register it on the
/// IdP client, which rejects unknown redirect URIs).
pub const DEFAULT_OIDC_REDIRECT_URI: &str = "http://localhost:5173/auth/callback";

fn default_oidc_client_id() -> String {
    DEFAULT_OIDC_CLIENT_ID.to_string()
}

fn default_oidc_redirect_uri() -> String {
    DEFAULT_OIDC_REDIRECT_URI.to_string()
}

impl OidcConfig {
    /// OIDC settings from `OIDC_ISSUER_URL` — the only required variable.
    /// `OIDC_CLIENT_ID` (default `keylime-dashboard`), `OIDC_CLIENT_SECRET`
    /// (empty = public client with PKCE), and `OIDC_REDIRECT_URI`
    /// (default = local SPA callback route) are all optional.
    ///
    /// Returns `None` when no issuer is configured.
    pub fn from_env() -> Option<Self> {
        let issuer = std::env::var("OIDC_ISSUER_URL").ok()?;
        Some(Self {
            issuer,
            client_id: std::env::var("OIDC_CLIENT_ID")
                .ok()
                .filter(|id| !id.is_empty())
                .unwrap_or_else(default_oidc_client_id),
            client_secret: std::env::var("OIDC_CLIENT_SECRET").unwrap_or_default(),
            redirect_uri: std::env::var("OIDC_REDIRECT_URI")
                .ok()
                .filter(|uri| !uri.is_empty())
                .unwrap_or_else(default_oidc_redirect_uri),
        })
    }

    /// Whether every field required for the authorization-code flow is set.
    /// Only the issuer is mandatory: the client id, secret (public client),
    /// and redirect URI all have defaults.
    pub fn is_complete(&self) -> bool {
        !self.issuer.is_empty()
    }

    /// Whether this is a public client (no shared secret; PKCE only).
    pub fn is_public_client(&self) -> bool {
        self.client_secret.is_empty()
    }
}

/// How OIDC claims are translated into dashboard roles (SDD 3.5.3).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoleMappingMode {
    /// Bootstrap mapping: authenticated + MFA claim -> Admin,
    /// authenticated without MFA -> Viewer. Operator is reserved and never
    /// assigned (IR-024).
    #[default]
    Bootstrap,
    /// IdP group-to-role assignment. Not implemented yet; until it lands,
    /// no mapping grants privileged roles.
    Groups,
}

/// The ID-token claim that signals completed MFA and the values that count
/// as "MFA done" (SR-002). Red Hat SSO / Keycloak exposes `acr = "1"`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MfaClaimConfig {
    #[serde(default = "default_mfa_claim")]
    pub claim: String,
    #[serde(default = "default_mfa_values")]
    pub accepted_values: Vec<String>,
}

impl Default for MfaClaimConfig {
    fn default() -> Self {
        Self {
            claim: default_mfa_claim(),
            accepted_values: default_mfa_values(),
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct AuditConfig {
    #[serde(default = "default_retention_days")]
    pub log_retention_days: u32,
    #[serde(default = "default_hash_algorithm")]
    pub hash_algorithm: String,
    pub rfc3161_timestamp_url: Option<String>,
    pub rekor_url: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct IntegrationsConfig {
    #[serde(default)]
    pub siem: SiemConfig,
    pub slack_webhook_url: Option<String>,
    pub email: Option<EmailConfig>,
}

#[derive(Debug, Default, Deserialize)]
pub struct SiemConfig {
    pub syslog_endpoint: Option<String>,
    pub splunk_hec_endpoint: Option<String>,
    pub splunk_token: Option<String>,
    #[serde(default = "default_true")]
    pub prometheus_enabled: bool,
}

#[derive(Debug, Deserialize)]
pub struct EmailConfig {
    pub smtp_host: String,
    pub smtp_port: u16,
}

/// SSH connectivity configuration for the topology view (FR-086).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_ssh_port")]
    pub default_port: u16,
    #[serde(default)]
    pub ports: HashMap<String, u16>,
}

impl Default for SshConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            default_port: default_ssh_port(),
            ports: HashMap::new(),
        }
    }
}

// Defaults

fn default_host() -> String {
    "0.0.0.0".to_string()
}
fn default_port() -> u16 {
    8080
}
fn default_timeout_secs() -> u64 {
    30
}
fn default_failure_threshold() -> u32 {
    5
}
fn default_reset_timeout_secs() -> u64 {
    60
}
fn default_pool_size() -> u32 {
    20
}
fn default_connect_timeout_secs() -> u64 {
    5
}
fn default_ttl_agent_list() -> u64 {
    10
}
fn default_ttl_agent_detail() -> u64 {
    30
}
fn default_ttl_policies() -> u64 {
    60
}
fn default_ttl_certs() -> u64 {
    300
}
fn default_session_timeout_secs() -> u64 {
    900
}
fn default_true() -> bool {
    true
}
fn default_retention_days() -> u32 {
    365
}
fn default_hash_algorithm() -> String {
    "sha256".to_string()
}
fn default_observation_interval_secs() -> u64 {
    30
}
fn default_ssh_port() -> u16 {
    22
}
fn default_mfa_claim() -> String {
    "acr".to_string()
}
fn default_mfa_values() -> Vec<String> {
    vec!["1".to_string()]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn issuer_only_config() -> OidcConfig {
        OidcConfig {
            issuer: "https://sso.example.com/realms/dashboard".to_string(),
            client_id: default_oidc_client_id(),
            client_secret: String::new(),
            redirect_uri: default_oidc_redirect_uri(),
        }
    }

    #[test]
    fn issuer_only_config_is_complete_public_client() {
        let config = issuer_only_config();
        assert!(config.is_complete());
        assert!(config.is_public_client());
    }

    #[test]
    fn confidential_client_is_not_public() {
        let mut config = issuer_only_config();
        config.client_secret = "shared-secret".to_string();
        assert!(!config.is_public_client());
    }

    #[test]
    fn empty_issuer_is_incomplete() {
        let mut config = issuer_only_config();
        config.issuer = String::new();
        assert!(!config.is_complete());
    }

    #[test]
    fn client_id_defaults_to_keylime_dashboard() {
        assert_eq!(default_oidc_client_id(), "keylime-dashboard");
    }

    #[test]
    fn redirect_uri_defaults_to_local_spa_callback() {
        assert_eq!(
            default_oidc_redirect_uri(),
            "http://localhost:5173/auth/callback"
        );
    }

    #[test]
    fn toml_config_defaults_client_id_secret_and_redirect_uri() {
        let config: OidcConfig = toml::from_str(r#"issuer = "https://idp.example.com""#).unwrap();
        assert_eq!(config.client_id, "keylime-dashboard");
        assert_eq!(config.redirect_uri, "http://localhost:5173/auth/callback");
        assert!(config.is_public_client());
        assert!(config.is_complete());
    }
}
