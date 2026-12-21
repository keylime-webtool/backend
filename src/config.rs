use std::collections::HashMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::models::alert::AlertSeverity;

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

#[derive(Debug, Clone, Deserialize)]
pub struct SiemConfig {
    pub syslog_endpoint: Option<String>,
    pub splunk_hec_endpoint: Option<String>,
    pub splunk_token: Option<String>,
    #[serde(default = "default_true")]
    pub prometheus_enabled: bool,
}

impl Default for SiemConfig {
    fn default() -> Self {
        Self {
            syslog_endpoint: None,
            splunk_hec_endpoint: None,
            splunk_token: None,
            prometheus_enabled: default_true(),
        }
    }
}

/// Environment variables read by `SiemConfig::from_env`.
pub const SIEM_SYSLOG_ENDPOINT_ENV: &str = "SIEM_SYSLOG_ENDPOINT";
pub const SIEM_SPLUNK_HEC_ENDPOINT_ENV: &str = "SIEM_SPLUNK_HEC_ENDPOINT";
pub const SIEM_SPLUNK_TOKEN_ENV: &str = "SIEM_SPLUNK_TOKEN";
pub const SIEM_PROMETHEUS_ENABLED_ENV: &str = "SIEM_PROMETHEUS_ENABLED";

impl SiemConfig {
    /// SIEM settings from the environment, following the
    /// `OidcConfig::from_env` convention. Only the Prometheus scrape
    /// endpoint has an effect today (FR-063); the syslog and Splunk
    /// endpoints configure the status report until forwarding ships.
    pub fn from_env() -> Self {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    /// Testable core of `from_env`: the lookup closure abstracts over
    /// the process environment so tests need no global env mutation.
    fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Self {
        Self {
            syslog_endpoint: non_empty(lookup(SIEM_SYSLOG_ENDPOINT_ENV)),
            splunk_hec_endpoint: non_empty(lookup(SIEM_SPLUNK_HEC_ENDPOINT_ENV)),
            splunk_token: non_empty(lookup(SIEM_SPLUNK_TOKEN_ENV)),
            prometheus_enabled: lookup(SIEM_PROMETHEUS_ENABLED_ENV)
                .and_then(|value| value.to_ascii_lowercase().parse::<bool>().ok())
                .unwrap_or(true),
        }
    }
}

fn non_empty(value: Option<String>) -> Option<String> {
    value.filter(|v| !v.is_empty())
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

/// Keylime revocation-notification ingestion settings (FR-096/097,
/// SR-031). Resolved from the persisted settings file's
/// `[notifications]` section, with environment variables filling any
/// gaps (see `override_from_env`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NotificationsConfig {
    /// Master switch for the ingestion pipeline (both channels).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Verifier ZeroMQ PUB endpoint to subscribe to.
    #[serde(default = "default_zeromq_url")]
    pub zeromq_url: String,
    /// PEM file (X.509 certificate or public key) holding the RSA
    /// public key notifications must be signed with (SR-031).
    #[serde(default)]
    pub revocation_cert: Option<PathBuf>,
    /// Whether the webhook receiver route is served (FR-097).
    #[serde(default = "default_true")]
    pub webhook_receiver_enabled: bool,
    /// Dev-only escape hatch: accept notifications without a valid
    /// signature. Records are still marked `signature_valid: false`.
    #[serde(default)]
    pub allow_unsigned: bool,
    /// Administrator overrides for the FR-098 severity mapping
    /// (Keylime label → dashboard severity).
    #[serde(default)]
    pub severity_overrides: HashMap<String, AlertSeverity>,
}

impl Default for NotificationsConfig {
    fn default() -> Self {
        Self {
            enabled: default_true(),
            zeromq_url: default_zeromq_url(),
            revocation_cert: None,
            webhook_receiver_enabled: default_true(),
            allow_unsigned: false,
            severity_overrides: HashMap::new(),
        }
    }
}

impl NotificationsConfig {
    /// Apply environment overrides for any variable that is set:
    /// `NOTIFICATIONS_ENABLED`, `NOTIFICATIONS_ZEROMQ_URL`,
    /// `NOTIFICATIONS_REVOCATION_CERT`,
    /// `NOTIFICATIONS_WEBHOOK_RECEIVER_ENABLED`, and
    /// `NOTIFICATIONS_ALLOW_UNSIGNED`.
    pub fn override_from_env(mut self) -> Self {
        if let Ok(value) = std::env::var("NOTIFICATIONS_ENABLED") {
            self.enabled = env_flag_value(&value).unwrap_or(self.enabled);
        }
        if let Ok(value) = std::env::var("NOTIFICATIONS_ZEROMQ_URL") {
            if !value.is_empty() {
                self.zeromq_url = value;
            }
        }
        if let Ok(value) = std::env::var("NOTIFICATIONS_REVOCATION_CERT") {
            self.revocation_cert = if value.is_empty() {
                None
            } else {
                Some(PathBuf::from(value))
            };
        }
        if let Ok(value) = std::env::var("NOTIFICATIONS_WEBHOOK_RECEIVER_ENABLED") {
            self.webhook_receiver_enabled = env_flag_value(&value).unwrap_or(true);
        }
        if let Ok(value) = std::env::var("NOTIFICATIONS_ALLOW_UNSIGNED") {
            self.allow_unsigned = env_flag_value(&value).unwrap_or(false);
        }
        self
    }
}

/// Background Verifier/Registrar health-monitor settings (FR-046,
/// FR-049, FR-115). The monitor probes both Keylime services on an
/// interval and raises a CRITICAL `service_down` alert only after
/// `failure_threshold` consecutive failed probes, suppressing brief
/// restart blips; the first successful probe auto-resolves it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthMonitorConfig {
    /// Master switch for the health-monitor task.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Seconds between probe cycles.
    #[serde(default = "default_health_monitor_interval_secs")]
    pub interval_secs: u64,
    /// Consecutive failed probes required before a service is
    /// declared down (edge trigger; recovery needs one success).
    #[serde(default = "default_health_monitor_failure_threshold")]
    pub failure_threshold: u32,
}

impl Default for HealthMonitorConfig {
    fn default() -> Self {
        Self {
            enabled: default_true(),
            interval_secs: default_health_monitor_interval_secs(),
            failure_threshold: default_health_monitor_failure_threshold(),
        }
    }
}

/// Environment variables read by `HealthMonitorConfig::from_env`.
pub const HEALTH_MONITOR_ENABLED_ENV: &str = "HEALTH_MONITOR_ENABLED";
pub const HEALTH_MONITOR_INTERVAL_SECS_ENV: &str = "HEALTH_MONITOR_INTERVAL_SECS";
pub const HEALTH_MONITOR_FAILURE_THRESHOLD_ENV: &str = "HEALTH_MONITOR_FAILURE_THRESHOLD";

impl HealthMonitorConfig {
    /// Health-monitor settings from the environment, following the
    /// `SiemConfig::from_env` convention. Unset, unparsable, or zero
    /// numeric values fall back to the defaults (a zero interval
    /// would busy-loop the probe task).
    pub fn from_env() -> Self {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    /// Testable core of `from_env`: the lookup closure abstracts over
    /// the process environment so tests need no global env mutation.
    fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Self {
        Self {
            enabled: lookup(HEALTH_MONITOR_ENABLED_ENV)
                .and_then(|value| env_flag_value(&value))
                .unwrap_or(true),
            interval_secs: lookup(HEALTH_MONITOR_INTERVAL_SECS_ENV)
                .and_then(|value| value.parse::<u64>().ok())
                .filter(|value| *value > 0)
                .unwrap_or_else(default_health_monitor_interval_secs),
            failure_threshold: lookup(HEALTH_MONITOR_FAILURE_THRESHOLD_ENV)
                .and_then(|value| value.parse::<u32>().ok())
                .filter(|value| *value > 0)
                .unwrap_or_else(default_health_monitor_failure_threshold),
        }
    }
}

/// Consecutive-attestation-failure alert settings (FR-011/047).
/// The observation loop raises a WARNING `attestation_failure`
/// alert when an agent's verifier-reported consecutive failure
/// count reaches `failure_threshold`, and auto-resolves it when
/// the count drops back below (agent attested successfully again).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttestationAlertConfig {
    /// Master switch for consecutive-failure alerts.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Consecutive failures at/above which the alert is raised.
    #[serde(default = "default_attestation_alert_failure_threshold")]
    pub failure_threshold: u32,
}

impl Default for AttestationAlertConfig {
    fn default() -> Self {
        Self {
            enabled: default_true(),
            failure_threshold: default_attestation_alert_failure_threshold(),
        }
    }
}

/// Environment variables read by `AttestationAlertConfig::from_env`.
pub const ATTESTATION_ALERT_ENABLED_ENV: &str = "ATTESTATION_ALERT_ENABLED";
pub const ATTESTATION_ALERT_FAILURE_THRESHOLD_ENV: &str = "ATTESTATION_ALERT_FAILURE_THRESHOLD";

impl AttestationAlertConfig {
    /// Attestation-alert settings from the environment, following
    /// the `HealthMonitorConfig::from_env` convention. Unset,
    /// unparsable, or zero numeric values fall back to the defaults.
    pub fn from_env() -> Self {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    /// Testable core of `from_env`: the lookup closure abstracts over
    /// the process environment so tests need no global env mutation.
    fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Self {
        Self {
            enabled: lookup(ATTESTATION_ALERT_ENABLED_ENV)
                .and_then(|value| env_flag_value(&value))
                .unwrap_or(true),
            failure_threshold: lookup(ATTESTATION_ALERT_FAILURE_THRESHOLD_ENV)
                .and_then(|value| value.parse::<u32>().ok())
                .filter(|value| *value > 0)
                .unwrap_or_else(default_attestation_alert_failure_threshold),
        }
    }
}

fn env_flag_value(raw: &str) -> Option<bool> {
    match raw.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Some(true),
        "false" | "0" | "no" | "off" => Some(false),
        _ => None,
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
fn default_health_monitor_interval_secs() -> u64 {
    15
}
fn default_health_monitor_failure_threshold() -> u32 {
    3
}
fn default_attestation_alert_failure_threshold() -> u32 {
    3
}
fn default_ssh_port() -> u16 {
    22
}
fn default_zeromq_url() -> String {
    "tcp://127.0.0.1:8992".to_string()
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

    #[test]
    fn notifications_config_defaults() {
        let config = NotificationsConfig::default();
        assert!(config.enabled);
        assert_eq!(config.zeromq_url, "tcp://127.0.0.1:8992");
        assert!(config.revocation_cert.is_none());
        assert!(config.webhook_receiver_enabled);
        assert!(!config.allow_unsigned);
        assert!(config.severity_overrides.is_empty());
    }

    #[test]
    fn notifications_config_deserializes_toml_section() {
        let raw = r#"
            enabled = true
            zeromq_url = "tcp://10.0.0.5:8992"
            revocation_cert = "/etc/keylime/revocation_cert.pem"
            webhook_receiver_enabled = false
            allow_unsigned = false

            [severity_overrides]
            notice = "info"
            warning = "critical"
        "#;
        let config: NotificationsConfig = toml::from_str(raw).unwrap();
        assert_eq!(config.zeromq_url, "tcp://10.0.0.5:8992");
        assert_eq!(
            config.revocation_cert,
            Some(PathBuf::from("/etc/keylime/revocation_cert.pem"))
        );
        assert!(!config.webhook_receiver_enabled);
        assert_eq!(
            config.severity_overrides.get("warning"),
            Some(&AlertSeverity::Critical)
        );
    }

    #[test]
    fn notifications_config_partial_toml_uses_defaults() {
        let config: NotificationsConfig = toml::from_str("").unwrap();
        assert!(config.enabled);
        assert_eq!(config.zeromq_url, "tcp://127.0.0.1:8992");
        assert!(!config.allow_unsigned);
    }

    #[test]
    fn siem_config_defaults_enable_prometheus() {
        let config = SiemConfig::default();
        assert!(config.prometheus_enabled);
        assert!(config.syslog_endpoint.is_none());
        assert!(config.splunk_hec_endpoint.is_none());
        assert!(config.splunk_token.is_none());
    }

    #[test]
    fn siem_config_empty_toml_enables_prometheus() {
        let config: SiemConfig = toml::from_str("").unwrap();
        assert!(config.prometheus_enabled);
    }

    #[test]
    fn siem_config_from_lookup_reads_all_fields() {
        let config = SiemConfig::from_lookup(|key| match key {
            "SIEM_SYSLOG_ENDPOINT" => Some("tcp://siem.example.com:514".into()),
            "SIEM_SPLUNK_HEC_ENDPOINT" => Some("https://splunk.example.com:8088".into()),
            "SIEM_SPLUNK_TOKEN" => Some("splunk-secret".into()),
            "SIEM_PROMETHEUS_ENABLED" => Some("true".into()),
            _ => None,
        });
        assert_eq!(
            config.syslog_endpoint.as_deref(),
            Some("tcp://siem.example.com:514")
        );
        assert_eq!(
            config.splunk_hec_endpoint.as_deref(),
            Some("https://splunk.example.com:8088")
        );
        assert_eq!(config.splunk_token.as_deref(), Some("splunk-secret"));
        assert!(config.prometheus_enabled);
    }

    #[test]
    fn siem_config_from_lookup_defaults_when_unset() {
        let config = SiemConfig::from_lookup(|_| None);
        assert!(config.syslog_endpoint.is_none());
        assert!(config.splunk_hec_endpoint.is_none());
        assert!(config.splunk_token.is_none());
        assert!(config.prometheus_enabled);
    }

    #[test]
    fn siem_config_from_lookup_can_disable_prometheus() {
        for value in ["false", "FALSE", "False"] {
            let config = SiemConfig::from_lookup(|_| Some(value.to_string()));
            assert!(!config.prometheus_enabled, "value {value} must disable");
        }
    }

    #[test]
    fn siem_config_from_lookup_ignores_blank_endpoints() {
        let config = SiemConfig::from_lookup(|_| Some(String::new()));
        assert!(config.syslog_endpoint.is_none());
        assert!(config.splunk_hec_endpoint.is_none());
        assert!(config.splunk_token.is_none());
    }

    #[test]
    fn siem_config_from_lookup_invalid_flag_falls_back_to_enabled() {
        let config = SiemConfig::from_lookup(|_| Some("yes-please".into()));
        assert!(config.prometheus_enabled);
    }

    #[test]
    fn health_monitor_config_defaults() {
        let config = HealthMonitorConfig::default();
        assert!(config.enabled);
        assert_eq!(config.interval_secs, 15);
        assert_eq!(config.failure_threshold, 3);
    }

    #[test]
    fn health_monitor_config_empty_toml_uses_defaults() {
        let config: HealthMonitorConfig = toml::from_str("").unwrap();
        assert!(config.enabled);
        assert_eq!(config.interval_secs, 15);
        assert_eq!(config.failure_threshold, 3);
    }

    #[test]
    fn health_monitor_config_from_lookup_reads_all_fields() {
        let config = HealthMonitorConfig::from_lookup(|key| match key {
            "HEALTH_MONITOR_ENABLED" => Some("false".into()),
            "HEALTH_MONITOR_INTERVAL_SECS" => Some("5".into()),
            "HEALTH_MONITOR_FAILURE_THRESHOLD" => Some("2".into()),
            _ => None,
        });
        assert!(!config.enabled);
        assert_eq!(config.interval_secs, 5);
        assert_eq!(config.failure_threshold, 2);
    }

    #[test]
    fn health_monitor_config_from_lookup_defaults_when_unset() {
        let config = HealthMonitorConfig::from_lookup(|_| None);
        assert!(config.enabled);
        assert_eq!(config.interval_secs, 15);
        assert_eq!(config.failure_threshold, 3);
    }

    #[test]
    fn health_monitor_config_from_lookup_rejects_zero_and_invalid_numbers() {
        let config = HealthMonitorConfig::from_lookup(|key| match key {
            "HEALTH_MONITOR_INTERVAL_SECS" => Some("0".into()),
            "HEALTH_MONITOR_FAILURE_THRESHOLD" => Some("not-a-number".into()),
            _ => None,
        });
        assert_eq!(config.interval_secs, 15);
        assert_eq!(config.failure_threshold, 3);
    }

    #[test]
    fn health_monitor_config_from_lookup_accepts_flag_spellings() {
        for value in ["0", "no", "off"] {
            let config = HealthMonitorConfig::from_lookup(|_| Some(value.to_string()));
            assert!(!config.enabled, "value {value} must disable");
        }
    }
}
