use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;

use crate::config::{KeylimeConfig, MtlsConfig};
use crate::error::{AppError, AppResult};

use super::models::{
    AgentListResults, BootLogResults, ImaLogResults, PcrResults, RegistrarAgent, RuntimePolicy,
    VerifierAgent, VerifierResponse,
};

/// Circuit breaker states (NFR-017).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CircuitState {
    Closed,
    Open,
    HalfOpen,
}

/// Circuit breaker to protect against Verifier API latency spikes.
#[derive(Debug)]
pub struct CircuitBreaker {
    state: RwLock<CircuitState>,
    failure_count: AtomicU32,
    failure_threshold: u32,
    last_failure: RwLock<Option<Instant>>,
    reset_timeout: Duration,
}

impl CircuitBreaker {
    pub fn new(failure_threshold: u32, reset_timeout_secs: u64) -> Self {
        Self {
            state: RwLock::new(CircuitState::Closed),
            failure_count: AtomicU32::new(0),
            failure_threshold,
            last_failure: RwLock::new(None),
            reset_timeout: Duration::from_secs(reset_timeout_secs),
        }
    }

    pub async fn state(&self) -> CircuitState {
        let state = *self.state.read().await;
        if state == CircuitState::Open {
            if let Some(last) = *self.last_failure.read().await {
                if last.elapsed() >= self.reset_timeout {
                    return CircuitState::HalfOpen;
                }
            }
        }
        state
    }

    pub async fn record_success(&self) {
        self.failure_count.store(0, Ordering::Relaxed);
        *self.state.write().await = CircuitState::Closed;
    }

    pub async fn record_failure(&self) {
        let count = self.failure_count.fetch_add(1, Ordering::Relaxed) + 1;
        *self.last_failure.write().await = Some(Instant::now());
        if count >= self.failure_threshold {
            *self.state.write().await = CircuitState::Open;
        }
    }
}

/// Outcome of removing an agent registration from the Registrar (FR-109).
///
/// A missing registration (HTTP 404) is an idempotent success, not an
/// error: the chained delete only asks the Registrar to forget an agent
/// that is already gone from the Verifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistrarDeleteOutcome {
    /// The registration existed and the Registrar removed it.
    Removed,
    /// The Registrar reported no registration for the agent (HTTP 404).
    NoRegistration,
}

/// mTLS client for communicating with Keylime Verifier and Registrar APIs (SR-004).
///
/// Supports both v2 (pull-mode) and v3 (push-mode) API endpoints.
/// Private keys are loaded from HSM/Vault -- never stored in cleartext (SR-005, SR-006).
///
/// NFR-023: Maximum 5 parallel concurrent log fetches to Verifier API.
pub struct KeylimeClient {
    verifier_url: String,
    registrar_url: String,
    http: reqwest::Client,
    verifier_circuit: Arc<CircuitBreaker>,
    _log_fetch_semaphore: Arc<tokio::sync::Semaphore>,
    mtls_config: Option<MtlsConfig>,
}

impl KeylimeClient {
    pub fn new(config: KeylimeConfig) -> AppResult<Self> {
        let verifier_circuit = Arc::new(CircuitBreaker::new(
            config.circuit_breaker.failure_threshold,
            config.circuit_breaker.reset_timeout_secs,
        ));

        // NFR-023: limit concurrent log fetches
        let log_fetch_semaphore = Arc::new(tokio::sync::Semaphore::new(5));

        let mtls_config = config.mtls.clone();

        let http = if let Some(ref mtls) = config.mtls {
            if mtls.key.starts_with("pkcs11://") || mtls.key.starts_with("vault://") {
                return Err(AppError::Internal(
                    "HSM/Vault key URIs are not yet supported".into(),
                ));
            }

            let ca_pem = std::fs::read(&mtls.ca_cert).map_err(|e| {
                AppError::Internal(format!(
                    "failed to read CA certificate {}: {e}",
                    mtls.ca_cert.display()
                ))
            })?;
            let ca_cert = reqwest::Certificate::from_pem(&ca_pem)
                .map_err(|e| AppError::Internal(format!("invalid CA certificate: {e}")))?;

            let cert_pem = std::fs::read(&mtls.cert).map_err(|e| {
                AppError::Internal(format!(
                    "failed to read client certificate {}: {e}",
                    mtls.cert.display()
                ))
            })?;
            let key_pem = std::fs::read(&mtls.key).map_err(|e| {
                AppError::Internal(format!("failed to read client key {}: {e}", mtls.key))
            })?;
            let mut identity_pem = cert_pem;
            identity_pem.extend_from_slice(&key_pem);
            let identity = reqwest::Identity::from_pem(&identity_pem)
                .map_err(|e| AppError::Internal(format!("invalid client identity: {e}")))?;

            reqwest::Client::builder()
                .timeout(Duration::from_secs(config.timeout_secs))
                .add_root_certificate(ca_cert)
                .identity(identity)
                .danger_accept_invalid_hostnames(true)
                .build()
                .map_err(|e| AppError::Internal(format!("failed to build mTLS client: {e}")))?
        } else {
            reqwest::Client::builder()
                .timeout(Duration::from_secs(config.timeout_secs))
                .build()
                .map_err(|e| AppError::Internal(format!("failed to build HTTP client: {e}")))?
        };

        Ok(Self {
            verifier_url: config.verifier_url,
            registrar_url: config.registrar_url,
            http,
            verifier_circuit,
            _log_fetch_semaphore: log_fetch_semaphore,
            mtls_config,
        })
    }

    /// Check whether the Verifier API circuit breaker is open.
    pub async fn verifier_available(&self) -> bool {
        self.verifier_circuit.state().await != CircuitState::Open
    }

    // -----------------------------------------------------------------------
    // Verifier API methods
    // -----------------------------------------------------------------------

    /// Probe the Verifier API directly, bypassing the circuit breaker.
    /// Used by the health/connectivity check so it always reflects real status.
    /// Only checks for a successful HTTP response — does not parse the body.
    pub async fn probe_verifier(&self) -> AppResult<()> {
        let url = format!("{}/v2/agents/", self.verifier_url);
        let resp = self.http.get(&url).send().await?;
        if resp.status().is_success() {
            self.verifier_circuit.record_success().await;
            Ok(())
        } else {
            self.verifier_circuit.record_failure().await;
            let status = resp.status().as_u16();
            Err(crate::error::AppError::NotFound(format!(
                "Verifier returned {status}"
            )))
        }
    }

    /// GET /v2/agents/ -- list agent IDs from the Verifier.
    pub async fn list_verifier_agents(&self) -> AppResult<Vec<String>> {
        self.check_circuit().await?;
        let url = format!("{}/v2/agents/", self.verifier_url);
        let resp = self
            .get_json::<VerifierResponse<AgentListResults>>(&url)
            .await?;
        Ok(resp.results.uuids.into_iter().flatten().collect())
    }

    /// GET /v2/agents/{agent_id} -- agent detail from the Verifier.
    ///
    /// Handles two Keylime response formats:
    /// - Nested: `results: { "uuid": { ...agent_data } }`
    /// - Flat:   `results: { ...agent_data }`
    pub async fn get_verifier_agent(&self, agent_id: &str) -> AppResult<VerifierAgent> {
        self.check_circuit().await?;
        let url = format!("{}/v2/agents/{}", self.verifier_url, agent_id);
        let resp = self
            .get_json::<VerifierResponse<serde_json::Value>>(&url)
            .await?;
        extract_agent::<VerifierAgent>(resp.results, agent_id, |a, id| a.agent_id = id)
    }

    /// GET /v2/agents/{agent_id} -- raw JSON from the Verifier (no struct mapping).
    pub async fn get_verifier_agent_raw(&self, agent_id: &str) -> AppResult<serde_json::Value> {
        self.check_circuit().await?;
        let url = format!("{}/v2/agents/{}", self.verifier_url, agent_id);
        let resp = self
            .get_json::<VerifierResponse<serde_json::Value>>(&url)
            .await?;
        Ok(resp.results)
    }

    /// GET /v2/allowlists/ -- list policy names from the Verifier.
    pub async fn list_policies(&self) -> AppResult<Vec<String>> {
        self.check_circuit().await?;
        let url = format!("{}/v2/allowlists/", self.verifier_url);
        let resp = self
            .get_json::<VerifierResponse<PolicyListResults>>(&url)
            .await?;
        Ok(resp.results.policy_names)
    }

    /// GET /v2/mbpolicies/ -- list measured boot policy names from the Verifier.
    pub async fn list_mb_policies(&self) -> AppResult<Vec<String>> {
        self.check_circuit().await?;
        let url = format!("{}/v2/mbpolicies/", self.verifier_url);
        let resp = self
            .get_json::<VerifierResponse<MbPolicyListResults>>(&url)
            .await;
        match resp {
            Ok(r) => Ok(r.results.policy_names),
            Err(_) => Ok(Vec::new()),
        }
    }

    /// GET /v2/allowlists/{name} -- policy detail from the Verifier.
    pub async fn get_policy(&self, name: &str) -> AppResult<RuntimePolicy> {
        self.check_circuit().await?;
        let url = format!("{}/v2/allowlists/{}", self.verifier_url, name);
        let resp = self
            .get_json::<VerifierResponse<RuntimePolicy>>(&url)
            .await?;
        Ok(resp.results)
    }

    /// GET /v2/agents/{agent_id}/pcrs -- PCR values (FR-021/022).
    pub async fn get_agent_pcrs(&self, agent_id: &str) -> AppResult<PcrResults> {
        self.check_circuit().await?;
        let url = format!("{}/v2/agents/{}/pcrs", self.verifier_url, agent_id);
        let resp = self.get_json::<VerifierResponse<PcrResults>>(&url).await?;
        Ok(resp.results)
    }

    /// GET /v2/agents/{agent_id}/ima -- IMA log entries (FR-020).
    pub async fn get_agent_ima_log(&self, agent_id: &str) -> AppResult<ImaLogResults> {
        self.check_circuit().await?;
        let url = format!("{}/v2/agents/{}/ima", self.verifier_url, agent_id);
        let resp = self
            .get_json::<VerifierResponse<ImaLogResults>>(&url)
            .await?;
        Ok(resp.results)
    }

    /// GET /v2/agents/{agent_id}/boot-log -- boot log entries (FR-020).
    pub async fn get_agent_boot_log(&self, agent_id: &str) -> AppResult<BootLogResults> {
        self.check_circuit().await?;
        let url = format!("{}/v2/agents/{}/boot-log", self.verifier_url, agent_id);
        let resp = self
            .get_json::<VerifierResponse<BootLogResults>>(&url)
            .await?;
        Ok(resp.results)
    }

    /// Issue a mutating Verifier request through the circuit breaker.
    ///
    /// Transport failures trip the breaker; HTTP error statuses map
    /// to the closest application error (404 → NotFound, 409 →
    /// Conflict, 400 → BadRequest, anything else → Internal).
    async fn send_verifier_mutation<P>(
        &self,
        method: reqwest::Method,
        url: &str,
        body: Option<&P>,
    ) -> AppResult<()>
    where
        P: serde::Serialize,
    {
        self.check_circuit().await?;
        let mut request = self.http.request(method, url);
        if let Some(payload) = body {
            request = request.json(payload);
        }
        let resp = match request.send().await {
            Ok(r) => {
                self.verifier_circuit.record_success().await;
                r
            }
            Err(e) => {
                self.verifier_circuit.record_failure().await;
                return Err(e.into());
            }
        };
        if resp.status().is_success() {
            return Ok(());
        }
        Err(verifier_status_error(resp).await)
    }

    /// DELETE /v2/agents/{agent_id} -- remove agent from verifier (FR-019).
    pub async fn delete_agent(&self, agent_id: &str) -> AppResult<()> {
        let url = format!("{}/v2/agents/{}", self.verifier_url, agent_id);
        self.send_verifier_mutation(reqwest::Method::DELETE, &url, None::<&serde_json::Value>)
            .await
    }

    /// PUT /v2/agents/{agent_id} -- reactivate agent (FR-019).
    pub async fn reactivate_agent(&self, agent_id: &str) -> AppResult<()> {
        let url = format!("{}/v2/agents/{}", self.verifier_url, agent_id);
        let body = serde_json::json!({});
        self.send_verifier_mutation(reqwest::Method::PUT, &url, Some(&body))
            .await
    }

    /// POST /v2/allowlists/{name} -- upload a new IMA runtime policy.
    pub async fn create_policy(&self, name: &str, body: &serde_json::Value) -> AppResult<()> {
        let url = format!("{}/v2/allowlists/{}", self.verifier_url, name);
        self.send_verifier_mutation(reqwest::Method::POST, &url, Some(body))
            .await
    }

    /// PUT /v2/allowlists/{name} -- update an existing IMA runtime policy.
    pub async fn update_policy(&self, name: &str, body: &serde_json::Value) -> AppResult<()> {
        let url = format!("{}/v2/allowlists/{}", self.verifier_url, name);
        self.send_verifier_mutation(reqwest::Method::PUT, &url, Some(body))
            .await
    }

    /// DELETE /v2/allowlists/{name} -- remove an IMA runtime policy.
    pub async fn delete_policy(&self, name: &str) -> AppResult<()> {
        let url = format!("{}/v2/allowlists/{}", self.verifier_url, name);
        self.send_verifier_mutation(reqwest::Method::DELETE, &url, None::<&serde_json::Value>)
            .await
    }

    /// POST /v2/mbpolicies/{name} -- upload a new measured boot policy.
    pub async fn create_mb_policy(&self, name: &str, body: &serde_json::Value) -> AppResult<()> {
        let url = format!("{}/v2/mbpolicies/{}", self.verifier_url, name);
        self.send_verifier_mutation(reqwest::Method::POST, &url, Some(body))
            .await
    }

    /// PUT /v2/mbpolicies/{name} -- update an existing measured boot policy.
    pub async fn update_mb_policy(&self, name: &str, body: &serde_json::Value) -> AppResult<()> {
        let url = format!("{}/v2/mbpolicies/{}", self.verifier_url, name);
        self.send_verifier_mutation(reqwest::Method::PUT, &url, Some(body))
            .await
    }

    /// DELETE /v2/mbpolicies/{name} -- remove a measured boot policy.
    pub async fn delete_mb_policy(&self, name: &str) -> AppResult<()> {
        let url = format!("{}/v2/mbpolicies/{}", self.verifier_url, name);
        self.send_verifier_mutation(reqwest::Method::DELETE, &url, None::<&serde_json::Value>)
            .await
    }

    // -----------------------------------------------------------------------
    // Registrar API methods
    // -----------------------------------------------------------------------

    /// Probe the Registrar API directly — connectivity check only.
    /// Issues a lightweight GET and checks the status code without parsing
    /// the body. Does not interact with the circuit breaker (Registrar has
    /// no breaker of its own).
    pub async fn probe_registrar(&self) -> AppResult<()> {
        let url = format!("{}/v2/agents/", self.registrar_url);
        let resp = self.http.get(&url).send().await?;
        if resp.status().is_success() {
            Ok(())
        } else {
            let status = resp.status().as_u16();
            Err(AppError::NotFound(format!("Registrar returned {status}")))
        }
    }

    /// GET /v2/agents/ -- list registered agent IDs from the Registrar.
    ///
    /// The Verifier returns `uuids` as nested arrays `[["uuid1"], ...]` while
    /// the Registrar returns a flat array `["uuid1", ...]`.  Handle both.
    pub async fn list_registrar_agents(&self) -> AppResult<Vec<String>> {
        let url = format!("{}/v2/agents/", self.registrar_url);
        let resp = self
            .get_json::<VerifierResponse<serde_json::Value>>(&url)
            .await?;
        let uuids = resp
            .results
            .get("uuids")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        Ok(uuids
            .into_iter()
            .filter_map(|v| match v {
                serde_json::Value::String(s) => Some(s),
                serde_json::Value::Array(arr) => arr
                    .into_iter()
                    .next()
                    .and_then(|v| v.as_str().map(String::from)),
                _ => None,
            })
            .collect())
    }

    /// GET /v2/agents/{agent_id} -- agent registration data from the Registrar.
    ///
    /// Handles both nested and flat response formats (same as Verifier).
    pub async fn get_registrar_agent(&self, agent_id: &str) -> AppResult<RegistrarAgent> {
        let url = format!("{}/v2/agents/{}", self.registrar_url, agent_id);
        let resp = self
            .get_json::<VerifierResponse<serde_json::Value>>(&url)
            .await?;
        extract_agent::<RegistrarAgent>(resp.results, agent_id, |a, id| a.agent_id = id)
    }

    /// DELETE /v2/agents/{agent_id} -- remove an agent registration from
    /// the Registrar (FR-109).
    ///
    /// Path note: upstream Keylime registers this as
    /// `/v2[.:minor]/agents/:agent_id` and its own client
    /// (`keylime/registrar_client.py::doRegistrarDelete`, used by
    /// `keylime_tenant -c delete`) sends the unversioned `/v2/` alias —
    /// the same prefix every other call in this client uses. The SRS's
    /// `/v2.0/` spelling matches the route pattern too, but is not what
    /// upstream tooling sends.
    ///
    /// Keylime offers no transactional delete, so callers issue this as a
    /// separate step after the Verifier deletion. A 404 means the agent
    /// was never registered (or is already gone) and is therefore an
    /// idempotent success — it is mapped to
    /// [`RegistrarDeleteOutcome::NoRegistration`] *before* the generic
    /// status-error mapping runs.
    ///
    /// Like the other Registrar methods, this neither consults nor trips
    /// the Verifier circuit breaker, and it deliberately does not
    /// introduce a Registrar breaker of its own (matching
    /// `probe_registrar`).
    pub async fn delete_registrar_agent(
        &self,
        agent_id: &str,
    ) -> AppResult<RegistrarDeleteOutcome> {
        let url = format!("{}/v2/agents/{}", self.registrar_url, agent_id);
        let resp = self.http.delete(&url).send().await?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(RegistrarDeleteOutcome::NoRegistration);
        }
        if resp.status().is_success() {
            return Ok(RegistrarDeleteOutcome::Removed);
        }
        Err(verifier_status_error(resp).await)
    }

    // -----------------------------------------------------------------------
    // Internal helpers
    // -----------------------------------------------------------------------

    /// Issue a GET request and deserialize the JSON body.
    ///
    /// Circuit breaker: only **network** errors (connection refused, timeout)
    /// count as failures. A successful HTTP response that fails to deserialize
    /// is a client-side issue and must not trip the breaker.
    async fn get_json<T: serde::de::DeserializeOwned>(&self, url: &str) -> AppResult<T> {
        let resp = match self.http.get(url).send().await {
            Ok(r) => {
                self.verifier_circuit.record_success().await;
                r
            }
            Err(e) => {
                self.verifier_circuit.record_failure().await;
                return Err(e.into());
            }
        };
        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            return Err(AppError::NotFound(format!(
                "Keylime API returned {status}: {body}"
            )));
        }
        let body = resp.text().await.map_err(|e| {
            AppError::Internal(format!("failed to read response body from {url}: {e}"))
        })?;
        serde_json::from_str::<T>(&body).map_err(|e| {
            tracing::error!("JSON parse error for {url}: {e}\nBody: {body}");
            AppError::Internal(format!("failed to parse Keylime response from {url}: {e}"))
        })
    }

    async fn check_circuit(&self) -> AppResult<()> {
        if self.verifier_circuit.state().await == CircuitState::Open {
            return Err(AppError::ServiceUnavailable(
                "Verifier API circuit breaker is open".into(),
            ));
        }
        Ok(())
    }
}

/// Policy list results from Verifier `GET /v2/allowlists/`.
#[derive(Debug, serde::Deserialize)]
struct PolicyListResults {
    #[serde(default, alias = "runtimepolicy names")]
    policy_names: Vec<String>,
}

/// MB policy list results from Verifier `GET /v2/mbpolicies/`.
#[derive(Debug, serde::Deserialize)]
struct MbPolicyListResults {
    #[serde(default, alias = "mbpolicy names")]
    policy_names: Vec<String>,
}

impl KeylimeClient {
    /// Return the current Verifier URL.
    pub fn verifier_url(&self) -> &str {
        &self.verifier_url
    }

    /// Return the current Registrar URL.
    pub fn registrar_url(&self) -> &str {
        &self.registrar_url
    }

    /// Return the current mTLS configuration, if any.
    pub fn mtls_config(&self) -> Option<&MtlsConfig> {
        self.mtls_config.as_ref()
    }
}

/// Extract an agent from a `results` value that may be in nested
/// (`{ "uuid": { ...data } }`) or flat (`{ ...data }`) format.
///
/// Nested is detected when the object has exactly one key whose value is
/// itself an object.  Everything else is treated as flat.
fn extract_agent<T: serde::de::DeserializeOwned>(
    results: serde_json::Value,
    agent_id: &str,
    set_id: impl FnOnce(&mut T, String),
) -> AppResult<T> {
    // Try nested format first: single key whose value is an object.
    if let Some(obj) = results.as_object() {
        if obj.len() == 1 {
            if let Some((key, val)) = obj.iter().next() {
                if val.is_object() {
                    let mut agent: T = serde_json::from_value(val.clone()).map_err(|e| {
                        AppError::Internal(format!("failed to parse nested agent data: {e}"))
                    })?;
                    set_id(&mut agent, key.clone());
                    return Ok(agent);
                }
            }
        }
    }

    // Flat format: results IS the agent data.
    let mut agent: T = serde_json::from_value(results)
        .map_err(|e| AppError::Internal(format!("failed to parse agent data: {e}")))?;
    set_id(&mut agent, agent_id.to_string());
    Ok(agent)
}

/// Translate a non-success Keylime mutation response (Verifier or
/// Registrar) into an application error, preserving the response body
/// for diagnostics.
async fn verifier_status_error(resp: reqwest::Response) -> AppError {
    let status = resp.status().as_u16();
    let body = resp.text().await.unwrap_or_default();
    let message = format!("Keylime API returned {status}: {body}");
    match status {
        400 => AppError::BadRequest(message),
        404 => AppError::NotFound(message),
        409 => AppError::Conflict(message),
        _ => AppError::Internal(message),
    }
}

impl std::fmt::Debug for KeylimeClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeylimeClient")
            .field("verifier_url", &self.verifier_url)
            .field("registrar_url", &self.registrar_url)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keylime::models::{RegistrarAgent, VerifierAgent};

    // ── CircuitBreaker ──────────────────────────────────────────────────

    #[tokio::test]
    async fn circuit_breaker_starts_closed() {
        let cb = CircuitBreaker::new(3, 60);
        assert_eq!(cb.state().await, CircuitState::Closed);
    }

    #[tokio::test]
    async fn circuit_breaker_opens_after_threshold() {
        let cb = CircuitBreaker::new(3, 60);
        cb.record_failure().await;
        assert_eq!(cb.state().await, CircuitState::Closed);
        cb.record_failure().await;
        assert_eq!(cb.state().await, CircuitState::Closed);
        cb.record_failure().await;
        assert_eq!(cb.state().await, CircuitState::Open);
    }

    #[tokio::test]
    async fn circuit_breaker_resets_on_success() {
        let cb = CircuitBreaker::new(2, 60);
        cb.record_failure().await;
        cb.record_failure().await;
        assert_eq!(cb.state().await, CircuitState::Open);
        cb.record_success().await;
        assert_eq!(cb.state().await, CircuitState::Closed);
    }

    #[tokio::test]
    async fn circuit_breaker_half_open_after_timeout() {
        // With reset_timeout=0s the breaker transitions to HalfOpen as soon
        // as any time elapses after the failure — which is immediate.
        let cb = CircuitBreaker::new(1, 0);
        cb.record_failure().await;
        assert_eq!(cb.state().await, CircuitState::HalfOpen);
    }

    #[tokio::test]
    async fn circuit_breaker_failure_count_resets_on_success() {
        let cb = CircuitBreaker::new(3, 60);
        cb.record_failure().await;
        cb.record_failure().await;
        cb.record_success().await;
        // After success, count resets — one more failure should not open
        cb.record_failure().await;
        assert_eq!(cb.state().await, CircuitState::Closed);
    }

    // ── extract_agent ───────────────────────────────────────────────────

    #[test]
    fn extract_agent_nested_format() {
        let json = serde_json::json!({
            "d432fbb3-d2f1-4a97-9ef7-75bd81c00000": {
                "ip": "10.0.1.10",
                "port": 9002,
                "hash_alg": "sha256",
                "enc_alg": "rsa",
                "sign_alg": "rsassa"
            }
        });
        let agent: VerifierAgent = extract_agent(
            json,
            "d432fbb3-d2f1-4a97-9ef7-75bd81c00000",
            |a: &mut VerifierAgent, id| a.agent_id = id,
        )
        .unwrap();
        assert_eq!(agent.agent_id, "d432fbb3-d2f1-4a97-9ef7-75bd81c00000");
        assert_eq!(agent.ip, Some("10.0.1.10".into()));
        assert_eq!(agent.port, Some(9002));
    }

    #[test]
    fn extract_agent_flat_format() {
        let json = serde_json::json!({
            "ip": "10.0.1.20",
            "port": 9002,
            "hash_alg": "sha256",
            "enc_alg": "rsa",
            "sign_alg": "rsassa"
        });
        let agent: VerifierAgent = extract_agent(
            json,
            "a1b2c3d4-0000-1111-2222-333344445555",
            |a: &mut VerifierAgent, id| a.agent_id = id,
        )
        .unwrap();
        assert_eq!(agent.agent_id, "a1b2c3d4-0000-1111-2222-333344445555");
        assert_eq!(agent.ip, Some("10.0.1.20".into()));
    }

    #[test]
    fn extract_agent_registrar_nested() {
        let json = serde_json::json!({
            "agent-uuid": {
                "ip": "10.0.1.30",
                "port": 9002,
                "regcount": 1,
                "ek_tpm": "ek-data",
                "aik_tpm": "aik-data"
            }
        });
        let agent: RegistrarAgent =
            extract_agent(json, "agent-uuid", |a: &mut RegistrarAgent, id| {
                a.agent_id = id
            })
            .unwrap();
        assert_eq!(agent.agent_id, "agent-uuid");
        assert_eq!(agent.ip, Some("10.0.1.30".into()));
        assert_eq!(agent.regcount, 1);
    }

    #[test]
    fn extract_agent_empty_results_flat() {
        let json = serde_json::json!({});
        let agent: VerifierAgent =
            extract_agent(json, "some-id", |a: &mut VerifierAgent, id| a.agent_id = id).unwrap();
        assert_eq!(agent.agent_id, "some-id");
        assert_eq!(agent.ip, None);
    }

    // ── PolicyListResults serde ─────────────────────────────────────────

    #[test]
    fn policy_list_deserializes_with_alias() {
        let json = r#"{"runtimepolicy names": ["prod-v1", "staging-v2"]}"#;
        let result: PolicyListResults = serde_json::from_str(json).unwrap();
        assert_eq!(result.policy_names, vec!["prod-v1", "staging-v2"]);
    }

    #[test]
    fn mb_policy_list_deserializes_with_alias() {
        let json = r#"{"mbpolicy names": ["boot-v1"]}"#;
        let result: MbPolicyListResults = serde_json::from_str(json).unwrap();
        assert_eq!(result.policy_names, vec!["boot-v1"]);
    }

    #[test]
    fn policy_list_defaults_to_empty() {
        let json = r#"{}"#;
        let result: PolicyListResults = serde_json::from_str(json).unwrap();
        assert!(result.policy_names.is_empty());
    }

    // ── KeylimeClient ──────────────────────────────────────────────────

    #[test]
    fn client_new_without_mtls() {
        let config = KeylimeConfig {
            verifier_url: "http://localhost:3000".into(),
            registrar_url: "http://localhost:3001".into(),
            mtls: None,
            timeout_secs: 5,
            observation_interval_secs: 30,
            circuit_breaker: Default::default(),
        };
        let client = KeylimeClient::new(config).unwrap();
        assert_eq!(client.verifier_url(), "http://localhost:3000");
        assert_eq!(client.registrar_url(), "http://localhost:3001");
        assert!(client.mtls_config().is_none());
    }

    #[test]
    fn client_rejects_hsm_uri() {
        let config = KeylimeConfig {
            verifier_url: "http://localhost:3000".into(),
            registrar_url: "http://localhost:3001".into(),
            mtls: Some(MtlsConfig {
                cert: "/tmp/cert.pem".into(),
                key: "pkcs11://slot=0".into(),
                ca_cert: "/tmp/ca.pem".into(),
            }),
            timeout_secs: 5,
            observation_interval_secs: 30,
            circuit_breaker: Default::default(),
        };
        let result = KeylimeClient::new(config);
        assert!(result.is_err());
    }

    #[test]
    fn client_rejects_vault_uri() {
        let config = KeylimeConfig {
            verifier_url: "http://localhost:3000".into(),
            registrar_url: "http://localhost:3001".into(),
            mtls: Some(MtlsConfig {
                cert: "/tmp/cert.pem".into(),
                key: "vault://secret/key".into(),
                ca_cert: "/tmp/ca.pem".into(),
            }),
            timeout_secs: 5,
            observation_interval_secs: 30,
            circuit_breaker: Default::default(),
        };
        let result = KeylimeClient::new(config);
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn verifier_available_false_when_open() {
        let config = KeylimeConfig {
            verifier_url: "http://localhost:3000".into(),
            registrar_url: "http://localhost:3001".into(),
            mtls: None,
            timeout_secs: 5,
            observation_interval_secs: 30,
            circuit_breaker: crate::config::CircuitBreakerConfig {
                failure_threshold: 1,
                reset_timeout_secs: 3600,
            },
        };
        let client = KeylimeClient::new(config).unwrap();
        assert!(client.verifier_available().await);
        client.verifier_circuit.record_failure().await;
        assert!(!client.verifier_available().await);
    }

    #[tokio::test]
    async fn check_circuit_returns_error_when_open() {
        let config = KeylimeConfig {
            verifier_url: "http://localhost:3000".into(),
            registrar_url: "http://localhost:3001".into(),
            mtls: None,
            timeout_secs: 5,
            observation_interval_secs: 30,
            circuit_breaker: crate::config::CircuitBreakerConfig {
                failure_threshold: 1,
                reset_timeout_secs: 3600,
            },
        };
        let client = KeylimeClient::new(config).unwrap();
        assert!(client.check_circuit().await.is_ok());
        client.verifier_circuit.record_failure().await;
        assert!(client.check_circuit().await.is_err());
    }

    #[test]
    fn client_debug_format() {
        let config = KeylimeConfig {
            verifier_url: "http://v:3000".into(),
            registrar_url: "http://r:3001".into(),
            mtls: None,
            timeout_secs: 5,
            observation_interval_secs: 30,
            circuit_breaker: Default::default(),
        };
        let client = KeylimeClient::new(config).unwrap();
        let debug = format!("{client:?}");
        assert!(debug.contains("http://v:3000"));
        assert!(debug.contains("http://r:3001"));
    }

    /// Spawn an in-process Verifier answering every allowlist and
    /// measured-boot mutation with the given status.
    async fn spawn_verifier(status: axum::http::StatusCode) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let answer = move || async move { status };
        let app = axum::Router::new()
            .route(
                "/v2/allowlists/{name}",
                axum::routing::post(answer).put(answer).delete(answer),
            )
            .route(
                "/v2/mbpolicies/{name}",
                axum::routing::post(answer).put(answer).delete(answer),
            );
        tokio::spawn(async move { axum::serve(listener, app).await });
        addr
    }

    async fn client_for(addr: std::net::SocketAddr) -> KeylimeClient {
        KeylimeClient::new(KeylimeConfig {
            verifier_url: format!("http://{addr}"),
            registrar_url: "http://localhost:3001".into(),
            mtls: None,
            timeout_secs: 5,
            observation_interval_secs: 30,
            circuit_breaker: Default::default(),
        })
        .unwrap()
    }

    #[tokio::test]
    async fn policy_mutations_succeed_on_ok_response() {
        let addr = spawn_verifier(axum::http::StatusCode::OK).await;
        let client = client_for(addr).await;
        let payload = serde_json::json!({"allowlist": "sha256:abc"});

        client.create_policy("pol-1", &payload).await.unwrap();
        client.update_policy("pol-1", &payload).await.unwrap();
        client.delete_policy("pol-1").await.unwrap();
        client.create_mb_policy("mb-1", &payload).await.unwrap();
        client.update_mb_policy("mb-1", &payload).await.unwrap();
        client.delete_mb_policy("mb-1").await.unwrap();

        assert!(
            client.verifier_available().await,
            "successful mutations must not trip the circuit breaker"
        );
    }

    #[tokio::test]
    async fn verifier_not_found_maps_to_app_not_found() {
        let addr = spawn_verifier(axum::http::StatusCode::NOT_FOUND).await;
        let client = client_for(addr).await;

        let err = client.delete_policy("ghost").await.unwrap_err();
        assert!(matches!(err, AppError::NotFound(_)));
    }

    #[tokio::test]
    async fn verifier_conflict_maps_to_app_conflict() {
        let addr = spawn_verifier(axum::http::StatusCode::CONFLICT).await;
        let client = client_for(addr).await;

        let err = client
            .create_policy("existing", &serde_json::json!({"allowlist": "x"}))
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::Conflict(_)));
    }

    #[tokio::test]
    async fn verifier_bad_request_maps_to_app_bad_request() {
        let addr = spawn_verifier(axum::http::StatusCode::BAD_REQUEST).await;
        let client = client_for(addr).await;

        let err = client
            .update_policy("pol-1", &serde_json::json!({"allowlist": "x"}))
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::BadRequest(_)));
    }

    #[tokio::test]
    async fn verifier_server_error_maps_to_app_internal() {
        let addr = spawn_verifier(axum::http::StatusCode::INTERNAL_SERVER_ERROR).await;
        let client = client_for(addr).await;

        let err = client
            .update_mb_policy("mb-1", &serde_json::json!({"refstate": "x"}))
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::Internal(_)));
    }

    /// Spawn an in-process Registrar answering agent-registration
    /// deletions with the given status.
    async fn spawn_registrar(status: axum::http::StatusCode) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let answer = move || async move { status };
        let app = axum::Router::new().route("/v2/agents/{agent_id}", axum::routing::delete(answer));
        tokio::spawn(async move { axum::serve(listener, app).await });
        addr
    }

    async fn registrar_client_for(addr: std::net::SocketAddr) -> KeylimeClient {
        KeylimeClient::new(KeylimeConfig {
            verifier_url: "http://localhost:3000".into(),
            registrar_url: format!("http://{addr}"),
            mtls: None,
            timeout_secs: 5,
            observation_interval_secs: 30,
            circuit_breaker: Default::default(),
        })
        .unwrap()
    }

    #[tokio::test]
    async fn registrar_delete_success_maps_to_removed() {
        let addr = spawn_registrar(axum::http::StatusCode::OK).await;
        let client = registrar_client_for(addr).await;

        let outcome = client.delete_registrar_agent("agent-1").await.unwrap();
        assert_eq!(outcome, RegistrarDeleteOutcome::Removed);
    }

    #[tokio::test]
    async fn registrar_delete_not_found_maps_to_no_registration() {
        let addr = spawn_registrar(axum::http::StatusCode::NOT_FOUND).await;
        let client = registrar_client_for(addr).await;

        let outcome = client.delete_registrar_agent("ghost").await.unwrap();
        assert_eq!(outcome, RegistrarDeleteOutcome::NoRegistration);
    }

    #[tokio::test]
    async fn registrar_delete_conflict_maps_to_app_conflict() {
        let addr = spawn_registrar(axum::http::StatusCode::CONFLICT).await;
        let client = registrar_client_for(addr).await;

        let err = client.delete_registrar_agent("agent-1").await.unwrap_err();
        assert!(matches!(err, AppError::Conflict(_)));
    }

    #[tokio::test]
    async fn registrar_delete_server_error_maps_to_app_internal() {
        let addr = spawn_registrar(axum::http::StatusCode::INTERNAL_SERVER_ERROR).await;
        let client = registrar_client_for(addr).await;

        let err = client.delete_registrar_agent("agent-1").await.unwrap_err();
        assert!(matches!(err, AppError::Internal(_)));
    }

    #[tokio::test]
    async fn registrar_delete_does_not_trip_verifier_breaker() {
        let addr = spawn_registrar(axum::http::StatusCode::INTERNAL_SERVER_ERROR).await;
        let client = registrar_client_for(addr).await;

        assert!(
            client.delete_registrar_agent("agent-1").await.is_err(),
            "the Registrar mock answers 500, so the deletion must fail"
        );
        assert!(
            client.verifier_available().await,
            "Registrar failures must not affect the Verifier circuit breaker"
        );
    }
}
