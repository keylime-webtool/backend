use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::{DateTime, Utc};
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::pkcs1v15::{Signature, VerifyingKey};
use rsa::pkcs8::DecodePublicKey;
use rsa::sha2::Sha256;
use rsa::signature::Verifier;
use rsa::RsaPublicKey;
use uuid::Uuid;
use x509_parser::prelude::*;

use crate::api::events::{BusEvent, EventChannel};
use crate::audit::logger::{AuditEntryParams, AuditSeverity};
use crate::models::alert::{Alert, AlertSeverity, AlertState, AlertType};
use crate::models::notification::{
    KeylimeNotificationType, NotificationRecord, NotificationSourceChannel,
};
use crate::state::AppState;

/// Maximum number of rejected envelopes retained for forensics (SR-031).
const QUARANTINE_CAPACITY: usize = 128;

/// Truncation bound for quarantined payloads — the Keylime revocation
/// envelope never carries TPM quotes or IMA/boot logs (SR-013/014),
/// and the cap keeps the ring bounded regardless.
const QUARANTINE_PAYLOAD_LIMIT: usize = 4096;

/// Why an envelope was rejected before ingestion (SR-031).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureRejection {
    /// No revocation certificate is configured, so nothing can be
    /// verified and `allow_unsigned` is disabled.
    NoCertificate,
    /// The signature is empty and `allow_unsigned` is disabled.
    Unsigned,
    /// The signature does not verify against the configured key.
    Invalid,
}

impl SignatureRejection {
    fn reason(&self) -> &'static str {
        match self {
            Self::NoCertificate => "no revocation certificate configured",
            Self::Unsigned => "empty signature",
            Self::Invalid => "signature verification failed",
        }
    }
}

/// The outer Keylime wire envelope (revocation_notifier.py):
/// `{"msg": "<JSON string>", "signature": "<base64 RSA signature>"}`
/// where the signature (when present) is RSASSA-PKCS1-v1_5 over the
/// exact `msg` string bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationEnvelope {
    pub msg: String,
    pub signature: String,
}

#[derive(Debug, thiserror::Error)]
pub enum EnvelopeError {
    #[error("malformed JSON: {0}")]
    MalformedJson(String),
    #[error("missing or invalid field: {0}")]
    MissingField(String),
}

pub fn parse_envelope(raw: &str) -> Result<RevocationEnvelope, EnvelopeError> {
    let value: serde_json::Value =
        serde_json::from_str(raw).map_err(|e| EnvelopeError::MalformedJson(e.to_string()))?;
    let object = value
        .as_object()
        .ok_or_else(|| EnvelopeError::MissingField("envelope must be a JSON object".into()))?;

    let msg = string_field(object, "msg")?;
    let signature = string_field(object, "signature")?;
    if msg.is_empty() {
        return Err(EnvelopeError::MissingField("msg must not be empty".into()));
    }
    Ok(RevocationEnvelope { msg, signature })
}

fn string_field(
    object: &serde_json::Map<String, serde_json::Value>,
    name: &str,
) -> Result<String, EnvelopeError> {
    object
        .get(name)
        .and_then(|v| v.as_str())
        .map(String::from)
        .ok_or_else(|| EnvelopeError::MissingField(format!("{name} must be a string")))
}

/// The inner `msg` object after JSON decoding, with the fields the
/// dashboard persists (FR-096/099).
#[derive(Debug, Clone)]
pub struct ParsedNotification {
    pub keylime_type: KeylimeNotificationType,
    pub agent_id: String,
    pub event_id: Option<String>,
    pub severity_label: Option<String>,
    pub context: Option<serde_json::Value>,
    pub meta_data: Option<String>,
    pub event_time: String,
}

pub fn parse_notification_msg(
    msg: &str,
    fallback_event_time: &str,
) -> Result<ParsedNotification, EnvelopeError> {
    let value: serde_json::Value =
        serde_json::from_str(msg).map_err(|e| EnvelopeError::MalformedJson(e.to_string()))?;
    let object = value
        .as_object()
        .ok_or_else(|| EnvelopeError::MissingField("msg must be a JSON object".into()))?;

    let keylime_type = match object.get("type").and_then(|v| v.as_str()) {
        Some("revocation") => KeylimeNotificationType::Revocation,
        Some("comm_error") => KeylimeNotificationType::CommError,
        Some(other) => {
            return Err(EnvelopeError::MissingField(format!(
                "unsupported notification type: {other}"
            )));
        }
        None => return Err(EnvelopeError::MissingField("msg.type".into())),
    };

    let agent_id = object
        .get("agent_id")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(String::from)
        .ok_or_else(|| EnvelopeError::MissingField("msg.agent_id".into()))?;

    // Asctime strings are carried verbatim (parsed leniently, never
    // re-normalized); missing timestamps fall back to receive time.
    let event_time = object
        .get("event_time")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(String::from)
        .unwrap_or_else(|| fallback_event_time.to_string());

    Ok(ParsedNotification {
        keylime_type,
        agent_id,
        event_id: optional_string(object, "event_id"),
        severity_label: optional_string(object, "severity_label"),
        context: object.get("context").cloned().filter(|v| !v.is_null()),
        meta_data: optional_string(object, "meta_data"),
        event_time,
    })
}

fn optional_string(
    object: &serde_json::Map<String, serde_json::Value>,
    name: &str,
) -> Option<String> {
    object.get(name).and_then(|v| v.as_str()).map(String::from)
}

/// Verify an RSASSA-PKCS1-v1_5/SHA-256 signature over the exact `msg`
/// string bytes, matching upstream keylime `crypto.py rsa_verify`.
pub fn verify_revocation_signature(msg: &str, signature_b64: &str, key: &RsaPublicKey) -> bool {
    let Ok(decoded) = B64.decode(signature_b64) else {
        return false;
    };
    let Ok(signature) = Signature::try_from(decoded.as_slice()) else {
        return false;
    };
    let verifying_key: VerifyingKey<Sha256> = VerifyingKey::new(key.clone());
    verifying_key.verify(msg.as_bytes(), &signature).is_ok()
}

/// Load the RSA public key used for SR-031 verification from a PEM
/// file's contents. Accepts either a bare public key
/// (`-----BEGIN PUBLIC KEY-----`) or an X.509 certificate
/// (`-----BEGIN CERTIFICATE-----`) whose SubjectPublicKeyInfo carries
/// an RSA key. Returns `None` when the PEM is neither.
pub fn load_revocation_public_key(pem: &str) -> Option<RsaPublicKey> {
    if let Ok(key) = RsaPublicKey::from_public_key_pem(pem) {
        return Some(key);
    }
    let (_, pem_object) = x509_parser::pem::parse_x509_pem(pem.as_bytes()).ok()?;
    if pem_object.label != "CERTIFICATE" {
        return None;
    }
    let (_, cert) = X509Certificate::from_der(&pem_object.contents).ok()?;
    let spki = cert.public_key();
    // RSA SPKI wraps a PKCS#1 RSAPublicKey in the subjectPublicKey bits.
    RsaPublicKey::from_pkcs1_der(spki.subject_public_key.data.as_ref()).ok()
}

/// Map a Keylime severity label to a dashboard severity (FR-098).
///
/// Default mapping: info|notice → Info, warning|error → Warning,
/// critical|alert|emergency → Critical. Administrator overrides take
/// precedence. Unknown or missing labels fall back to `Warning` — the
/// middle tier — so an unrecognized label never silently downgrades to
/// Info nor escalates to Critical (documented interpretation).
pub fn map_severity(
    label: Option<&str>,
    overrides: &HashMap<String, AlertSeverity>,
) -> AlertSeverity {
    let Some(label) = label else {
        return AlertSeverity::Warning;
    };
    let normalized = label.to_ascii_lowercase();
    if let Some(severity) = overrides.get(&normalized) {
        return *severity;
    }
    match normalized.as_str() {
        "info" | "notice" => AlertSeverity::Info,
        "warning" | "error" => AlertSeverity::Warning,
        "critical" | "alert" | "emergency" => AlertSeverity::Critical,
        _ => AlertSeverity::Warning,
    }
}

/// A rejected envelope retained for forensics (SR-031). Payloads are
/// truncated and never contain TPM/IMA material (SR-013/014).
#[derive(Debug, Clone)]
pub struct QuarantinedEnvelope {
    pub received_at: DateTime<Utc>,
    pub channel: NotificationSourceChannel,
    pub reason: String,
    pub payload: String,
}

/// Bounded in-memory ring of rejected envelopes (SR-031).
#[derive(Default)]
pub struct NotificationQuarantine {
    entries: Mutex<VecDeque<QuarantinedEnvelope>>,
}

impl NotificationQuarantine {
    pub fn push(&self, channel: NotificationSourceChannel, reason: &str, payload: &str) {
        let truncated: String = payload.chars().take(QUARANTINE_PAYLOAD_LIMIT).collect();
        let entry = QuarantinedEnvelope {
            received_at: Utc::now(),
            channel,
            reason: reason.to_string(),
            payload: truncated,
        };
        let mut entries = self.entries.lock().unwrap();
        if entries.len() >= QUARANTINE_CAPACITY {
            entries.pop_front();
        }
        entries.push_back(entry);
    }

    pub fn len(&self) -> usize {
        self.entries.lock().unwrap().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Live health of a revocation ingestion channel (FR-046).
#[derive(Debug, Clone, Default)]
pub struct ChannelHealth {
    pub connected: bool,
    pub last_error: Option<String>,
}

/// Single entry point for the ingestion pipeline (SDD 3.5.5): parse,
/// verify (SR-031), dedup, persist, generate an alert, and broadcast
/// on the notifications WebSocket channel (FR-100). Runs entirely on
/// the async runtime — no blocking calls — and completes well within
/// the NFR-029 budget.
///
/// Failures are logged and audited, never propagated: the webhook
/// receiver must always answer 202 to the verifier (FR-097), and the
/// ZeroMQ task must keep running.
pub async fn ingest_envelope(state: &AppState, raw: &str, channel: NotificationSourceChannel) {
    let envelope = match parse_envelope(raw) {
        Ok(envelope) => envelope,
        Err(e) => {
            tracing::warn!(%channel, "dropping malformed notification envelope: {e}");
            return;
        }
    };
    let fallback_event_time = Utc::now().to_rfc3339();
    let parsed = match parse_notification_msg(&envelope.msg, &fallback_event_time) {
        Ok(parsed) => parsed,
        Err(e) => {
            tracing::warn!(%channel, "dropping notification with invalid msg: {e}");
            return;
        }
    };

    let signature_valid = match evaluate_signature(state, &envelope) {
        Ok(valid) => valid,
        Err(rejection) => {
            reject_envelope(state, raw, channel, &parsed.agent_id, rejection).await;
            return;
        }
    };

    let dedup_key = NotificationRecord::compute_dedup_key(
        &parsed.agent_id,
        parsed.keylime_type,
        parsed.event_id.as_deref(),
        &parsed.event_time,
    );
    if let Ok(Some(existing)) = state.notification_repo.find_by_dedup_key(&dedup_key).await {
        tracing::info!(
            dedup_key = existing.dedup_key,
            "duplicate notification ignored (FR-096 dedup)"
        );
        return;
    }

    let record = NotificationRecord {
        id: Uuid::new_v4(),
        keylime_type: parsed.keylime_type,
        agent_id: parsed.agent_id.clone(),
        event_id: parsed.event_id.clone(),
        severity_label: parsed.severity_label.clone(),
        context: parsed.context.clone(),
        meta_data: parsed.meta_data.clone(),
        source_channel: channel,
        event_time: parsed.event_time.clone(),
        received_at: Utc::now(),
        signature_valid,
        dedup_key,
        read_at: None,
        severity: map_severity(
            parsed.severity_label.as_deref(),
            &state.notifications().severity_overrides,
        ),
    };

    if let Err(e) = state.notification_repo.insert(&record).await {
        // A concurrent insert of the same dedup key lands here.
        tracing::warn!("failed to persist notification: {e}");
        return;
    }

    if let Some(alert) = alert_from_notification(&record) {
        if let Err(e) = state.alert_repo.create(&alert).await {
            tracing::warn!(
                notification_id = %record.id,
                "failed to generate alert from notification: {e}"
            );
        }
    }

    publish_notification_created(state, &record);
    tracing::info!(
        agent_id = %record.agent_id,
        keylime_type = record.keylime_type.as_str(),
        "notification ingested"
    );
}

/// Evaluate the SR-031 signature check. `Ok(signature_valid)` lets the
/// envelope through; `Err(rejection)` quarantines it.
fn evaluate_signature(
    state: &AppState,
    envelope: &RevocationEnvelope,
) -> Result<bool, SignatureRejection> {
    let config = state.notifications();
    let allow_unsigned = config.allow_unsigned;

    let Some(key) = state.revocation_key() else {
        // Without a configured key nothing can be verified; the
        // allow_unsigned escape hatch still lets dev deployments
        // ingest untrusted envelopes (marked as such).
        if allow_unsigned {
            return Ok(false);
        }
        return Err(SignatureRejection::NoCertificate);
    };

    if envelope.signature.is_empty() {
        return if allow_unsigned {
            Ok(false)
        } else {
            Err(SignatureRejection::Unsigned)
        };
    }

    if verify_revocation_signature(&envelope.msg, &envelope.signature, &key) {
        Ok(true)
    } else {
        Err(SignatureRejection::Invalid)
    }
}

/// Quarantine a rejected envelope and append the CRITICAL audit entry
/// (SR-031). The payload is never persisted as a trusted record and
/// no alert is generated.
async fn reject_envelope(
    state: &AppState,
    raw: &str,
    channel: NotificationSourceChannel,
    agent_id: &str,
    rejection: SignatureRejection,
) {
    tracing::warn!(
        agent_id,
        reason = rejection.reason(),
        "notification rejected: signature verification failed (SR-031)"
    );
    state.quarantine().push(channel, rejection.reason(), raw);
    let params = AuditEntryParams::system(
        AuditSeverity::Critical,
        "NOTIFICATION_SIGNATURE_REJECTED",
        agent_id,
        rejection.reason(),
    );
    if let Err(e) = state.audit.record(params).await {
        tracing::warn!("failed to audit notification rejection: {e}");
    }
}

/// Build the FR-098 alert for an ingested notification, or `None`
/// for types that do not generate alerts (FR-101 synthetic records).
fn alert_from_notification(record: &NotificationRecord) -> Option<Alert> {
    let alert_type = match record.keylime_type {
        KeylimeNotificationType::Revocation => AlertType::AttestationFailure,
        KeylimeNotificationType::CommError => AlertType::AgentUnresponsive,
        KeylimeNotificationType::AgentRemoved => return None,
    };

    let message = record
        .context
        .as_ref()
        .and_then(|c| c.get("message"))
        .and_then(|m| m.as_str())
        .unwrap_or("");
    let event_id = record.event_id.as_deref().unwrap_or("none");
    let description = format!(
        "Keylime {} notification for agent {} (event_id: {}): {}",
        record.keylime_type.as_str(),
        record.agent_id,
        event_id,
        message
    );

    Some(Alert {
        id: Uuid::new_v4(),
        alert_type,
        severity: record.severity,
        description,
        affected_agents: vec![record.agent_id.clone()],
        state: AlertState::New,
        created_timestamp: record.received_at,
        acknowledged_timestamp: None,
        assigned_to: None,
        investigation_notes: None,
        root_cause: None,
        resolution: None,
        auto_resolved: false,
        escalation_count: 0,
        sla_window: None,
        source: "keylime-notification".into(),
        external_ticket_id: None,
        mock: false,
    })
}

/// Broadcast `{ "type": "notification.created", "data": record }` on
/// the notifications channel (FR-100, SDD 3.4.4).
fn publish_notification_created(state: &AppState, record: &NotificationRecord) {
    state.events().publish(BusEvent {
        channel: EventChannel::Notifications,
        message: serde_json::json!({
            "type": "notification.created",
            "data": record,
        }),
    });
}

/// Record the external removal of an agent (FR-101): insert an
/// Info-severity synthetic notification, append an audit entry, and
/// broadcast it — but never raise an alert.
pub async fn record_external_agent_removal(state: &AppState, agent_id: &str) {
    let received_at = Utc::now();
    let event_id = "agent.removed_externally";
    let dedup_key = NotificationRecord::compute_dedup_key(
        agent_id,
        KeylimeNotificationType::AgentRemoved,
        Some(event_id),
        &received_at.to_rfc3339(),
    );
    let record = NotificationRecord {
        id: Uuid::new_v4(),
        keylime_type: KeylimeNotificationType::AgentRemoved,
        agent_id: agent_id.to_string(),
        event_id: Some(event_id.into()),
        severity_label: None,
        context: Some(serde_json::json!({
            "message": "Agent disappeared from the verifier without a dashboard-initiated delete"
        })),
        meta_data: None,
        source_channel: NotificationSourceChannel::Internal,
        event_time: received_at.to_rfc3339(),
        received_at,
        signature_valid: false,
        dedup_key,
        read_at: None,
        severity: AlertSeverity::Info,
    };

    if let Err(e) = state.notification_repo.insert(&record).await {
        tracing::warn!(agent_id, "failed to record external agent removal: {e}");
        return;
    }

    let params = AuditEntryParams::system(
        AuditSeverity::Warning,
        "AGENT_REMOVED_EXTERNALLY",
        agent_id,
        "agent absent from verifier and not deleted via dashboard",
    );
    if let Err(e) = state.audit.record(params).await {
        tracing::warn!("failed to audit external agent removal: {e}");
    }
    publish_notification_created(state, &record);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{KeylimeConfig, NotificationsConfig};
    use crate::keylime::client::KeylimeClient;
    use crate::models::notification::NotificationFilter;
    use crate::repository::audit::AuditFilter;
    use crate::repository::{InMemoryCacheBackend, InMemoryNotificationRepository, Repositories};
    use std::collections::HashMap;
    use std::sync::Arc;

    use rsa::pkcs1v15::SigningKey;
    use rsa::signature::{RandomizedSigner, SignatureEncoding};
    use rsa::{RsaPrivateKey, RsaPublicKey};

    fn test_keypair() -> (RsaPrivateKey, RsaPublicKey) {
        let mut rng = rsa::rand_core::OsRng;
        let private = RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let public = private.to_public_key();
        (private, public)
    }

    fn sign_msg(private: &RsaPrivateKey, msg: &str) -> String {
        let signing_key: SigningKey<Sha256> = SigningKey::new(private.clone());
        let signature = signing_key.sign_with_rng(&mut rsa::rand_core::OsRng, msg.as_bytes());
        B64.encode(signature.to_bytes())
    }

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

    fn state_with_key(config: NotificationsConfig, key: Option<RsaPublicKey>) -> AppState {
        test_state()
            .with_notification_repo(Arc::new(InMemoryNotificationRepository::new()))
            .with_notifications(config, key)
    }

    fn notification_msg(agent_id: &str, severity: &str) -> String {
        serde_json::to_string(&serde_json::json!({
            "type": "revocation",
            "agent_id": agent_id,
            "ip": "10.0.1.5",
            "port": 9002,
            "tpm_policy": "{\"15\": null}",
            "meta_data": "Extra metadata",
            "event_time": "Thu Dec  3 09:00:00 2026",
            "event_id": "qoute_validation.quote_validation",
            "severity_label": severity,
            "context": {"message": "quote validation failed"}
        }))
        .unwrap()
    }

    fn comm_error_msg(agent_id: &str) -> String {
        serde_json::to_string(&serde_json::json!({
            "type": "comm_error",
            "agent_id": agent_id,
            "event_time": "Thu Dec  3 09:05:00 2026",
            "meta_data": "metadata",
        }))
        .unwrap()
    }

    fn envelope_json(msg: &str, signature: &str) -> String {
        serde_json::to_string(&serde_json::json!({
            "msg": msg,
            "signature": signature,
        }))
        .unwrap()
    }

    fn signed_envelope(private: &RsaPrivateKey, msg: &str) -> String {
        envelope_json(msg, &sign_msg(private, msg))
    }

    async fn count_notifications(state: &AppState) -> usize {
        state
            .notification_repo
            .list(&NotificationFilter::default())
            .await
            .unwrap()
            .len()
    }

    async fn count_alerts_with_source(state: &AppState, source: &str) -> usize {
        state
            .alert_repo
            .list_all(None, None, true)
            .await
            .iter()
            .filter(|a| a.source == source)
            .count()
    }

    // ── Envelope parsing ─────────────────────────────────────────

    #[test]
    fn parse_envelope_valid() {
        let raw = envelope_json("{\"type\": \"revocation\"}", "c2ln");
        let envelope = parse_envelope(&raw).unwrap();
        assert_eq!(envelope.msg, "{\"type\": \"revocation\"}");
        assert_eq!(envelope.signature, "c2ln");
    }

    #[test]
    fn parse_envelope_missing_fields() {
        assert!(parse_envelope("{\"msg\": \"x\"}").is_err());
        assert!(parse_envelope("{\"signature\": \"x\"}").is_err());
        assert!(parse_envelope("{}").is_err());
        assert!(parse_envelope("{\"msg\": 42, \"signature\": \"x\"}").is_err());
        assert!(parse_envelope("{\"msg\": \"\", \"signature\": \"\"}").is_err());
    }

    #[test]
    fn parse_envelope_malformed_json() {
        assert!(parse_envelope("not json").is_err());
        assert!(parse_envelope("{\"msg\": ").is_err());
        assert!(parse_envelope("[1,2,3]").is_err());
    }

    #[test]
    fn parse_notification_msg_extracts_fields() {
        let msg = notification_msg("agent-1", "critical");
        let parsed = parse_notification_msg(&msg, "fallback").unwrap();
        assert_eq!(parsed.keylime_type, KeylimeNotificationType::Revocation);
        assert_eq!(parsed.agent_id, "agent-1");
        assert_eq!(
            parsed.event_id.as_deref(),
            Some("qoute_validation.quote_validation")
        );
        assert_eq!(parsed.severity_label.as_deref(), Some("critical"));
        assert_eq!(parsed.event_time, "Thu Dec  3 09:00:00 2026");
        assert_eq!(
            parsed.context.unwrap()["message"],
            "quote validation failed"
        );
        assert_eq!(parsed.meta_data.as_deref(), Some("Extra metadata"));
    }

    #[test]
    fn parse_notification_msg_rejects_missing_required_fields() {
        assert!(parse_notification_msg("{}", "t").is_err());
        assert!(
            parse_notification_msg("{\"type\": \"revocation\"}", "t").is_err(),
            "missing agent_id must be rejected"
        );
        assert!(parse_notification_msg("{\"type\": \"bogus\", \"agent_id\": \"a\"}", "t").is_err());
        assert!(
            parse_notification_msg("{\"type\": \"revocation\", \"agent_id\": \"\"}", "t").is_err()
        );
    }

    #[test]
    fn parse_notification_msg_falls_back_event_time() {
        let parsed = parse_notification_msg(
            "{\"type\": \"comm_error\", \"agent_id\": \"a\"}",
            "2026-12-03T09:00:00Z",
        )
        .unwrap();
        assert_eq!(parsed.event_time, "2026-12-03T09:00:00Z");
    }

    // ── Signature verification (SR-031) ──────────────────────────

    #[test]
    fn verify_signature_accepts_valid_signature() {
        let (private, public) = test_keypair();
        let msg = notification_msg("agent-1", "critical");
        let signature = sign_msg(&private, &msg);
        assert!(verify_revocation_signature(&msg, &signature, &public));
    }

    #[test]
    fn verify_signature_rejects_tampered_msg() {
        let (private, public) = test_keypair();
        let msg = notification_msg("agent-1", "critical");
        let signature = sign_msg(&private, &msg);
        let tampered = notification_msg("agent-2", "critical");
        assert!(!verify_revocation_signature(&tampered, &signature, &public));
    }

    #[test]
    fn verify_signature_rejects_garbage_signature() {
        let (_, public) = test_keypair();
        assert!(!verify_revocation_signature(
            "msg",
            "not-base64!!!",
            &public
        ));
        assert!(!verify_revocation_signature("msg", "", &public));
    }

    #[test]
    fn load_revocation_public_key_from_public_key_pem() {
        use rsa::pkcs8::EncodePublicKey;
        let (_, public) = test_keypair();
        let pem = public
            .to_public_key_pem(rsa::pkcs8::LineEnding::LF)
            .unwrap();
        let loaded = load_revocation_public_key(&pem);
        assert!(loaded.is_some());
        assert_eq!(
            loaded
                .unwrap()
                .to_public_key_pem(rsa::pkcs8::LineEnding::LF)
                .unwrap(),
            pem
        );
    }

    #[test]
    fn load_revocation_public_key_rejects_garbage() {
        assert!(load_revocation_public_key("not a pem").is_none());
        assert!(load_revocation_public_key("").is_none());
    }

    #[tokio::test]
    async fn signed_envelope_is_ingested_as_trusted() {
        let (private, public) = test_keypair();
        let state = state_with_key(NotificationsConfig::default(), Some(public));

        let msg = notification_msg("agent-1", "critical");
        ingest_envelope(
            &state,
            &signed_envelope(&private, &msg),
            NotificationSourceChannel::Zeromq,
        )
        .await;

        let records = state
            .notification_repo
            .list(&NotificationFilter::default())
            .await
            .unwrap();
        assert_eq!(records.len(), 1);
        assert!(records[0].signature_valid);
        assert_eq!(records[0].severity, AlertSeverity::Critical);
        assert!(state.quarantine().is_empty());
    }

    #[tokio::test]
    async fn tampered_envelope_is_rejected_with_audit_and_no_alert() {
        let (private, public) = test_keypair();
        let state = state_with_key(NotificationsConfig::default(), Some(public));

        let msg = notification_msg("agent-1", "critical");
        let signature = sign_msg(&private, &msg);
        let tampered = notification_msg("agent-2", "critical");
        ingest_envelope(
            &state,
            &envelope_json(&tampered, &signature),
            NotificationSourceChannel::Webhook,
        )
        .await;

        assert_eq!(count_notifications(&state).await, 0);
        assert_eq!(
            count_alerts_with_source(&state, "keylime-notification").await,
            0
        );
        assert_eq!(state.quarantine().len(), 1);

        let entries = state
            .audit_repo
            .query(&AuditFilter::default())
            .await
            .unwrap();
        let rejection = entries
            .iter()
            .find(|e| e.action == "NOTIFICATION_SIGNATURE_REJECTED")
            .unwrap();
        assert_eq!(rejection.severity, AuditSeverity::Critical);
        assert_eq!(rejection.actor, "system");
        assert_eq!(rejection.resource, "agent-2");
    }

    #[tokio::test]
    async fn empty_signature_rejected_by_default() {
        let (_, public) = test_keypair();
        let state = state_with_key(NotificationsConfig::default(), Some(public));

        let msg = notification_msg("agent-1", "critical");
        ingest_envelope(
            &state,
            &envelope_json(&msg, ""),
            NotificationSourceChannel::Zeromq,
        )
        .await;

        assert_eq!(count_notifications(&state).await, 0);
        assert_eq!(state.quarantine().len(), 1);
    }

    #[tokio::test]
    async fn allow_unsigned_accepts_but_marks_untrusted() {
        let (_, public) = test_keypair();
        let config = NotificationsConfig {
            allow_unsigned: true,
            ..Default::default()
        };
        let state = state_with_key(config, Some(public));

        let msg = notification_msg("agent-1", "critical");
        ingest_envelope(
            &state,
            &envelope_json(&msg, ""),
            NotificationSourceChannel::Webhook,
        )
        .await;

        let records = state
            .notification_repo
            .list(&NotificationFilter::default())
            .await
            .unwrap();
        assert_eq!(records.len(), 1);
        assert!(!records[0].signature_valid);
    }

    #[tokio::test]
    async fn no_certificate_rejects_by_default() {
        let state = state_with_key(NotificationsConfig::default(), None);

        let msg = notification_msg("agent-1", "critical");
        ingest_envelope(
            &state,
            &envelope_json(&msg, "c2lnYXR1cmU="),
            NotificationSourceChannel::Zeromq,
        )
        .await;

        assert_eq!(count_notifications(&state).await, 0);
        assert_eq!(state.quarantine().len(), 1);
    }

    // ── Dedup (FR-096) ───────────────────────────────────────────

    #[tokio::test]
    async fn same_envelope_via_zeromq_then_webhook_yields_one_record() {
        let (private, public) = test_keypair();
        let state = state_with_key(NotificationsConfig::default(), Some(public));

        let msg = notification_msg("agent-1", "critical");
        let raw = signed_envelope(&private, &msg);
        ingest_envelope(&state, &raw, NotificationSourceChannel::Zeromq).await;
        ingest_envelope(&state, &raw, NotificationSourceChannel::Webhook).await;

        let records = state
            .notification_repo
            .list(&NotificationFilter::default())
            .await
            .unwrap();
        assert_eq!(
            records.len(),
            1,
            "duplicate must not create a second record"
        );
    }

    // ── Severity mapping (FR-098) ────────────────────────────────

    #[test]
    fn severity_mapping_all_seven_labels() {
        let overrides = HashMap::new();
        for (label, expected) in [
            ("info", AlertSeverity::Info),
            ("notice", AlertSeverity::Info),
            ("warning", AlertSeverity::Warning),
            ("error", AlertSeverity::Warning),
            ("critical", AlertSeverity::Critical),
            ("alert", AlertSeverity::Critical),
            ("emergency", AlertSeverity::Critical),
        ] {
            assert_eq!(map_severity(Some(label), &overrides), expected);
        }
        assert_eq!(map_severity(None, &overrides), AlertSeverity::Warning);
    }

    #[test]
    fn severity_mapping_admin_override_wins() {
        let mut overrides = HashMap::new();
        overrides.insert("notice".to_string(), AlertSeverity::Critical);
        assert_eq!(
            map_severity(Some("notice"), &overrides),
            AlertSeverity::Critical
        );
    }

    #[test]
    fn severity_mapping_unknown_label_falls_back_to_warning() {
        let overrides = HashMap::new();
        assert_eq!(
            map_severity(Some("catastrophic"), &overrides),
            AlertSeverity::Warning
        );
    }

    #[tokio::test]
    async fn severity_override_applies_to_ingested_record() {
        let (private, public) = test_keypair();
        let mut overrides = HashMap::new();
        overrides.insert("notice".to_string(), AlertSeverity::Critical);
        let config = NotificationsConfig {
            severity_overrides: overrides,
            ..Default::default()
        };
        let state = state_with_key(config, Some(public));

        let msg = notification_msg("agent-1", "notice");
        ingest_envelope(
            &state,
            &signed_envelope(&private, &msg),
            NotificationSourceChannel::Zeromq,
        )
        .await;

        let records = state
            .notification_repo
            .list(&NotificationFilter::default())
            .await
            .unwrap();
        assert_eq!(records[0].severity, AlertSeverity::Critical);
    }

    // ── Alert generation (FR-098) ────────────────────────────────

    #[tokio::test]
    async fn revocation_generates_attestation_failure_alert() {
        let (private, public) = test_keypair();
        let state = state_with_key(NotificationsConfig::default(), Some(public));

        let msg = notification_msg("agent-1", "critical");
        ingest_envelope(
            &state,
            &signed_envelope(&private, &msg),
            NotificationSourceChannel::Zeromq,
        )
        .await;

        let alerts = state
            .alert_repo
            .list_all(None, Some("new"), true)
            .await
            .into_iter()
            .filter(|a| a.source == "keylime-notification")
            .collect::<Vec<_>>();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].alert_type, AlertType::AttestationFailure);
        assert_eq!(alerts[0].state, AlertState::New);
        assert_eq!(alerts[0].affected_agents, vec!["agent-1".to_string()]);
        assert!(alerts[0]
            .description
            .contains("qoute_validation.quote_validation"));
        assert!(alerts[0].description.contains("quote validation failed"));
    }

    #[tokio::test]
    async fn comm_error_generates_agent_unresponsive_alert() {
        let (private, public) = test_keypair();
        let state = state_with_key(NotificationsConfig::default(), Some(public));

        let msg = comm_error_msg("agent-1");
        ingest_envelope(
            &state,
            &signed_envelope(&private, &msg),
            NotificationSourceChannel::Webhook,
        )
        .await;

        let alerts = state
            .alert_repo
            .list_all(None, None, true)
            .await
            .into_iter()
            .filter(|a| a.source == "keylime-notification")
            .collect::<Vec<_>>();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].alert_type, AlertType::AgentUnresponsive);
        assert_eq!(alerts[0].severity, AlertSeverity::Warning);
    }

    // ── WebSocket broadcast (FR-100) ─────────────────────────────

    #[tokio::test]
    async fn ingest_broadcasts_notification_created() {
        let (private, public) = test_keypair();
        let state = state_with_key(NotificationsConfig::default(), Some(public));
        let mut receiver = state.events().subscribe();

        let msg = notification_msg("agent-1", "critical");
        ingest_envelope(
            &state,
            &signed_envelope(&private, &msg),
            NotificationSourceChannel::Zeromq,
        )
        .await;

        let event = receiver.recv().await.unwrap();
        assert_eq!(event.channel, EventChannel::Notifications);
        assert_eq!(event.message["type"], "notification.created");
        assert_eq!(event.message["data"]["agent_id"], "agent-1");
    }

    // ── External removal (FR-101) ────────────────────────────────

    #[tokio::test]
    async fn external_removal_records_info_notification_without_alert() {
        let state = state_with_key(NotificationsConfig::default(), None);

        record_external_agent_removal(&state, "agent-9").await;

        let records = state
            .notification_repo
            .list(&NotificationFilter::default())
            .await
            .unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0].keylime_type,
            KeylimeNotificationType::AgentRemoved
        );
        assert_eq!(
            records[0].event_id.as_deref(),
            Some("agent.removed_externally")
        );
        assert_eq!(records[0].severity, AlertSeverity::Info);
        assert_eq!(
            records[0].source_channel,
            NotificationSourceChannel::Internal
        );

        assert_eq!(
            count_alerts_with_source(&state, "keylime-notification").await,
            0,
            "FR-101 must not raise an alert"
        );

        let entries = state
            .audit_repo
            .query(&AuditFilter::default())
            .await
            .unwrap();
        assert!(entries
            .iter()
            .any(|e| e.action == "AGENT_REMOVED_EXTERNALLY"));
    }

    // ── Quarantine ring bounds ───────────────────────────────────

    #[test]
    fn quarantine_evicts_oldest_beyond_capacity() {
        let quarantine = NotificationQuarantine::default();
        for i in 0..(QUARANTINE_CAPACITY + 10) {
            quarantine.push(
                NotificationSourceChannel::Webhook,
                "test",
                &format!("payload-{i}"),
            );
        }
        assert_eq!(quarantine.len(), QUARANTINE_CAPACITY);
    }

    #[test]
    fn quarantine_truncates_oversized_payloads() {
        let quarantine = NotificationQuarantine::default();
        let oversized = "x".repeat(QUARANTINE_PAYLOAD_LIMIT * 2);
        quarantine.push(NotificationSourceChannel::Webhook, "test", &oversized);
        assert_eq!(quarantine.len(), 1);
        // chars().take() keeps the payload within the limit
        let entries = quarantine.entries.lock().unwrap();
        assert!(entries[0].payload.len() <= QUARANTINE_PAYLOAD_LIMIT);
    }
}
