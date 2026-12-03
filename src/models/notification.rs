use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::models::alert::AlertSeverity;

/// Keylime notification types carried on the revocation channels
/// (SDD 3.3.9). `AgentRemoved` is synthesized by the dashboard itself
/// for external-deletion detection (FR-101) and never appears on the
/// Keylime wire; the two wire variants keep their upstream names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeylimeNotificationType {
    Revocation,
    CommError,
    AgentRemoved,
}

impl KeylimeNotificationType {
    /// Stable wire name used in the dedup key computation (FR-096).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Revocation => "revocation",
            Self::CommError => "comm_error",
            Self::AgentRemoved => "agent_removed",
        }
    }
}

/// Which channel delivered a notification (FR-096/097). `Internal`
/// marks records synthesized by the backend (FR-101).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationSourceChannel {
    Zeromq,
    Webhook,
    Internal,
}

impl NotificationSourceChannel {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Zeromq => "zeromq",
            Self::Webhook => "webhook",
            Self::Internal => "internal",
        }
    }
}

impl std::fmt::Display for NotificationSourceChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// An ingested Keylime notification record (SDD 3.3.9, FR-096).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NotificationRecord {
    pub id: Uuid,
    pub keylime_type: KeylimeNotificationType,
    pub agent_id: String,
    /// Upstream event identifier, kept verbatim — including the
    /// historical `"qoute_validation.quote_validation"` typo.
    pub event_id: Option<String>,
    /// Keylime-native severity label (info|notice|warning|error|
    /// critical|alert|emergency), before dashboard mapping.
    pub severity_label: Option<String>,
    pub context: Option<serde_json::Value>,
    pub meta_data: Option<String>,
    pub source_channel: NotificationSourceChannel,
    /// Asctime string from the Keylime envelope, carried verbatim
    /// (parsed leniently — never re-normalized).
    pub event_time: String,
    pub received_at: DateTime<Utc>,
    pub signature_valid: bool,
    /// sha256 hex of `agent_id|keylime_type|event_id|event_time`.
    pub dedup_key: String,
    /// `None` means unread (FR-009).
    pub read_at: Option<DateTime<Utc>>,
    /// Dashboard-mapped severity per FR-098.
    pub severity: AlertSeverity,
}

impl NotificationRecord {
    /// Compute the FR-096 dedup key: sha256 hex of
    /// `agent_id|keylime_type|event_id|event_time` with absent
    /// `event_id` encoded as the empty string.
    pub fn compute_dedup_key(
        agent_id: &str,
        keylime_type: KeylimeNotificationType,
        event_id: Option<&str>,
        event_time: &str,
    ) -> String {
        let mut hasher = Sha256::new();
        hasher.update(agent_id.as_bytes());
        hasher.update(b"|");
        hasher.update(keylime_type.as_str().as_bytes());
        hasher.update(b"|");
        hasher.update(event_id.unwrap_or("").as_bytes());
        hasher.update(b"|");
        hasher.update(event_time.as_bytes());
        hex::encode(hasher.finalize())
    }
}

/// Query filters for the notification list endpoint (FR-096).
#[derive(Debug, Default, Clone)]
pub struct NotificationFilter {
    pub agent_id: Option<String>,
    pub keylime_type: Option<KeylimeNotificationType>,
    pub severity: Option<AlertSeverity>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_record() -> NotificationRecord {
        NotificationRecord {
            id: Uuid::nil(),
            keylime_type: KeylimeNotificationType::Revocation,
            agent_id: "a1b2c3d4-0000-1111-2222-333344445555".into(),
            event_id: Some("qoute_validation.quote_validation".into()),
            severity_label: Some("critical".into()),
            context: Some(serde_json::json!({"message": "quote validation failed"})),
            meta_data: None,
            source_channel: NotificationSourceChannel::Zeromq,
            event_time: "Thu Dec  3 09:00:00 2026".into(),
            received_at: DateTime::parse_from_rfc3339("2026-12-03T09:00:01Z")
                .unwrap()
                .with_timezone(&Utc),
            signature_valid: true,
            dedup_key: "deadbeef".into(),
            read_at: None,
            severity: AlertSeverity::Critical,
        }
    }

    #[test]
    fn keylime_type_serde_roundtrip() {
        for (variant, expected) in [
            (KeylimeNotificationType::Revocation, "\"revocation\""),
            (KeylimeNotificationType::CommError, "\"comm_error\""),
            (KeylimeNotificationType::AgentRemoved, "\"agent_removed\""),
        ] {
            let json = serde_json::to_string(&variant).unwrap();
            assert_eq!(json, expected);
            let deserialized: KeylimeNotificationType = serde_json::from_str(&json).unwrap();
            assert_eq!(deserialized, variant);
        }
    }

    #[test]
    fn source_channel_serde_roundtrip() {
        for (variant, expected) in [
            (NotificationSourceChannel::Zeromq, "\"zeromq\""),
            (NotificationSourceChannel::Webhook, "\"webhook\""),
            (NotificationSourceChannel::Internal, "\"internal\""),
        ] {
            let json = serde_json::to_string(&variant).unwrap();
            assert_eq!(json, expected);
            let deserialized: NotificationSourceChannel = serde_json::from_str(&json).unwrap();
            assert_eq!(deserialized, variant);
        }
    }

    #[test]
    fn record_serializes_with_contract_field_names() {
        let json = serde_json::to_value(sample_record()).unwrap();
        assert_eq!(json["keylime_type"], "revocation");
        assert_eq!(json["source_channel"], "zeromq");
        assert_eq!(json["signature_valid"], true);
        assert_eq!(json["dedup_key"], "deadbeef");
        assert_eq!(json["severity"], "critical");
        assert!(json["read_at"].is_null());
        assert_eq!(json["event_id"], "qoute_validation.quote_validation");
        assert_eq!(json["context"]["message"], "quote validation failed");
    }

    #[test]
    fn dedup_key_is_deterministic_and_event_id_sensitive() {
        let base = NotificationRecord::compute_dedup_key(
            "agent-1",
            KeylimeNotificationType::Revocation,
            Some("event-1"),
            "2026-12-03T09:00:00Z",
        );
        let same = NotificationRecord::compute_dedup_key(
            "agent-1",
            KeylimeNotificationType::Revocation,
            Some("event-1"),
            "2026-12-03T09:00:00Z",
        );
        assert_eq!(base, same);
        assert_eq!(base.len(), 64);

        let other_event = NotificationRecord::compute_dedup_key(
            "agent-1",
            KeylimeNotificationType::Revocation,
            Some("event-2"),
            "2026-12-03T09:00:00Z",
        );
        assert_ne!(base, other_event);

        let missing_event = NotificationRecord::compute_dedup_key(
            "agent-1",
            KeylimeNotificationType::Revocation,
            None,
            "2026-12-03T09:00:00Z",
        );
        assert_ne!(base, missing_event);
    }
}
