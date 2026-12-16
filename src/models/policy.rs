use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Policy type discriminator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyKind {
    Ima,
    MeasuredBoot,
}

impl PolicyKind {
    /// Infer policy kind from the policy name.
    ///
    /// Checks for common measured-boot naming patterns ("boot", "mb-",
    /// "mb_", "measured"); everything else defaults to IMA.
    pub fn from_name(name: &str) -> Self {
        let lower = name.to_lowercase();
        if lower.contains("boot")
            || lower.starts_with("mb-")
            || lower.starts_with("mb_")
            || lower.contains("measured")
        {
            PolicyKind::MeasuredBoot
        } else {
            PolicyKind::Ima
        }
    }

    /// Classify a policy using agent data when available, falling back
    /// to the name-based heuristic.
    pub fn classify(name: &str, agents: &[crate::keylime::models::VerifierAgent]) -> Self {
        if agents.iter().any(|a| a.effective_mb_policy() == Some(name)) {
            return PolicyKind::MeasuredBoot;
        }
        if agents
            .iter()
            .any(|a| a.effective_ima_policy() == Some(name))
        {
            return PolicyKind::Ima;
        }
        PolicyKind::from_name(name)
    }
}

/// An IMA or measured boot policy (FR-033, FR-036).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy {
    pub id: String,
    pub name: String,
    pub kind: PolicyKind,
    pub version: u32,
    pub checksum: String,
    pub entry_count: u64,
    pub assigned_agents: u64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub updated_by: String,
    pub content: Option<String>,
}

/// Policy change approval status.
///
/// By default a change goes straight from submission to approval by
/// a single Admin (SDD 3.6.3); `PendingApproval`/`Approved`/
/// `Rejected`/`Expired` exist as the hook for optional external
/// change-management gating (FR-041).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalStatus {
    Draft,
    PendingApproval,
    Approved,
    Rejected,
    Expired,
}

/// A policy change record: submission, staged content, and the
/// approval trail applied to the policy (FR-034).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyChange {
    pub id: String,
    pub policy_id: String,
    pub drafter: String,
    pub approver: Option<String>,
    pub status: ApprovalStatus,
    pub previous_version: u32,
    pub proposed_version: u32,
    pub submitted_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub approved_at: Option<DateTime<Utc>>,
    /// The proposed policy content, applied when an Admin approves
    /// the change (FR-034).
    #[serde(default)]
    pub staged_content: Option<String>,
}

/// Impact analysis result (FR-038).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImpactAnalysis {
    pub policy_id: String,
    pub unaffected_agents: u64,
    pub affected_agents: u64,
    pub will_fail_agents: u64,
    pub hashes_added: u64,
    pub hashes_removed: u64,
    pub hashes_modified: u64,
    pub recommendation: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_kind_serde_roundtrip() {
        for (kind, expected) in [
            (PolicyKind::Ima, "\"ima\""),
            (PolicyKind::MeasuredBoot, "\"measured_boot\""),
        ] {
            let json = serde_json::to_string(&kind).unwrap();
            assert_eq!(json, expected);
            let deserialized: PolicyKind = serde_json::from_str(&json).unwrap();
            assert_eq!(deserialized, kind);
        }
    }

    #[test]
    fn approval_status_serde_roundtrip() {
        for (status, expected) in [
            (ApprovalStatus::Draft, "\"draft\""),
            (ApprovalStatus::PendingApproval, "\"pending_approval\""),
            (ApprovalStatus::Approved, "\"approved\""),
            (ApprovalStatus::Rejected, "\"rejected\""),
            (ApprovalStatus::Expired, "\"expired\""),
        ] {
            let json = serde_json::to_string(&status).unwrap();
            assert_eq!(json, expected);
            let deserialized: ApprovalStatus = serde_json::from_str(&json).unwrap();
            assert_eq!(deserialized, status);
        }
    }

    #[test]
    fn from_name_detects_boot_keyword() {
        assert_eq!(
            PolicyKind::from_name("boot-policy"),
            PolicyKind::MeasuredBoot
        );
        assert_eq!(
            PolicyKind::from_name("secure-boot-1"),
            PolicyKind::MeasuredBoot
        );
    }

    #[test]
    fn from_name_detects_mb_prefix() {
        assert_eq!(PolicyKind::from_name("mb-5555"), PolicyKind::MeasuredBoot);
        assert_eq!(
            PolicyKind::from_name("mb_refstate"),
            PolicyKind::MeasuredBoot
        );
        assert_eq!(PolicyKind::from_name("MB-Policy"), PolicyKind::MeasuredBoot);
    }

    #[test]
    fn from_name_detects_measured_keyword() {
        assert_eq!(
            PolicyKind::from_name("measured-boot-ref"),
            PolicyKind::MeasuredBoot
        );
    }

    #[test]
    fn from_name_defaults_to_ima() {
        assert_eq!(PolicyKind::from_name("ima-5555"), PolicyKind::Ima);
        assert_eq!(PolicyKind::from_name("my-policy"), PolicyKind::Ima);
        assert_eq!(PolicyKind::from_name("allowlist-prod"), PolicyKind::Ima);
    }

    fn default_verifier() -> crate::keylime::models::VerifierAgent {
        serde_json::from_value(serde_json::json!({})).unwrap()
    }

    #[test]
    fn classify_detects_mb_from_agent_data() {
        let agent = crate::keylime::models::VerifierAgent {
            mb_policy: Some("my-policy".into()),
            ..default_verifier()
        };
        assert_eq!(
            PolicyKind::classify("my-policy", &[agent]),
            PolicyKind::MeasuredBoot
        );
    }

    #[test]
    fn classify_detects_ima_from_agent_data() {
        let agent = crate::keylime::models::VerifierAgent {
            ima_policy: Some("my-policy".into()),
            ..default_verifier()
        };
        assert_eq!(PolicyKind::classify("my-policy", &[agent]), PolicyKind::Ima);
    }

    #[test]
    fn classify_falls_back_to_name_heuristic() {
        assert_eq!(
            PolicyKind::classify("boot-policy", &[]),
            PolicyKind::MeasuredBoot
        );
        assert_eq!(PolicyKind::classify("allowlist-prod", &[]), PolicyKind::Ima);
    }

    #[test]
    fn impact_analysis_serializes() {
        let analysis = ImpactAnalysis {
            policy_id: "pol-001".into(),
            unaffected_agents: 90,
            affected_agents: 10,
            will_fail_agents: 2,
            hashes_added: 5,
            hashes_removed: 1,
            hashes_modified: 3,
            recommendation: "Review before applying".into(),
        };
        let json = serde_json::to_value(&analysis).unwrap();
        assert_eq!(json["policy_id"], "pol-001");
        assert_eq!(json["affected_agents"], 10);
        assert_eq!(json["will_fail_agents"], 2);
        assert_eq!(json["hashes_modified"], 3);
    }
}
