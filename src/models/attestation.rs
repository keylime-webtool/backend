use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Attestation failure severity levels (FR-025).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FailureSeverity {
    Critical,
    High,
    Medium,
    Low,
}

/// Attestation failure types (FR-025).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FailureType {
    QuoteInvalid,
    PolicyViolation,
    EvidenceChainBroken,
    BootViolation,
    Timeout,
    PcrMismatch,
    ClockSkew,
    Unknown,
}

impl FailureType {
    pub fn default_severity(self) -> FailureSeverity {
        match self {
            Self::QuoteInvalid | Self::PolicyViolation | Self::EvidenceChainBroken => {
                FailureSeverity::Critical
            }
            Self::BootViolation | Self::Unknown => FailureSeverity::High,
            Self::Timeout | Self::PcrMismatch => FailureSeverity::Medium,
            Self::ClockSkew => FailureSeverity::Low,
        }
    }
}

/// A single attestation result record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttestationResult {
    pub id: Uuid,
    pub agent_id: Uuid,
    pub timestamp: DateTime<Utc>,
    pub success: bool,
    pub failure_type: Option<FailureType>,
    pub failure_reason: Option<String>,
    pub latency_ms: u64,
    pub verifier_id: String,
}

/// Attestation result filter for the failure list (FR-110, FR-112).
///
/// Mirrors the `query_counts` split: `Failed` is every unsuccessful
/// record whose `failure_type` is not `TIMEOUT` (push-mode FAIL state
/// 101 / pull-mode Failed), while `TimedOut` is only the `TIMEOUT`
/// records (push-mode TIMEOUT state 103).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureResultFilter {
    Failed,
    TimedOut,
}

impl FailureResultFilter {
    /// Whether `result` belongs to this filtered category.
    pub fn matches(self, result: &AttestationResult) -> bool {
        if result.success {
            return false;
        }
        match self {
            Self::Failed => result.failure_type != Some(FailureType::Timeout),
            Self::TimedOut => result.failure_type == Some(FailureType::Timeout),
        }
    }
}

/// A single derived failure record served by the paginated failure
/// list (FR-025, FR-112).
///
/// Carries only derived categorization data (SR-013/SR-014): never raw
/// TPM quotes, IMA logs, or PoP tokens.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AttestationFailure {
    pub agent_id: Uuid,
    pub failure_type: FailureType,
    pub severity: FailureSeverity,
    pub timestamp: DateTime<Utc>,
    pub detail: String,
}

impl From<&AttestationResult> for AttestationFailure {
    fn from(result: &AttestationResult) -> Self {
        let failure_type = result.failure_type.unwrap_or(FailureType::Unknown);
        Self {
            agent_id: result.agent_id,
            failure_type,
            severity: failure_type.default_severity(),
            timestamp: result.timestamp,
            detail: result
                .failure_reason
                .clone()
                .unwrap_or_else(|| "Attestation failed".into()),
        }
    }
}

/// Verification pipeline stage (FR-030).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PipelineStage {
    ReceiveQuote,
    ValidateTpmQuote,
    CheckPcrValues,
    VerifyImaLog,
    VerifyMeasuredBoot,
}

/// Status of a single pipeline stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StageStatus {
    Pass,
    Fail,
    NotReached,
}

/// A verification pipeline result for one attestation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PipelineResult {
    pub stage: PipelineStage,
    pub status: StageStatus,
    pub duration_ms: Option<u64>,
}

/// Correlated incident grouping multiple failures (FR-026).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorrelatedIncident {
    pub id: Uuid,
    pub failure_ids: Vec<Uuid>,
    pub correlation_type: CorrelationType,
    pub suggested_root_cause: Option<String>,
    pub recommended_action: Option<String>,
    pub created_at: DateTime<Utc>,
}

/// Correlated incident for the paginated incident list (FR-026, FR-027,
/// SDD 3.3.6). Incidents are derived from attestation history; no
/// upstream incident API exists (NFR-003). Ordering for pagination is
/// `created_at DESC, id ASC` (deterministic tie-break).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Incident {
    pub id: Uuid,
    pub correlation_type: CorrelationType,
    pub severity: String,
    pub affected_agents: Vec<String>,
    pub failure_type: FailureType,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub failure_count: usize,
    pub root_cause: Option<String>,
    pub recommended_action: Option<String>,
    pub audit_link: Option<String>,
    pub status: String,
    #[serde(default)]
    pub orphan: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CorrelationType {
    Temporal,
    Causal,
    Topological,
    PolicyLinked,
}

/// A single hourly bucket in the attestation timeline.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimelineBucket {
    pub hour: DateTime<Utc>,
    pub successful: u64,
    pub failed: u64,
    pub timed_out: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn critical_failure_types_map_to_critical_severity() {
        assert_eq!(
            FailureType::QuoteInvalid.default_severity(),
            FailureSeverity::Critical
        );
        assert_eq!(
            FailureType::PolicyViolation.default_severity(),
            FailureSeverity::Critical
        );
        assert_eq!(
            FailureType::EvidenceChainBroken.default_severity(),
            FailureSeverity::Critical
        );
    }

    #[test]
    fn high_severity_failure_types() {
        assert_eq!(
            FailureType::BootViolation.default_severity(),
            FailureSeverity::High
        );
        assert_eq!(
            FailureType::Unknown.default_severity(),
            FailureSeverity::High
        );
    }

    #[test]
    fn medium_severity_failure_types() {
        assert_eq!(
            FailureType::Timeout.default_severity(),
            FailureSeverity::Medium
        );
        assert_eq!(
            FailureType::PcrMismatch.default_severity(),
            FailureSeverity::Medium
        );
    }

    #[test]
    fn low_severity_failure_types() {
        assert_eq!(
            FailureType::ClockSkew.default_severity(),
            FailureSeverity::Low
        );
    }

    #[test]
    fn failure_type_serde_roundtrip() {
        let ft = FailureType::EvidenceChainBroken;
        let json = serde_json::to_string(&ft).unwrap();
        assert_eq!(json, "\"EVIDENCE_CHAIN_BROKEN\"");
        let deserialized: FailureType = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized, ft);
    }

    #[test]
    fn pipeline_stage_serde_roundtrip() {
        let stage = PipelineStage::ValidateTpmQuote;
        let json = serde_json::to_string(&stage).unwrap();
        assert_eq!(json, "\"validate_tpm_quote\"");
        let deserialized: PipelineStage = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized, stage);
    }

    fn result(success: bool, failure_type: Option<FailureType>) -> AttestationResult {
        AttestationResult {
            id: Uuid::new_v4(),
            agent_id: Uuid::new_v4(),
            timestamp: Utc::now(),
            success,
            failure_type,
            failure_reason: None,
            latency_ms: 42,
            verifier_id: "verifier-1".into(),
        }
    }

    #[test]
    fn failed_filter_matches_non_timeout_failures_only() {
        assert!(
            FailureResultFilter::Failed.matches(&result(false, Some(FailureType::QuoteInvalid)))
        );
        assert!(FailureResultFilter::Failed.matches(&result(false, None)));
        assert!(!FailureResultFilter::Failed.matches(&result(false, Some(FailureType::Timeout))));
        assert!(!FailureResultFilter::Failed.matches(&result(true, None)));
    }

    #[test]
    fn timed_out_filter_matches_timeout_failures_only() {
        assert!(FailureResultFilter::TimedOut.matches(&result(false, Some(FailureType::Timeout))));
        assert!(!FailureResultFilter::TimedOut.matches(&result(false, Some(FailureType::Unknown))));
        assert!(!FailureResultFilter::TimedOut.matches(&result(true, None)));
    }

    #[test]
    fn attestation_failure_derives_type_severity_and_detail() {
        let source = result(false, Some(FailureType::Timeout));
        let failure = AttestationFailure::from(&source);
        assert_eq!(failure.agent_id, source.agent_id);
        assert_eq!(failure.failure_type, FailureType::Timeout);
        assert_eq!(failure.severity, FailureSeverity::Medium);
        assert_eq!(failure.detail, "Attestation failed");
    }

    #[test]
    fn correlation_type_serde_roundtrip() {
        let ct = CorrelationType::Topological;
        let json = serde_json::to_string(&ct).unwrap();
        assert_eq!(json, "\"topological\"");
        let deserialized: CorrelationType = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized, ct);
    }
}
