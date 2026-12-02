use std::collections::HashMap;

use serde_json::Value;

use crate::auth::rbac::Role;
use crate::config::{MfaClaimConfig, RoleMappingMode};

/// Role-relevant claims extracted from a cryptographically validated OIDC
/// ID token (IR-024).
///
/// This is the input to the role mapping; nothing here is trusted unless it
/// came from a token whose signature, issuer, audience, and expiry were
/// verified by the OIDC client.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ValidatedIdTokenClaims {
    pub sub: String,
    pub email: Option<String>,
    pub preferred_username: Option<String>,
    /// `acr` — authentication context class reference (Keycloak MFA signal).
    pub acr: Option<String>,
    /// `amr` — authentication method references.
    pub amr: Vec<String>,
    /// All remaining claims, keyed by claim name.
    pub additional: HashMap<String, Value>,
}

/// Map validated ID-token claims to a dashboard role (SDD 3.5.3,
/// "OIDC Role Mapping (Bootstrap)").
///
/// - bootstrap mode: authenticated + MFA claim -> Admin, otherwise Viewer.
///   The MFA decision is made server-side from the validated token only.
/// - groups mode: group-based assignment is not implemented yet, so no
///   mapping grants privileged roles.
///
/// The Operator role is reserved during bootstrap and is never returned
/// here, regardless of what the token or the frontend assert.
pub fn map_role(
    claims: &ValidatedIdTokenClaims,
    mode: RoleMappingMode,
    mfa: &MfaClaimConfig,
) -> Role {
    match mode {
        RoleMappingMode::Bootstrap => {
            if mfa_claim_satisfied(claims, mfa) {
                Role::Admin
            } else {
                Role::Viewer
            }
        }
        RoleMappingMode::Groups => Role::Viewer,
    }
}

/// Whether the configured MFA claim is present in the validated claims
/// with one of the accepted values (SR-002).
pub fn mfa_claim_satisfied(claims: &ValidatedIdTokenClaims, mfa: &MfaClaimConfig) -> bool {
    claim_values(claims, &mfa.claim)
        .iter()
        .any(|value| mfa.accepted_values.contains(value))
}

fn claim_values(claims: &ValidatedIdTokenClaims, claim: &str) -> Vec<String> {
    match claim {
        "acr" => claims.acr.clone().into_iter().collect(),
        "amr" => claims.amr.clone(),
        _ => string_values(claims.additional.get(claim)),
    }
}

fn string_values(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|item| item.as_str().map(String::from))
            .collect(),
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn claims_with_acr(acr: Option<&str>) -> ValidatedIdTokenClaims {
        ValidatedIdTokenClaims {
            sub: "user-1".into(),
            acr: acr.map(String::from),
            ..Default::default()
        }
    }

    fn bootstrap_mfa() -> MfaClaimConfig {
        MfaClaimConfig {
            claim: "acr".into(),
            accepted_values: vec!["1".into()],
        }
    }

    #[test]
    fn mfa_claim_grants_admin() {
        let claims = claims_with_acr(Some("1"));
        assert_eq!(
            map_role(&claims, RoleMappingMode::Bootstrap, &bootstrap_mfa()),
            Role::Admin
        );
    }

    #[test]
    fn missing_mfa_claims_fall_back_to_viewer() {
        let claims = claims_with_acr(None);
        assert_eq!(
            map_role(&claims, RoleMappingMode::Bootstrap, &bootstrap_mfa()),
            Role::Viewer
        );
    }

    #[test]
    fn mfa_claim_with_unaccepted_value_falls_back_to_viewer() {
        let claims = claims_with_acr(Some("0"));
        assert_eq!(
            map_role(&claims, RoleMappingMode::Bootstrap, &bootstrap_mfa()),
            Role::Viewer
        );
    }

    #[test]
    fn amr_claim_checked_as_list() {
        let mfa = MfaClaimConfig {
            claim: "amr".into(),
            accepted_values: vec!["mfa".into(), "otp".into()],
        };
        let mut claims = claims_with_acr(None);
        claims.amr = vec!["pwd".into(), "otp".into()];
        assert_eq!(
            map_role(&claims, RoleMappingMode::Bootstrap, &mfa),
            Role::Admin
        );

        claims.amr = vec!["pwd".into()];
        assert_eq!(
            map_role(&claims, RoleMappingMode::Bootstrap, &mfa),
            Role::Viewer
        );
    }

    #[test]
    fn custom_claim_checked_as_string() {
        let mfa = MfaClaimConfig {
            claim: "mfa_verified".into(),
            accepted_values: vec!["true".into()],
        };
        let mut claims = claims_with_acr(None);
        claims
            .additional
            .insert("mfa_verified".into(), json!("true"));
        assert_eq!(
            map_role(&claims, RoleMappingMode::Bootstrap, &mfa),
            Role::Admin
        );
    }

    #[test]
    fn custom_claim_checked_as_list() {
        let mfa = MfaClaimConfig {
            claim: "auth_methods".into(),
            accepted_values: vec!["hw_key".into()],
        };
        let mut claims = claims_with_acr(None);
        claims
            .additional
            .insert("auth_methods".into(), json!(["pwd", "hw_key"]));
        assert_eq!(
            map_role(&claims, RoleMappingMode::Bootstrap, &mfa),
            Role::Admin
        );

        claims
            .additional
            .insert("auth_methods".into(), json!(["pwd"]));
        assert_eq!(
            map_role(&claims, RoleMappingMode::Bootstrap, &mfa),
            Role::Viewer
        );
    }

    #[test]
    fn custom_claim_with_non_string_value_is_ignored() {
        let mfa = MfaClaimConfig {
            claim: "mfa_verified".into(),
            accepted_values: vec!["true".into()],
        };
        let mut claims = claims_with_acr(None);
        claims.additional.insert("mfa_verified".into(), json!(true));
        assert_eq!(
            map_role(&claims, RoleMappingMode::Bootstrap, &mfa),
            Role::Viewer
        );
    }

    #[test]
    fn frontend_role_claims_are_never_trusted() {
        // A token asserting dashboard roles in arbitrary claims must not
        // influence the mapping.
        let mut claims = claims_with_acr(None);
        claims.additional.insert("role".into(), json!("admin"));
        claims
            .additional
            .insert("groups".into(), json!(["admins", "operators"]));
        claims.amr = vec!["admin".into()];
        assert_eq!(
            map_role(&claims, RoleMappingMode::Bootstrap, &bootstrap_mfa()),
            Role::Viewer
        );
    }

    #[test]
    fn operator_is_never_assigned_in_bootstrap() {
        let mfa = bootstrap_mfa();
        for acr in [None, Some("0"), Some("1"), Some("2")] {
            let claims = claims_with_acr(acr);
            let role = map_role(&claims, RoleMappingMode::Bootstrap, &mfa);
            assert_ne!(role, Role::Operator);
        }
    }

    #[test]
    fn groups_mode_grants_viewer_until_implemented() {
        let claims = claims_with_acr(Some("1"));
        assert_eq!(
            map_role(&claims, RoleMappingMode::Groups, &bootstrap_mfa()),
            Role::Viewer
        );
    }

    #[test]
    fn mfa_satisfied_checks_only_the_configured_claim() {
        let claims = claims_with_acr(Some("1"));
        let amr_only = MfaClaimConfig {
            claim: "amr".into(),
            accepted_values: vec!["otp".into()],
        };
        assert!(!mfa_claim_satisfied(&claims, &amr_only));
    }
}
