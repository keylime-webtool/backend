use std::collections::HashMap;

use openidconnect::core::{
    CoreAuthDisplay, CoreAuthPrompt, CoreAuthenticationFlow, CoreErrorResponseType,
    CoreGenderClaim, CoreJsonWebKey, CoreJweContentEncryptionAlgorithm, CoreJwsSigningAlgorithm,
    CoreProviderMetadata, CoreRevocableToken, CoreRevocationErrorResponse,
    CoreTokenIntrospectionResponse, CoreTokenType,
};
use openidconnect::reqwest;
use openidconnect::{
    AdditionalClaims, AuthorizationCode, Client, ClientId, ClientSecret, CsrfToken,
    EmptyExtraTokenFields, EndpointMaybeSet, EndpointNotSet, EndpointSet, IdTokenClaims,
    IdTokenFields, IssuerUrl, Nonce, PkceCodeChallenge, RedirectUrl, StandardErrorResponse,
    StandardTokenResponse, TokenResponse, TokenUrl,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use crate::auth::pending_auth::PendingAuthorization;
use crate::auth::role_mapping::ValidatedIdTokenClaims;
use crate::config::OidcConfig;
use crate::error::{AppError, AppResult};

/// Every ID-token claim that is not one of the standard fields, kept
/// verbatim so the configurable MFA check (SR-002) can read custom claims.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct DashboardAdditionalClaims {
    #[serde(flatten)]
    pub claims: HashMap<String, Value>,
}

impl AdditionalClaims for DashboardAdditionalClaims {}

/// Token response for a client whose ID tokens carry our additional claims.
pub type DashboardTokenResponse = StandardTokenResponse<
    IdTokenFields<
        DashboardAdditionalClaims,
        EmptyExtraTokenFields,
        CoreGenderClaim,
        CoreJweContentEncryptionAlgorithm,
        CoreJwsSigningAlgorithm,
    >,
    CoreTokenType,
>;

/// OIDC client parameterized over [DashboardAdditionalClaims].
pub type DashboardOidcClient<
    HasAuthUrl = EndpointNotSet,
    HasDeviceAuthUrl = EndpointNotSet,
    HasIntrospectionUrl = EndpointNotSet,
    HasRevocationUrl = EndpointNotSet,
    HasTokenUrl = EndpointNotSet,
    HasUserInfoUrl = EndpointNotSet,
> = Client<
    DashboardAdditionalClaims,
    CoreAuthDisplay,
    CoreGenderClaim,
    CoreJweContentEncryptionAlgorithm,
    CoreJsonWebKey,
    CoreAuthPrompt,
    StandardErrorResponse<CoreErrorResponseType>,
    DashboardTokenResponse,
    CoreTokenIntrospectionResponse,
    CoreRevocableToken,
    CoreRevocationErrorResponse,
    HasAuthUrl,
    HasDeviceAuthUrl,
    HasIntrospectionUrl,
    HasRevocationUrl,
    HasTokenUrl,
    HasUserInfoUrl,
>;

/// Client state after successful discovery: the authorization and token
/// endpoints are resolved from the provider metadata.
pub type DiscoveredOidcClient = DashboardOidcClient<
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointSet,
    EndpointMaybeSet,
>;

/// OIDC client for authenticating users via an external Identity Provider
/// (SR-001).
///
/// Constructed via issuer-based discovery ([OidcClient::discover]), so it
/// works against any Keycloak-compatible provider. The authorization-code
/// flow it drives is protected by PKCE (S256), a single-use CSRF `state`,
/// and a nonce; the returned ID token is fully validated before any claim
/// is trusted (SR-002):
///
/// 1. signature via the provider's JWKS (RS256 by default — the algorithm
///    allow-list comes from the discovery document),
/// 2. `iss` matches the configured issuer,
/// 3. `aud` matches this client's ID,
/// 4. `exp`/`iat` are checked against the current time,
/// 5. the `nonce` matches the one from the original authorization request.
pub struct OidcClient {
    inner: DiscoveredOidcClient,
    http: reqwest::Client,
}

impl OidcClient {
    /// Discover the provider configuration from `issuer_url` and build the
    /// client.
    ///
    /// When no client secret is configured the client is public: the code
    /// exchange relies on PKCE S256 (RFC 7636) and the ID-token verifier
    /// only accepts asymmetric signing algorithms, so no shared secret is
    /// ever needed.
    pub async fn discover(config: &OidcConfig, http: reqwest::Client) -> AppResult<Self> {
        let issuer = IssuerUrl::new(config.issuer.clone())
            .map_err(|e| AppError::Internal(format!("invalid OIDC issuer URL: {e}")))?;
        let metadata = CoreProviderMetadata::discover_async(issuer.clone(), &http)
            .await
            .map_err(|e| AppError::ServiceUnavailable(format!("OIDC discovery failed: {e}")))?;

        let token_uri = metadata.token_endpoint().cloned().ok_or_else(|| {
            AppError::ServiceUnavailable("OIDC provider metadata has no token endpoint".into())
        })?;

        let client_secret =
            (!config.is_public_client()).then(|| ClientSecret::new(config.client_secret.clone()));
        let client = DashboardOidcClient::from_provider_metadata(
            metadata,
            ClientId::new(config.client_id.clone()),
            client_secret,
        )
        .set_redirect_uri(
            RedirectUrl::new(config.redirect_uri.clone())
                .map_err(|e| AppError::Internal(format!("invalid OIDC redirect URI: {e}")))?,
        )
        .set_token_uri(TokenUrl::from_url(token_uri.url().clone()));

        Ok(Self {
            inner: client,
            http,
        })
    }

    /// Build the provider authorization URL with a fresh CSRF `state`,
    /// nonce, and PKCE S256 challenge (SR-001).
    ///
    /// `prompt=login` forces re-authentication on every dashboard login:
    /// without it an IdP SSO session cookie would let the provider skip
    /// authentication and issue the ID token with `acr="0"` (session
    /// resumed, not freshly authenticated), silently downgrading the
    /// bootstrap role mapping (SR-002) to Viewer. Forcing a fresh login
    /// keeps `acr="1"` for password logins and the MFA signal honest.
    ///
    /// The server-side half of the request is returned as a
    /// [PendingAuthorization] that the caller must keep for the callback.
    pub fn authorization_request(&self) -> (Url, PendingAuthorization) {
        let (pkce_challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();
        let (url, csrf_token, nonce) = self
            .inner
            .authorize_url(
                CoreAuthenticationFlow::AuthorizationCode,
                CsrfToken::new_random,
                Nonce::new_random,
            )
            .set_pkce_challenge(pkce_challenge)
            .add_prompt(CoreAuthPrompt::Login)
            .url();

        let pending = PendingAuthorization {
            state: csrf_token.secret().clone(),
            nonce,
            pkce_verifier,
        };
        (url, pending)
    }

    /// Exchange the authorization code for tokens and validate the ID token.
    ///
    /// Fails unless the code exchange succeeds and the ID token passes every
    /// validation step listed on [OidcClient]. Never trusts claims from an
    /// unvalidated token.
    pub async fn exchange_code(
        &self,
        code: &str,
        pending: PendingAuthorization,
    ) -> AppResult<ValidatedIdTokenClaims> {
        let PendingAuthorization {
            state: _,
            nonce,
            pkce_verifier,
        } = pending;

        let token_response = self
            .inner
            .exchange_code(AuthorizationCode::new(code.to_string()))
            .set_pkce_verifier(pkce_verifier)
            .request_async(&self.http)
            .await
            .map_err(|e| {
                AppError::Unauthorized(format!("authorization code exchange failed: {e}"))
            })?;

        let id_token = token_response.id_token().ok_or_else(|| {
            AppError::Unauthorized("token response did not include an ID token".into())
        })?;

        let verifier = self.inner.id_token_verifier();
        let claims = id_token
            .claims(&verifier, &nonce)
            .map_err(|e| AppError::Unauthorized(format!("ID token validation failed: {e}")))?;

        Ok(validated_claims_from(claims))
    }
}

/// Extract the role-relevant claims from validated OIDC claims.
fn validated_claims_from(
    claims: &IdTokenClaims<DashboardAdditionalClaims, CoreGenderClaim>,
) -> ValidatedIdTokenClaims {
    ValidatedIdTokenClaims {
        sub: claims.subject().to_string(),
        email: claims
            .email()
            .as_ref()
            .map(|email| email.as_str().to_string()),
        preferred_username: claims
            .preferred_username()
            .as_ref()
            .map(|username| username.as_str().to_string()),
        acr: claims
            .auth_context_ref()
            .as_ref()
            .map(|acr| acr.to_string()),
        amr: claims
            .auth_method_refs()
            .as_ref()
            .map(|refs| refs.iter().map(|amr| amr.to_string()).collect())
            .unwrap_or_default(),
        additional: claims.additional_claims().claims.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn additional_claims_capture_custom_fields() {
        let json = r#"{"mfa_verified": "true", "tenant": "acme"}"#;
        let claims: DashboardAdditionalClaims = serde_json::from_str(json).unwrap();
        assert_eq!(
            claims.claims.get("mfa_verified"),
            Some(&Value::String("true".into()))
        );
        assert_eq!(
            claims.claims.get("tenant"),
            Some(&Value::String("acme".into()))
        );
    }

    #[test]
    fn additional_claims_serialize_roundtrip() {
        let claims = DashboardAdditionalClaims {
            claims: HashMap::from([("k".to_string(), Value::Bool(true))]),
        };
        let json = serde_json::to_string(&claims).unwrap();
        let roundtrip: DashboardAdditionalClaims = serde_json::from_str(&json).unwrap();
        assert_eq!(roundtrip.claims.get("k"), Some(&Value::Bool(true)));
    }
}
