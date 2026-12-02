//! End-to-end OIDC authentication tests against an in-process mock IdP.
//!
//! The mock is a Keycloak-compatible provider (discovery, authorize,
//! token, JWKS) that signs RS256 ID tokens with a static test key, so the
//! full `login -> callback -> JWT` exchange runs exactly as it would
//! against a real provider (SR-001, SR-002, SR-010, SR-011).

use std::collections::HashMap;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::State;
use axum::http::{Method, Request, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rsa::pkcs1v15::SigningKey;
use rsa::pkcs8::DecodePrivateKey;
use rsa::sha2::Sha256;
use rsa::signature::{SignatureEncoding, Signer};
use rsa::traits::PublicKeyParts;
use rsa::RsaPrivateKey;
use serde_json::{json, Value};
use tokio::sync::Mutex;
use tower::ServiceExt;

use keylime_webtool_backend::api::routes::build_router;
use keylime_webtool_backend::auth::oidc::OidcClient;
use keylime_webtool_backend::auth::service::{AuthService, AuthSettings};
use keylime_webtool_backend::config::{KeylimeConfig, OidcConfig};
use keylime_webtool_backend::keylime::client::KeylimeClient;
use keylime_webtool_backend::repository::{InMemoryCacheBackend, Repositories};
use keylime_webtool_backend::state::AppState;

/// PKCS#8 RSA private key used only by the mock IdP to sign ID tokens.
/// Generated for tests; never used anywhere else.
const MOCK_IDP_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDsjq4HYC/QX9DB
dLkkHfh0B0V+UPvwRRymsB5EDJEbF/8wt+qjfYMUX3yVaeTu6ruokcSPYxqD4cwK
0CzWeQZcIO7L6e+ABR/C7kqehOlVgR8breYvf8h1Bly4YEt/p/7xhIf+DdbG4oDz
yRSDLgrYfCAn83CKQLA1W25F6E0uiNWgC5j7N07bVgml+ZlFJjn82xeqwZZhkRQK
hcg2LZqBb77fAE+AUbXJprki1cmQSvJDRQGM6xEIFumVoOyK2xM9jnReqS8Tipok
EGh8E8mSx7jYz//moQeP2aKVYdZWFWXF0vhQbETvJN5FCMpl2VpC+YN1a6lsqzCd
hgoPIB4BAgMBAAECggEACbwha0pJDXEz/RIZoGPfWp8F/BnHFG8zq6RpynEd85h8
NvwKmunKYCdB0EBIXJCqYliFV0VDzROYuwUwIy9d1KLCUP/yjDkpwnLd/UII/CzR
I+l3JJNEo5Q8cpX75Wf7dOL4WbsmEI83sVCgGHnnllsdU6eQBRB+b+OwWQ4jRvvk
VPk/RYPqUNJJpmP3ptFyN5t0KLX3+6NJ5aFbPqASTicl6kNOzk3j4d/bVp/4LSmY
iD6nm70EV0eeaofRnPM55E2VM4a8xFIcXtqICvZlhyE6JSv1uG/AVPhjHgWpACZ4
jFFa7to5S0HcX/porheMKX5rsL1ZiUKXyrUakeLWJQKBgQD5z3BM5M5jZWeU65g2
DatkJr8N5RDweRblgwftp/hwvfhQHZ+aiZUYaA/8AXcqaUy3EWi9HpqFVDURXTMo
qiCdPOmUA6q9PWtxUvMeEznYuYwu/OFeEIyF37HYW0e0yQkckdX1ZE83UeGHJ1sC
aObi6DPVskN5YMQryoDm00HpPwKBgQDyay1C5x8uyL1WYlSqDC/YTJnstgQcsNQF
PyNoFVgZs2HIy7PyCMzsYJHIYVERI5j68ukYcg1VqjRDp/ATuk0Iag4wpcwDoOIP
Ya/zy58jfGx9xDEueHGlNvgJZ69X9VIUu3Lg69BX/HQRvpbXys7AiMDSAbSkvZS3
0MB74+7ovwKBgQCX8ZqGyqzWPDmSlPIR/qJ+2ipfEzMIcT6B/v71iLNOL943LK2F
W6W6IKGIUIPg4gdtWkNwtIqcCin1E9EoLMKFoSUZiFlznUYaua9yXZNTxRgFBH83
ra0rSHJt/KdSyOyn2fRfu9GK/lzEziVHA/NblIzir/jmfPsU/6kDvP9cFQKBgAN8
AuSJSet0OzR4qVrgXfev8i5y11BKQmHo7Gtcky2bZHZsZyO9eKSVJsNIks+6QUKq
JyuQyBxJHAM08MB31w+d5qJQX8RVlao+7zaD4L+z1CNipIpUdN25EougD+clwY5G
u3n8Kbx6BnkS0jw70Aj4bj0WhTAxAWg6+elN92slAoGBAInGvPhAl5vUptR4F4cf
y4zfOS1MEOsGCdRPbAH2U8HDwdfO4SXhTgPV5FuRaNUnvz1HvgeVHOu0FiH7Uy7U
nSpuG+ZCPDjP88JOf8p99MzvPGVuWc9aQXxTS2JvtyK2cCIiG7b3hgGlaTko8SCQ
O8shuH3SymNvW8vqJt+ot6ps
-----END PRIVATE KEY-----";

const MOCK_KEY_ID: &str = "mock-idp-key-1";
const CLIENT_ID: &str = "dashboard-test-client";

/// Per-authorization data the mock IdP remembers between the authorize
/// and token endpoints.
#[derive(Clone)]
struct IssuedGrant {
    nonce: String,
    acr: String,
}

#[derive(Clone)]
struct MockIdp {
    issuer: String,
    signing_key: SigningKey<Sha256>,
    public_jwks: Value,
    grants: Arc<Mutex<HashMap<String, IssuedGrant>>>,
}

impl MockIdp {
    async fn start() -> (Self, String) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let issuer = format!("http://{addr}");

        let private_key = RsaPrivateKey::from_pkcs8_pem(MOCK_IDP_KEY_PEM).unwrap();
        let public_key = rsa::RsaPublicKey::from(&private_key);
        let signing_key = SigningKey::<Sha256>::new(private_key);
        let public_jwks = json!({
            "keys": [{
                "kty": "RSA",
                "kid": MOCK_KEY_ID,
                "use": "sig",
                "alg": "RS256",
                "n": URL_SAFE_NO_PAD.encode(public_key.n().to_bytes_be()),
                "e": URL_SAFE_NO_PAD.encode(public_key.e().to_bytes_be()),
            }]
        });

        let mock = Self {
            issuer: issuer.clone(),
            signing_key,
            public_jwks,
            grants: Arc::new(Mutex::new(HashMap::new())),
        };

        let app = Router::new()
            .route("/.well-known/openid-configuration", get(discovery_endpoint))
            .route("/jwks", get(jwks_endpoint))
            .route("/authorize", get(authorize_endpoint))
            .route("/token", post(token_endpoint))
            .with_state(mock.clone());

        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        (mock, issuer)
    }

    fn sign_id_token(&self, claims: &Value) -> String {
        let header = json!({"alg": "RS256", "typ": "JWT", "kid": MOCK_KEY_ID});
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_string(&header).unwrap()),
            URL_SAFE_NO_PAD.encode(serde_json::to_string(claims).unwrap()),
        );
        let signature = self.signing_key.sign(signing_input.as_bytes());
        format!(
            "{signing_input}.{}",
            URL_SAFE_NO_PAD.encode(signature.to_vec())
        )
    }
}

async fn discovery_endpoint(State(idp): State<MockIdp>) -> Json<Value> {
    Json(json!({
        "issuer": idp.issuer,
        "authorization_endpoint": format!("{}/authorize", idp.issuer),
        "token_endpoint": format!("{}/token", idp.issuer),
        "jwks_uri": format!("{}/jwks", idp.issuer),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "code_challenge_methods_supported": ["S256"],
    }))
}

async fn jwks_endpoint(State(idp): State<MockIdp>) -> Json<Value> {
    Json(idp.public_jwks.clone())
}

/// The authorize endpoint records the nonce (and the test-controlled
/// `acr` value) under a fresh code, playing the role of the provider's
/// login screen.
async fn authorize_endpoint(
    State(idp): State<MockIdp>,
    axum::extract::Query(params): axum::extract::Query<HashMap<String, String>>,
) -> Json<Value> {
    let nonce = params.get("nonce").cloned().unwrap_or_default();
    // The test appends `acr` to the authorization URL to choose whether
    // the (pretend) user completed MFA.
    let acr = params
        .get("acr")
        .cloned()
        .unwrap_or_else(|| "1".to_string());
    let code = format!("code-{}", uuid::Uuid::new_v4());
    idp.grants
        .lock()
        .await
        .insert(code.clone(), IssuedGrant { nonce, acr });
    Json(json!({ "code": code, "state": params.get("state") }))
}

async fn token_endpoint(
    State(idp): State<MockIdp>,
    axum::extract::Form(params): axum::extract::Form<HashMap<String, String>>,
) -> Json<Value> {
    let code = params.get("code").cloned().unwrap_or_default();
    let Some(grant) = idp.grants.lock().await.remove(&code) else {
        return Json(json!({ "error": "invalid_grant" }));
    };

    let now = chrono::Utc::now().timestamp();
    let id_token_claims = json!({
        "iss": idp.issuer,
        "sub": "user-42",
        "aud": CLIENT_ID,
        "exp": now + 300,
        "iat": now,
        "auth_time": now,
        "nonce": grant.nonce,
        "acr": grant.acr,
        "email": "user-42@corp.example",
        "preferred_username": "user-42",
    });

    Json(json!({
        "access_token": "mock-access-token",
        "token_type": "Bearer",
        "expires_in": 300,
        "id_token": idp.sign_id_token(&id_token_claims),
    }))
}

struct TestBackend {
    app: Router,
    state: AppState,
}

impl TestBackend {
    async fn start(issuer: &str) -> Self {
        Self::start_with_client(issuer, "test-client-secret").await
    }

    /// Start with an explicit client secret; pass `None` for a public
    /// client that relies on PKCE alone.
    async fn start_with_client(issuer: &str, client_secret: &str) -> Self {
        let keylime_config = KeylimeConfig {
            verifier_url: "http://localhost:3000".into(),
            registrar_url: "http://localhost:3001".into(),
            mtls: None,
            timeout_secs: 5,
            observation_interval_secs: 30,
            circuit_breaker: Default::default(),
        };
        let client = KeylimeClient::new(keylime_config).unwrap();
        let repos = Repositories::in_memory();

        let oidc_config = OidcConfig {
            issuer: issuer.to_string(),
            client_id: CLIENT_ID.to_string(),
            client_secret: client_secret.to_string(),
            redirect_uri: "http://127.0.0.1:5173/auth/callback".to_string(),
        };
        let oidc = OidcClient::discover(&oidc_config, reqwest::Client::new())
            .await
            .expect("mock IdP discovery must succeed");

        let auth = AuthService::new(
            AuthSettings::development().with_jwt_secret("integration-test-secret-32b"),
        )
        .with_oidc(Arc::new(oidc));

        let state = AppState::new(
            client,
            repos.alert,
            repos.attestation,
            repos.policy,
            repos.audit,
            Arc::new(InMemoryCacheBackend::new()),
            None,
            false,
        )
        .with_auth(Arc::new(auth));

        let app = build_router(state.clone());
        Self { app, state }
    }

    async fn request(&self, method: Method, uri: &str, token: Option<&str>) -> (StatusCode, Value) {
        let mut builder = Request::builder().uri(uri).method(method);
        if let Some(token) = token {
            builder = builder.header("Authorization", format!("Bearer {token}"));
        }
        let response = self
            .app
            .clone()
            .oneshot(builder.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, body)
    }

    /// Drive the full authorization-code flow: login, visit the provider
    /// authorize URL, then POST the code and state to the callback.
    async fn login_via_mock_idp(&self, mfa_completed: bool) -> (StatusCode, Value) {
        let (_, login_body) = self.request(Method::POST, "/api/auth/login", None).await;
        let mut redirect_url = login_body["data"]["redirect_url"]
            .as_str()
            .expect("login must return a redirect URL")
            .to_string();
        redirect_url.push_str(if mfa_completed { "&acr=1" } else { "&acr=0" });

        let provider_response: Value = reqwest::get(&redirect_url)
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let code = provider_response["code"].as_str().unwrap();
        let state = provider_response["state"].as_str().unwrap();

        let callback_body = json!({ "code": code, "state": state });
        let response = self
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/auth/callback")
                    .method(Method::POST)
                    .header("Content-Type", "application/json")
                    .body(Body::from(serde_json::to_string(&callback_body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }
}

fn decode_session_claims(token: &str) -> serde_json::Value {
    let mut parts = token.split('.');
    let payload = parts.nth(1).expect("JWT must have a payload");
    serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(payload)
            .expect("JWT payload must be base64url"),
    )
    .expect("JWT payload must be JSON")
}

#[tokio::test]
async fn login_with_mfa_grants_admin_role() {
    let (_idp, issuer) = MockIdp::start().await;
    let backend = TestBackend::start(&issuer).await;

    let (status, body) = backend.login_via_mock_idp(true).await;

    assert_eq!(status, StatusCode::OK, "body: {body}");
    let token = body["data"]["access_token"].as_str().unwrap();
    assert_eq!(body["data"]["expires_in"], 900);

    let claims = decode_session_claims(token);
    assert_eq!(claims["sub"], "user-42");
    assert_eq!(claims["role"], "admin");
    assert_eq!(claims["tenant_id"], "default");
    assert!(claims["session_id"].as_str().is_some_and(|s| !s.is_empty()));
    assert_eq!(
        claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(),
        900
    );

    // The admin token authorizes a privileged read of TPM key material.
    let (status, _) = backend
        .request(
            Method::GET,
            "/api/agents/some-agent/raw/verifier",
            Some(token),
        )
        .await;
    assert_ne!(status, StatusCode::UNAUTHORIZED);
    assert_ne!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn login_without_mfa_grants_viewer_role() {
    let (_idp, issuer) = MockIdp::start().await;
    let backend = TestBackend::start(&issuer).await;

    let (status, body) = backend.login_via_mock_idp(false).await;

    assert_eq!(status, StatusCode::OK, "body: {body}");
    let token = body["data"]["access_token"].as_str().unwrap();

    let claims = decode_session_claims(token);
    assert_eq!(claims["role"], "viewer");

    // Viewer may read, but TPM key material is Admin-only (SR-003) and the
    // denial lands in the audit log with the authenticated actor.
    let (read_status, _) = backend
        .request(Method::GET, "/api/alerts/summary", Some(token))
        .await;
    assert_eq!(read_status, StatusCode::OK);

    let (denied_status, _) = backend
        .request(
            Method::GET,
            "/api/agents/some-agent/raw/verifier",
            Some(token),
        )
        .await;
    assert_eq!(denied_status, StatusCode::FORBIDDEN);

    let entries = backend
        .state
        .audit_repo
        .query(&keylime_webtool_backend::repository::audit::AuditFilter::default())
        .await
        .unwrap();
    let denial = entries
        .iter()
        .find(|entry| entry.action == "access_denied")
        .expect("denied TPM key material access must be audited");
    assert_eq!(denial.actor, "user-42");
    assert!(denial
        .resource
        .contains("/api/agents/some-agent/raw/verifier"));

    // The login itself is audited with the authenticated subject.
    assert!(entries
        .iter()
        .any(|entry| entry.action == "auth_login" && entry.actor == "user-42"));
}

#[tokio::test]
async fn callback_rejects_unknown_state() {
    let (_idp, issuer) = MockIdp::start().await;
    let backend = TestBackend::start(&issuer).await;

    let body = json!({ "code": "some-code", "state": "never-issued" });
    let response = backend
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/auth/callback")
                .method(Method::POST)
                .header("Content-Type", "application/json")
                .body(Body::from(serde_json::to_string(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn callback_state_is_single_use() {
    let (_idp, issuer) = MockIdp::start().await;
    let backend = TestBackend::start(&issuer).await;

    let (_, login_body) = backend.request(Method::POST, "/api/auth/login", None).await;
    let mut redirect_url = login_body["data"]["redirect_url"]
        .as_str()
        .unwrap()
        .to_string();
    redirect_url.push_str("&acr=1");

    let provider_response: Value = reqwest::get(&redirect_url)
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let callback_body = json!({
        "code": provider_response["code"].as_str().unwrap(),
        "state": provider_response["state"].as_str().unwrap(),
    });

    let send_callback = || {
        let app = backend.app.clone();
        let body = callback_body.clone();
        async move {
            app.oneshot(
                Request::builder()
                    .uri("/api/auth/callback")
                    .method(Method::POST)
                    .header("Content-Type", "application/json")
                    .body(Body::from(serde_json::to_string(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
        }
    };

    assert_eq!(send_callback().await, StatusCode::OK);
    // Replaying the same state must fail the CSRF check.
    assert_eq!(send_callback().await, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn refresh_rotates_the_session() {
    let (_idp, issuer) = MockIdp::start().await;
    let backend = TestBackend::start(&issuer).await;

    let (_, body) = backend.login_via_mock_idp(true).await;
    let token = body["data"]["access_token"].as_str().unwrap();

    let (status, refreshed) = backend
        .request(Method::POST, "/api/auth/refresh", Some(token))
        .await;
    assert_eq!(status, StatusCode::OK, "body: {refreshed}");

    let new_token = refreshed["data"]["access_token"].as_str().unwrap();
    let old_claims = decode_session_claims(token);
    let new_claims = decode_session_claims(new_token);
    assert_ne!(
        old_claims["session_id"], new_claims["session_id"],
        "refresh must rotate the session id"
    );
    assert_eq!(new_claims["role"], "admin", "refresh preserves the role");

    // The pre-refresh token died with its revoked session (SR-010).
    let (old_status, _) = backend
        .request(Method::GET, "/api/alerts/summary", Some(token))
        .await;
    assert_eq!(old_status, StatusCode::UNAUTHORIZED);

    let (new_status, _) = backend
        .request(Method::GET, "/api/alerts/summary", Some(new_token))
        .await;
    assert_eq!(new_status, StatusCode::OK);
}

#[tokio::test]
async fn logout_revokes_the_session() {
    let (_idp, issuer) = MockIdp::start().await;
    let backend = TestBackend::start(&issuer).await;

    let (_, body) = backend.login_via_mock_idp(true).await;
    let token = body["data"]["access_token"].as_str().unwrap();

    let (status, _) = backend
        .request(Method::POST, "/api/auth/logout", Some(token))
        .await;
    assert_eq!(status, StatusCode::OK);

    let (after_status, _) = backend
        .request(Method::GET, "/api/alerts/summary", Some(token))
        .await;
    assert_eq!(
        after_status,
        StatusCode::UNAUTHORIZED,
        "revoked session rejected"
    );

    // Logout is idempotent: an unknown or already-revoked session still
    // succeeds (SR-011).
    let (again_status, _) = backend
        .request(Method::POST, "/api/auth/logout", None)
        .await;
    assert_eq!(again_status, StatusCode::OK);
}

#[tokio::test]
async fn login_with_public_client_relies_on_pkce() {
    // No client secret: a public client where the code exchange is
    // protected by PKCE S256 alone (RFC 7636). The full flow — including
    // RS256 ID-token validation — must work unchanged.
    let (_idp, issuer) = MockIdp::start().await;
    let backend = TestBackend::start_with_client(&issuer, "").await;

    let (status, body) = backend.login_via_mock_idp(true).await;

    assert_eq!(status, StatusCode::OK, "body: {body}");
    let token = body["data"]["access_token"].as_str().unwrap();
    let claims = decode_session_claims(token);
    assert_eq!(claims["role"], "admin", "MFA claim still grants Admin");
}

#[tokio::test]
async fn login_without_oidc_configured_returns_service_unavailable() {
    let keylime_config = KeylimeConfig {
        verifier_url: "http://localhost:3000".into(),
        registrar_url: "http://localhost:3001".into(),
        mtls: None,
        timeout_secs: 5,
        observation_interval_secs: 30,
        circuit_breaker: Default::default(),
    };
    let client = KeylimeClient::new(keylime_config).unwrap();
    let repos = Repositories::in_memory();
    let state = AppState::new(
        client,
        repos.alert,
        repos.attestation,
        repos.policy,
        repos.audit,
        Arc::new(InMemoryCacheBackend::new()),
        None,
        false,
    );
    let app = build_router(state);

    let response = app
        .oneshot(
            Request::builder()
                .uri("/api/auth/login")
                .method(Method::POST)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}
