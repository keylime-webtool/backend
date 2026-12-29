#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::sync::Arc;

use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

use keylime_webtool_backend::api::routes;
use keylime_webtool_backend::audit::service::AuditService;
use keylime_webtool_backend::auth::service::{auth_service_from_env, AuthService};
use keylime_webtool_backend::config::{
    AttestationAlertConfig, HealthMonitorConfig, KeylimeConfig, SiemConfig,
};
use keylime_webtool_backend::keylime::client::KeylimeClient;
use keylime_webtool_backend::repository::{
    CacheBackend, InMemoryCacheBackend, RedisCacheBackend, Repositories, SqliteDb,
};
use keylime_webtool_backend::services::notification_ingest::load_revocation_public_key;
use keylime_webtool_backend::settings_store;
use keylime_webtool_backend::state::AppState;
use keylime_webtool_backend::tasks::{
    background_health_monitor_loop, background_notification_subscriber,
    background_observation_loop, metrics_collection_loop,
};

#[cfg(not(tarpaulin_include))]
#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .json()
        .init();

    let config_path = settings_store::resolve_config_path();
    let persisted = config_path
        .as_ref()
        .and_then(|p| settings_store::load_persisted_settings(p));

    let verifier_url = persisted
        .as_ref()
        .and_then(|s| s.keylime.as_ref())
        .map(|k| k.verifier_url.clone())
        .or_else(|| std::env::var("KEYLIME_VERIFIER_URL").ok())
        .unwrap_or_else(|| "http://localhost:3000".to_string());

    let registrar_url = persisted
        .as_ref()
        .and_then(|s| s.keylime.as_ref())
        .map(|k| k.registrar_url.clone())
        .or_else(|| std::env::var("KEYLIME_REGISTRAR_URL").ok())
        .unwrap_or_else(|| "http://localhost:3001".to_string());

    let seed_mock_data = persisted
        .as_ref()
        .and_then(|s| s.seed_mock_data)
        .unwrap_or(false);

    // Notification ingestion (FR-096/097): the persisted [notifications]
    // section provides the base, environment variables fill any gaps
    // (same precedence as the Keylime URL settings above). Read before
    // `persisted` is consumed by the mTLS extraction below.
    let notifications = persisted
        .as_ref()
        .and_then(|s| s.notifications.clone())
        .unwrap_or_default()
        .override_from_env();
    if notifications.allow_unsigned {
        tracing::warn!(
            "NOTIFICATIONS_ALLOW_UNSIGNED is enabled — unsigned revocation \
             notifications will be ingested but marked signature_valid=false \
             (SR-031 dev-only escape hatch; never use in production)"
        );
    }
    let revocation_key = match notifications.revocation_cert.as_ref() {
        Some(path) => match load_revocation_key(path).await {
            Ok(key) => Some(key),
            Err(e) => {
                if notifications.allow_unsigned {
                    tracing::warn!("revocation cert at {} unreadable: {e}", path.display());
                    None
                } else {
                    anyhow::bail!(
                        "failed to load revocation certificate {}: {e} (SR-031; set \
                         NOTIFICATIONS_ALLOW_UNSIGNED=true only for development)",
                        path.display()
                    );
                }
            }
        },
        None => None,
    };

    let mtls = persisted.and_then(|s| s.mtls);

    let observation_interval_secs: u64 = std::env::var("OBSERVATION_INTERVAL_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(30);

    let keylime_config = KeylimeConfig {
        verifier_url,
        registrar_url,
        mtls,
        timeout_secs: 30,
        observation_interval_secs,
        circuit_breaker: Default::default(),
    };

    let keylime_client = KeylimeClient::new(keylime_config)?;

    let repos = match std::env::var("DATABASE_URL") {
        Ok(url) if url.starts_with("sqlite:") => {
            let db = SqliteDb::connect(&url).await?;
            db.init_schema().await?;
            tracing::info!("SQLite database connected: {url}");
            let repos = db.repositories();
            if seed_mock_data {
                repos.alert.seed_if_empty().await;
            }
            // Always seed incidents if empty so the paginated incident list is demonstrable
            // in mock/demo mode (FR-121/FR-122) even when seed_mock_data is off.
            repos.attestation.seed_if_empty().await;
            repos
        }
        Ok(url) => {
            tracing::warn!("Unsupported DATABASE_URL scheme: {url} — using in-memory repos");
            Repositories::in_memory()
        }
        Err(_) => {
            tracing::info!("No DATABASE_URL set, using in-memory repositories");
            Repositories::in_memory()
        }
    };

    let cache: Arc<dyn CacheBackend> = match std::env::var("REDIS_URL") {
        Ok(url) => match RedisCacheBackend::connect(&url).await {
            Ok(c) => {
                tracing::info!("Redis cache connected");
                Arc::new(c)
            }
            Err(e) => {
                tracing::warn!("Redis unavailable, using in-memory cache: {e}");
                Arc::new(InMemoryCacheBackend::new())
            }
        },
        Err(_) => Arc::new(InMemoryCacheBackend::new()),
    };

    // Resume the audit hash chain from the persisted tip so entries
    // recorded before a restart keep linking (FR-061, SR-015).
    let audit_service = Arc::new(AuditService::resume(repos.audit.clone()).await?);

    // Resolve auth settings (fails fast when JWT_SECRET is unset in
    // release builds) and discover the OIDC provider when configured
    // (SR-001/002/010/011).
    let auth_service: Arc<AuthService> = Arc::new(auth_service_from_env().await?);

    // SIEM integration settings (FR-063): env-driven like the OIDC
    // settings; Prometheus scraping is enabled by default.
    let siem = SiemConfig::from_env();
    // Service-down alerting (FR-046/049): env-driven like the other
    // background-task settings.
    let health_monitor = HealthMonitorConfig::from_env();
    // Consecutive-attestation-failure alerting (FR-011/047): env-driven
    // so the raise threshold can be lowered for testing.
    let attestation_alerts = AttestationAlertConfig::from_env();
    let metrics_interval_secs: u64 = std::env::var("METRICS_INTERVAL_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(30);

    let state = AppState::new(
        keylime_client,
        repos.alert,
        repos.attestation,
        repos.policy,
        repos.audit,
        cache,
        config_path,
        seed_mock_data,
    )
    .with_notification_repo(repos.notification)
    .with_notifications(notifications, revocation_key)
    .with_attestation_alerts(attestation_alerts)
    .with_siem(siem)
    .with_audit_service(audit_service)
    .with_auth(auth_service);

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(());

    if state.siem().prometheus_enabled {
        if let Err(e) = keylime_webtool_backend::metrics::init() {
            tracing::warn!("prometheus recorder installation failed: {e}");
        }
        tokio::spawn(metrics_collection_loop(
            state.clone(),
            metrics_interval_secs,
            shutdown_rx.clone(),
        ));
    } else {
        tracing::info!("prometheus metrics endpoint disabled (SIEM_PROMETHEUS_ENABLED=false)");
    }

    tokio::spawn(background_observation_loop(
        state.clone(),
        observation_interval_secs,
        shutdown_rx.clone(),
    ));

    if health_monitor.enabled {
        tokio::spawn(background_health_monitor_loop(
            state.clone(),
            health_monitor,
            shutdown_rx.clone(),
        ));
    } else {
        tracing::info!("health monitor disabled (HEALTH_MONITOR_ENABLED=false)");
    }

    if state.notifications().enabled {
        tokio::spawn(background_notification_subscriber(
            state.clone(),
            shutdown_rx,
        ));
    } else {
        tracing::info!("notification ingestion disabled (NOTIFICATIONS_ENABLED=false)");
    }

    let app = routes::build_router(state);

    let addr = SocketAddr::from(([0, 0, 0, 0], 8080));
    tracing::info!("listening on {addr}");

    let listener = TcpListener::bind(addr).await?;
    // ConnectInfo arms the webhook receiver with the verifier's
    // source address for audit entries (FR-097).
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to listen for ctrl-c");
        tracing::info!("shutdown signal received");
        drop(shutdown_tx);
    })
    .await?;

    Ok(())
}

/// Read and parse the SR-031 revocation public key from disk.
async fn load_revocation_key(path: &std::path::Path) -> anyhow::Result<rsa::RsaPublicKey> {
    let pem = tokio::fs::read_to_string(path).await?;
    load_revocation_public_key(&pem)
        .ok_or_else(|| anyhow::anyhow!("no RSA public key found in {}", path.display()))
}
