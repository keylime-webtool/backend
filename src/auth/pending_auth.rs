use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use openidconnect::{Nonce, PkceCodeVerifier};
use tokio::sync::RwLock;
/// Server-side half of an in-flight OIDC authorization request: the CSRF
/// `state` that must be echoed by the callback, plus the nonce and PKCE
/// verifier needed to validate the ID token and complete the code exchange.
///
/// The PKCE verifier is not `Clone` by design (the oauth2 crate prevents
/// reuse); values are moved in and out of the store exactly once.
pub struct PendingAuthorization {
    pub state: String,
    pub nonce: Nonce,
    pub pkce_verifier: PkceCodeVerifier,
}

struct StoredPending {
    authorization: PendingAuthorization,
    created_at: Instant,
}

/// Single-use, short-lived store of pending authorization requests.
///
/// `login` inserts an entry keyed by the CSRF `state`; `callback` consumes
/// it exactly once. Entries expire after the TTL even if never consumed.
#[derive(Clone)]
pub struct PendingAuthStore {
    inner: Arc<RwLock<HashMap<String, StoredPending>>>,
    ttl: Duration,
}

/// How long an authorization request stays valid before the user has to
/// restart the login flow (SR-001).
pub const DEFAULT_PENDING_AUTH_TTL: Duration = Duration::from_secs(600);

impl PendingAuthStore {
    pub fn new(ttl: Duration) -> Self {
        Self {
            inner: Arc::new(RwLock::new(HashMap::new())),
            ttl,
        }
    }

    /// Register a pending authorization request keyed by its state.
    ///
    /// Expired entries are pruned on every insert so the map cannot grow
    /// without bound.
    pub async fn insert(&self, authorization: PendingAuthorization) {
        let mut map = self.inner.write().await;
        prune_expired(&mut map, self.ttl);
        let state = authorization.state.clone();
        let created_at = Instant::now();
        map.insert(
            state,
            StoredPending {
                authorization,
                created_at,
            },
        );
    }

    /// Consume the pending authorization for `state`.
    ///
    /// Returns `None` when the state is unknown, already used, or expired —
    /// all of which invalidate the callback (CSRF protection).
    pub async fn take(&self, state: &str) -> Option<PendingAuthorization> {
        let mut map = self.inner.write().await;
        prune_expired(&mut map, self.ttl);
        map.remove(state).map(|stored| stored.authorization)
    }

    /// Number of stored entries (test/observability helper).
    pub async fn len(&self) -> usize {
        self.inner.read().await.len()
    }

    pub async fn is_empty(&self) -> bool {
        self.len().await == 0
    }
}

fn prune_expired(map: &mut HashMap<String, StoredPending>, ttl: Duration) {
    map.retain(|_, stored| stored.created_at.elapsed() < ttl);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pending(state: &str) -> PendingAuthorization {
        PendingAuthorization {
            state: state.to_string(),
            nonce: Nonce::new("nonce".to_string()),
            pkce_verifier: PkceCodeVerifier::new("verifier".to_string()),
        }
    }

    #[tokio::test]
    async fn take_returns_inserted_authorization() {
        let store = PendingAuthStore::new(DEFAULT_PENDING_AUTH_TTL);
        store.insert(pending("state-1")).await;

        let taken = store.take("state-1").await;
        assert_eq!(taken.unwrap().state, "state-1");
    }

    #[tokio::test]
    async fn take_is_single_use() {
        let store = PendingAuthStore::new(DEFAULT_PENDING_AUTH_TTL);
        store.insert(pending("state-1")).await;

        assert!(store.take("state-1").await.is_some());
        assert!(store.take("state-1").await.is_none());
    }

    #[tokio::test]
    async fn unknown_state_is_rejected() {
        let store = PendingAuthStore::new(DEFAULT_PENDING_AUTH_TTL);
        assert!(store.take("never-inserted").await.is_none());
    }

    #[tokio::test]
    async fn expired_state_is_rejected() {
        let store = PendingAuthStore::new(Duration::from_millis(50));
        store.insert(pending("state-1")).await;
        tokio::time::sleep(Duration::from_millis(80)).await;

        assert!(store.take("state-1").await.is_none());
    }

    #[tokio::test]
    async fn expired_entries_are_pruned_on_insert() {
        let store = PendingAuthStore::new(Duration::from_millis(50));
        store.insert(pending("state-1")).await;
        tokio::time::sleep(Duration::from_millis(80)).await;
        store.insert(pending("state-2")).await;

        assert_eq!(store.len().await, 1);
        assert!(store.take("state-1").await.is_none());
    }

    #[tokio::test]
    async fn distinct_states_do_not_interfere() {
        let store = PendingAuthStore::new(DEFAULT_PENDING_AUTH_TTL);
        store.insert(pending("state-1")).await;
        store.insert(pending("state-2")).await;

        assert!(store.take("state-1").await.is_some());
        assert!(store.take("state-2").await.is_some());
        assert!(store.is_empty().await);
    }
}
