#!/usr/bin/env bash
# deploy-keycloak-native.sh — Native Keycloak realm/client/user provisioning.
#
# Provisions the demo realm, the dashboard public client, and a test user
# on a natively-installed Keycloak (e.g. Pi2 via keycloak-pi2-server-install.sh)
# — idempotent, homogeneous with deploy-keycloak-container.sh:
#   realm=demo, client=keylime-dashboard, user=demo/demo1234!
#   redirectUris=["http://localhost:5173/auth/callback"]
#
# Requires a running Keycloak with kcadm.sh at /opt/keycloak/current/bin/kcadm.sh
# and ADMIN_CREDENTIALS.txt from keycloak-pi2-server-install.sh.
#
# Usage:
#   bash scripts/deploy-keycloak-native.sh
#   REALM=demo CLIENT_ID=keylime-dashboard bash scripts/deploy-keycloak-native.sh
#
# Overridable (homogeneous with container script):
#   KEYCLOAK_URL            (default: http://localhost:8080)
#   REALM                   (default: demo)
#   CLIENT_ID               (default: keylime-dashboard)
#   OIDC_REDIRECT_URI       (default: http://localhost:5173/auth/callback)
#   TEST_USER               (default: demo)
#   TEST_PASSWORD           (default: demo1234!)
#
# Do NOT run on a network that quarantines the host — this is for Pi2/server
# deployment, not for a laptop that will be disconnected.

set -euo pipefail

KEYCLOAK_URL="${KEYCLOAK_URL:-http://localhost:8080}"
OIDC_REDIRECT_URI="${OIDC_REDIRECT_URI:-http://localhost:5173/auth/callback}"
KEYCLOAK_BASE_DIR="/opt/keycloak"
REALM="${REALM:-demo}"
CLIENT_ID="${CLIENT_ID:-keylime-dashboard}"
TEST_USER="${TEST_USER:-demo}"

log_info() { echo "[INFO] $1"; }
log_error() { echo "[ERROR] $1" >&2; }

load_admin_credentials() {
    local creds_file="${KEYCLOAK_BASE_DIR}/ADMIN_CREDENTIALS.txt"
    if [[ ! -f "${creds_file}" ]]; then
        log_error "Missing ${creds_file} - run keycloak-pi2-server-install.sh first"
        exit 1
    fi
    KC_ADMIN_USER="$(grep USERNAME "${creds_file}" | cut -d'=' -f2 | tr -d ' ')"
    KC_ADMIN_PASSWORD="$(grep PASSWORD "${creds_file}" | cut -d'=' -f2 | tr -d ' ')"
    export KC_ADMIN_USER KC_ADMIN_PASSWORD
}

wait_for_keycloak() {
    log_info "Waiting for Keycloak at ${KEYCLOAK_URL} (Pi2 can take 90s)"
    for _ in {1..30}; do
        if curl -sf "${KEYCLOAK_URL}/health/ready" >/dev/null 2>&1 || curl -sf "${KEYCLOAK_URL}/" >/dev/null 2>&1; then
            log_info "Keycloak is up"
            return
        fi
        sleep 5
    done
    log_error "Keycloak not ready after 150s"
    exit 1
}

kcadm_login() {
    log_info "Authenticating kcadm.sh as ${KC_ADMIN_USER}"
    /opt/keycloak/current/bin/kcadm.sh config credentials --server "${KEYCLOAK_URL}" --realm master --user "${KC_ADMIN_USER}" --password "${KC_ADMIN_PASSWORD}"
}

ensure_realm() {
    if /opt/keycloak/current/bin/kcadm.sh get realms/"${REALM}" >/dev/null 2>&1; then
        log_info "Realm '${REALM}' exists, skipping"
        return
    fi
    log_info "Creating realm '${REALM}'"
    /opt/keycloak/current/bin/kcadm.sh create realms -s realm="${REALM}" -s enabled=true -s displayName="${REALM}"
}

ensure_client() {
    if grep -q "${CLIENT_ID}" < <(/opt/keycloak/current/bin/kcadm.sh get clients -r "${REALM}" -q clientId="${CLIENT_ID}" 2>&1); then
        log_info "Client '${CLIENT_ID}' exists, skipping"
        return
    fi
    log_info "Creating client '${CLIENT_ID}' in realm '${REALM}'"
    /opt/keycloak/current/bin/kcadm.sh create clients -r "${REALM}" \
        -s clientId="${CLIENT_ID}" -s enabled=true -s publicClient=true \
        -s "redirectUris=[\"${OIDC_REDIRECT_URI}\"]" \
        -s 'webOrigins=["*"]' -s standardFlowEnabled=true
}

ensure_test_user() {
    if grep -q "${TEST_USER}" < <(/opt/keycloak/current/bin/kcadm.sh get users -r "${REALM}" -q username="${TEST_USER}" 2>&1); then
        log_info "User '${TEST_USER}' exists, skipping"
        return
    fi
    log_info "Creating test user '${TEST_USER}' (password: demo1234!)"
    /opt/keycloak/current/bin/kcadm.sh create users -r "${REALM}" -s username="${TEST_USER}" -s enabled=true
    /opt/keycloak/current/bin/kcadm.sh set-password -r "${REALM}" --username "${TEST_USER}" --new-password 'demo1234!'
}

issuer_url() {
    echo "${KEYCLOAK_URL}/realms/${REALM}"
}

generate_jwt_secret() {
    if command -v openssl >/dev/null 2>&1; then
        openssl rand -hex 32
    else
        head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'
    fi
}

print_summary() {
    local issuer jwt_secret
    issuer="$(issuer_url)"
    jwt_secret="$(generate_jwt_secret)"

    echo ""
    echo "=============================================="
    echo " Keycloak native deploy done"
    echo "=============================================="
    echo " URL     : ${KEYCLOAK_URL}  (issuer: ${issuer})"
    echo " REALM   : ${REALM}"
    echo " Client  : ${CLIENT_ID} (public, PKCE S256)"
    echo " User    : ${TEST_USER} / demo1234!"
    echo " Redirect: ${OIDC_REDIRECT_URI}"
    echo ""
    echo " Backend env (homogeneous with container):"
    echo "   export OIDC_ISSUER_URL=\"${issuer}\""
    echo "   export OIDC_CLIENT_ID=\"${CLIENT_ID}\""
    echo "   export OIDC_REDIRECT_URI=\"${OIDC_REDIRECT_URI}\""
    echo "   # OIDC_CLIENT_SECRET: leave unset — public client"
    echo "   export JWT_SECRET=\"${jwt_secret}\""
    echo ""
    echo " One-shot run:"
    echo "   JWT_SECRET=\"${jwt_secret}\" \\"
    echo "   OIDC_ISSUER_URL=\"${issuer}\" \\"
    echo "   cargo run"
    echo "=============================================="
}

main() {
    load_admin_credentials
    wait_for_keycloak
    kcadm_login
    ensure_realm
    ensure_client
    ensure_test_user
    print_summary
}

main "$@"
