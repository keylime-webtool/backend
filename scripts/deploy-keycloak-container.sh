#!/bin/bash
# deploy-keycloak-container.sh — One-command local Keycloak (OIDC provider) deployment via container.
#
# Starts a Keycloak container, provisions the demo realm, the dashboard
# public client, and a test user (idempotent — safe to re-run), then
# prints the environment variables the backend needs to authenticate
# against it.
#
# Prefers podman (docker is used only as a fallback).
#
# Mirrors the manual steps documented in README.md ("Local development
# IdP (Keycloak)").
#
# Usage:
#   bash scripts/deploy-keycloak-container.sh
#   bash scripts/deploy-keycloak-container.sh --env-file keycloak.env
#   bash scripts/deploy-keycloak-container.sh --clean
#
# --clean resets the deployment: it kills stale podman network helpers
# (pasta) left behind by a torn-down user session — the rootless-podman
# zombie case where a dead container's port forwarding still holds the
# host port — and recreates the container from scratch.
#
# Overridable settings (environment variables):
#   KEYCLOAK_CONTAINER_NAME   (default: keycloak-demo)
#   KEYCLOAK_IMAGE            (default: quay.io/keycloak/keycloak:26.0)
#   KEYCLOAK_PORT             (default: 8081)      host port for the IdP
#   KEYCLOAK_ADMIN_USER       (default: admin)
#   KEYCLOAK_ADMIN_PASSWORD   (default: admin)
#   KEYCLOAK_REALM            (default: demo)
#   OIDC_CLIENT_ID            (default: keylime-dashboard)
#   OIDC_REDIRECT_URI         (default: http://localhost:5173/auth/callback)
#   KEYCLOAK_DEMO_USER        (default: demo)
#   KEYCLOAK_DEMO_PASSWORD    (default: demo1234!)
#   KEYCLOAK_STARTUP_TIMEOUT  (default: 180)       seconds to wait for IdP
#
# Stop and remove the deployment with:
#   docker rm -f keycloak-demo    (or the podman equivalent)

set -euo pipefail

CONTAINER_NAME="${KEYCLOAK_CONTAINER_NAME:-keycloak-demo}"
IMAGE="${KEYCLOAK_IMAGE:-quay.io/keycloak/keycloak:26.0}"
HOST_PORT="${KEYCLOAK_PORT:-8081}"
ADMIN_USER="${KEYCLOAK_ADMIN_USER:-admin}"
ADMIN_PASSWORD="${KEYCLOAK_ADMIN_PASSWORD:-admin}"
REALM="${KEYCLOAK_REALM:-demo}"
CLIENT_ID="${OIDC_CLIENT_ID:-keylime-dashboard}"
REDIRECT_URI="${OIDC_REDIRECT_URI:-http://localhost:5173/auth/callback}"
DEMO_USER="${KEYCLOAK_DEMO_USER:-demo}"
DEMO_PASSWORD="${KEYCLOAK_DEMO_PASSWORD:-demo1234!}"
STARTUP_TIMEOUT="${KEYCLOAK_STARTUP_TIMEOUT:-180}"
ENV_FILE=""
CLEAN=0

usage() {
    grep '^#' "$0" | sed 's/^# \{0,1\}//' | sed -n '2,$p'
    exit 0
}

while [ $# -gt 0 ]; do
    case "$1" in
        --env-file)
            [ $# -ge 2 ] || { echo "--env-file requires a path" >&2; exit 1; }
            ENV_FILE="$2"
            shift 2
            ;;
        --clean) CLEAN=1; shift ;;
        --help|-h) usage ;;
        *) echo "Unknown option: $1 (try --help)" >&2; exit 1 ;;
    esac
done

if [ -t 1 ]; then
    GREEN='\033[0;32m'; BOLD='\033[1m'; RESET='\033[0m'
else
    GREEN='' BOLD='' RESET=''
fi

info()  { echo -e "  $1"; }
step()  { echo -e "\n${BOLD}── $1 ──${RESET}"; }
ready() { echo -e "${GREEN}$1${RESET}"; }

# ── Container runtime ─────────────────────────────────────────────────

CONTAINER_RUNTIME=""

detect_container_runtime() {
    if command -v podman >/dev/null 2>&1; then
        CONTAINER_RUNTIME=podman
    elif command -v docker >/dev/null 2>&1; then
        CONTAINER_RUNTIME=docker
    else
        echo "ERROR: neither podman nor docker found in PATH." >&2
        exit 1
    fi
    info "Container runtime: $CONTAINER_RUNTIME"
}

# ── Keycloak container lifecycle ──────────────────────────────────────

container_state() {
    "$CONTAINER_RUNTIME" inspect -f '{{.State.Status}}' "$CONTAINER_NAME" 2>/dev/null || echo "absent"
}

# A rootless podman zombie: the container's pasta network helper survives
# its user session and keeps the host port bound while the store shows the
# container as dead. Only pasta processes are ever auto-killed (--clean).
is_pasta_name() {
    [ "${1#pasta}" != "$1" ]
}

port_in_use() {
    (echo >"/dev/tcp/127.0.0.1/$HOST_PORT") >/dev/null 2>&1
}

port_holder_pid() {
    ss -tlnpH "sport = :$HOST_PORT" 2>/dev/null \
        | sed -n 's/.*pid=\([0-9]\{1,\}\).*/\1/p' | head -n 1
}

port_holder_name() {
    ss -tlnpH "sport = :$HOST_PORT" 2>/dev/null \
        | sed -n 's/.*users:(("\([^"]*\)",pid=.*/\1/p' | head -n 1
}

fail_port_in_use() {
    local holder_pid="$1" holder_name="$2"
    echo "ERROR: port $HOST_PORT is already in use by pid $holder_pid ($holder_name)." >&2
    if is_pasta_name "$holder_name"; then
        echo "  This is a podman network helper — likely a zombie container from a" >&2
        echo "  torn-down session (README: rootless-podman caveat). Either:" >&2
        echo "    bash $0 --clean    # kill it and redeploy" >&2
        echo "    kill $holder_pid   # kill it by hand" >&2
    else
        echo "  Free the port or pick another one:" >&2
        echo "    KEYCLOAK_PORT=8082 bash $0" >&2
    fi
    exit 1
}

ensure_port_available() {
    if ! port_in_use; then
        return
    fi

    local holder_pid holder_name
    holder_pid="$(port_holder_pid)"
    holder_name="$(port_holder_name)"

    if [ -z "$holder_pid" ]; then
        echo "ERROR: port $HOST_PORT is already in use but the holder could not be" >&2
        echo "  identified (ss unavailable or the process belongs to another user)." >&2
        echo "  Free the port or pick another one: KEYCLOAK_PORT=8082 bash $0" >&2
        exit 1
    fi

    if [ "$CLEAN" = "1" ] && is_pasta_name "$holder_name"; then
        info "Killing stale podman network helper (pid $holder_pid, $holder_name)..."
        kill "$holder_pid" 2>/dev/null || true
        sleep 1
        if port_in_use; then
            echo "ERROR: port $HOST_PORT still in use after killing pid $holder_pid." >&2
            exit 1
        fi
        return
    fi

    fail_port_in_use "$holder_pid" "$holder_name"
}

ensure_container_running() {
    local state
    state="$(container_state)"

    if [ "$CLEAN" = "1" ] && [ "$state" != "absent" ]; then
        info "Removing existing container '$CONTAINER_NAME' (--clean)..."
        "$CONTAINER_RUNTIME" rm -f "$CONTAINER_NAME" >/dev/null 2>&1 || true
        state="absent"
    fi

    case "$state" in
        running)
            info "Container '$CONTAINER_NAME' already running."
            ;;
        absent)
            ensure_port_available
            info "Creating container '$CONTAINER_NAME' from $IMAGE..."
            "$CONTAINER_RUNTIME" run --name "$CONTAINER_NAME" -d \
                -p "$HOST_PORT":8080 \
                -e "KEYCLOAK_ADMIN=$ADMIN_USER" \
                -e "KEYCLOAK_ADMIN_PASSWORD=$ADMIN_PASSWORD" \
                "$IMAGE" start-dev
            ;;
        *)
            info "Container '$CONTAINER_NAME' exists but is $state — starting it..."
            ensure_port_available
            "$CONTAINER_RUNTIME" start "$CONTAINER_NAME"
            ;;
    esac
}

issuer_url() {
    echo "http://localhost:$HOST_PORT/realms/$REALM"
}

wait_for_keycloak() {
    local elapsed=0
    local health_url="http://localhost:$HOST_PORT/realms/master"
    printf '  Waiting for Keycloak at http://localhost:%s ' "$HOST_PORT"
    while ! curl -fsS "$health_url" >/dev/null 2>&1; do
        if [ "$elapsed" -ge "$STARTUP_TIMEOUT" ]; then
            echo ""
            echo "ERROR: Keycloak not ready after ${STARTUP_TIMEOUT}s." >&2
            echo "  With rootless podman a zombie container can appear 'Up' while its" >&2
            echo "  runtime state is gone after a reboot — try:" >&2
            echo "    $CONTAINER_RUNTIME restart $CONTAINER_NAME" >&2
            exit 1
        fi
        printf '.'
        sleep 5
        elapsed=$((elapsed + 5))
    done
    echo ""
    info "Keycloak is up (took ~${elapsed}s)."
}

# ── Provisioning (all idempotent) ─────────────────────────────────────

kcadm() {
    "$CONTAINER_RUNTIME" exec "$CONTAINER_NAME" \
        /opt/keycloak/bin/kcadm.sh "$@"
}

authenticate_kcadm() {
    kcadm config credentials --server http://localhost:8080 \
        --realm master --user "$ADMIN_USER" --password "$ADMIN_PASSWORD" \
        >/dev/null
}

ensure_realm() {
    if kcadm get "realms/$REALM" >/dev/null 2>&1; then
        info "Realm '$REALM' already exists."
    else
        kcadm create realms -s "realm=$REALM" -s enabled=true
        info "Realm '$REALM' created."
    fi
    # Requests arrive through the port mapping and look external; without
    # this Keycloak rejects them with "HTTPS required".
    kcadm update "realms/$REALM" -s sslRequired=none
}

json_is_empty() {
    [ -z "$(printf '%s' "$1" | tr -d '[:space:]')" ] || \
        [ "$(printf '%s' "$1" | tr -d '[:space:]')" = "[]" ]
}

ensure_client() {
    local existing
    existing="$(kcadm get clients -r "$REALM" -q "clientId=$CLIENT_ID")"
    if json_is_empty "$existing"; then
        kcadm create clients -r "$REALM" -s "clientId=$CLIENT_ID" \
            -s publicClient=true -s enabled=true \
            -s "redirectUris=[\"$REDIRECT_URI\"]"
        info "Public client '$CLIENT_ID' created (redirect: $REDIRECT_URI)."
    else
        info "Client '$CLIENT_ID' already exists."
    fi
}

ensure_test_user() {
    local existing user_id
    existing="$(kcadm get users -r "$REALM" -q "username=$DEMO_USER")"
    if json_is_empty "$existing"; then
        kcadm create users -r "$REALM" \
            -s "username=$DEMO_USER" -s enabled=true
        info "User '$DEMO_USER' created."
    else
        info "User '$DEMO_USER' already exists."
    fi

    user_id="$(kcadm get users -r "$REALM" -q "username=$DEMO_USER" --fields id \
        | sed -n 's/.*"id"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
    if [ -z "$user_id" ]; then
        echo "ERROR: could not resolve the id of user '$DEMO_USER'." >&2
        exit 1
    fi

    # Complete the profile so Keycloak's "Verify Profile" required action
    # does not interrupt the first login.
    kcadm update "users/$user_id" -r "$REALM" \
        -s email="$DEMO_USER@keylime.dev" -s emailVerified=true \
        -s firstName=Demo -s lastName=User -s 'requiredActions=[]'
    kcadm set-password -r "$REALM" --username "$DEMO_USER" -p "$DEMO_PASSWORD"
}

# ── Backend environment dump ──────────────────────────────────────────

generate_jwt_secret() {
    if command -v openssl >/dev/null 2>&1; then
        openssl rand -hex 32
    else
        head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'
    fi
}

print_backend_env() {
    local jwt_secret issuer
    jwt_secret="$(generate_jwt_secret)"
    issuer="$(issuer_url)"

    step "Backend environment"
    cat <<EOF

Provide these variables to the backend (export them or pass inline):

  export OIDC_ISSUER_URL="$issuer"        # the only required IdP setting
  export OIDC_CLIENT_ID="$CLIENT_ID"                # registered client id
  export OIDC_REDIRECT_URI="$REDIRECT_URI"
  # OIDC_CLIENT_SECRET: leave unset — public client protected by PKCE S256
  export OIDC_MFA_CLAIM="acr"                       # default MFA claim
  export OIDC_MFA_VALUES="1"                        # default MFA values
  export JWT_SECRET="$jwt_secret"          # HMAC secret for session JWTs
  export DATABASE_URL="\${DATABASE_URL:-sqlite://./keylime.db}"
  export RUST_LOG="\${RUST_LOG:-info}"

One-shot run:

  JWT_SECRET="$jwt_secret" \\
  OIDC_ISSUER_URL="$issuer" \\
  DATABASE_URL=sqlite://./keylime.db \\
  RUST_LOG=info cargo run

Test user: $DEMO_USER / $DEMO_PASSWORD
Quick check: curl -s -X POST http://localhost:8080/api/auth/login | jq -r '.data.redirect_url'
EOF

    if [ -n "$ENV_FILE" ]; then
        cat > "$ENV_FILE" <<EOF
# Generated by scripts/deploy-keycloak-container.sh — source it: . $ENV_FILE
export OIDC_ISSUER_URL="$issuer"
export OIDC_CLIENT_ID="$CLIENT_ID"
export OIDC_REDIRECT_URI="$REDIRECT_URI"
export OIDC_MFA_CLAIM="acr"
export OIDC_MFA_VALUES="1"
export JWT_SECRET="$jwt_secret"
EOF
        echo -e "\nWritten to $ENV_FILE — source it with: . $ENV_FILE"
    fi
}

# ── Main flow ─────────────────────────────────────────────────────────

main() {
    step "Deploying Keycloak for OIDC testing"
    detect_container_runtime
    ensure_container_running
    wait_for_keycloak

    step "Provisioning realm, client, and test user"
    authenticate_kcadm
    ensure_realm
    ensure_client
    ensure_test_user

    print_backend_env
    ready "\nKeycloak ready: admin console at http://localhost:$HOST_PORT ($ADMIN_USER/$ADMIN_PASSWORD)"
}

main
