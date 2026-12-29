#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# End-to-end integration test: starts Mockoon mocks + backend, then runs
# every curl command documented in README.md and validates the responses.
#
# Usage:
#   bash tests/curl_integration_test.sh              # full: start mocks + backend + test
#   bash tests/curl_integration_test.sh --url http://myhost:8080
#   bash tests/curl_integration_test.sh --no-mocks   # test only against already-running services
#   bash tests/curl_integration_test.sh --no-mocks --url http://myhost:8080

set -euo pipefail

GIT_ROOT="$(cd "$(dirname "$0")/.." && pwd)"

# ── option parsing ──────────────────────────────────────────────────────

NO_MOCKS=false
BACKEND_URL="http://localhost:8080"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --no-mocks)
            NO_MOCKS=true
            shift
            ;;
        --url)
            BACKEND_URL="$2"
            shift 2
            ;;
        -h|--help)
            echo "Usage: $0 [--no-mocks] [--url URL]"
            echo ""
            echo "  --no-mocks  Skip starting Mockoon mocks and backend; test against"
            echo "              already-running services (Mockoon desktop, real deployment, etc.)"
            echo "  --url URL   Backend base URL (default: http://localhost:8080)"
            exit 0
            ;;
        *)
            echo "Unknown option: $1 (use --help for usage)"
            exit 1
            ;;
    esac
done

VERIFIER_PORT=3000
REGISTRAR_PORT=3001

PASSED=0
FAILED=0
TOTAL=0

# ── helpers ──────────────────────────────────────────────────────────────

green()  { printf '\033[0;32m%s\033[0m\n' "$*"; }
red()    { printf '\033[0;31m%s\033[0m\n' "$*"; }
# shellcheck disable=SC2329  # invoked indirectly (available for future tests)
yellow() { printf '\033[0;33m%s\033[0m\n' "$*"; }

# JWT secret shared between this script and the backend it starts.
# Test-only value; never a real credential.
JWT_SECRET="curl-integration-test-secret"
ADMIN_TOKEN=""
AUTH_HEADER=()

# base64url-encode stdin without padding.
b64url() {
    openssl base64 -A | tr '+/' '-_' | tr -d '=\n'
}

# Mint an HS256 session JWT for the given subject, role, and session id.
#   $1 = subject, $2 = role (viewer|operator|admin), $3 = session id
mint_jwt() {
    local sub="$1" role="$2" session="$3"
    local iat exp header payload signature
    iat=$(date +%s)
    exp=$((iat + 3600))
    header=$(printf '{"alg":"HS256","typ":"JWT"}' | b64url)
    payload=$(printf '{"sub":"%s","role":"%s","iat":%s,"exp":%s,"session_id":"%s","tenant_id":"default"}' \
        "$sub" "$role" "$iat" "$exp" "$session" | b64url)
    signature=$(printf '%s.%s' "$header" "$payload" \
        | openssl dgst -sha256 -hmac "$JWT_SECRET" -binary | b64url)
    printf '%s.%s.%s' "$header" "$payload" "$signature"
}

# Attach an admin bearer token to every request once it has been minted.
use_admin_token() {
    ADMIN_TOKEN=$(mint_jwt "ci-admin" "admin" "curl-admin-session")
    AUTH_HEADER=(-H "Authorization: Bearer ${ADMIN_TOKEN}")
}

start_mockoon_server() {
    local name="$1"
    local data_file="$2"
    local port="$3"

    if curl -s --connect-timeout 2 "http://localhost:${port}" > /dev/null 2>&1; then
        echo "-------- ${name} already running on port ${port}"
        return 0
    fi

    if ! command -v mockoon-cli &> /dev/null; then
        echo "Error: mockoon-cli is not installed"
        echo "Install it with: npm install -g @mockoon/cli"
        exit 1
    fi

    if [ ! -f "$data_file" ]; then
        echo "Error: ${name} configuration file not found at ${data_file}"
        exit 1
    fi

    echo "-------- Starting ${name} on port ${port}"
    mockoon-cli start --data "$data_file" --port "$port" &
    local pid=$!

    for _ in $(seq 1 15); do
        if curl -s --connect-timeout 1 "http://localhost:${port}" > /dev/null 2>&1; then
            echo "${name} is up (PID ${pid})"
            eval "MOCKOON_${name}_PID=${pid}"
            return 0
        fi
        sleep 1
    done

    echo "Error: Timed out waiting for ${name} to start"
    kill "$pid" 2>/dev/null || true
    exit 1
}

wait_for_backend() {
    echo "-------- Waiting for backend at ${BACKEND_URL}..."
    for _ in $(seq 1 30); do
        if curl -s --connect-timeout 1 "${BACKEND_URL}/api/kpis" > /dev/null 2>&1; then
            echo "Backend is up"
            return 0
        fi
        sleep 1
    done
    echo "Error: Timed out waiting for backend to start"
    exit 1
}

# shellcheck disable=SC2329  # invoked via trap
cleanup() {
    if [ "$NO_MOCKS" = true ]; then
        return
    fi
    echo ""
    echo "-------- Cleaning up"
    [ -n "${BACKEND_PID:-}" ]           && kill "$BACKEND_PID" 2>/dev/null || true
    [ -n "${MOCKOON_VERIFIER_PID:-}" ]  && kill "$MOCKOON_VERIFIER_PID" 2>/dev/null || true
    [ -n "${MOCKOON_REGISTRAR_PID:-}" ] && kill "$MOCKOON_REGISTRAR_PID" 2>/dev/null || true
    [ -n "${TEST_CONFIG:-}" ]           && rm -f "$TEST_CONFIG" || true
    wait 2>/dev/null || true
}

trap cleanup EXIT

# Run a single test case.
#   $1 = test name
#   $2 = curl URL (appended to BACKEND_URL)
#   $3 = optional jq filter to validate (default: checks .status == "success")
run_test() {
    local name="$1"
    local url="$2"
    local filter="${3:-.success}"
    local expected="${4:-true}"

    TOTAL=$((TOTAL + 1))
    printf "  %-55s " "${name}"

    local response
    response=$(curl -sf "${AUTH_HEADER[@]}" "${BACKEND_URL}${url}" 2>&1) || {
        red "FAIL (HTTP error)"
        FAILED=$((FAILED + 1))
        return
    }

    local actual
    actual=$(echo "$response" | jq -r "$filter" 2>/dev/null) || {
        red "FAIL (invalid JSON)"
        FAILED=$((FAILED + 1))
        return
    }

    if [ "$actual" = "$expected" ]; then
        green "PASS"
        PASSED=$((PASSED + 1))
    else
        red "FAIL (expected '${expected}', got '${actual}')"
        FAILED=$((FAILED + 1))
    fi
}

# Run a POST test case (empty body).
run_post_test() {
    local name="$1"
    local url="$2"
    local filter="${3:-.success}"
    local expected="${4:-true}"

    TOTAL=$((TOTAL + 1))
    printf "  %-55s " "${name}"

    local response
    response=$(curl -sf -X POST "${AUTH_HEADER[@]}" "${BACKEND_URL}${url}" 2>&1) || {
        red "FAIL (HTTP error): $response"
        FAILED=$((FAILED + 1))
        return
    }

    local actual
    actual=$(echo "$response" | jq -r "$filter" 2>/dev/null) || {
        red "FAIL (invalid JSON)"
        FAILED=$((FAILED + 1))
        return
    }

    if [ "$actual" = "$expected" ]; then
        green "PASS"
        PASSED=$((PASSED + 1))
    else
        red "FAIL (expected '${expected}', got '${actual}')"
        FAILED=$((FAILED + 1))
    fi
}

# Run a POST test with JSON body.
run_json_post_test() {
    local name="$1"
    local url="$2"
    local body="$3"
    local filter="${4:-.success}"
    local expected="${5:-true}"

    TOTAL=$((TOTAL + 1))
    printf "  %-55s " "${name}"

    local response
    response=$(curl -sf -X POST "${AUTH_HEADER[@]}" -H "Content-Type: application/json" \
        -d "$body" "${BACKEND_URL}${url}" 2>&1) || {
        red "FAIL (HTTP error): $response"
        FAILED=$((FAILED + 1))
        return
    }

    local actual
    actual=$(echo "$response" | jq -r "$filter" 2>/dev/null) || {
        red "FAIL (invalid JSON)"
        FAILED=$((FAILED + 1))
        return
    }

    if [ "$actual" = "$expected" ]; then
        green "PASS"
        PASSED=$((PASSED + 1))
    else
        red "FAIL (expected '${expected}', got '${actual}')"
        FAILED=$((FAILED + 1))
    fi
}

# Run a PUT test with JSON body.
run_put_test() {
    local name="$1"
    local url="$2"
    local body="$3"
    local filter="${4:-.success}"
    local expected="${5:-true}"

    TOTAL=$((TOTAL + 1))
    printf "  %-55s " "${name}"

    local response
    response=$(curl -sf -X PUT "${AUTH_HEADER[@]}" -H "Content-Type: application/json" \
        -d "$body" "${BACKEND_URL}${url}" 2>&1) || {
        red "FAIL (HTTP error)"
        FAILED=$((FAILED + 1))
        return
    }

    local actual
    actual=$(echo "$response" | jq -r "$filter" 2>/dev/null) || {
        red "FAIL (invalid JSON)"
        FAILED=$((FAILED + 1))
        return
    }

    if [ "$actual" = "$expected" ]; then
        green "PASS"
        PASSED=$((PASSED + 1))
    else
        red "FAIL (expected '${expected}', got '${actual}')"
        FAILED=$((FAILED + 1))
    fi
}

# Run a DELETE test case.
run_delete_test() {
    local name="$1"
    local url="$2"
    local filter="${3:-.success}"
    local expected="${4:-true}"

    TOTAL=$((TOTAL + 1))
    printf "  %-55s " "$name"

    local response
    response=$(curl -sf -X DELETE "${AUTH_HEADER[@]}" "${BACKEND_URL}${url}" 2>&1) || {
        red "FAIL (HTTP error): $response"
        FAILED=$((FAILED + 1))
        return
    }

    local actual
    actual=$(echo "$response" | jq -r "$filter" 2>/dev/null) || {
        red "FAIL (invalid JSON)"
        FAILED=$((FAILED + 1))
        return
    }

    if [ "$actual" = "$expected" ]; then
        green "PASS"
        PASSED=$((PASSED + 1))
    else
        red "FAIL (expected '${expected}', got '${actual}')"
        FAILED=$((FAILED + 1))
    fi
}

# Run a test for a stub/not-implemented endpoint.
# Expects the endpoint to return JSON with .success == false.
#   $1 = test name
#   $2 = HTTP method (GET, POST, PUT, DELETE)
#   $3 = URL path
#   $4 = optional JSON body
run_stub_test() {
    local name="$1"
    local method="$2"
    local url="$3"
    local body="${4:-}"

    TOTAL=$((TOTAL + 1))
    printf "  %-55s " "${name} (stub)"

    local curl_args=(-s -X "$method" "${AUTH_HEADER[@]}")
    if [ -n "$body" ]; then
        curl_args+=(-H "Content-Type: application/json" -d "$body")
    fi

    local response
    response=$(curl "${curl_args[@]}" "${BACKEND_URL}${url}" 2>&1)

    local success
    success=$(echo "$response" | jq -r ".success" 2>/dev/null) || {
        red "FAIL (invalid JSON)"
        FAILED=$((FAILED + 1))
        return
    }

    if [ "$success" = "false" ]; then
        green "PASS"
        PASSED=$((PASSED + 1))
    else
        red "FAIL (expected stub, got success=${success})"
        FAILED=$((FAILED + 1))
    fi
}

# Run a CSV export test: expects HTTP 200, a text/csv content type, an
# attachment disposition, and the audit CSV header row.
#   $1 = test name
#   $2 = URL path
run_csv_export_test() {
    local name="$1"
    local url="$2"

    TOTAL=$((TOTAL + 1))
    printf "  %-55s " "$name"

    local header_file body content_type disposition first_line
    header_file=$(mktemp)
    body=$(curl -sf "${AUTH_HEADER[@]}" -D "$header_file" "${BACKEND_URL}${url}" 2>&1) || {
        rm -f "$header_file"
        red "FAIL (HTTP error)"
        FAILED=$((FAILED + 1))
        return
    }

    content_type=$(grep -i '^content-type:' "$header_file" | tr -d '\r' | cut -d' ' -f2)
    disposition=$(grep -i '^content-disposition:' "$header_file" | tr -d '\r')
    first_line=$(printf '%s\n' "$body" | head -n 1)
    rm -f "$header_file"

    if [ "${content_type#text/csv}" != "$content_type" ] \
        && [ "${disposition#*attachment}" != "$disposition" ] \
        && [ "$first_line" = "id,timestamp,severity,actor,action,resource,source_ip,user_agent,result,previous_hash,entry_hash" ]; then
        green "PASS"
        PASSED=$((PASSED + 1))
    else
        red "FAIL (content-type='${content_type}', first_line='${first_line}')"
        FAILED=$((FAILED + 1))
    fi
}

# ── main ─────────────────────────────────────────────────────────────────

MOCKOON_VERIFIER_PID=""
MOCKOON_REGISTRAR_PID=""
BACKEND_PID=""

echo "======== Keylime Webtool Backend – curl integration tests ========"
if [ "$NO_MOCKS" = true ]; then
    echo "  Mode: --no-mocks (testing against ${BACKEND_URL})"
fi
echo ""

if [ "$NO_MOCKS" = false ]; then
    # 0. Fail fast if the backend port is already in use
    if curl -s --connect-timeout 2 "${BACKEND_URL}" > /dev/null 2>&1; then
        echo "Error: ${BACKEND_URL} is already in use."
        echo "Stop the running backend first, or use --no-mocks to test against it."
        exit 1
    fi

    # 1. Start Mockoon mocks
    start_mockoon_server "VERIFIER"  "${GIT_ROOT}/test-data/verifier.json"  "$VERIFIER_PORT"
    start_mockoon_server "REGISTRAR" "${GIT_ROOT}/test-data/registrar.json" "$REGISTRAR_PORT"

    # 2. Build and start the backend
    echo "-------- Building backend"
    cd "$GIT_ROOT"
    cargo build --quiet 2>&1

    # Notification fixtures are LOCAL-ONLY (a committed private key,
    # even a test one, trips secret scanners). Generate when absent so
    # the webhook receiver tests can verify real signatures (SR-031).
    if [ ! -f "${GIT_ROOT}/test-data/notification-samples/envelope-1.json" ]; then
        echo "-------- Generating notification fixtures (local-only)"
        bash "${GIT_ROOT}/test-data/generate_notification_fixtures.sh"
    fi

    echo "-------- Starting backend"
    TEST_CONFIG="$(mktemp "${GIT_ROOT}/.test-settings-XXXXXX.toml")"
    export KEYLIME_WEBTOOL_CONFIG="$TEST_CONFIG"
    # The backend enforces RBAC (SR-003): protected routes require a bearer
    # token signed with this test secret.
    export JWT_SECRET
    export ANONYMOUS_VIEWER=true
    # SR-031: verify webhook envelope signatures against the fixture key.
    export NOTIFICATIONS_REVOCATION_CERT="${GIT_ROOT}/test-data/revocation_cert.pem"
    # Keep the test backend hermetic: dev-shell exports for a live
    # stack (Keycloak, real Verifier/Registrar, SQLite persistence)
    # must not leak in — the login-stub test requires no IdP, the
    # fleet assertions require the Mockoon mocks, and data must stay
    # in-memory so runs never touch a dev database.
    unset OIDC_ISSUER_URL OIDC_CLIENT_ID OIDC_CLIENT_SECRET OIDC_REDIRECT_URI
    unset DATABASE_URL REDIS_URL
    export KEYLIME_VERIFIER_URL="http://localhost:${VERIFIER_PORT}"
    export KEYLIME_REGISTRAR_URL="http://localhost:${REGISTRAR_PORT}"
    RUST_LOG=info cargo run --quiet &
    BACKEND_PID=$!

    wait_for_backend
fi

# Protected routes require an authenticated caller; mint an admin session
# for the authenticated requests below.
use_admin_token

# 3. Run tests
echo ""
echo "-------- Running curl integration tests"
echo ""

# -- Agent endpoints --
echo "  Agents"
echo "  ------"
run_test "List all agents"              "/api/agents"
run_test "  list contains push agent with PASS state" \
    "/api/agents" \
    '[.data.items[] | select(.id == "f7e6d5c4-b3a2-9180-7654-321098765432") | .state] | .[0]' "PASS"
run_test "  list contains push agent with Push mode" \
    "/api/agents" \
    '[.data.items[] | select(.id == "f7e6d5c4-b3a2-9180-7654-321098765432") | .attestation_mode] | .[0]' "Push"
run_test "Get healthy agent (GET_QUOTE)" \
    "/api/agents/d432fbb3-d2f1-4a97-9ef7-75bd81c00000"
run_test "  state = GET_QUOTE"          \
    "/api/agents/d432fbb3-d2f1-4a97-9ef7-75bd81c00000" \
    ".data.state" "GET_QUOTE"
run_test "  mode = Pull"                \
    "/api/agents/d432fbb3-d2f1-4a97-9ef7-75bd81c00000" \
    ".data.attestation_mode" "Pull"
run_test "Get failed agent (FAILED)"    \
    "/api/agents/a1b2c3d4-0000-1111-2222-333344445555"
run_test "  state = FAILED"             \
    "/api/agents/a1b2c3d4-0000-1111-2222-333344445555" \
    ".data.state" "FAILED"
run_test "  mode = Pull"                \
    "/api/agents/a1b2c3d4-0000-1111-2222-333344445555" \
    ".data.attestation_mode" "Pull"
run_test "Get push-mode agent (PASS)"   \
    "/api/agents/f7e6d5c4-b3a2-9180-7654-321098765432"
run_test "  state = PASS"               \
    "/api/agents/f7e6d5c4-b3a2-9180-7654-321098765432" \
    ".data.state" "PASS"
run_test "  mode = Push"                \
    "/api/agents/f7e6d5c4-b3a2-9180-7654-321098765432" \
    ".data.attestation_mode" "Push"
run_test "Get failed push-mode agent (FAIL)" \
    "/api/agents/b2c3d4e5-a1b0-8765-4321-fedcba987654"
run_test "  state = FAIL"               \
    "/api/agents/b2c3d4e5-a1b0-8765-4321-fedcba987654" \
    ".data.state" "FAIL"
run_test "  mode = Push"                \
    "/api/agents/b2c3d4e5-a1b0-8765-4321-fedcba987654" \
    ".data.attestation_mode" "Push"
NULLIP_ID="e6f7a8b9-c0d1-2345-6789-aabbccddeeff"
run_test "Get null-ip push agent (registrar fallback)" \
    "/api/agents/${NULLIP_ID}"
run_test "  ip falls back to registrar" \
    "/api/agents/${NULLIP_ID}" \
    ".data.ip" "10.0.1.60"
run_test "  port falls back to registrar" \
    "/api/agents/${NULLIP_ID}" \
    ".data.port" "9002"
run_test "  list port via registrar fallback" \
    "/api/agents" \
    '[.data.items[] | select(.id == "e6f7a8b9-c0d1-2345-6789-aabbccddeeff") | .port] | .[0]' "9002"
run_test "  list ip via registrar fallback" \
    "/api/agents" \
    '[.data.items[] | select(.id == "e6f7a8b9-c0d1-2345-6789-aabbccddeeff") | .ip] | .[0]' "10.0.1.60"
run_test "  list port present for healthy agent" \
    "/api/agents" \
    '[.data.items[] | select(.id == "d432fbb3-d2f1-4a97-9ef7-75bd81c00000") | .port] | .[0]' "9002"
run_test "Search agents by IP"          "/api/agents/search?q=10.0.1"
echo ""

# -- Agent detail tabs (Phase 2) --
echo "  Agent Detail Tabs"
echo "  -----------------"
HEALTHY_ID="d432fbb3-d2f1-4a97-9ef7-75bd81c00000"
FAILED_ID="a1b2c3d4-0000-1111-2222-333344445555"
PUSH_ID="f7e6d5c4-b3a2-9180-7654-321098765432"
PUSH_FAILED_ID="b2c3d4e5-a1b0-8765-4321-fedcba987654"
run_test "Timeline (healthy)"           "/api/agents/${HEALTHY_ID}/timeline"
run_test "Timeline (failed)"            "/api/agents/${FAILED_ID}/timeline"
run_test "PCR values"                   "/api/agents/${HEALTHY_ID}/pcr"
run_test "IMA log"                      "/api/agents/${HEALTHY_ID}/ima-log"
run_test "Boot log"                     "/api/agents/${PUSH_ID}/boot-log"
run_test "Certificates"                 "/api/agents/${HEALTHY_ID}/certificates"
run_test "Raw data (combined)"           "/api/agents/${HEALTHY_ID}/raw"
run_test "  combined has backend key"    "/api/agents/${HEALTHY_ID}/raw" \
    ".data.backend | has(\"id\")" "true"
run_test "  combined has verifier key"   "/api/agents/${HEALTHY_ID}/raw" \
    ".data | has(\"verifier\")" "true"
run_test "  combined has registrar key"  "/api/agents/${HEALTHY_ID}/raw" \
    ".data | has(\"registrar\")" "true"
run_test "Raw data (push failed)"       "/api/agents/${PUSH_FAILED_ID}/raw"
run_test "Raw backend"                  "/api/agents/${HEALTHY_ID}/raw/backend"
run_test "  backend ip"                 "/api/agents/${HEALTHY_ID}/raw/backend" \
    ".data.ip" "10.0.1.10"
run_test "Raw registrar"                "/api/agents/${HEALTHY_ID}/raw/registrar"
run_test "  registrar ek_tpm present"   "/api/agents/${HEALTHY_ID}/raw/registrar" \
    "(.data.ek_tpm | length) > 0" "true"
run_test "Raw verifier"                 "/api/agents/${HEALTHY_ID}/raw/verifier"
run_test "  verifier hash_alg"          "/api/agents/${HEALTHY_ID}/raw/verifier" \
    ".data.hash_alg" "sha256"
run_test "Raw backend null-ip fallback" "/api/agents/${NULLIP_ID}/raw/backend" \
    ".data.ip" "10.0.1.60"
echo ""

# -- KPI endpoint --
echo "  KPIs"
echo "  ----"
run_test "Fleet KPIs"                   "/api/kpis"
echo ""

# -- Policy endpoints --
echo "  Policies"
echo "  --------"
run_test "List all policies"            "/api/policies"
run_test "Get specific policy"          "/api/policies/production-v1"
run_test "Policy assignment matrix"     "/api/policies/assignment-matrix"
run_post_test "Impact analysis (production-v1)" \
    "/api/policies/production-v1/impact"
echo ""

# -- Attestation endpoints --
echo "  Attestations"
echo "  ------------"
run_test "Agent state distribution"     "/api/attestations/state-machine"
run_test "Attestation summary"          "/api/attestations/summary"
run_test "Attestation timeline"         "/api/attestations/timeline"
run_test "Attestation history"          "/api/attestations"
run_test "Failure categorization"       "/api/attestations/failures"
run_test "Verification pipeline (healthy)" \
    "/api/attestations/pipeline/${HEALTHY_ID}"
run_test "Verification pipeline (failed)" \
    "/api/attestations/pipeline/${FAILED_ID}"
run_test "Push mode analytics"          "/api/attestations/push-mode"
run_test "Pull mode monitoring"         "/api/attestations/pull-mode"
echo ""

# -- Certificate endpoints --
echo "  Certificates"
echo "  ------------"
run_test "List certificates"            "/api/certificates"
run_test "Certificate expiry summary"   "/api/certificates/expiry"
echo ""

# -- Integration endpoints --
echo "  Integrations"
echo "  ------------"
run_test "Backend connectivity status"  "/api/integrations/status"
run_test "Durable backends"             "/api/integrations/durable"
run_test "Revocation channels"          "/api/integrations/revocation-channels"
run_test "SIEM status"                  "/api/integrations/siem"
echo ""

# -- Performance endpoints --
echo "  Performance"
echo "  -----------"
run_test "Performance summary"          "/api/performance/summary"
run_test "  verifier reachable"         "/api/performance/summary" \
    ".data.verifier_reachable" "true"
run_test "  circuit breaker closed"     "/api/performance/summary" \
    ".data.circuit_breaker_state" "closed"
run_test "Verifier metrics"             "/api/performance/verifiers"
run_test "Database metrics"             "/api/performance/database"
run_test "API response times"           "/api/performance/api-response-times"
run_test "Config drift"                 "/api/performance/config"
run_test "Capacity planning"            "/api/performance/capacity"
echo ""

# -- Compliance endpoints --
echo "  Compliance"
echo "  ----------"
run_test "List frameworks"              "/api/compliance/frameworks"
run_test "Compliance report (NIST)"     "/api/compliance/reports/nist-sp-800-155"
echo ""

# -- Agent actions --
echo "  Agent Actions"
echo "  -------------"
run_post_test "Reactivate agent"            "/api/agents/${HEALTHY_ID}/actions/reactivate"
run_post_test "Stop agent"                  "/api/agents/${PUSH_ID}/actions/stop"
run_json_post_test "Bulk action (reactivate)" \
    "/api/agents/bulk" \
    "{\"agent_ids\":[\"${FAILED_ID}\"],\"action\":\"reactivate\"}" \
    ".data.action" "reactivate"

# FR-019: agent deletion is Admin-only; the Operator token must be
# rejected with 403 (and the denial audited).
OPERATOR_TOKEN=$(mint_jwt "ci-operator" "operator" "curl-operator-session")
ADMIN_HEADER=("${AUTH_HEADER[@]}")
AUTH_HEADER=(-H "Authorization: Bearer ${OPERATOR_TOKEN}")
run_stub_test "Operator delete agent rejected" "POST" \
    "/api/agents/${HEALTHY_ID}/actions/delete"
AUTH_HEADER=("${ADMIN_HEADER[@]}")
run_post_test "Delete agent"                "/api/agents/${HEALTHY_ID}/actions/delete"

# FR-109: chained delete with optional Registrar registration removal.
# The registrar mock answers 200 for PUSH_ID and 404 for FAILED_ID
# (idempotent success); the retry endpoint re-issues only the
# Registrar deletion.
run_json_post_test "Delete agent + remove registration" \
    "/api/agents/${PUSH_ID}/actions/delete" \
    '{"remove_registration":true}' \
    ".data.registration" "removed"
run_json_post_test "Delete agent, registration absent" \
    "/api/agents/${FAILED_ID}/actions/delete" \
    '{"remove_registration":true}' \
    ".data.registration" "no_registration"
run_post_test "Retry registration deletion" \
    "/api/agents/${PUSH_ID}/actions/delete-registration" \
    ".data.registration" "removed"
echo ""

# -- Alert endpoints --
echo "  Alerts"
echo "  ------"
ALERT_NEW="a0000001-0000-4000-8000-000000000001"
ALERT_ACKED="a0000001-0000-4000-8000-000000000002"
ALERT_CERT="a0000001-0000-4000-8000-000000000003"
ALERT_INVESTIGATING="a0000001-0000-4000-8000-000000000005"
run_test "List alerts"                      "/api/alerts"
run_test "  filter by severity"             "/api/alerts?severity=critical"
run_test "Alert summary"                    "/api/alerts/summary"
run_test "Get alert by ID"                  "/api/alerts/${ALERT_NEW}"
run_post_test "Acknowledge alert"           "/api/alerts/${ALERT_NEW}/acknowledge"
run_json_post_test "Investigate alert" \
    "/api/alerts/${ALERT_CERT}/investigate" '{}'
run_json_post_test "Resolve alert" \
    "/api/alerts/${ALERT_INVESTIGATING}/resolve" '{}'
run_post_test "Dismiss alert"               "/api/alerts/${ALERT_ACKED}/dismiss"
run_post_test "Escalate alert"              "/api/alerts/${ALERT_NEW}/escalate"
run_test "Alert notifications list"         "/api/alerts/notifications"
run_stub_test "Update thresholds"    "PUT"  "/api/alerts/thresholds" \
    '{"attestation_success_rate":0.95}'
echo ""

# -- Notification ingestion (FR-009/096/097/098/100) --
echo "  Notifications"
echo "  -------------"
if [ "$NO_MOCKS" = false ]; then
    # POST a body to the webhook receiver and compare the HTTP status.
    webhook_status_check() {
        local name="$1" body="$2" expected="$3"
        TOTAL=$((TOTAL + 1))
        printf "  %-55s " "$name"
        local status
        status=$(curl -s -o /dev/null -w '%{http_code}' -X POST \
            -H "Content-Type: application/json" -d "$body" \
            "${BACKEND_URL}/api/integrations/notifications/revocation")
        if [ "$status" = "$expected" ]; then
            green "PASS"
            PASSED=$((PASSED + 1))
        else
            red "FAIL (expected HTTP ${expected}, got ${status})"
            FAILED=$((FAILED + 1))
        fi
    }

    # Poll the list endpoint until total_items reaches the expected
    # count (ingestion runs in a spawned task).
    poll_notification_count() {
        local expected="$1"
        local count=""
        for _ in $(seq 1 50); do
            count=$(curl -sf "${AUTH_HEADER[@]}" \
                "${BACKEND_URL}/api/alerts/notifications" \
                | jq -r '.data.total_items' 2>/dev/null) || count=""
            [ "$count" = "$expected" ] && break
            sleep 0.2
        done
        printf '%s' "$count"
    }

    ENVELOPE_1=$(cat "${GIT_ROOT}/test-data/notification-samples/envelope-1.json")
    ENVELOPE_2=$(cat "${GIT_ROOT}/test-data/notification-samples/envelope-2.json")

    webhook_status_check "Webhook accepts valid envelope (202)" "${ENVELOPE_1}" "202"
    webhook_status_check "Webhook rejects malformed JSON (400)" "not json" "400"
    webhook_status_check "Webhook rejects missing fields (400)" '{"msg": "x"}' "400"

    TOTAL=$((TOTAL + 1))
    printf "  %-55s " "Ingested record appears in list"
    NOTIF_COUNT=$(poll_notification_count 1)
    if [ "$NOTIF_COUNT" = "1" ]; then
        green "PASS"
        PASSED=$((PASSED + 1))
    else
        red "FAIL (expected 1 record, got '${NOTIF_COUNT}')"
        FAILED=$((FAILED + 1))
    fi

    run_test "  record severity mapped (critical)" \
        "/api/alerts/notifications?severity=critical" ".data.total_items" "1"
    run_test "  attestation_failure alert generated" "/api/alerts?page_size=50" \
        '[.data.items[] | select(.source == "keylime-notification" and .type == "attestation_failure")] | length' "1"

    # Replaying the same envelope is a no-op: FR-096 dedup on
    # agent|type|event_id|event_time.
    webhook_status_check "Duplicate envelope still 202 (dedup)" "${ENVELOPE_1}" "202"
    TOTAL=$((TOTAL + 1))
    printf "  %-55s " "Duplicate does not create a second record"
    NOTIF_COUNT=$(poll_notification_count 1)
    if [ "$NOTIF_COUNT" = "1" ]; then
        green "PASS"
        PASSED=$((PASSED + 1))
    else
        red "FAIL (expected 1 record, got '${NOTIF_COUNT}')"
        FAILED=$((FAILED + 1))
    fi

    # comm_error generates an agent_unresponsive alert (FR-098).
    webhook_status_check "Webhook accepts comm_error envelope (202)" "${ENVELOPE_2}" "202"
    TOTAL=$((TOTAL + 1))
    printf "  %-55s " "Second record appears in list"
    NOTIF_COUNT=$(poll_notification_count 2)
    if [ "$NOTIF_COUNT" = "2" ]; then
        green "PASS"
        PASSED=$((PASSED + 1))
    else
        red "FAIL (expected 2 records, got '${NOTIF_COUNT}')"
        FAILED=$((FAILED + 1))
    fi
    run_test "  agent_unresponsive alert generated" "/api/alerts?page_size=50" \
        '[.data.items[] | select(.source == "keylime-notification" and .type == "agent_unresponsive")] | length' "1"

    # Mark-read lifecycle (FR-009): Operator+ and 404 on unknown ids.
    NOTIF_ID=$(curl -sf "${AUTH_HEADER[@]}" \
        "${BACKEND_URL}/api/alerts/notifications" | jq -r '.data.items[0].id')
    run_put_test "Mark notification read" \
        "/api/alerts/notifications/${NOTIF_ID}/read" '{}' \
        "(.data.read_at != null)" "true"
    TOTAL=$((TOTAL + 1))
    printf "  %-55s " "Mark read on unknown id returns 404"
    READ_MISSING_STATUS=$(curl -s -o /dev/null -w '%{http_code}' -X PUT \
        "${AUTH_HEADER[@]}" \
        "${BACKEND_URL}/api/alerts/notifications/00000000-0000-4000-8000-00000000dead/read")
    if [ "$READ_MISSING_STATUS" = "404" ]; then
        green "PASS"
        PASSED=$((PASSED + 1))
    else
        red "FAIL (expected 404, got ${READ_MISSING_STATUS})"
        FAILED=$((FAILED + 1))
    fi

    # The 24h KPI reflects ingested notifications (FR-001).
    run_test "KPI counts revocation events (24h)" "/api/kpis" \
        ".data.revocation_events_24h" "2"

    # FR-046: channel status reflects configuration.
    run_test "Revocation channels: webhook configured" \
        "/api/integrations/revocation-channels" \
        '[.data[] | select(.name == "webhook") | .status] | .[0]' "configured"
    run_test "Webhook receipts audited" \
        "/api/audit-log?action=notification_received" \
        "(.data.total_items > 0)" "true"
else
    echo "  (notification ingestion tests require the mocks; skipped in --no-mocks mode)"
fi
echo ""

# -- Audit log endpoints --
echo "  Audit Log"
echo "  ---------"
run_test "List audit events"                  "/api/audit-log"
run_test "  filter by action"                 "/api/audit-log?action=alert_action" \
    "(.data.total_items > 0)" "true"
run_test "  pagination"                       "/api/audit-log?page=1&page_size=2" \
    "((.data.items | length) <= 2)" "true"
run_test "Verify audit chain"                 "/api/audit-log/verify" \
    ".data.verified" "true"
run_test "Export audit log (json)"            "/api/audit-log/export?format=json" \
    "(length > 0)" "true"
run_csv_export_test "Export audit log (csv)"  "/api/audit-log/export?format=csv"
echo ""

# -- Settings endpoints --
echo "  Settings"
echo "  --------"
run_test "Get Keylime settings"             "/api/settings/keylime"
run_test "  verifier_url present"           "/api/settings/keylime" \
    "(.data.verifier_url | length) > 0" "true"
run_put_test "Update Keylime settings" \
    "/api/settings/keylime" \
    '{"verifier_url":"http://localhost:3000","registrar_url":"http://localhost:3001"}'
run_test "Get certificate settings"         "/api/settings/certificates"
run_put_test "Update certificate settings" \
    "/api/settings/certificates" '{}'
echo ""

# -- Certificate details --
echo "  Certificate Details"
echo "  -------------------"
CERT_ID=$(curl -sf "${BACKEND_URL}/api/certificates" 2>/dev/null | jq -r '.data.items[0].id // empty' 2>/dev/null) || true
if [ -n "$CERT_ID" ] && [ "$CERT_ID" != "null" ]; then
    run_test "Get certificate by ID"             "/api/certificates/${CERT_ID}"
else
    echo "  (skipped -- no certificate IDs available)"
fi
echo ""

# -- Attestation incidents (FR-121/FR-122) --
echo "  Attestation Incidents"
echo "  ---------------------"
INCIDENT_ID="00000000-0000-4000-8000-000000000001"
# CHANGED: FR-121/FR-122 — incident endpoint paginated (FR-122), sole backing query for FR-121
run_test "List incidents (paginated)"         "/api/attestations/incidents" ".success" "true"
run_test "  default page 1"                   "/api/attestations/incidents" ".data.page" "1"
run_test "  default page_size 5"              "/api/attestations/incidents" ".data.page_size" "5"
run_test "  paginated wrapper present"        "/api/attestations/incidents" "(.data | has(\"items\") and has(\"total_items\") and has(\"total_pages\"))" "true"
run_test "List incidents page 2 size 25"      "/api/attestations/incidents?page=2&page_size=25" ".data.page" "2"
run_test "List incidents capped page_size"    "/api/attestations/incidents?page_size=5000" ".data.page_size" "100"
# Direct 404 status check for unknown incident (FR-027)
TOTAL=$((TOTAL + 1)); printf "  %-55s " "Get incident 404 for unknown id"
INCIDENT_404_STATUS=$(curl -s -o /dev/null -w '%{http_code}' "${BACKEND_URL}/api/attestations/incidents/${INCIDENT_ID}")
if [ "$INCIDENT_404_STATUS" = "404" ]; then green "PASS"; PASSED=$((PASSED+1)); else red "FAIL (expected 404, got ${INCIDENT_404_STATUS})"; FAILED=$((FAILED+1)); fi
run_stub_test "Rollback incident"     "POST" "/api/attestations/incidents/${INCIDENT_ID}/rollback"
echo ""

# -- Policy management (FR-034/035) --
echo "  Policy Management"
echo "  -----------------"
POLICY_NAME="ci-policy"
run_json_post_test "Create policy" "/api/policies" \
    "{\"name\":\"${POLICY_NAME}\",\"kind\":\"ima\",\"content\":\"line-a\\nline-b\\n\"}"
run_stub_test "Create policy (empty name rejected)" "POST" "/api/policies" \
    '{"name":"","kind":"ima","content":"..."}'

stage_policy_update() {
    curl -sf -X PUT "${AUTH_HEADER[@]}" -H "Content-Type: application/json" \
        -d '{"content":"line-a\nline-c\n"}' \
        "${BACKEND_URL}/api/policies/${POLICY_NAME}"
}

TOTAL=$((TOTAL + 1))
printf "  %-55s " "Stage policy update"
STAGE_RESPONSE=$(stage_policy_update 2>&1)
CHANGE_STATUS=$(echo "$STAGE_RESPONSE" | jq -r '.data.status' 2>/dev/null)
CHANGE_ID=$(echo "$STAGE_RESPONSE" | jq -r '.data.id' 2>/dev/null)
if [ "$CHANGE_STATUS" = "pending_approval" ] && [ -n "$CHANGE_ID" ]; then
    green "PASS"
    PASSED=$((PASSED + 1))
else
    red "FAIL (expected pending_approval change id, got: ${STAGE_RESPONSE})"
    FAILED=$((FAILED + 1))
fi

TOTAL=$((TOTAL + 1))
printf "  %-55s " "Approve own policy change (single Admin)"
APPROVE_RESPONSE=$(curl -sf -X POST "${AUTH_HEADER[@]}" \
    -H "Content-Type: application/json" -d '{}' \
    "${BACKEND_URL}/api/policies/changes/${CHANGE_ID}/approve" 2>&1)
if [ "$(echo "$APPROVE_RESPONSE" | jq -r '.data.status' 2>/dev/null)" = "approved" ]; then
    green "PASS"
    PASSED=$((PASSED + 1))
else
    red "FAIL (expected approved, got: ${APPROVE_RESPONSE})"
    FAILED=$((FAILED + 1))
fi

# Non-Admin approval must still be rejected (SR-003/SR-021).
STAGE_RESPONSE=$(stage_policy_update 2>&1) || true
CHANGE_ID=$(echo "$STAGE_RESPONSE" | jq -r '.data.id' 2>/dev/null)
VIEWER_TOKEN=$(mint_jwt "ci-viewer" "viewer" "curl-viewer-session")
ADMIN_HEADER=("${AUTH_HEADER[@]}")
AUTH_HEADER=(-H "Authorization: Bearer ${VIEWER_TOKEN}")
run_stub_test "Non-Admin approval rejected" "POST" \
    "/api/policies/changes/${CHANGE_ID}/approve" '{}'
AUTH_HEADER=("${ADMIN_HEADER[@]}")

run_test "List policy versions" "/api/policies/${POLICY_NAME}/versions" \
    "(.data | length) == 2" "true"
run_test "Diff policy versions" "/api/policies/${POLICY_NAME}/diff?v1=1&v2=2" \
    ".data | contains(\"+ line-c\")" "true"
run_post_test "Rollback policy" "/api/policies/${POLICY_NAME}/rollback/1" \
    ".data.version" "3"

run_delete_test "Delete policy" "/api/policies/${POLICY_NAME}"
echo ""

# -- Compliance export (stub) --
echo "  Compliance Export"
echo "  -----------------"
run_stub_test "Export report"         "POST" "/api/compliance/reports/nist-sp-800-155/export?format=pdf"
echo ""

# -- Auth endpoints --
echo "  Authentication"
echo "  --------------"
# No OIDC provider is configured in this test setup, so login reports the
# authentication service as unavailable (SR-001).
run_stub_test "Login (no IdP configured)"  "POST" "/api/auth/login"
run_stub_test "Auth callback (bad state)"  "POST" "/api/auth/callback" \
    '{"code":"test","state":"test"}'
# Logout is idempotent: with a token, without a token, or with an unknown
# session it always succeeds (SR-011).
run_post_test "Logout"                "/api/auth/logout"
run_post_test "Logout (idempotent)"   "/api/auth/logout"

# Refresh requires a valid bearer token: without one the request is
# rejected with 401 (SR-010).
REFRESH_NO_TOKEN_STATUS=$(curl -s -o /dev/null -w '%{http_code}' -X POST \
    "${BACKEND_URL}/api/auth/refresh")
if [ "$REFRESH_NO_TOKEN_STATUS" = "401" ]; then
    green "  PASS  Refresh without a token is rejected"
    PASSED=$((PASSED + 1))
    TOTAL=$((TOTAL + 1))
else
    red "    FAIL (refresh without token: ${REFRESH_NO_TOKEN_STATUS})"
    FAILED=$((FAILED + 1))
    TOTAL=$((TOTAL + 1))
fi

# Refresh rotation: a fresh token works and the rotated-out token dies
# (SR-010). Uses a dedicated session so the admin token above stays valid.
REFRESH_TOKEN=$(mint_jwt "ci-refresh" "viewer" "curl-refresh-session")
REFRESH_RESPONSE=$(curl -sf -X POST -H "Authorization: Bearer ${REFRESH_TOKEN}" \
    "${BACKEND_URL}/api/auth/refresh" 2>&1)
if [ -n "$REFRESH_RESPONSE" ] \
    && [ "$(echo "$REFRESH_RESPONSE" | jq -r '.success')" = "true" ] \
    && [ "$(echo "$REFRESH_RESPONSE" | jq -r '.data.expires_in')" = "900" ]; then
    green "  PASS  Refresh rotation issues a new 15-minute token"
    PASSED=$((PASSED + 1))
    TOTAL=$((TOTAL + 1))
else
    red "    FAIL (refresh rotation)"
    FAILED=$((FAILED + 1))
    TOTAL=$((TOTAL + 1))
fi
ROTATED_TOKEN=$(echo "$REFRESH_RESPONSE" | jq -r '.data.access_token // empty')
OLD_STATUS=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer ${REFRESH_TOKEN}" \
    "${BACKEND_URL}/api/alerts/summary")
if [ "$OLD_STATUS" = "401" ]; then
    green "  PASS  Rotated-out token is rejected"
    PASSED=$((PASSED + 1))
    TOTAL=$((TOTAL + 1))
else
    red "    FAIL (old token status: ${OLD_STATUS})"
    FAILED=$((FAILED + 1))
    TOTAL=$((TOTAL + 1))
fi
if [ -n "$ROTATED_TOKEN" ]; then
    NEW_STATUS=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer ${ROTATED_TOKEN}" \
        "${BACKEND_URL}/api/alerts/summary")
    if [ "$NEW_STATUS" = "200" ]; then
        green "  PASS  Refreshed token is accepted"
        PASSED=$((PASSED + 1))
        TOTAL=$((TOTAL + 1))
    else
        red "    FAIL (new token status: ${NEW_STATUS})"
        FAILED=$((FAILED + 1))
        TOTAL=$((TOTAL + 1))
    fi
fi

# RBAC enforcement (SR-003): an anonymous caller can read but not mutate.
ANON_READ_STATUS=$(curl -s -o /dev/null -w '%{http_code}' "${BACKEND_URL}/api/alerts/summary")
ANON_WRITE_STATUS=$(curl -s -o /dev/null -w '%{http_code}' -X POST \
    "${BACKEND_URL}/api/agents/d432fbb3-d2f1-4a97-9ef7-75bd81c00000/actions/reactivate")
if [ "$ANON_READ_STATUS" = "200" ] && [ "$ANON_WRITE_STATUS" = "401" ]; then
    green "  PASS  Anonymous viewer can read; privileged action gets 401"
    PASSED=$((PASSED + 1))
    TOTAL=$((TOTAL + 1))
else
    red "    FAIL (read: ${ANON_READ_STATUS}, write: ${ANON_WRITE_STATUS})"
    FAILED=$((FAILED + 1))
    TOTAL=$((TOTAL + 1))
fi
echo ""

# 4. Summary
echo "======== Results ========"
echo "  Total:  ${TOTAL}"
green "  Passed: ${PASSED}"
if [ "$FAILED" -gt 0 ]; then
    red   "  Failed: ${FAILED}"
else
    echo  "  Failed: 0"
fi
echo "========================="

exit "$FAILED"
