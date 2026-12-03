#!/usr/bin/env bash
# Generate the dev-only revocation-notification fixtures (FR-096/097).
#
# Outputs (all LOCAL-ONLY and gitignored — a committed private key,
# even a test one, trips secret scanners and Product Security triage):
#
#   test-data/revocation_key.pem     RSA private key used to SIGN the
#                                    sample envelopes (TEST ONLY — never
#                                    reuse in a real deployment, SR-031)
#   test-data/revocation_cert.pem    matching public key; point the
#                                    backend at it with
#                                    NOTIFICATIONS_REVOCATION_CERT
#   test-data/notification-samples/  pre-signed envelope files replayed
#                                    by tests/curl_integration_test.sh
#                                    and examples/revocation_publisher.rs
#
# The signature is RSASSA-PKCS1-v1_5/SHA-256 over the exact bytes of
# the inner msg string, matching upstream keylime crypto.py rsa_sign.
#
# Usage:
#   bash test-data/generate_notification_fixtures.sh                 # create if absent
#   bash test-data/generate_notification_fixtures.sh --regenerate    # rotate the keypair
#
# Run this once before testing notification ingestion end-to-end:
# the repo deliberately ships without the artifacts it produces.
set -euo pipefail

cd "$(dirname "$0")"

REGENERATE=false
if [[ "${1:-}" == "--regenerate" ]]; then
    REGENERATE=true
fi

KEY=revocation_key.pem
CERT=revocation_cert.pem
SAMPLE_DIR=notification-samples

mkdir -p "${SAMPLE_DIR}"

if [[ ! -f "${KEY}" || "${REGENERATE}" == true ]]; then
    echo "generating dev-only RSA keypair (2048 bits)"
    openssl genrsa -out "${KEY}" 2048 2>/dev/null
    openssl rsa -in "${KEY}" -pubout -out "${CERT}" 2>/dev/null
fi

# Inner msg payloads for the mock fleet (test-data/verifier.json).
# The event ids keep upstream naming — including the historical
# "qoute_validation" typo — so dashboards render real-world data.
declare -a AGENTS=(
    "a1b2c3d4-0000-1111-2222-333344445555"
    "b2c3d4e5-a1b0-8765-4321-fedcba987654"
    "c5d6e7f8-a9b0-4321-8765-abcdef012345"
)
declare -a TYPES=(revocation comm_error revocation)
declare -a EVENT_IDS=(
    "qoute_validation.quote_validation"
    "agent_attestation.attestation_timeout"
    "runtime_policy.digest_mismatch"
)
declare -a SEVERITIES=(critical error warning)
declare -a MESSAGES=(
    "Quote validation failed: PCR values do not match expected policy"
    "Agent stopped responding to the verifier"
    "IMA measurement violates the runtime policy"
)
declare -a EVENT_TIMES=(
    "Thu Dec  3 09:00:00 2026"
    "Thu Dec  3 09:05:00 2026"
    "Thu Dec  3 09:10:00 2026"
)
declare -a IPS=("10.0.1.10" "10.0.1.20" "10.0.1.30")

for i in "${!AGENTS[@]}"; do
    n=$((i + 1))
    msg=$(printf '{"type":"%s","agent_id":"%s","ip":"%s","port":9002,"tpm_policy":"","meta_data":"","event_time":"%s","event_id":"%s","severity_label":"%s","context":{"message":"%s"}}' \
        "${TYPES[$i]}" "${AGENTS[$i]}" "${IPS[$i]}" "${EVENT_TIMES[$i]}" \
        "${EVENT_IDS[$i]}" "${SEVERITIES[$i]}" "${MESSAGES[$i]}")

    printf '%s' "${msg}" > "${SAMPLE_DIR}/msg-${n}.json"
    openssl dgst -sha256 -sign "${KEY}" \
        -out "${SAMPLE_DIR}/sig-${n}.bin" \
        "${SAMPLE_DIR}/msg-${n}.json"
    signature=$(base64 -w0 "${SAMPLE_DIR}/sig-${n}.bin")

    jq -n --arg msg "${msg}" --arg sig "${signature}" \
        '{msg: $msg, signature: $sig}' \
        > "${SAMPLE_DIR}/envelope-${n}.json"

    # Self-check: the generated envelope must verify against the cert
    # through the same RSASSA-PKCS1-v1_5/SHA-256 path the backend uses
    # (SR-031). A failure here means openssl/crypto drift, not a
    # backend bug.
    openssl dgst -sha256 -verify "${CERT}" \
        -signature "${SAMPLE_DIR}/sig-${n}.bin" \
        "${SAMPLE_DIR}/msg-${n}.json" > /dev/null
done

# Intermediate signing artifacts are reproducible; keep the tree clean.
rm -f "${SAMPLE_DIR}"/msg-*.json "${SAMPLE_DIR}"/sig-*.bin

echo "wrote ${SAMPLE_DIR}/envelope-{1..3}.json (+ ${KEY}, ${CERT})"
echo "start the backend with:"
echo "  NOTIFICATIONS_REVOCATION_CERT=$(pwd)/${CERT} cargo run"
