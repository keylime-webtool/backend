# Keylime Webtool Backend

## Pending Implementation -- Keylime Webtool Backend

### Current Status: ~94% of route handlers fully implemented (75/81)

Of the 81 HTTP route handlers registered in `src/api/routes.rs`:

- **75 fully implemented** (the 67 previously done plus the seven
  policy-management handlers: create/update/delete, version history,
  version diff, rollback, and change approval — and the FR-109
  `delete-registration` retry endpoint)
- **5 stubs** returning `500 not implemented` (attestation incidents,
  alert thresholds, compliance export)
- **3 placeholders** returning valid JSON with `"status": "not_configured"` (see section 6)
- **1 WebSocket handler** with a real subscription model (section 7)

Infrastructure wiring is done: repository traits (#79), SQLite persistence (#80),
Redis cache, the background observation loop (#87), the audit recording
service, **OIDC authentication with three-tier RBAC enforcement**
(SR-001/002/003/010/011), and **revocation notification ingestion**
(FR-096/097/100: ZeroMQ subscriber + webhook receiver + SR-031 RSA
signature verification + WebSocket notifications channel) are all live
in `AppState` (`src/state.rs`) and `main.rs` (`src/main.rs`). The
remaining work is repository-layer stubs and the feature handlers that
depend on them.

Last refreshed: 2026-12-21 (FR-046/049 service_down health monitor
shipped; previous refresh 2026-12-17 FR-109 chained delete: optional
Registrar registration removal on the delete endpoints plus the
`delete-registration` retry endpoint; policy management had shipped
2026-12-16; previous refresh was 2026-12-15 after the live verification
session).

---

### 0. Shipped since the last refresh (for context, no action needed)

- **OIDC authentication (SR-001, SR-010)** — full authorization-code flow
  via the `openidconnect` crate with issuer-based discovery, PKCE S256,
  single-use CSRF `state`, nonce, and complete ID-token validation (RS256
  signature via JWKS, `iss`/`aud`/`exp`/nonce): `src/auth/oidc.rs`,
  `src/auth/pending_auth.rs`, `src/auth/service.rs`,
  `src/api/handlers/auth.rs`. End-to-end coverage against an in-process
  mock Keycloak-compatible IdP in `tests/oidc_mock_idp.rs`. Every
  authorization request carries `prompt=login`, so an IdP SSO session
  cookie cannot silently downgrade the login to `acr=0` (Viewer) on
  re-login
- **Bootstrap role mapping (SR-002, IR-024)** — pure claims→role mapping:
  authenticated + MFA claim → Admin, authenticated without MFA → Viewer,
  Operator reserved; MFA decided server-side from the configured claim
  (`acr = "1"` by default): `src/auth/role_mapping.rs`
- **RBAC enforcement on every route (SR-003)** — `optional_auth`
  (anonymous viewer mode, SR-001 amendment) + `require_write` /
  `require_admin` / `require_export` middleware applied per the SRS
  permission matrix in `src/api/routes.rs`; role violations return 403 and
  are recorded in the audit log; anonymous privileged attempts return 401
- **Short-lived JWT sessions (SR-010)** — 15-minute tokens with
  `{ sub, role, iat, exp, session_id, tenant_id }`; refresh rotates the
  session id and revokes the previous one
- **Server-side session revocation (SR-011)** — `SessionStore` wired into
  `AppState`; logout revokes and is idempotent; revoked sessions are
  rejected on every request
- **Authenticated audit actor** — mutating handlers record the OIDC
  subject (`sub`) as the audit actor instead of the `"system"` placeholder
  (background tasks keep `"system"`); login/logout are audited too
- **Repository abstraction + SQLite backend** (#79, #80) — traits in `src/repository/`,
  SQLite implementations in `src/repository/sqlite/`, selected via `DATABASE_URL`,
  in-memory fallback when unset; schema auto-creates on startup; alert seeding (#93)
- **Redis cache wired** — via `REDIS_URL` with in-memory fallback (`src/main.rs`)
- **Background observation loop** (FR-087, #87) — records attestation observations every
  tick plus a 10-tick fleet reconciliation sweep (`src/tasks/observations.rs`)
- **mTLS client** (#34) — reqwest client built with client identity + CA cert
  (`src/keylime/client.rs:96-138`); rejects `pkcs11://`/`vault://` key URIs (SR-005/006 caveat below)
- **Settings API + TOML persistence** (#36) — runtime Verifier/Registrar URLs and mTLS
  config via `/api/settings/*`, persisted to a TOML config file (`src/api/handlers/settings.rs`)
- **SSH reachability probe** (FR-086, #69) — `/api/integrations/ssh-check/{service_name}`
- **X.509 certificate parsing** (#73) — subject/issuer/validity/SAN parsing plus
  PEM/DER download routes (`src/keylime/cert_parser.rs`, `src/api/handlers/certificates.rs`)
- **Policy impact analysis** (FR-038) — implemented at `src/api/handlers/policies.rs:186`,
  unlike the CRUD handlers around it
- **Audit Log API** (FR-042/043/061) — the 3 audit handlers are wired to the
  existing `AuditRepository` (`src/api/handlers/audit.rs`): filterable/paginated
  event list, hash-chain verification (409 + broken entry id on tamper), and
  CSV/JSON export with attachment headers. A new `AuditService`
  (`src/audit/service.rs`) owns the chain tip, resumes it from the persisted
  SQLite tip on startup, and records entries from mutating handlers (settings
  updates → `config_change`, alert lifecycle actions → `alert_action`,
  SSH probes → `integration_check`, logins/logouts → `auth_login`/`auth_logout`).
  Known frontend delta (SDD is the contract): `keylime-webtool-frontend` calls
  `GET /audit-log/verify-chain`, `POST /audit-log/export`, and uses
  `from_date`/`to_date`/`per_page` — the backend serves `GET /verify`,
  `GET /export`, `start`/`end`, `page_size` per SDD section 3.4; the frontend
  needs a follow-up alignment
- Circuit-breaker state on the Verifier client, push-mode/Timeout agent states,
  unified performance summary endpoint (#94)
- **Revocation notification ingestion (FR-096/097/098/099/100/101,
  SR-031, NFR-029)** — `src/services/notification_ingest.rs` (parse →
  RSA-verify → dedup → persist → alert → WS broadcast),
  `NotificationRepository` + SQLite `notifications` table,
  `AlertRepository::create` for runtime alert generation, ZeroMQ
  subscriber task (`src/tasks/notifications.rs`, monitor-based
  reconnect + FR-046 channel health), webhook receiver
  (`POST /api/integrations/notifications/revocation`, 202/400),
  `GET /api/alerts/notifications` + `PUT .../{id}/read`,
  `/ws/events?token=…&channel=notifications` subscription model with
  `notification.created` frames, `revocation_events_24h` KPI,
  `severity_level`/`last_event_id` agent pass-through, FR-101
  external-deletion detection in fleet reconciliation, and local-only
  signed test fixtures (`test-data/generate_notification_fixtures.sh`
  + `examples/revocation_publisher.rs` — the keypair is gitignored so
  secret scanners never see a private key)
- **Chained delete with optional Registrar registration removal
  (FR-109)** — `POST /api/agents/:id/actions/delete` and
  `POST /api/agents/bulk` (action=delete) accept an optional
  `remove_registration` flag (defaults false, so bodyless callers keep
  upstream `keylime_tenant -c delete` semantics). When set, the backend
  deletes from the Verifier first, then the Registrar registration
  (`DELETE /v2/agents/{id}` — the same unversioned-v2 path upstream
  `registrar_client.doRegistrarDelete` uses; the SRS's `/v2.0` spelling
  also matches upstream's `/v2[.:minor]` route pattern but is not what
  upstream tooling sends). The chain is not transactional: a Registrar
  failure leaves the Verifier deletion in place and returns
  `registration: "failed"` plus a warning naming the agent; Registrar
  404 is an idempotent success (`no_registration`). Two audit entries
  per chained delete (FR-042): `DELETED` and a registrar-scoped entry
  (`REGISTRAR_REGISTRATION_DELETED`/`_ABSENT`/`_DELETE_FAILED`,
  Warning severity on failure). Bulk keeps the Verifier counts and adds
  a `registration` summary with per-agent `failures` (FR-016 pattern).
  `POST /api/agents/:id/actions/delete-registration` (Admin-only,
  `require_admin`) is the standalone retry affordance that re-issues
  ONLY the Registrar deletion. RBAC is unchanged (Delete gating,
  SR-003). Mockoon registrar mock serves the DELETE routes
  (`test-data/registrar.json`); curl e2e covers both outcomes
  (`tests/curl_integration_test.sh`)
- **Attestation summary KPI source unification (FR-024)** — `GET
  /api/attestations/summary` previously mixed data sources: the verifier's
  cumulative, range-agnostic `attestation_count` fed `total_successful`
  while `total_failed`/`total_timed_out` came from range-filtered local
  `attestation_results` counts, making the success rate meaningless and
  contradicting the hourly timeline. All KPI counts now come from
  `AttestationRepository::query_counts` via `attestation_kpi_counts()`,
  shared by `get_summary()` and the `get_timeline()` fallback
  (`src/api/handlers/attestations.rs`); the verifier counter is dropped
  entirely and only `consecutive_attestation_failures` remains as a floor
  for the failed count. Before/after against the mock fleet: Successful
  165 → 11241, success rate 1.92% → ~57.1%; the summary cards now match
  the summed timeline buckets. Handler tests plus an in-memory/SQLite
  consistency contract cover the behavior
- **Stored failure semantics for the Failed-Attestations drill-down
  (FR-024/025/082/087/099)** — push-mode agents observed in a failed
  state were stored as `UNKNOWN` / "Agent in Fail state", and
  `GET /api/attestations/failures` (FR-025) synthesized entries from
  *current* agent states while ignoring the `range` parameter — so it
  returned `[]` whenever the fleet had recovered and misclassified
  push-mode FAIL as `ATTESTATION_TIMEOUT`. Now:
  `classify_failure_type()` has explicit arms for push `Fail`/pull
  `Failed`, refined from the verifier's `last_event_id` (FR-099;
  upstream Keylime event format `component.[sub_component].event_id`
  with components `qoute_validation`/`ima`/`measured_boot`/
  `pcr_validation` mapping to QUOTE_INVALID/POLICY_VIOLATION/
  BOOT_VIOLATION/PCR_MISMATCH; anything else stays UNKNOWN as the true
  fallback); `build_attestation_result()` stores a `failure_reason`
  carrying the verifier-reported `severity_level`/`last_event_id`
  verbatim; and `get_failures()` categorizes the STORED records from
  `attestation_repo.list_failures(range_start, range_end)` (refreshing
  observations first, like the other attestation reads), preserving the
  `{agent_id, failure_type, severity, timestamp, detail}` shape with
  canonical UUID agent_ids (FR-082) and FailureType SCREAMING_SNAKE_CASE
  values consistent with the `query_counts` `'TIMEOUT'` SQL and the
  frontend's failed-vs-timed_out split. The mock verifier's push-FAIL
  agent now carries `severity_level`/`last_event_id` so the Mockoon
  e2e covers the refinement; handler unit tests, an in-memory/SQLite
  `list_failures` range contract, and the Mockoon integration test
  cover every changed branch

- **Paginated failure list API (FR-112)** — `GET
  /api/attestations/failures` no longer returns the complete unbounded
  failure list: it accepts `page` (1-based, default 1) and `page_size`
  (default 5, aligned with the FR-111 frontend entries-per-page
  default, clamped to the configurable cap — `ATTESTATION_FAILURES_MAX_PAGE_SIZE`,
  default 100) plus the FR-110 `result=failed|timed_out` filter, all
  composing with the existing `range` filter. `FailureFilter` carries
  range + result + pagination through
  `AttestationRepository::list_failures`, which now returns
  `PaginatedResponse<AttestationFailure>` (derived records only,
  SR-013/014); both backends filter before slicing (SQL `COUNT(*)`
  plus `LIMIT`/`OFFSET`, no fetch-all-then-slice) with deterministic
  `timestamp DESC, id ASC` ordering. `page`/`page_size` below 1 are
  rejected with a named 400; pages beyond the last return empty
  items with correct totals. Handler, repository-contract (both
  backends), router-level, and Mockoon tests cover the scenarios;
  `GET /api/attestations` history (FR-024) is unchanged
- **Paginated alert list API (FR-118)** — `GET /api/alerts` no longer
  fetches the full filtered list and slices in memory: it accepts
  `page` (1-based, default 1) and `page_size` (default 5, aligned
  with the FR-111/FR-117 frontend entries-per-page default, clamped
  to the configurable cap — `ALERTS_MAX_PAGE_SIZE`, default 100)
  composing with the severity, `type`, and state filters (all
  loose-string: unknown values yield an empty result set, not an
  error). `AlertFilter` carries the filters + pagination through
  `AlertRepository::list`, which now returns
  `PaginatedResponse<Alert>`; both backends filter before slicing
  (SQL `COUNT(*)` plus `LIMIT`/`OFFSET` with bind parameters, no
  fetch-all-then-slice) with deterministic `created_timestamp DESC,
  id ASC` ordering so page boundaries are stable. `page`/`page_size`
  below 1 are rejected with a named 400; pages beyond the last return
  empty items with correct totals; there is no unbounded HTTP mode.
  The previously silently-ignored `per_page` query parameter is now a
  deprecated alias for `page_size` (the deployed frontend still sends
  it; an explicit `page_size` wins — drop the alias once the frontend
  migrates). The internal unbounded read lives on as
  `AlertRepository::list_all` (mirroring `list_failure_results`),
  reserved for background consumers (metrics collector, health
  monitor, alert generators) and MUST NOT back an HTTP handler.
  Handler, repository-contract (in-memory/SQLite pagination
  equivalence), and router-level `fr118_*` tests cover the scenarios;
  `list_notifications` (FR-009/096) and `get_summary` are unchanged
- **Service-down alerting (FR-046/049/115)** — a background
  health-monitor task (`src/tasks/health.rs`) probes the Verifier and
  Registrar independently (`probe_verifier()`/`probe_registrar()`,
  never `list_*`) every `HEALTH_MONITOR_INTERVAL_SECS` (default 15s)
  and, after `HEALTH_MONITOR_FAILURE_THRESHOLD` (default 3)
  consecutive failures, raises exactly one CRITICAL `service_down`
  alert per service (non-mock, deduplicated against any active alert
  for that service, including across backend restarts via SQLite).
  The first successful probe auto-resolves it
  (`AlertRepository::resolve_auto` sets `auto_resolved` in both the
  in-memory and SQLite backends); a later outage raises a fresh
  alert. Raises and auto-resolves are audit-logged
  (`SERVICE_DOWN` / `SERVICE_DOWN_AUTO_RESOLVED`, system actor).
  Remaining FR-046 rows (frontend-side backend-unreachable, all
  revocation channels unavailable, webhook delivery failure) and the
  rest of FR-115 alert generation stay pending — see section 2
- **Verified end-to-end on 2026-12-15** against a live dev deployment
(SQLite persistence, mock Keylime fleet from `test-data/verifier.json`,
local Keycloak demo IdP — `quay.io/keycloak/keycloak:26.0`, realm
`demo`, public client `keylime-dashboard`, user `demo`). No code was
changed for these; they are confirmation of already-shipped features:

- **OIDC login flow (SR-001/002/010)** — login → bootstrap role mapping
  (`acr=1` → Admin) → authenticated API calls all work against the real
  Keycloak container
- **Revocation notification lifecycle (FR-096/097/100, SR-031)** —
  webhook replay of the local signed fixtures, SQLite persistence across
  restarts, `GET /api/alerts/notifications`, and
  `PUT /api/alerts/notifications/{id}/read` (Operator+ RBAC enforced,
  401 anonymous, 404 unknown id)
- **`GET /api/attestations/failures` (FR-025)** — failure categorization
  works end-to-end against the mock fleet and the local observation
  pipeline

---

### 1. Authentication & Authorization — SHIPPED

The 4 auth handlers, the OIDC client, JWT minting with a real secret,
session revocation, and route-level RBAC enforcement are all implemented:

- `POST /api/auth/login` — returns the IdP authorization URL (PKCE + CSRF
  state); 503 when no provider is configured or discovery failed (SR-001)
- `POST /api/auth/callback` — validates the single-use state, exchanges the
  code, validates the ID token (JWKS/RS256/iss/aud/exp/nonce), maps the
  role server-side, creates the session, mints the JWT
- `POST /api/auth/refresh` — requires a live bearer token; rotates the
  session id and revokes the old one (SR-010)
- `POST /api/auth/logout` — revokes the session; idempotent (SR-011)

Configuration (env): `JWT_SECRET` (required in release builds; ephemeral
random dev fallback with a warning) and `OIDC_ISSUER_URL` — the only
required IdP setting. `OIDC_CLIENT_ID` (default `keylime-dashboard`),
`OIDC_CLIENT_SECRET` (omit for a public client — PKCE S256 protects the
code exchange) and `OIDC_REDIRECT_URI` (default
`http://localhost:5173/auth/callback`) are optional, as are
`ANONYMOUS_VIEWER` (default `true`), `ROLE_MAPPING` (default
`bootstrap`) and `OIDC_MFA_CLAIM`/`OIDC_MFA_VALUES` (default `acr`/`1`).
See `README.md` for details.

Enforcement (SR-003 matrix) in `src/api/routes.rs`:
read-only GET routes use `optional_auth` (anonymous Viewer when
`anonymous_viewer = true`, 401 in strict mode); policy CRUD/rollback/
approve, alert thresholds, incident rollback, and TPM key material
(raw agent data, PEM/DER certificate downloads) are Admin-only; agent
actions, bulk operations, alert lifecycle, settings updates, SSH probes,
and report exports are Operator+.

Follow-ups (tracked in section 9):
- WebSocket auth-on-connect (currently `optional_auth` on connect only)
- Group-based role mapping (`role_mapping = "groups"`)
- Rate limiting per SR-029
- Re-discovery of the OIDC provider without a restart when discovery
  failed at boot

---

### 2. Alert Management (1 stub handler + automatic generation partially shipped)

Alert lifecycle (list/get/acknowledge/investigate/resolve/dismiss/escalate) is implemented
against `AlertRepository` (SQLite with `seed_if_empty`, or in-memory), and
`AlertRepository::create` supports runtime alert generation — used by the
notification pipeline (revocation → `attestation_failure`,
comm_error → `agent_unresponsive`, source `keylime-notification`; FR-098),
by the health monitor (`service_down` per unreachable Keylime service;
FR-046/049, shipped — see below), and by the observation loop's
consecutive-failure monitor (`attestation_failure` per persistently
failing agent, source `attestation-monitor`; FR-011/047 — see the
attestation-failure table below).
Remaining work:

| Handler | File | Requirement |
|---|---|---|
| `update_thresholds()` | `src/api/handlers/alerts.rs` | FR-011 -- configurable alert thresholds (Admin only) |

#### Automatic alert generation for down systems — Verifier/Registrar SHIPPED

A dedicated background health-monitor task (`src/tasks/health.rs`,
spawned alongside the observation/metrics/notification loops in
`src/main.rs`) probes the Verifier and Registrar independently via
`probe_verifier()`/`probe_registrar()` every
`HEALTH_MONITOR_INTERVAL_SECS` (default 15s). A per-service
edge-triggered state machine declares a service Down only after
`HEALTH_MONITOR_FAILURE_THRESHOLD` (default 3) consecutive failed
probes (45s of outage at the defaults — brief restart blips are
flap-suppressed) and Up again on the first successful probe:

- **Up -> Down** creates exactly one CRITICAL `service_down` alert
  per service (non-mock, so it is visible in Production;
  `source = keylime-verifier`/`keylime-registrar`; description names
  the endpoint and probe error), after checking for an existing
  active alert for that service — including one left behind by a
  previous backend run, which the monitor adopts on startup instead
  of duplicating
- **Down -> Up** auto-resolves that alert via the new
  `AlertRepository::resolve_auto` (sets `auto_resolved` in both
  backends, FR-049); a later outage raises a fresh alert
- Raises (`SERVICE_DOWN`, CRITICAL) and auto-resolves
  (`SERVICE_DOWN_AUTO_RESOLVED`, Info) are audit-logged with the
  system actor; the raised alert id is the audit resource

Remaining FR-046 scenarios:

| Alert Condition | Alert Type | Severity | Requirement |
|---|---|---|---|
| **Verifier unreachable** | `service_down` | CRITICAL | FR-046 — **DONE** (health monitor above) |
| **Registrar unreachable** | `service_down` | CRITICAL | FR-046 — **DONE** (health monitor above) |
| **Backend unreachable** -- frontend cannot reach the backend API (frontend-side detection needed, not backend) | N/A (frontend) | CRITICAL | FR-046 |
| **All revocation channels unavailable** -- webhook, ZeroMQ, and REST notification channels all failing | `service_down` | CRITICAL | FR-046 — deferred follow-up: needs a defensible "webhook channel down" signal (it is an inbound server socket today) plus the tracked ZeroMQ health (`state.zmq_health()`); the health monitor does not half-track it |
| **Webhook delivery failure** -- revocation notification webhook returns error / times out | `service_down` | WARNING | FR-046 |

- For **backend unreachable**, detection must happen in the frontend (axios interceptor or
  WebSocket disconnect handler) since the backend cannot observe its own downtime

#### Alert generation from attestation failures

Notifications from Keylime generate alerts (FR-098, shipped), and the
consecutive-failure alert is now shipped too (FR-011/047): the
observation loop (`src/services/attestation_failure_alerts.rs`) raises
one WARNING `attestation_failure` alert per agent whose consecutive
failed attestations reach `ATTESTATION_ALERT_FAILURE_THRESHOLD`
(default 3), using the higher of the verifier-reported counter (push
mode) and the dashboard's own observation streak (pull mode), with
auto-resolve on recovery (FR-049) and audit logging. Still pending
from the original table:

| Alert Condition | Alert Type | Severity | Requirement |
|---|---|---|---|
| Agent attestation quote invalid | `attestation_failure` | CRITICAL | FR-025/047 |
| Agent IMA policy violation | `policy_violation` | CRITICAL | FR-025/047 |
| ~~Agent consecutive failures exceed threshold~~ | `attestation_failure` | WARNING | FR-011/047 — **SHIPPED** |
| Certificate approaching expiry (≤30 days) | `cert_expiry` | WARNING | FR-051 |
| Certificate critical expiry (≤7 days) | `cert_expiry` | CRITICAL | FR-051 |
| PCR value change detected | `pcr_change` | INFO | FR-021/022 |

#### Persistence caveat

When `DATABASE_URL` is unset the in-memory `AlertRepository`/`NotificationRepository`
are used and alerts/notifications are lost on restart. With `DATABASE_URL=sqlite:...`
both persist. The alert thresholds themselves have no persistence (blocked by
`update_thresholds` stub above).

---

### 3. Policy Management — SHIPPED (was 7 stub handlers + repository-layer stubs)

All seven policy handlers are implemented with Keylime write-through
(FR-034/035) and audit entries for every mutation:

| Handler | File | Requirement |
|---|---|---|
| `create_policy()` | `src/api/handlers/policies.rs` | FR-034 — POST/PUT/DELETE on `/v2/allowlists/` and `/v2/mbpolicies/` |
| `update_policy()` | `src/api/handlers/policies.rs` | FR-034 — stages a change for approval |
| `delete_policy()` | `src/api/handlers/policies.rs` | Admin only |
| `list_versions()` | `src/api/handlers/policies.rs` | FR-035 — version history |
| `diff_versions()` | `src/api/handlers/policies.rs` | FR-035 — version diff |
| `rollback_policy()` | `src/api/handlers/policies.rs` | FR-035 — rollback with Keylime write-through |
| `approve_change()` | `src/api/handlers/policies.rs` | FR-034 — single-Admin approval; PendingApproval/Approved states serve as the optional FR-041 gating hook |

Implementation notes:

- **Single-Admin approval (spec change 2026-12-16)** — FR-039/SR-017/
  SR-018/SR-027 were removed from the SRS: a user with Admin
  permissions (SR-003/SR-021) may draft, submit, approve, and apply a
  policy change alone, including self-approval. The lifecycle
  collapses to Draft → Applied; `PendingApproval`/`Approved`/
  `Rejected`/`Expired` remain only as the optional external
  change-management gating hook (FR-041, ServiceNow CR). There is no
  approval-window expiry unless FR-041 gating sets one. Every
  submitted, approved, and applied change is recorded in the
  hash-chained audit log with the actor identity (FR-042/SR-015),
  including self-approvals; RBAC is unchanged (writes and approvals
  stay Admin-only, non-Admin attempts are 403 + audited)
- Versioning is implemented in **both** repository backends
  (`src/repository/policy.rs`, `src/repository/sqlite/policy.rs`):
  every create/update/rollback stores an immutable snapshot
  (`policy_versions` table in SQLite), `list_versions` returns the
  history, and `diff` produces a line-based added/removed diff
- `PolicyChange` carries `staged_content`; SQLite persists it in the
  `policy_change_content` table
- The Keylime client gained `create_policy`/`update_policy`/
  `delete_policy` plus measured-boot variants
  (`src/keylime/client.rs`), all routed through the circuit breaker
- The Mockoon verifier mock serves the matching POST/PUT/DELETE
  routes (`test-data/verifier.json`), and
  `tests/curl_integration_test.sh` exercises the full lifecycle:
  create → stage update → approve → versions → diff → rollback →
  delete
- Previously implemented and still working: `list_policies`,
  `get_policy`, `assignment_matrix` (FR-037), and `impact_analysis`
  (FR-038)

---

### 4. Attestation Incidents & Pipeline (3 stub handlers + repository-layer stubs)

Live-verified on 2026-12-15: `GET /api/attestations/incidents` returns
HTTP 500 `not implemented`. The frontend renders a static placeholder
for this box and never calls the incidents API — expected scaffolding,
not a frontend bug.

| Handler | File | Requirement |
|---|---|---|
| `list_incidents()` | `src/api/handlers/attestations.rs:322` | FR-026/027 -- correlated incidents |
| `get_incident()` | `src/api/handlers/attestations.rs:327` | FR-027 -- root cause detail |
| `rollback_from_incident()` | `src/api/handlers/attestations.rs:334` | FR-028 -- one-click rollback |

Repository-layer state (blocks the handlers above):

- **In-memory** (`src/repository/attestation.rs`): `get_pipeline` (:205),
  `correlate_incidents` (:222), and `get_incident` (:226) are all stubs
- **SQLite** (`src/repository/sqlite/attestation.rs`): `get_pipeline` (:140) is a stub;
  `correlate_incidents` (:161) and `get_incident` (:169) read from the
  `correlated_incidents` table — but nothing ever writes to that table, since no
  correlation engine exists yet (live-verified: the table stays empty against
  the mock fleet, so the API surfaces the 500 stubs above)

---

### 5. Compliance Export (1 stub handler)

| Handler | File | Requirement |
|---|---|---|
| `export_report()` | `src/api/handlers/compliance.rs:122` | FR-060 -- PDF/CSV export |

---

### 6. Placeholder Handlers (return `not_configured`, not errors)

These return valid JSON with placeholder data:

- `database_metrics()` -- `src/api/handlers/performance.rs:89` (FR-065 -- DB pool
  monitoring; reports zeroed metrics until a real pool is observed)
- `durable_backends()` -- `src/api/handlers/integrations.rs` (FR-058). Note the
  response content is stale: it reports Redis as "integration pending" although the Redis
  cache is wired via `REDIS_URL`

**Shipped:** `revocation_channels()` now reports real ZeroMQ subscriber
health (connected/disconnected + last error, via the socket monitor)
and webhook receiver configuration (FR-046). `siem_status()` reports
real per-channel configuration from `SiemConfig` (syslog/Splunk
endpoints, Prometheus enabled/disabled + endpoint path) — only the
actual forwarding (Syslog CEF/LEEF, Splunk HEC delivery, ECS export)
remains pending (FR-063).

---

### 7. WebSocket (subscription model shipped; remaining producers pending)

`src/api/ws.rs` now implements the SDD 3.4.4 subscription model
(FR-100):

- Auth-on-connect via `?token=<jwt>` (same validation as `require_auth`,
  including session revocation; browsers cannot send Authorization
  headers on upgrades, hence the query parameter)
- Channel subscriptions via `?channel=` or first-message
  `{"action":"subscribe","channel":"..."}` over the `kpis`, `agents`,
  `alerts`, `policies`, and `notifications` channels
- `notifications` is fully wired end-to-end: ingestion publishes
  `{"type":"notification.created","data":<record>}` frames
- Ping/pong handling and graceful cleanup on disconnect

Remaining work (FR-002, NFR-021): the `kpis`, `agents`, `alerts`, and
`policies` channels have no producers yet — events that should feed
them (agent state changes, alert lifecycle, policy approvals) still
need publishers on the shared `EventBus` (`src/api/events.rs`).

---

### 8. Routes & Infrastructure TODOs

- ~~**Prometheus `/metrics` endpoint**~~ — **DONE** (FR-063): `GET /metrics`
  outside the `/api` auth nest (scrapers cannot do OIDC login), gated by
  `SIEM_PROMETHEUS_ENABLED` (default enabled; disabled answers 503). A
  background collector (`src/tasks/metrics.rs`, `METRICS_INTERVAL_SECS`,
  default 30s) populates attestation success rate (per mode), alert counts
  (per severity+state), agent fleet size (per mode), and verifier round-trip
  latency, plus reachability/circuit-breaker gauges. SIEM forwarding itself
  (Syslog CEF/LEEF, Splunk HEC delivery, ECS export) is still pending —
  `GET /api/integrations/siem` only reports per-channel configuration.
- **CORS / tracing / rate-limiting layers** -- TODO at `src/api/routes.rs`
- **TimescaleDB** (FR-058 durable attestation backend) — SQLite has effectively replaced
  TimescaleDB as the persistence backend (#80). What remains true: `src/storage/db.rs`
  (PgPool wrapper) is now dead code — referenced nowhere outside `src/storage/` — and the
  migrations TODO at `src/storage/db.rs:36` is still open. Decide whether to keep
  TimescaleDB as the durable backend or remove the module
- **mTLS HSM/Vault keys** (SR-005/006) — `src/keylime/client.rs:97-101` rejects
  `pkcs11://` and `vault://` key URIs; only file-based PEM identities are supported
- **Dead code cleanup** — `src/models/alert_store.rs` (the pre-repository in-memory
  `AlertStore`) is unused since #79/#80 and can be removed

---

### Suggested Implementation Order

1. ~~**AuthN/AuthZ enforcement**~~ — **DONE**: real JWT secret + RBAC middleware
   on all route groups (SR-001/010/011)
2. ~~**OIDC login flow**~~ — **DONE**: `src/auth/oidc.rs` + the 4 auth handlers,
   `SessionStore` wired for revocation (SR-011), mock-IdP integration tests
3. ~~**Policy repository versioning**~~ — **DONE**: `list_versions`/
   `diff`/`rollback` in both repo backends plus the 7 policy handlers
   with Keylime write-through (FR-034/035)
4. ~~**Automatic alert generation (service_down)**~~ — **DONE for
   Verifier/Registrar** (FR-046/049): the dedicated health-monitor task
   raises/auto-resolves deduplicated CRITICAL `service_down` alerts;
   the backend-unreachable, all-revocation-channels, and webhook-
   delivery rows remain (see section 2), as does full FR-115
   unification of alert generation
5. **Alert thresholds** — `update_thresholds` handler with threshold
   persistence (FR-011); `list_notifications` and the notification
   pipeline are done
6. **Incident correlation** — repository `correlate_incidents`/`get_incident`/`get_pipeline`,
   a writer for the `correlated_incidents` table, then the 3 incident handlers
   (FR-026/027/028; live-verified still pending on 2026-12-15 — the
   incidents API returns 500 and the table has no writer)
7. ~~**WebSocket event streaming**~~ — **DONE for the subscription model +
   notifications channel** (FR-100); the remaining producers (KPIs,
   agents, alerts, policies) are follow-ups under FR-002/NFR-021
8. **Remaining stubs & placeholders** — compliance export (FR-060), `database_metrics`
   (FR-065), durable backends (FR-058); `revocation_channels` is done (FR-046),
   `/metrics` + SIEM status reporting are done (FR-063) — only SIEM forwarding
   (Syslog/Splunk HEC delivery, ECS export) remains
9. **Auth follow-ups** — group-based role mapping
   (`role_mapping = "groups"`), rate limiting (SR-029), OIDC re-discovery
   without restart (WebSocket auth-on-connect is done)
10. **Routes & infra polish** — CORS/tracing/rate limiting, TimescaleDB
    decision, HSM/Vault key support
