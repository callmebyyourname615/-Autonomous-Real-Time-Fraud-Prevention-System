# Synthetic core API and operation

Optional riskContext:true adds scoped [retained account activity](../data/activity.md) under evidence.riskContext. It requires explicit migration 012 and a compatible release; no request fields, financial-state meanings or effective OFF decisions change.

Optional signed [point-in-time profiles](../data/profiles.md) add profileCatalog/profileSignature/profileKey startup configuration and additive evidence.profile metadata. Payment request fields and existing error/status contracts are unchanged; unavailable configured primary history returns sanitized 503 before a new decision is committed.

Optional `externalOutbox: true` delegates notification publishing to the [independent worker](../operations/notification-worker.md). Payment endpoints and signed responses are unchanged. The gateway then requires no publisher/sink database credentials and rejects embedded `caseNotifications`; legacy configurations retain embedded publishing.

The existing TLS core also provides [durable signed dispatch control](dispatch-control.md) through separately scoped operator identities. Optional `dispatchOperators` configuration preserves the existing payment contract; current migrations are required and no production authority is granted. See [owned operation](../operations/local-core.md#dispatch-control) for witnessed CLI, release compatibility and recovery boundaries.

<a id="core-runtime"></a>

## Synthetic payment core runtime

P07.01/P07.03 engineering implementation. The Go gateway can now run the existing durable payment pipeline as a standalone HTTPS service, independently of Node, replay artifacts and the frontend. It accepts signed synthetic payments, calculates the shared amount/frequency policy, commits the decision and outbox, conditionally dispatches original signed bytes and records the outcome. A duplicate returns the retained decision; conflicting reuse returns 409; BLOCKED never dispatches; UNKNOWN/SENDING never automatically resend. This remains a synthetic policy, not a trained fraud model or an approved LMPS integration.

Run one mode per gateway process:

```sh
go run ./apps/fraud-gateway -core-config artifacts/core/core.json
```

The core listens only on `https://127.0.0.1:18081`. Configuration paths resolve relative to the JSON file. `LMPS_ENV` must be unset, `local` or `ci`. Without `-core-config`, the existing replay gateway is unchanged. No real `/transfer` route is registered.

### Fresh synthetic database

Use a fresh disposable database; never apply sandbox migrations to an existing shared database. Prefer [owned local provisioning](../operations/local-core.md), which verifies migrations 001–009 and initializes both core and case databases with separate identities. The existing optional Docker setup initializes `fraud_sandbox` from the current migration directory on first creation. Set `POSTGRES_PASSWORD` to a fresh local secret before starting it. Do not remove an existing volume to make initialization run again.

```sh
docker compose -f infra/compose.yaml up -d postgres
export LMPS_CORE_DB_PASSWORD="$(openssl rand -hex 24)"
export LMPS_PUBLISHER_DB_PASSWORD="$(openssl rand -hex 24)"
export LMPS_SINK_DB_PASSWORD="$(openssl rand -hex 24)"
export LMPS_RECONCILER_DB_PASSWORD="$(openssl rand -hex 24)"
docker compose -f infra/compose.yaml exec -T -e LMPS_CORE_DB_PASSWORD -e LMPS_PUBLISHER_DB_PASSWORD \
  -e LMPS_SINK_DB_PASSWORD -e LMPS_RECONCILER_DB_PASSWORD postgres \
  psql -X -v ON_ERROR_STOP=1 -U postgres -d fraud_sandbox <<'SQL'
\getenv core_password LMPS_CORE_DB_PASSWORD
\getenv publisher_password LMPS_PUBLISHER_DB_PASSWORD
\getenv sink_password LMPS_SINK_DB_PASSWORD
\getenv reconciler_password LMPS_RECONCILER_DB_PASSWORD
CREATE ROLE lmps_core LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS
  PASSWORD :'core_password' IN ROLE lmps_sandbox_writer;
CREATE ROLE lmps_publisher LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS
  PASSWORD :'publisher_password' IN ROLE lmps_sandbox_publisher;
CREATE ROLE lmps_sink LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS
  PASSWORD :'sink_password' IN ROLE lmps_sandbox_sink;
CREATE ROLE lmps_reconciler LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS
  PASSWORD :'reconciler_password' IN ROLE lmps_sandbox_reconciler;
SQL
export LMPS_SANDBOX_DATABASE_URL="postgresql://lmps_core:${LMPS_CORE_DB_PASSWORD}@127.0.0.1:15432/fraud_sandbox?sslmode=disable"
export LMPS_SANDBOX_PUBLISHER_DATABASE_URL="postgresql://lmps_publisher:${LMPS_PUBLISHER_DB_PASSWORD}@127.0.0.1:15432/fraud_sandbox?sslmode=disable"
export LMPS_SANDBOX_SINK_DATABASE_URL="postgresql://lmps_sink:${LMPS_SINK_DB_PASSWORD}@127.0.0.1:15432/fraud_sandbox?sslmode=disable"
export LMPS_SANDBOX_RECONCILER_DATABASE_URL="postgresql://lmps_reconciler:${LMPS_RECONCILER_DB_PASSWORD}@127.0.0.1:15432/fraud_sandbox?sslmode=disable"
```

The runtime requires these four distinct logins, each inheriting only its designated sandbox role, on literal `127.0.0.1`, rejects host/user/database overrides and verifies inherited role privileges without administrative role flags. It never creates a database, changes a schema or grants roles. Plaintext PostgreSQL is limited to this disposable loopback lab; managed database TLS and production identity remain pending.

### Disposable identities and configuration

From the repository root, with OpenSSL 3 available, create a **new** ignored directory. These commands are POSIX shell examples; use equivalent environment and file commands on Windows.

```sh
umask 077
mkdir -p artifacts
mkdir artifacts/core
cp infra/core.example.json artifacts/core/core.json
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out artifacts/core/member.key
openssl pkey -in artifacts/core/member.key -pubout -out artifacts/core/member.pub
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out artifacts/core/response.key
openssl pkey -in artifacts/core/response.key -pubout -out artifacts/core/response.pub
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out artifacts/core/reconciler.key
openssl pkey -in artifacts/core/reconciler.key -pubout -out artifacts/core/reconciler.pub
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out artifacts/core/operator.key
openssl pkey -in artifacts/core/operator.key -pubout -out artifacts/core/operator.pub
openssl req -x509 -newkey rsa:2048 -noenc -days 1 -subj /CN=SIM-GATEWAY \
  -addext subjectAltName=IP:127.0.0.1 -keyout artifacts/core/gateway.key -out artifacts/core/gateway.crt
openssl req -x509 -newkey rsa:2048 -noenc -days 1 -subj /CN=SIM-CORE \
  -addext subjectAltName=IP:127.0.0.1 -keyout artifacts/core/core.key -out artifacts/core/core.crt
```

Member keys use PKIX public PEM; the response signer uses PKCS8 private PEM. Core TLS verifies both certificate trust and the exact certificate SHA-256; redirects and HTTP proxies are disabled. The member registry and positive synthetic profiles are loaded once at startup. Restart after changing them. Missing/invalid configuration, keys, profiles, database privileges or core endpoint settings stop startup rather than falling back to replay.

### Local mock core

In another terminal, run this disposable acknowledgment stub from the repository root. It has no payment capability or persistent receipts; gateway database claims supply the durable dispatch guard. It is only a pinned loopback dependency for development.

```sh
python3 - <<'PY'
import http.server
import ssl

class Mock(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        size = int(self.headers.get('Content-Length', '0'))
        if self.path != '/transfer' or not 0 < size <= 8192:
            self.send_error(400)
            return
        self.rfile.read(size)
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(b'{"status":"SUCCESS"}')
    def log_message(self, *_):
        pass

server = http.server.ThreadingHTTPServer(('127.0.0.1', 18443), Mock)
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.minimum_version = ssl.TLSVersion.TLSv1_3
tls.load_cert_chain('artifacts/core/core.crt', 'artifacts/core/core.key')
server.socket = tls.wrap_socket(server.socket, server_side=True)
server.serve_forever()
PY
```

Start the gateway in the shell containing `LMPS_SANDBOX_DATABASE_URL`. Ctrl+C/SIGTERM drains active requests for up to ten seconds before closing connections and the pool.

### Send a payment

```sh
python3 - <<'PY'
import json
from datetime import datetime, timezone
from pathlib import Path
payment = dict(member='SIM-BANK-A', service='SIM-TRANSFER', idempotencyKey='SIM-DEMO-1',
               reference='SIM-DEMO-1', sender='SIM-ALLOW', receiver='SIM-RECIPIENT',
               amountLak=100, currency='LAK', requestedAt=datetime.now(timezone.utc).isoformat())
Path('artifacts/core/request.json').write_text(json.dumps(payment), encoding='utf-8')
PY
openssl dgst -sha256 -sign artifacts/core/member.key -sigopt rsa_padding_mode:pss \
  -sigopt rsa_pss_saltlen:digest -out artifacts/core/request.sig artifacts/core/request.json
curl --cacert artifacts/core/gateway.crt -D artifacts/core/response.headers \
  -H 'Content-Type: application/json' \
  -H "X-SIM-Signature: $(openssl base64 -A -in artifacts/core/request.sig)" \
  --data-binary @artifacts/core/request.json https://127.0.0.1:18081/sandbox/transfers
```

The expected initial result is HTTP 200 with `mode=SYNTHETIC`, `action=ALLOW` and `state=SUCCESS`. Exact response bytes carry an RSA-PSS/SHA-256 `X-SIM-Signature`, verifiable with `response.pub`. Re-sign the current transport timestamp when retrying after the two-minute freshness window; retain all financial fields and the idempotency key. A retry preserves the original request ID, decision time, score and feature count. Reusing the key with another amount returns 409. Under an explicitly signed ENFORCE policy, three distinct `SIM-BUSY` requests for amount 1000 yield MONITOR, MONITOR, BLOCK within five minutes. Without a policy the runtime defaults to OFF; requests cannot enable enforcement.

`GET /healthz` returns 204 while the service runs; `GET /readyz` returns 204 for database/policy/non-draining checks and 503 when those checks fail. Readiness also rejects draining or expired/missing policy coverage; it does not attest mock core/sink availability, model quality or production readiness. Payment authentication, validation, response fields and all error statuses are specified in [the mock payment contract](../runtime/payments.md#mock-payments).

The runtime now publishes committed outbox notices to the durable local SQL sink, exposes authenticated metrics and member inquiry, and accepts signed synthetic reconciliation. See [core operations](core.md#core-operations) for identities, requests, errors and recovery semantics. The publisher uses 250 ms polling, at most 32 claims per pass and a two-second operation deadline; existing delivery leases, backoff, quarantine and deduplication remain unchanged. Shutdown drains HTTP work, cancels/joins the worker and then closes pools. Staff channels remain disabled.

Existing core configurations must add `reconcilers`/`operators`, provision migrations through 007 in a new disposable setup and provide all four database environment variables. Startup refuses incomplete identities or combined role membership. Never delete an existing volume or apply sandbox migrations to a shared database to satisfy startup. The service does not train an ML model, establish real account ownership or activate production routing. Production phase checkboxes remain open.

### Signed synthetic policy (CR07)

Omitting all policy paths explicitly selects `synthetic-off-v1`/OFF. To use SHADOW or mock ENFORCE, copy infra/policy.example.json to your ignored core directory and replace issued/expiry times with a current authorized local interval. Cover exactly the registered members with service SIM-TRANSFER and a mode of OFF, SHADOW or ENFORCE. The supported rule/feature/model versions are fixed in the example; unsupported bindings fail startup.

Use the existing Ed25519 tool to sign exact policy bytes with disposable local keys:

```sh
go run ./tools/sign -mode keygen -key artifacts/core/policy.key -public artifacts/core/policy.pub
go run ./tools/sign -mode sign -key artifacts/core/policy.key -input artifacts/core/policy.json -signature artifacts/core/policy.sig
```

Add these paths to core.json, relative to that configuration file:

```json
{"policy":"policy.json","policySignature":"policy.sig","policyKey":"policy.pub"}
```

These are additional fields, not a replacement for the complete core configuration. Restart to load a new policy; there is no policy-change endpoint. Signature, nested duplicate/unknown fields, member coverage, versions, modes and time validity are checked before listening. New requests also check policy validity using database decision time. Existing authenticated retries can read retained decisions after policy/profile changes. A retained READY decision cannot begin dispatch after its original policy expiry. Existing BLOCKED never becomes forwardable under a later OFF policy. SENDING/UNKNOWN never automatically resend. Only the pinned loopback mock is reachable in every mode.

Case workflow has a separate [NestJS runtime guide](cases.md#case-runtime); it requires its own isolated database/identities and does not require a new frontend or connect cases to payment dispatch.

Retain the signed policy files and public-key witness separately when keeping decision evidence. The database retains version/digest/expiry, not a managed policy-artifact registry or signing custody.

<a id="core-operations"></a>

## Synthetic core operations

These endpoints exist only in explicit `-core-config` mode on `https://127.0.0.1:18081`. [Provisioning](core.md#core-runtime) requires migrations 001–007, four separate database logins and the updated example configuration. No real LMPS or staff transport is configured. The member registry, reconciliation scopes and operator keys are loaded at startup; restart to change them. Real identity expiry/revocation and managed custody remain pending.

### Authentication and limits

POST bodies carry `X-SIM-Signature`: base64 RSA-PSS/SHA-256 over the exact transmitted bytes, with digest-length salt. Use the signing command from the payment guide. Responses with status 200 carry the same signature scheme using `response.key`; verify exact bytes with `response.pub`. Errors are fixed plaintext without internal database/crypto details. Responses are `Cache-Control: no-store`.

Inquiry uses the requested member's payment verification key. Reconciliation uses a separate `reconcilers` actor key whose `members` list authorizes that member. Member keys cannot serve as reconciliation keys. Metrics uses an `operators` key. The signed `requestedAt` must be within two minutes of the gateway clock. There are no keys, tokens or signatures in query strings or request logs.

POST controls reject unknown/duplicate JSON fields and trailing data, accept at most 8192 bytes, apply a two-second body deadline and a two-second database operation deadline, and share the existing bounded admission limit with payments. Body errors are 400, timeout 408, oversize 413, and unavailable storage/signer/admission is 503. Clients may retry only under the endpoint's documented idempotency rules.

### Member inquiry

`POST /sandbox/inquiry`, signed by the named member:

```json
{
  "member": "SIM-BANK-A",
  "reference": "SIM-DEMO-1",
  "from": "2026-12-18T00:00:00Z",
  "until": "2026-12-19T00:00:00Z",
  "requestedAt": "2026-12-18T06:00:00Z"
}
```

Use current timestamps when running examples. The half-open `[from, until)` decision-time range must be positive and no longer than 24 hours. Member and reference must be synthetic IDs. Missing/invalid fields or stale time return 400; missing/wrong member signature returns 401. An authorized query with no matches returns `items: []`.

The signed response contains `mode: SYNTHETIC`, at most 50 `items`, and `truncated`. Each item contains the existing payment Result fields and a `timeline` of `{eventId, kind, state, knownAt}`. It excludes account IDs, original payment bytes and signatures. Results sort by decision time then request ID. Every query uses one PostgreSQL statement snapshot so current state and timeline agree. A `truncated: true` response is incomplete; narrow the time range. There is no implicit financial retry or mutation.

References are currently read from the stored validated JSON. This bounded local query is not an indexed production reference-search design or a capacity claim. Retention and real operator investigation access remain pending. Decision scores retain their synthetic limitations.

### Signed reconciliation

`POST /sandbox/reconcile`, signed by the configured actor:

```json
{
  "actor": "SIM-RECONCILER",
  "member": "SIM-BANK-A",
  "requestId": "SIM-REPLACE-WITH-RETURNED-ID",
  "evidenceId": "SIM-MOCK-RECEIPT-1",
  "state": "SUCCESS",
  "reportedAt": "2026-12-18T05:59:59Z",
  "requestedAt": "2026-12-18T06:00:00Z"
}
```

Request IDs must be copied from the payment result. Actor/member/evidence IDs follow synthetic ID syntax. Only SUCCESS or FAILED may resolve SENDING/UNKNOWN. `reportedAt` must be at or after the decision time and no later than `requestedAt`. This is a signed assertion from the configured local mock authority, not an independently verified settlement receipt. The caller must obtain its result from that mock; gateway timeouts alone cannot establish failure.

The transaction locks the evidence identity and scoped payment, applies the existing conditional outcome transition, and inserts one outcome event, outbox row and evidence row. Evidence stores actor/member/request/event IDs, reported/received times, terminal state, semantic fingerprint, original signed bytes and signature. Runtime roles cannot update/delete evidence. A failure to persist any part rolls back all changes. The gateway response is signed after commit; a response-signing/connection failure can therefore require an idempotent retry.

`(actor, evidenceId)` is immutable across requests. An exact semantic retry returns the retained result without adding history; refresh and re-sign only `requestedAt` when necessary. Changing member/request/state/reported time under the same identity returns 409. A different evidence ID cannot replace READY, BLOCKED, SUCCESS or FAILED. This includes attempts to reverse a previous final result; actual reversal/correction contracts remain pending.

Missing/invalid authority signatures return 401, an unpermitted member returns 403, a request absent from the authorized member returns 404, and evidence/state conflicts return 409. Storage/signing failures return 503. The success response contains `mode`, `requestId`, `evidenceId` and `state`. The endpoint has no dispatch capability, and notification replay has no path to it.

### Metrics

`GET /metrics` returns the existing HTTP counters/histograms plus shared payment/outbox stage histograms/errors and durable pending/quarantine/UNKNOWN/oldest-event gauges. Gauges describe current database state; counters reset on process restart. Pending and oldest age include quarantined unpublished events. A 204 `/readyz` means payment database connectivity, valid current policy coverage and a non-draining process; it does not attest sink/core availability or production readiness.

Set `X-SIM-Actor`, `X-SIM-Requested-At` and `X-SIM-Signature`. Sign these exact UTF-8 bytes, with newline separators and **no final newline**:

```text
GET
/metrics
SIM-OPERATOR
2026-12-18T06:00:00Z
```

For example, construct the signing input without shell newline ambiguity:

```sh
python3 - <<'PY'
from datetime import datetime, timezone
from pathlib import Path
timestamp = datetime.now(timezone.utc).isoformat()
Path('artifacts/core/metrics-time.txt').write_text(timestamp)
Path('artifacts/core/metrics-input.txt').write_bytes(f'GET\n/metrics\nSIM-OPERATOR\n{timestamp}'.encode())
PY
openssl dgst -sha256 -sign artifacts/core/operator.key -sigopt rsa_padding_mode:pss \
  -sigopt rsa_pss_saltlen:digest -out artifacts/core/metrics.sig artifacts/core/metrics-input.txt
curl --cacert artifacts/core/gateway.crt \
  -H 'X-SIM-Actor: SIM-OPERATOR' \
  -H "X-SIM-Requested-At: $(cat artifacts/core/metrics-time.txt)" \
  -H "X-SIM-Signature: $(openssl base64 -A -in artifacts/core/metrics.sig)" \
  https://127.0.0.1:18081/metrics
```

Missing, stale or incorrect authentication and query-string variants return 401. Metric labels and JSON logs use fixed route/stage names; they never contain member/reference/evidence IDs, payloads or raw errors. Database metrics collection failure returns 503 without partial samples.

### Local delivery and verification

The publisher writes only to `sandbox.mock_notifications` as consumer `SIM-CORE-NOTICES`. Publisher/sink use separate restricted pools and share the core's stage metrics. At-least-once delivery requires the unique consumer/event receipt. Cancellation, delivery-before-ack failure and process restart leave recoverable leases. Failed delivery uses existing bounded backoff/quarantine; no HTTP requeue/dispatch administration endpoint is added.

One focused real-process check is part of the existing disposable migration harness:

```sh
python3 -c 'import sys; from pathlib import Path; from tests.integration.migrations import check_migrations; check_migrations(Path("/path/to/postgresql/bin"), scenario="core")'
```

It refuses an occupied runtime port, owns its password-protected cluster and processes, generates disposable RSA/TLS identities, verifies signed responses, and cleans up. Existing clean/upgrade/process/outbox/failure/recovery suites remain reusable. No new dependency or frontend is required.

### CR06–CR09 evidence, modes and recovery

Payment/inquiry Result fields now optionally include `policyMode`, `wouldAction` and `evidence`. Evidence retains amount/median, the complete shared velocity snapshot, fixed contribution/reason codes and the loaded policy SHA-256/expiry. It is committed with the original decision before dispatch; later state/outcomes do not rewrite it. Historical results without these fields remain readable. See [feature definitions and bounds](../data/features.md#features) and [policy signing/setup](core.md#core-runtime).

| Policy mode | Scoring | Effective action |
|---|---|---|
| OFF (default without a signed policy) | Zero risk score/contributions; authenticated attempt features are still retained | ALLOW to the mock; mandatory authentication/durability/dependency checks remain |
| SHADOW | Retains the synthetic score and wouldAction | ALLOW to the mock, including would-BLOCK |
| ENFORCE | Retains score/wouldAction | Uses ALLOW/MONITOR/BLOCK; BLOCKED never dispatches |

All modes are synthetic. No request field can select a mode. A signed policy covers exactly the configured members/product and has an issuance/expiry interval and compatible feature/model/rule bindings. Configuration loads only at restart. New decisions fail with 503 if policy/profile/history is unavailable; they never substitute zero for missing inputs. Database/admission/feature work is bounded by existing deadlines and history limits. Core outages preserve UNKNOWN or READY according to whether dispatch was claimed; a circuit-open response is a signed 202 READY, never a fabricated failure. Notifications remain a separate worker with separate identities and retries.

Idempotency lookup precedes current profile/policy/feature evaluation. A valid signed retry retains its original decision, mode, versions and evidence after restart/configuration changes. It cannot revive BLOCKED or resend SENDING/UNKNOWN. READY may be retried through the existing conditional claim only while the original policy validity still permits it. Policy expiry does not cancel already claimed work or invent its outcome. `/readyz` is 503 while draining or when current policy coverage expires; read-only inquiry/recovery remain available under their own authentication.

`POST /sandbox/recovery` uses the configured reconciliation actor key and scope, signing the exact body:

```json
{
  "actor":"SIM-RECONCILER",
  "member":"SIM-BANK-A",
  "from":"2026-12-18T00:00:00Z",
  "until":"2026-12-19T00:00:00Z",
  "requestedAt":"2026-12-18T06:00:00Z"
}
```

Use fresh transport time. This is a read-only snapshot of READY/SENDING/UNKNOWN observed in the positive, at-most-24-hour `[from,until)` range. The signed response has mode, at most 50 items and truncated; each item contains requestId/state/observedAt/ageSeconds. Age is since decision observation, not elapsed dispatch or evidence of settlement. Narrow the range if truncated. Errors are 400/401/403/408/413/503 under the existing control bounds. It does not change state, acquire a dispatch claim or send anything. An unresolved or expired READY remains pending for an explicit approved procedure.

Startup creates no payment-recovery job and rewrites no financial state. SIGTERM marks the handler draining before HTTP shutdown, drains existing requests, cancels/joins notification work and then closes pools. Pending claims/outcomes stay durable. The real-process fixture covers retained UNKNOWN, expired READY, later OFF not reviving BLOCKED, scoped recovery, sink recovery and restart; the existing four process-loss boundaries and dependency/admission/circuit failures are retained.

### Current privilege and signing checks

Optional [signed candidate rules](../data/rules.md) add server-derived evidence.candidate (version/digest/asOf, complete or unavailable score, fixed reasons and correlated-group contributions). They never alter effective OFF score/action or authorize a resend. Missing inputs stay explicit; callers cannot provide candidate rules or evidence. Existing RSA request authentication and errors apply: caller override is 400; invalid/expired configuration fails startup/readiness and unavailable new evaluation returns 503 before persistence. Identical retries retain their original candidate evidence. No new HTTP endpoint is added.

Core startup rejects any additional database role membership, including non-inheriting predefined roles with SET ROLE capability. Database bootstrap/ownership and direct ACL administration remain trusted; startup checks do not repair an administrator-granted table ACL or continuously police the cluster. Reconciliation, metrics and notice signing keys must remain separate from member payment and response keys. Existing configurations that reused these keys now fail closed; provision separate keys before restarting. The [cross-phase review](../evidence/core-review-2026-12-18.md) records the reproduced failure and final regression.

## Score-100 alert-only core

Set `score100Alerts: true` in core configuration and, for `externalOutbox`, in worker configuration. Both flags must agree. Migration 013 and signed `ruleCatalog`/`ruleSignature`/`ruleKey` are required. The gateway requires its default OFF policy; this feature cannot enable enforcement. Examples remain disabled by default.

A complete retained candidate score of exactly 100 creates immutable `sandbox.score100_alerts` metadata/message in the same transaction as the decision/event/outbox. An incomplete candidate, including knownScore 100, never qualifies. Retries use the original decision and do not backfill alerts for earlier decisions. Correlation-group scores/reasons and the source artifact digest are validated before retention; the database binds context to the original decision.

The existing worker stores a separate `score100_alert_receipts` record through the restricted sink function and keeps the existing case transport contract. With alerts enabled it can run without `caseNotifications`. This is a local receipt only: no WhatsApp adapter is configured, and no real group delivery is claimed. Existing leases, bounded retries and quarantine remain in use. Current retained alert data requires an alert-aware configuration/release after rollback.

Signed `POST /sandbox/alerts` accepts only `member`, `from`, `until`, and `requestedAt`. Sign the exact UTF-8 JSON body with the registered member RSA key and send `X-SIM-Signature`, using the existing control API signature/freshness rules. The interval is `[from, until)`, at most 24 hours; the response is signed, echoes the query, includes at most 50 items and explicitly reports truncation. Four reserved read slots and the existing body/database deadlines bound this operation. Errors are sanitized: invalid query 400, invalid signature 401, and disabled/unavailable storage 503.

Each item exposes sanitized alert context, local receipt time, queue state (`PENDING`, `LEASED`, `QUARANTINED`, `LOCAL_RECEIPT`), attempts and next-attempt time. `delivery` remains `UNCONFIGURED`; it never describes a local receipt as a WhatsApp delivery. The endpoint cannot dispatch or resolve payments. Authenticated existing metrics add capped pending/quarantine samples, a truncation flag and oldest pending age without account/member labels.

Scoped local runtime verification is now recorded in the [alert operation/recovery guide](../operations/score100-alerts.md): authentic synthetic migrations, qualification/atomic retention, signed loopback handler, concurrent immutable retries, local receipt/lease/process/database recovery and actual standalone-worker sink outage/drain passed. Per-destination/provider integration, full operator/case-path acceptance and production gates remain open; this is not complete WA01–WA05 acceptance.

## Optional durable counters and behavior evidence (BH16-BH20)

`activityCounters: true` selects migration 014's transactionally maintained projections instead of replaying payment JSON. Complete seconds are aggregated; fractional boundary seconds use normalized immutable attempts. Existing five inclusive windows and retry semantics are preserved. The admitted count ceiling is 1,000,000,000 including the current request; attempted-value int64 overflow, corrupt/missing projection storage and deadline failures reject the new decision transaction. This is an input bound, not measured throughput. `evidence.counterVersion` identifies the new source.

`behaviorAnalysis: true` requires counters, migration 015, `externalOutbox: true` and matching worker configuration. All example flags default to false. The worker alone receives `LMPS_SANDBOX_ANALYTICS_DATABASE_URL`, using designated login `lmps_analytics` with only `lmps_analytics_client` membership and a finite, enabled `sandbox.analytics_principals` member scope. Fresh owned provisioning supplies a one-day synthetic scope; older upgraded roots require this separate credential and explicit authorized member scope before activation. The gateway never receives this credential.

Immutable `evidence.behavior` contains known-success incoming/outgoing windows (5/60/1440 minutes), projected outgoing/turnover, and the latest nonfuture analysis snapshot younger than ten minutes. Flows use retained request observation time and only locally recorded SUCCESS outcomes known by the decision; UNKNOWN/FAILED are excluded. These are local observations, not balances, bank settlement, reversals or cross-member ownership mappings. BH24 emits `synthetic-behavior-context-v2`: one database statement returns three exact aggregates instead of transferring individual flow rows. Its source-count ceiling is 1,000,000,000; over-limit evidence is unavailable and query/deadline failures roll back the new decision. This ceiling is not measured capacity. Historical v1 rows retain their 10,000 source limit and remain valid in frozen datasets/replay. Zero incoming value leaves turnover null.

The separate worker computes completed-UTC-day 7/30/90-day profiles (median, P90/P99, observed days, UTC hour counts and recipient cardinality) and 24-hour local neighborhood fan-in/out, reciprocal peers and directed three-edge cycles. Fewer than 20 observations means SHORT_HISTORY, not a confident baseline. More than 50,000 profile attempts, 1,000 neighbors or 5,000 graph edges makes the corresponding output unavailable. Snapshot leases last two minutes; five failed claims retain the job for operator investigation without endless automatic retries. Scoped capped queue/quarantine/truncation/age gauges and fixed `analysis_refresh` stage metrics use the existing operator-signed worker `/metrics`. No account IDs appear in metrics or retained graph summaries. Worker shutdown cancels analysis; expired leases can be reclaimed without dispatching payments.

Frozen datasets retain this behavior context; offline replay uses the same candidate evaluator. New signals affect candidate points only when explicitly included in a signed rule catalog. They do not activate a model, financial policy, automatic blocking or live routing. Database migrations, permissions, runtime parity, recovery and capacity remain unverified in this build-only round.

BH21-BH25 require appended migration 016 and the `synthetic-analysis-operations-v1` release capability when behavior analysis is enabled. Worker `behaviorMembers` must exactly match its finite SQL principal scope; owned supervision also requires coverage of all registered gateway members. Startup/readiness check actual restricted projection reads, enabled source/scheduler triggers, snapshot access, analysis function privileges and exclusion from the operator review function. Configuration examples keep behavior disabled.

Analysis jobs retain generation, claimed generation, completed generation and control revision. New attempts and successful flows invalidate sender/receiver jobs; clean jobs stop polling the same history. Publication completes only the claimed generation, so arrivals during a lease remain pending. Publication receipts bind the original owner/generation and make an identical acknowledgment retry harmless without clearing a newer lease. Retry limits and the five-minute per-account refresh interval remain; expiry/source limits remain explicit. Graph invalidation is local to affected accounts, not a recursively refreshed global network.

`scripts/core_ops.py analytics-configure --root <owned-root> --configuration-sha256 <witness> --analytics-members <SIM-members> --expires-at <offset-time> --operation-id <SIM-id>` provisions or renews only the designated analytics login and explicit registered scope, with a future expiry no more than one day away. It reuses offline operation locking, staged private configuration, checksum witnesses and the existing rotation journal; SQL credentials, scope and an immutable operation audit commit atomically. It updates worker scope metadata without enabling behavior or policy flags. A pending operation fences ordinary commands; recover with `--recover` and the original witness. An already committed recovery never resets passwords, changes scope or re-enables a revoked principal. Expired unchanged scopes may finish private-file publication while remaining unusable until an explicit new configuration operation. Use `--abort` only before SQL commit; the command proves the original configuration and absence of the operation audit before removing staging. A changed/revoked scope, role, credential or stage fails closed for operator investigation. Do not delete a maintenance journal to bypass that check. No credential is printed.

`scripts/core_ops.py analysis-jobs --root <owned-root> --configuration-sha256 <witness> --member <SIM-member> [--account <SIM-account>]` returns at most 50 local job summaries plus explicit truncation. `--analysis-action REQUEUE` additionally requires account, `--operation-id`, `--expected-revision` and a SIM reason code through `--reason`. It accepts only a dirty job with five attempts and no live lease, increments the control revision, clears its expired analysis lease and atomically retains an immutable receipt. Identical retries return that receipt; changed reuse or stale revisions fail. These commands require a stopped owned loopback root, reject restored roots and financial policy configuration, and expose no online/public administrative route. The worker cannot call review, and requeue cannot dispatch or alter payments.

The existing scoped READER CLI adds `outcomes.py monitor --from <offset-time> --split <offset-time> --until <offset-time> --cutoff <offset-time> --minimum-delay-seconds <integer> --database-env <reader-variable>`. Baseline/current periods must be equal, half-open, ordered, and together at most 60 days, with until <= cutoff <= capture time. The explicit delay is a requested eligibility interval, not proof of real reporting maturity. The consistent member-scoped snapshot reads only decisions in the periods and their cutoff-aware reports/conflicts, capped at 10,000 rows per source; exceeding a cap fails without partial output. Corrections, withdrawals and conflicts reuse the existing verified intake semantics. Outputs separate unknown feedback, unavailable candidates, conditional candidate precision/recall/value metrics, effective actions, cohort feature histograms and descriptive total-variation drift. Empty denominators remain null. No account/reference/provenance details, automatic selection, retraining or activation are exposed.


Destination-specific alert delivery adds signed `POST /sandbox/alerts/deliveries` using the existing AlertQuery and member signature. It returns at most 50 jobs and 20 history entries per job with explicit truncation, preserves unavailable/UNKNOWN delivery state, and requires explicit runtime enablement plus migration 018. See [configuration, operation intents, error contracts and upgrade recovery](../operations/alert-delivery.md). Local case receipts are independent of the earlier score100 sink receipt and do not establish external provider delivery.
