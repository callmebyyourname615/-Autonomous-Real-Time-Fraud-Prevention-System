# PC02 local authenticated HTTP operations

Read [the session/authority contract](../portal/PC02_HTTP_SESSION.md). This is a separately configured local synthetic backend, not Portal wiring or production IdP integration. Real IdP/org/member/counterparty/session/audit/deployment inputs remain BLOCKED. No archive or deployment is required for source verification.

## Explicit setup

Use compatible canonical-LF Core/query-v1 schemas and an already provisioned least-privileged query login. In an owned local environment only, the approved administrator applies the additive read-scope migration then reissues the exact existing query binding/capability selection:

```sh
./fraud-worker -observation-config /private/intake.json -observation-action migrate-query-scope
./fraud-worker -observation-config /private/intake.json -observation-action configure-query
```

The new migration creates only scoped read helpers/functions plus a separate version2 witness in fraud_query. It does not change query.sql/v1 function bodies or source/ingest/processing SQL, rows, indices, grants, checkpoints, leases or receipt-ACK behavior. Existing configure-query adds EXECUTE on the two new scoped functions only after their known witness exists. Existing operator query-core remains valid and separate. Replays verify witnesses; uncertain setup never calls a source replay or resets state. Real target schema/grants/adoption stay owner-manual under approval.

Create a private local CA/server/client identity using the existing owned verification tooling, not a production issuer. Configure exact approved synthetic certificate fingerprints/user/org/member/capability/revision/expiry/field-policy bindings. The example deliberately contains no active users and no usable worker digest. New private configuration files are owner-only regular non-symlink files on Unix; local Windows verification does not claim production ACL acceptance. Original Go private-file rejection is unchanged.

`LMPS_PORTAL_CONFIG` is a private JSON file with all fields shown in infra/portal-http.example.json. TLS and binding/audit files resolve relative to that file. `worker` is the fixed absolute compiled fraud-worker and must match workerSha256; observationConfig is the existing private source configuration; queryRole is the expected dedicated login. The query URL is provided through the approved secret environment variable LMPS_OBSERVATION_QUERY_DATABASE_URL, never request data. The Node/child environment must not include LMPS_OBSERVATION_ADMIN_DATABASE_URL or LMPS_OBSERVATION_DATABASE_URL. Keep all runtime files, keys/certs/private URLs and synthetic response evidence out of Git.

Build/run using the pinned backend toolchain, with the explicitly configured local environment:

```sh
npm run build --workspace @lmps/fraud-api
# LMPS_ENV=local, LMPS_PORTAL_CONFIG and the private query URL supplied through approved local configuration.
node apps/fraud-api/dist/portal-main.js
```

Only HTTPS127.0.0.1 on the explicit origin port is bound. Original npm start/synthetic main remains unchanged. The Portal entrypoint serves no static UI. Missing config/auth/bindings/digest/TLS produces a safe startup failure; missing real provider never enables an anonymous route. Unsupported production environment/identity mode is rejected. No password or provider token is accepted.

## Independent client flow

Using the configured verified client certificate/key and CA with an HTTPS client, request GET /api/portal/v1/session/challenge. Keep its host-only cookie private and extract its CSRF token. POST /api/portal/v1/session with Origin exactly equal to the configured HTTPS origin, Content-Type application/json, X-CSRF-Token and body `{}`. Retain the new secure session cookie; then GET session/capabilities/transactions/overview/health. Use opaque entity IDs and continuation handles returned by the backend. Never construct a role/member authority or decode/modify a cursor. DELETE session requires the current session CSRF token/origin and `{}`.

The challenge is authenticated by genuine local mTLS, not a demo account. Forged role/org/member/forwarded-cert headers are ignored as authority; request JSON/query has no user identity or permission field. A certificate without a configured valid enabled binding, expired/changed binding, missing/mismatched session, foreign cursor or missing capability cannot query data. Every data path intersects user and service scope inside Core SQL.

## Recovery and verification

Record request IDs and safe codes, not credentials or source rows. Missing/invalid session -> verified challenge/login; expired/foreign/stale cursor or DB restart -> fresh scoped snapshot; forbidden capability/member -> correct only an approved binding, never broaden the service login or use the optional member filter as authority. A corrupted/missing binding or failed/full audit sink is unavailable and fails closed; preserve its private evidence and correct the approved local input/sink before retry. Do not delete/rotate private evidence automatically or rename a partial HTTP/worker result into a complete capture.

Session restart/logouts revoke prior cookies. Application stop drains and cancels read children, never performs payment/notification recovery. Client disconnect/DB lock/cancellation/timeout cannot write original data. Source/receipt/checkpoint/lease recovery stays the existing Core responsibility. Rollback selects compatible previous application code and retains additive read schema/evidence; no down migration, queue reset or lease manipulation.

Actual native TLS/Nest/Go/PostgreSQL assertions, canonical build/typechecks, denial/cancellation/restart/non-mutation results and real identity/Linux/target limits are in the matching Plan evidence. Local verification uses the existing package-local Go configuration setup while exercising the actual CLI executor/handlers; original POSIX loader guards remain. No automated suite/framework/fixtures or unrelated historical verification is added. No production operation, Portal UI or WhatsApp transport is performed.
