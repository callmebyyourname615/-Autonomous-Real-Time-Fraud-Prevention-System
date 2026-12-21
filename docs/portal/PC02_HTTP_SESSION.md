# PC02 authenticated local HTTP/session boundary

HTTP contract `lmps-portal-http-v1` at `/api/portal/v1`, backed by the existing `QueryCoreScoped`/worker and PostgreSQL query services. Separate Nest entrypoint `apps/fraud-api/src/portal-main.ts`; original synthetic main/replay/case/signing/static startup remains unchanged. No Portal UI, frontend connector, WhatsApp transport or production operation is included.

## Real identity integration is BLOCKED

No approved real IdP issuer/client/session/organization/persona/member/counterparty policy was found in tracked configuration. This release supports only explicitly configured `LOCAL_MTLS_SYNTHETIC`, `mode=SYNTHETIC`, `LMPS_ENV=local|ci`, HTTPS loopback and synthetic private bindings. Source configuration must also be SYNTHETIC; the scoped Go handler rejects observation-shadow/real data in this identity mode. Missing/unknown auth mode, configuration, credentials or binding fails closed. No production user, issuer, password, role map, successful external login or anonymous data fallback is supplied. PC02 production/business acceptance remains open.

The local identity is genuine TLS client-certificate verification against an explicitly configured local CA. Node TLS requests a certificate and the application requires an authorized TLS socket, valid leaf lifetime and an exact certificate fingerprint in the private authoritative binding. Unverified TLS connections can reach only an authentication error, never a session or data. Browser role/member/org/forwarded-certificate headers and Authorization bearer strings are not identity inputs. No custom JWT/signature/password implementation or new auth framework is introduced.

Authoritative local binding fields: certificate fingerprint, synthetic subject, organization, explicit member/capability arrays, enabled, revision, expiry and `BOTH_MEMBERS_IN_USER_SCOPE_MASKED`. Bindings are reloaded and validated on every protected request and after Core dependency completion. Disabled, removed, expired or changed bindings invalidate the session before data release. A real IdP/organization/field-visibility integration needs separate approved inputs and implementation; this local realm cannot silently become production auth.

## Sessions and lifecycle

Sessions are bounded process-local server records, indexed by a hash of an independently random opaque cookie. Cookies use `__Host-` names, Secure, HttpOnly, SameSite=Strict, Path=/, no Domain and explicit Max-Age. Session lifetime is the minimum of configured local TTL and binding expiry; restart clears/revokes all sessions. Each request still proves the same authorized client certificate. A cookie replayed with a different certificate is denied without revoking the legitimate owner's session. The design intentionally has no multi-replica persistence or production SSO claim.

Login is a credential-authenticated challenge flow. GET `/session/challenge` first verifies mTLS/binding, then issues a short-lived server-stored challenge cookie and synchronizer CSRF token. POST `/session` requires the exact configured Origin/Host, allowed Fetch Metadata, JSON `{}`, matching certificate/binding/challenge and CSRF header. Successful login consumes the challenge and creates a fresh session; a caller-chosen or old session ID is never retained. DELETE `/session` requires the existing session, same origin and matching session CSRF token, then revokes it. Logout revocation remains effective if audit recording fails. Challenges, sessions, cursors, active requests/children, response bytes, request rate, input sizes and audit size all have explicit bounds.

No CORS allowance, redirect target, URL-supplied identity, implicit administrator, public health shortcut or automatic login exists. GET reads reject foreign Origin/Host/Fetch Metadata where supplied; session changes require Origin. CSRF tokens appear only in authenticated challenge/session JSON, not URLs/logs. Session and query responses are no-store. API errors are fixed codes with server-generated request IDs, safe retryability and false activation gates; no SQL/DSN/key/cookie/stack is serialized.

## User authorization precedes all Core work

Service database capability union is not user authorization. The Nest session binding derives subject/org/members/caps/field policy, checks endpoint capability and requested participation filter, then supplies a closed typed authority envelope only to a fixed pinned worker command. HTTP request bodies/queries cannot supply that authority, resource selector, program, SQL, database or environment. The child has only query credentials and read-only mode, never source/owner credentials.

`QueryCoreScoped` validates the configured local realm and mandatory authority, binds the user/org/session/revision/policy to the existing Core cursor, and calls additive `fraud_query.context_scoped/read_scoped`. SQL validates the subset/intersection of user and existing service/source permissions, then passes the narrowed member set into the existing source-event reader before rows, source heads, receipt/preparation joins, counts, currency sums, member breakdown and history are read or aggregated. Both sender and receiver must belong to effective user scope. Optional `member` only narrows participation and detail's ignored list filters never establish authority.

User-scoped Health does not execute shared worker-counter/activity-result queries. Those records have no user-member basis and return UNAVAILABLE with explicit reasons. It still returns actual permitted source/receipt sample progress, freshness, bounds and coverage. Capabilities expose only the user/service intersection; session discovery labels its configured user binding separately from effective data permissions. No service19-member list, global totals or private telemetry is returned.

Browser continuation values are additional opaque, random server-side handles, stored only in the authenticated session with resource/expiry bounds. The underlying scoped Core cursor remains private and binds user/org/session/policy/configuration/query/DB instance. Another user/session, changed binding/filter or DB restart requires resnapshot. Handles do not expose source-global high-water marks. Transaction detail and initial dedicated history use independently authorized detail lookup; foreign/absent IDs are non-enumerating404 with no nested data. Filtered event-history collection queries retain the existing bounded source-event semantics.

## Routes and shapes

| Route | Permission / result |
|---|---|
| GET `/session/challenge` | Verified configured mTLS credential; bounded CSRF challenge, no data/session fallback. |
| POST `/session` | Verified credential + origin/challenge/CSRF + empty JSON object;201 with new secure cookie and own session metadata. |
| GET `/session` | Existing authenticated session; own subject/org/member/bound-capability/policy/expiry and CSRF only. Real identity integration BLOCKED. |
| DELETE `/session` | Authenticated session + origin/CSRF + `{}`; revoke, clear cookie,200. |
| GET `/capabilities` | `capabilities.read` intersected with service; actual local HTTP/session availability, blocked real IdP and honest fact registry. |
| GET `/transactions` | `transactions.read`; Core list/current or explicit EVENT_HISTORY, duplicate refs retained, exact money/currency. |
| GET `/transactions/:id` | `transactions.read`; independently scoped composite-source detail and bounded nested history. |
| GET `/transactions/:id/history` | `transactions.read`; initial authorized detail-derived90day history, then scoped opaque continuation; no current foreign-existence leak. |
| GET `/overview` | `overview.read`; scoped sample/member/currency/attention/links, unavailable decisions/fraud/payment metrics. |
| GET `/health` | `health.read`; scoped actual receipt/source progress; unavailable global telemetry/capacity/ETA/readiness. |

Collection parameters are the existing closed Core fields: view/from/to/member/reference/limit/cursor/maxAgeSeconds; resource/identity/authority are server-derived. Duplicate/unknown fields and invalid sizes are rejected. Dedicated history accepts limit/cursor/maxAgeSeconds; general filtered history is `/transactions?view=EVENT_HISTORY`. Original5s statement/1s lock/6s Core handler,1000+sentinel candidate/100 page-row/90 observed-day bounds remain. Parent HTTP/worker/response/concurrency limits do not raise Core budgets. Unsupported financial outcomes, account mappings, source units, risk/score and full historical coverage remain UNKNOWN/UNAVAILABLE/null; scoring/dispatch/productionReady remain false. MAC29 separately records owner-confirmed sender-account semantics and Laos UTC+7 for txtime/requesttime; this transport change does not implement their domain adaptation or invent additional receiver/outcome mappings.

HTTP mapping:401 absent/invalid/expired/revoked session or certificate;403 capability/member/origin/CSRF denial;404 foreign/absent detail;409 stale/foreign cursor requiring resnapshot;413/415/422 input rejection;429 bounded rate/concurrency;503 safe dependency/configuration/audit failure. EMPTY/FACT_UNAVAILABLE/STALE remain explicit completed query states, not fabricated healthy/zero success. Response/request correlation is generated by the server and propagated through the fixed Go application bridge.

## Audit and failure handling

A private bounded audit sink records UTC time, request ID, fixed operation/result and verified subject/org where known; never source rows, reference/URL bodies, credentials, cookie/CSRF/cursor values or raw dependency errors. The sink is required before data/cookies are released; full/unavailable audit fails closed. File rotation/retention/distribution and durable production audit/session storage remain separate acceptance inputs. No financial/domain mutation is added by session lifecycle.

Child spawn, input/output size, disconnected client, draining and deadlines are bounded. A failed/cancelled read returns no partial data or empty fallback. Restart invalidates server sessions; DB restart invalidates Core continuations but not already valid local user credentials. Resnapshot/re-authenticate through the proper endpoint; never reset source queues, receipts, checkpoints, leases or grants. The additive query-scope migration preserves v1/source SQL, original witness rows and existing unscoped operator QueryCore semantics.

Reference behavior: [Node TLS client verification](https://nodejs.org/download/release/v24.21.0/docs/api/tls.html), [host cookie attributes](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie#cookie_prefixes), [OWASP synchronizer-token/origin protection](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html). These references explain established platform behavior, not production identity approval or target verification.
