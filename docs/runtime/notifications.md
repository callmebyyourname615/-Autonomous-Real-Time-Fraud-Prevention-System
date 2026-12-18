# Durable notifications and case linkage

<a id="outbox"></a>

## Synthetic outbox worker — independent core proof

`packages/sandbox/outbox.go` delivers committed mock events to a supplied test sink. The batch worker still generates replay features. Explicit gateway core mode now runs this publisher against a local SQL sink using separate publisher/sink logins; no staff destination is configured. The test sink writes only to `sandbox.mock_notifications` in a newly created disposable PostgreSQL cluster.

The claim transaction locks one ready outbox row with SKIP LOCKED, increments its durable attempt count, assigns an opaque owner and a lease, then commits before invoking delivery. Acknowledgment is conditional on that owner. A stopped worker leaves a recoverable lease rather than losing the event. Delivery is at least once, so the sink stores one unique receipt per consumer/event ID.

The prototype uses a 1-second callback deadline, 5-second claim lease, five attempts and exponential backoff capped at 30 seconds. Callbacks must respect their context. These are synthetic test settings, not approved operational SLAs. Failures retain only fixed error codes, not arbitrary transport error strings. Exhausted events are quarantined. Explicit fixture review/requeue writes a reviewer/reason audit record in the same transaction as the reset.

`Notice` contains event/request IDs, member, kind/state, action/wouldAction and original knownAt. It has no signed payment body or account information. Notification replay does not call dispatch and cannot alter financial request states through this API. The synthetic reviewer string in the test is not a named real reviewer or production approval; no authenticated administration endpoint has been registered.

Delivery now runs with separate restricted publisher and receipt-sink database logins. Neither can read signed request payloads or update financial request states. Fixture setup and reviewed requeue use the isolated administrator; a publisher requeue cannot insert the required review record. Direct publisher retry-column updates are still permitted by its SQL grants, so production approval enforcement requires a separate reviewed design. See [database permissions](../database/operations.md#database-access).

The database race suite proves two workers deliver 54 unique receipts, recover a delivery completed before acknowledgment, reject an active-lease takeover, stop at the retry limit, retain sanitized errors, require a review record and avoid duplicate consumer effects or payment-state changes during replay.

```sh
python -m tests.integration.migrations --pg-bin /path/to/postgresql/bin --race
```

P07.04.2 has an isolated implementation and evidence. Real queue/alert transport, service identities, release integration, retry/SLA limits, quarantine operations and acceptance are still pending. No staff messages or real payment requests are sent.
## Signed case delivery (CR11)

The optional core `caseNotifications` configuration extends the existing publisher after its local SQL sink receipt. Eligible committed DECISION events have wouldAction MONITOR/BLOCK; OUTCOME UNKNOWN also requests review. Ordinary ALLOW decisions and final SUCCESS/FAILED alone do not create cases. SHADOW may request review while retaining financial action ALLOW. The publisher never runs in the payment response path.

```json
"caseNotifications": {
  "url": "https://127.0.0.1:13000",
  "certificate": "../cases/gateway.crt",
  "members": {
    "SIM-BANK-A": { "actor": "SIM-NOTICE-A", "privateKey": "../cases/notice.key" }
  }
}
```

Add this object to core.json only after provisioning the matching consumer below. Every registered payment member must have its own actor and RSA key, separate from payment, response, reconciliation and operator keys. Certificate/key paths resolve relative to core.json. TLS verifies the chain, literal loopback host, TLS 1.3 and the configured certificate SHA-256 pin; redirects are denied. No account, raw payment or payment signature is sent. Migration 007 grants the publisher only a security-barrier projection of member/action/wouldAction in addition to its existing event access. Migration 001–006 is unchanged; existing installations must apply 007 under their own migration procedure before running the new publisher. No automatic schema migration runs at startup.

The existing Nest backend accepts service-signed `POST /api/sandbox/cases/notices`. Add optional `noticeActors` alongside `actors` in cases.json:

```json
"noticeActors": {
  "SIM-NOTICE-A": { "publicKey": "notice.pub", "databaseEnv": "LMPS_CASE_NOTICE_A_DATABASE_URL" }
}
```

Generate notice.key/notice.pub like the other case RSA identities and protect the private key. In the **fresh disposable** fraud_cases database, provision a separate `lmps_case_notice_a` password login with only `lmps_case_consumer` membership, and register `(login, SIM-NOTICE-A, SIM-BANK-A, analyst, expiry)` in case_lab.actors using the administrator procedure in the case runtime guide. Set LMPS_CASE_NOTICE_A_DATABASE_URL to its explicit loopback fraud_cases URI. Consumer startup calls consumer_ready; interactive login grants, payment groups, owner/admin flags, expired/rebound identities and shared service keys are rejected. The case SQL bootstrap is for a new database, not an upgrade script for an existing case database.

The signed flat JSON contains actor, requestedAt, eventId, requestId, member, kind, state, action, wouldAction and knownAt. X-SIM-Signature is base64 RSA-PSS/SHA-256 with digest salt, over exact bytes. requestedAt must be fresh within two minutes; knownAt is the original event time. Body limit: 8192 bytes. Unknown/duplicate fields, invalid synthetic IDs, unsupported states/actions or ineligible events return 400; signature errors 401; scope/identity errors 403; changed content for the same member/event returns 409; dependency/deadline errors return sanitized 503. Consumer keys cannot call the interactive case endpoint.

One database transaction retains a member/request-to-case mapping, REQUEST evidence, the original OPEN case/audit record, immutable member/event receipt, exact signed bytes and signer identity. A per-request advisory lock serializes concurrent delivery. Same event/content returns the existing case; changed content conflicts. A later event attaches to the same case without changing its workflow/revision, even when resolved. GET of an automatic case includes its first 50 notice metadata records and an explicit noticesTruncated flag. Retained signatures are provenance from the configured synthetic consumer, not independent bank settlement evidence or fraud labels.

The source acknowledges only a matching bounded SYNTHETIC/member/event/request/case response after destination commit. Failure retains the existing bounded backoff, five attempts and quarantine. Delivery-before-ACK failure repeats safely after lease expiry. Quarantine requires an audited review through the existing RequeueNotice procedure; no unauthenticated replay endpoint is added. Case availability never authorizes a payment resend, reversal or financial state change. Without caseNotifications, the existing SQL sink remains the only configured destination.

Trace verification uses the actual gateway, publisher, HTTPS Nest service and isolated PostgreSQL: routing, cross-member/role/signature denials, concurrent duplicate/conflicting delivery, retained signature verification, injected destination proof failure with full rollback, quarantine/review, and a real kill after case commit before source ACK. See the consolidated core review for the latest executed results.
