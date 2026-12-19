# Synthetic dispatch-control API

The [portable history exporter](../operations/dispatch-audit.md) reuses READ-authorized status pages, retains their exact signed exchanges and verifies complete bounded revision history offline. It adds no HTTP route or production authority.

These backend endpoints extend the existing HTTPS core on `127.0.0.1:18081`. They operate only synthetic member/service dispatch claims and cannot set policy mode, dispatch a payment, alter a financial result or authorize production. Real launch/stop appointments and acceptance remain pending. See [state and claim semantics](../operations/dispatch-control.md).

## Authentication and configuration

Configure optional `dispatchOperators` in the existing core configuration. Each actor has its own PKIX RSA `publicKey` file and dedicated `databaseEnv` reference:

```json
"dispatchOperators": {
  "SIM-STOP-A": {
    "publicKey": "dispatch_stop_a.pub",
    "databaseEnv": "LMPS_SANDBOX_DISPATCH_STOP_A_DATABASE_URL"
  }
}
```

Database references must match `LMPS_SANDBOX_DISPATCH_[A-Z0-9_]+_DATABASE_URL`, connect to the literal loopback `fraud_sandbox` database and use a dedicated `lmps_dispatch_*` login belonging only to `lmps_dispatch_client`. Each login must already have an enabled, unexpired principal in `dispatch_control.principals` with the matching actor and registered member scope. The migration creates no logins or appointments. SQL scope and PAUSE/RESUME/READ permissions are authoritative and rechecked during each operation; request fields do not grant permission.

At most sixteen configured operators are accepted, with at most two database connections each. Operator keys/subjects must be separate from payment, response, reconciliation, metrics and other dispatch identities; active case-delivery keys must also differ. Rebinding an environment reference cannot bypass the database actor check. Startup refuses missing migrations, mismatched principals, privileged or mixed-role logins, invalid environment references and reused keys. Older core configurations without this optional map remain accepted after explicitly applying the required migrations; they expose no usable command authority.

Sign the **exact UTF-8 request bytes** using RSA-PSS/SHA-256 with digest-length salt and send the standard-base64 signature in `X-SIM-Signature`. Operator keys must be 2048-8192 bits; provisioning uses 2048 bits. Use TLS 1.3. `requestedAt` must be an offset-aware RFC3339 instant within the existing two-minute synthetic clock allowance; the database checks it again after lock contention. Success responses carry a separate RSA-PSS signature over their exact bytes in the same header. Verify it using the independently configured response public key, then require `requestSha256` to equal the SHA-256 of this request's exact bytes. This binds a reply to the current call even when an idempotent retry returns an older receipt. `receipt.payloadSha256` remains the original committed payload digest.

## Pause or resume

`POST /sandbox/dispatch/command` accepts an exact object. IDs/reasons must match `SIM-[A-Z0-9_-]{1,60}`; only `SIM-TRANSFER` is supported. `expectedRevision` is a required nonnegative integer. Use a fresh current timestamp; the fixed time below is illustrative.

```json
{
  "actor": "SIM-STOP-A",
  "operationId": "SIM-STOP-001",
  "member": "SIM-BANK-A",
  "service": "SIM-TRANSFER",
  "command": "PAUSE",
  "expectedRevision": 0,
  "reason": "SIM-INCIDENT-001",
  "requestedAt": "2026-12-19T02:00:00Z"
}
```

An independently configured actor with RESUME permission sends `"command":"RESUME"` and the latest expected revision. PAUSE permission does not imply RESUME permission. Neither command changes enforcement mode or sends a READY payment. A subsequent independently authenticated payment retry still needs the original financial state, current claim guard and retained policy permission.

HTTP 200 returns signed metadata, for example:

```json
{
  "mode": "SYNTHETIC",
  "requestSha256": "<digest of this request's exact bytes>",
  "receipt": {
    "actor": "SIM-STOP-A",
    "operationId": "SIM-STOP-001",
    "member": "SIM-BANK-A",
    "service": "SIM-TRANSFER",
    "command": "PAUSE",
    "expectedRevision": 0,
    "revision": 1,
    "reason": "SIM-INCIDENT-001",
    "requestedAt": "2026-12-19T02:00:00Z",
    "recordedAt": "2026-12-19T02:00:00.010Z",
    "payloadSha256": "<digest of the original committed request bytes>"
  },
  "control": {
    "member": "SIM-BANK-A",
    "service": "SIM-TRANSFER",
    "paused": true,
    "revision": 1,
    "changedAt": "2026-12-19T02:00:00.010Z"
  }
}
```

These values are illustrative, not retained approval/evidence. A scope without commands starts at revision zero and paused false. An identical actor/operation/intent retry returns the original receipt without adding a revision, while `control` reflects current state under the same lock. Re-sign with a fresh `requestedAt`; JSON formatting/order can change without changing semantic intent. An authorized changed intent under the same operation ID, or a stale expected revision for a new operation, conflicts. An old PAUSE retried after a later RESUME never reverses that RESUME: compare receipt revision with current control revision.

The shared body limit is 8192 bytes with a two-second read deadline. Commands have eight reserved admission slots independent of the 128 payment slots, a two-second operation context, a 1500 ms database statement budget and a 1000 ms lock budget. These are bounded synthetic settings, not approved capacity or stop SLOs. Contention, a canceled connection, signer failure or lost acknowledgement may leave the caller uncertain whether commit occurred. Retry the **same operation ID and semantic intent** with a fresh timestamp; do not invent a new ID/revision or resend a financial payment to resolve command uncertainty.

| HTTP | Action error code | Meaning |
|---|---|---|
| 400 | DISPATCH_INVALID | Invalid/duplicate/unknown fields, missing/null revision, unsupported service/action/reason, invalid/future/stale time or numeric range |
| 401 | DISPATCH_SIGNATURE_REQUIRED | Unknown actor, missing/invalid signature or wrong signing identity |
| 403 | DISPATCH_ACCESS_DENIED | Database actor, member, action, role, enabled state or expiry does not permit this request |
| 409 | DISPATCH_CONFLICT | Authorized operation-ID reuse with changed intent or stale expected revision |
| 503 | DISPATCH_UNAVAILABLE | Database, lock, deadline or other control dependency unavailable; reconcile possible commit using the same operation |

Action failures return `{"code":"..."}` without SQL, credentials or raw request evidence. Shared body/deadline/admission/draining failures retain the existing control handler's plain responses, including 400/408/413/503; malformed method/path/query is not a command. Error responses are not success receipts. Successful data contains only scoped control metadata: no payment/account bodies, stored signatures, keys or credentials. `Cache-Control: no-store` applies.

## Read status and bounded history

`POST /sandbox/dispatch/status` uses the same exact-byte signature and fresh timestamp with an independently configured actor having READ permission for that member. PAUSE/RESUME permission alone does not grant READ. An example first-page request is:

```json
{
  "actor": "SIM-READER-A",
  "member": "SIM-BANK-A",
  "service": "SIM-TRANSFER",
  "afterRevision": 0,
  "throughRevision": null,
  "requestedAt": "2026-12-19T02:00:00Z"
}
```

`afterRevision` is a required nonnegative integer; omitted/null `throughRevision` captures the current upper revision. An explicit upper revision must be between the lower cursor and the current revision. Use a fresh timestamp for each call. Successful signed metadata has this structure; illustrative values below are not evidence:

```json
{
  "mode": "SYNTHETIC",
  "requestSha256": "<digest of this status request's exact bytes>",
  "observedAt": "2026-12-19T02:00:00.010Z",
  "control": {
    "member": "SIM-BANK-A",
    "service": "SIM-TRANSFER",
    "paused": true,
    "revision": 64,
    "changedAt": "2026-12-19T01:59:00Z"
  },
  "history": [],
  "historyThroughRevision": 64,
  "nextRevision": 50,
  "historyTruncated": true,
  "backlog": {
    "ready": 1000,
    "sending": 1,
    "unknown": 2,
    "sampled": 1003,
    "sampleLimitPerState": 1000,
    "truncated": true,
    "countsAreLowerBounds": true,
    "truncatedStates": ["READY"],
    "oldestSampledAt": "2026-12-19T01:00:00Z"
  }
}
```

The example omits the fifty receipt objects from `history`; they have the command receipt structure shown above. Pages contain at most fifty immutable receipts, ordered by revision. For the next page, set `afterRevision` to `nextRevision` and retain **the original** `historyThroughRevision` as `throughRevision`. Continue while `historyTruncated` is true. Commands appended after that upper revision do not enter the audit pages. Current `control`, `observedAt` and `backlog` are refreshed per page and can advance independently of the frozen history bound. A new first-page request captures a new bound; observation time is transaction metadata, not a historical financial-data cutoff.

Backlog reads inspect at most 1001 rows **per state** and report at most 1000 for each of READY, SENDING and UNKNOWN, using the existing indexed member/state ordering. A large READY queue cannot hide the UNKNOWN sample. `sampled` is the sum of reported counts, at most 3000. A state in `truncatedStates` has a lower-bound count, not its full size; other state counts are exact in that page's database snapshot. `oldestSampledAt` describes the sampled rows only. Do not infer an empty backlog or completed drain from truncated data. UNKNOWN here is financial dispatch uncertainty, not a fraud label. These counts do not reconcile or resend anything.

Status has four reserved HTTP admission slots and at most one active read per actor, leaving one of that actor's two database connections available for a command. The independent eight command slots and the existing payment slots retain their bounds. Contention returns 503; status never queues without an operation deadline. SQL rechecks READ scope and expiry before returning data; revoked, expired, rebound and wrong-member access is denied even when its RSA key remains configured. Reads expose only scoped operator/member metadata, not underlying payment/account fields or stored signatures. Fixed command/status route labels are added to the authenticated existing metrics; no actor, member or operation labels are introduced.

The [owned operator](../operations/local-core.md#dispatch-control) provisions separate per-member stop/resume identities, verifies request-bound replies and preserves controls during release/recovery operations. No frontend change is required to exercise these APIs. Consult the current Plan for actual BH05 verification and production blockers.
