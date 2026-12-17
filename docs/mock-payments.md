# Signed mock payment feasibility contract

This is an isolated P01.04.1 proof with experimental P03 storage. It is not the LMPS/member-bank protocol. No deployed application registers this handler, and real `/transfer` routes remain unavailable. Actual JSON/ISO 20022 schemas, signed bytes, identity reuse, signing authority, rejection and reversal contracts need Switch/member approval.

## Request and authentication

The test harness registers `POST /sandbox/transfers` on temporary TLS servers. Its mock core is a separate HTTPS server on the literal address `127.0.0.1`, with an explicitly pinned certificate. Redirects are disabled. The mock constructor rejects non-loopback URLs, plaintext core URLs, unverified TLS clients and missing signing identities.

```json
{
  "member": "SIM-BANK-A",
  "service": "SIM-TRANSFER",
  "idempotencyKey": "SIM-0001",
  "reference": "SIM-0001",
  "sender": "SIM-ALLOW",
  "receiver": "SIM-RECIPIENT",
  "amountLak": 100,
  "currency": "LAK",
  "requestedAt": "2026-12-17T23:59:30+07:00"
}
```

Sign the exact UTF-8 request bytes, including whitespace, with the registered synthetic member's RSA-PSS key: SHA-256, salt length equal to the hash size. Put the base64 signature in `X-SIM-Signature`. This test contract requires RSA keys of at least 2048 bits. Bank test keys and the separate gateway response key are generated in memory. Identity is established by successful signature verification against the member registry, not by an unverified header.

All fields are required; duplicate, case-variant and unknown fields, trailing JSON, payloads above 8 KiB, invalid identifiers, missing profiles and unsupported currency/service are rejected before recording activity. Only `SIM-` identifiers, the service `SIM-TRANSFER`, integer positive LAK amounts and a synthetic 2-minute timestamp window are supported. The timestamp window is a test setting, not an approved member timeout/skew policy.

The isolated handler bounds bodies to 8192 bytes and applies a two-second read deadline before authentication or counting. Slow bodies return 408, oversize bodies return 413 and other read failures return 400. If hosting middleware cannot support response-controller read deadlines, the handler fails closed with 503. Successful reads clear the body deadline before the bounded decision path. Each handler admits at most 128 active requests without a waiting queue; excess requests return 503 before reading/authentication/persistence. Real TLS tests prove these failures create no request, event, outbox row or core receipt. Hosting-server header/write/connection limits and actual member stage budgets remain pending. See [failure handling](failure-handling.md).

## Retry and decision behavior

The durable unique key is `(member, service, idempotencyKey)`. The financial fingerprint includes every payment field except the transport timestamp. A newly signed retry across midnight reuses the original effective decision, feature count and outcome. A different amount, account, reference or other financial field with the same key returns 409. A different member can use the same key/reference without receiving another member's result.

The store serializes the intent and account using transaction-scoped locks. It counts prior authenticated, committed attempts in the inclusive five-minute window, then includes the current request once. Lock acquisition orders ties in the database clock. It never counts an unauthenticated request or retry again. This uses database observation time; current/future transaction outcomes and fraud labels do not enter the feature.

One transaction commits the request, immutable synthetic decision, event and outbox row. The sample median/frequency policy is shared with replay scoring. Versions and UTC decision time are pinned. The original signed payload and signature are retained only in this synthetic lab so dispatch can preserve the original bytes. Production retention/encryption and request serialization still require review.

`READY → SENDING` is a conditional database claim held by one dispatcher. `BLOCKED` cannot enter dispatch states under the database constraint. A signer outage does not alter that decision. Timeouts, ambiguous responses and transport failures after the claim produce UNKNOWN and are never automatically resent. A stalled SENDING record also requires reconciliation. The test's authoritative mock outcome appends a later event and updates the derived state; the original decision is preserved. A PostgreSQL commit cannot guarantee exactly-once HTTP delivery.

A per-handler mock core circuit opens after three consecutive ambiguous outcomes for 30 seconds, then permits one recovery probe. While open, unclaimed requests retain their original READY decision and return signed 202. Recovery may dispatch only such READY intents; it never resends UNKNOWN or BLOCKED payments. Known FAILED responses are healthy core observations. These synthetic defaults are not an approved production fallback.

The trusted test process can also [pause mock dispatch for a registered synthetic member](dispatch-pause.md). Paused READY intents return signed 202; already claimed work drains and other members continue under the shared limits. Only a later valid retry after test-process resume can dispatch a pending intent. There is no HTTP control endpoint or payment-field override, and pauses do not survive handler restart. Actual signed fleet controls and stop/restart authority remain pending.

Responses are signed JSON with `requestId`, `mode: SYNTHETIC`, `action`, `state`, `score`, `attempts5m`, policy/model/feature versions and UTC `decidedAt`. New decisions also include `decisionBusinessDate`, derived from the database observation instant in Asia/Vientiane and retained on retries. This additive field is not a financial identity or settlement date. See [time handling and clock-skew tests](time.md). A score is not a fraud probability or label.

Example timestamp fields from a new signed mock response (other fields omitted here):

```json
{
  "decidedAt": "2026-12-17T17:00:00Z",
  "decisionBusinessDate": "2026-12-18"
}
```

| HTTP status | Meaning |
|---|---|
| 200 | Signed known SUCCESS/FAILED outcome or persisted BLOCKED decision |
| 202 | Signed READY/SENDING/UNKNOWN state; reconcile, never assume success |
| 400 | Malformed, ambiguous or unsupported synthetic fields/timestamp |
| 401 | Missing/invalid signature or unknown member identity |
| 408 | Synthetic body read deadline exceeded before authentication/counting |
| 409 | Reused identity with a different financial fingerprint |
| 413 | Payload exceeds the synthetic size limit |
| 503 | Local admission full, deadline control unsupported, or profile/persistence/signer/outcome information unavailable |
| 404 | Route/method unavailable, including real `/transfer` |

## Reproduction and limitations

```sh
python tests/migrations.py --pg-bin /path/to/postgresql/bin --race
```

The Python harness initializes a new password-protected cluster, applies all sandbox migrations, verifies constraints/failed-upgrade rollback, then launches the Go integration suite with the generated credentials and cluster identifier. The suite refuses a different cluster. It proves 100 concurrent retries across two instances, exact signed-byte forwarding, conflicts, signature/JSON rejection, member separation, blocked requests during signer failure, post-dispatch uncertainty, late outcomes, a restart after claiming, atomic outbox rollback, midnight retries and 20 simultaneous distinct intents for one account.

The clean-install run produced 27 effective decisions and 54 matching events/outbox rows with the race detector enabled. Its two handler/server instances share one test process and database. A separate [process-loss test](process-recovery.md) kills and restarts four child processes at durable decision/dispatch boundaries; host/database failover remains unverified. The mock worker also delivered 54 deduplicated local notification receipts and proved crash/retry/quarantine/reviewed replay without changing payment states. See [outbox behavior](outbox.md).

`NewStore` records fixed-label admission, core circuit, authentication, decision transaction, dispatch claim, dispatch, outcome persistence, signing and outbox delivery histograms/error counts. `Store.WriteMetrics` exports pending/quarantined outbox counts, oldest pending age and unresolved outcomes. Tests check the queue values, concurrency and absence of account/request labels. These collectors describe the isolated prototype; they are not a live fraud latency/capacity report.

There is no real settlement/reconciliation or staff-notification connector. ISO formats, request/response signing contracts, balances, reversals, real profiles, production roles and performance/recovery targets remain unvalidated. Keep P03 production tasks and all activation gates open.
