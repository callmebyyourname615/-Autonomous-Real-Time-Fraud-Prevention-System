# Synthetic payment failure handling

P07.04.1 is implemented only for the isolated `MockHandler`. The deployed gateway does not register it. These settings are test budgets, not member-bank policy or production approval. Real routing and enforcement remain disabled.

## Admission and deadlines

Each handler admits at most 128 active requests to `POST /sandbox/transfers`. There is no waiting queue. Admission happens before reading the body, verifying signatures or touching the database. When full, the handler returns unsigned HTTP 503 (`Synthetic handler busy`) without a decision or core dispatch. It expires the unread input deadline so HTTP/1 cleanup cannot wait for that body. A permit is released on every handler exit, including authentication, database and signing failures.

The body limit is 8192 bytes with a two-second read deadline. The existing operation context is bounded to five seconds; the mock core client defaults to two seconds when its supplied timeout is unset. Outcome persistence gets a separate two-second context so caller disconnection does not discard post-dispatch uncertainty. Unsupported body-deadline control fails closed. These limits do not bound TLS handshakes, headers, connections, a blocking custom signer or total distributed concurrency; hosting limits and real stage allocation remain pending.

## Mock core circuit

One in-memory circuit belongs to each handler. Three consecutive ambiguous core outcomes open it for 30 seconds. Transport errors, non-200 responses and missing/invalid/oversize outcome bodies count as ambiguous. A verified transport response containing known `SUCCESS` or `FAILED` resets the failure count; a financial decline is not a dependency outage. If the operation context was canceled or expired, it contributes no circuit health result. It still leaves the dispatched intent uncertain under the existing persistence/reconciliation rules.

The gate runs after the durable decision and before `READY -> SENDING`. While open, requests retain their original decision and remain unclaimed. Their existing signed HTTP 202 response reports `READY`, never success. A retry can later claim that same intent when the circuit permits it. There is no background financial resend or new retry endpoint.

At the 30-second boundary, exactly one request can probe the core. Other requests remain pending. A healthy probe closes the circuit; an ambiguous probe opens it for another 30 seconds. If no dispatch occurs, its unused probe permit is released. Generation checks prevent late completions from an older circuit state from closing a newer open circuit. In-flight requests already claimed before the circuit opens may still complete.

`BLOCKED`, `SENDING` and `UNKNOWN` never acquire a new dispatch claim through this gate. Signing failure does not remove a block. UNKNOWN and stalled SENDING still require authoritative reconciliation, including when the core recovers. The circuit resets on handler restart and is not shared across replicas; database claims remain the dispatch authority. Distributed limits and durable control policy require the actual topology and owners.

## Observable behavior

The existing fixed-label metrics include `stage="admission"` and `stage="core_circuit"` for duration/count/error observations. Rejected admission and denied circuit gates count as stage errors. No account, member, request, payload or error string becomes a label. A stage observation is not a TPS target or a capacity benchmark.

| Condition | Response / durable effect |
|---|---|
| Full local admission | Unsigned 503, no request or dispatch |
| Slow / oversized input | Unsigned 408 / 413 before authentication or counting |
| Core circuit open / probe already active / member dispatch paused | Signed 202 with original READY decision, no new claim or dispatch |
| Ambiguous dispatched outcome | Signed 202 UNKNOWN when persistence/signing succeed; never automatically resend |
| Known core decline | Signed 200 FAILED, healthy core observation |
| Persisted block during signer outage | Unsigned 503; retry returns the same signed BLOCKED decision after signer recovery |

Authentication, exact request/response signing, examples and the complete status table are in [the mock contract](mock-payments.md). The circuit adds no API fields or production mode.

## Verification and remaining work

Run the native disposable-cluster harness:

```sh
python tests/migrations.py --pg-bin /path/to/postgresql/bin --race
```

Its `failures` scenario uses a fresh password-protected PostgreSQL cluster, a restricted writer, real TLS and generated RSA keys. A two-slot test admission limit makes overload reproducible. It checks slow bodies occupying both slots, rejection before persistence, released permits, three ambiguous outcomes, open/half-open recovery, one probe, original decision reuse, known declines, caller cancellation and a signer outage during a block. It also disables only its isolated writer login and terminates that login's sessions, then verifies recovery; holds a request-table lock until the five-second operation deadline; and blocks event writes after a core receipt until the two-second outcome deadline. The failed decision leaves no record/dispatch. The failed outcome leaves SENDING with only the original decision event/outbox row; a retry does not resend, and explicit receipt-backed fixture reconciliation later resolves it. These are login/write-blocking failures, not a stopped database or HA exercise. With the later [member pause/drain/resume drill](dispatch-pause.md), the combined fixture retained 23 decisions, 43 matching events/outbox rows and 20 authenticated mock-core receipts. Unit race tests check stale completions, consecutive-failure resets, boundary timing and 64 concurrent probe attempts. The normal clean-install flow remains separately tested with the default 128 slots.

P07.04.1 remains open. Actual Redis/model runtimes, database process/network outage and fencing behavior, managed signers, approved member responses, stage/queue budgets, replica coordination and Security/SRE/Switch acceptance are pending. This fixture neither enables a production fallback nor proves node/database failover or throughput.
