# Synthetic process-loss recovery — P03.02.3

`python tests/migrations.py --pg-bin /path/to/postgresql/bin --race` includes a separate fresh cluster for process-loss tests. The parent test launches the compiled Go test executable as a child, waits for a deterministic database/application checkpoint, terminates the actual process, waits for its database sessions to disappear, then launches another process for the same payment intent. Both processes perform store operations with independently authenticated restricted writer logins.

## Checkpoints and results

| Termination point | Durable state at termination | Restart behavior |
|---|---|---|
| Before decision transaction commits | Parent holds an outbox table lock; PostgreSQL reports the child's actual INSERT waiting inside `Store.Decide`; request/event writes are uncommitted | Termination and lock release roll back the transaction. Restart creates one effective decision and sends exactly once |
| After decision commit, before claim | READY decision plus matching event/outbox row | Restart reuses that decision, claims once, sends once and records SUCCESS |
| After dispatch claim, before HTTP | SENDING; no mock core receipt | Restart does not resend. Fixture reconciliation records UNKNOWN; absence of a receipt is not automatically treated as success or permission to retry |
| After mock core HTTP receipt, before outcome persistence | SENDING; one surviving mock receipt | Restart does not resend. Fixture reconciliation appends UNKNOWN, then confirms SUCCESS using the surviving mock receipt |

Four processes are killed and four replacements are started in sequence. Each intent retains one effective decision and matching event/outbox history. Existing decision JSON, fingerprint, original bytes/signature marker, observation timestamp and request identity remain unchanged. The core receives the stored original bytes. Explicit checks read the final reconciled states; method return values alone are not treated as proof of persistence.

## Scope and limits

This fixture uses the current store and a TLS mock core on literal loopback, with the parent's test certificate as its sole trust anchor and redirects disabled. The parent survives child termination and retains mock receipts in memory. It never contacts a real bank or payment system. Rows use synthetic inputs and placeholder signature bytes because this scenario tests database/dispatch recovery; separate clean-install tests cover actual test-key RSA request/response authentication.

The child retains a bootstrap connection only for isolated-cluster validation and ephemeral login provisioning. All decision, claim and outcome operations use the restricted writer connection. The parent administrator injects the table lock and checks database state. There is no production crash hook or payment endpoint added by this test.

Process termination is not equivalent to losing the database, a host, an availability zone or the mock core. This does not validate split-brain fencing, PostgreSQL failover/PITR, loss of receipt authority, real reconciliation/ISO protocols or production signing. The two HTTP handler instances in the original 100-retry test still share one process; the process-loss scenario is additional evidence with four separate restart sequences, not a 100-process capacity or availability test.

Production P01 identity/state/reconciliation contracts and DBA/Switch acceptance remain pending. Keep P03.02.1–3 and P03.02 DONE open. No task here authorizes automatically resending UNKNOWN/SENDING requests, live routing or enforcement.
