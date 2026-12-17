# Synthetic member dispatch pause drill

This is independent P07.04.3 preparation for the isolated `MockHandler`. It is not a production kill switch, signed configuration system or release rollback. The deployed gateway still has no payment route. Real stop/restart authorities remain unassigned.

## Test-process control

The trusted test process can call `SetMockDispatchPaused("SIM-BANK-A", true)` on a handler. Only a registered synthetic member is accepted; an invalid scope returns an error without changing state. The handler supports only the existing `SIM-TRANSFER` product, so the member is the complete supported scope. There is no wildcard/global scope, HTTP control endpoint, request header or payment field that changes this control.

The pause shares a read/write lock with local database claim attempts. Once the call returns, new claim attempts for that member are denied. A claim attempt already running is allowed to finish before the pause call returns. The lock is released before core HTTP and outcome persistence, so already claimed requests continue to drain. Their results are persisted under the existing known/UNKNOWN/SENDING rules; pause does not cancel them or change their financial meaning. PostgreSQL/network ambiguity during a claim still requires reconciliation.

Authentication, strict parsing, idempotency and the durable decision/event/outbox transaction remain active during pause. An unclaimed allowed intent retains READY and returns the existing signed HTTP 202. It is not discarded or reported as successful. New blocked intents still persist BLOCKED; persisted BLOCKED, UNKNOWN and SENDING intents cannot acquire another dispatch claim. Other registered members are unaffected by this member-scoped gate, though they still share admission and dependency-health limits.

The trusted test process can resume the same scope with `SetMockDispatchPaused("SIM-BANK-A", false)`. A later valid retry of a READY intent can then claim it once, preserving its request ID, decision time, versions and feature count. Resume does not trigger background sends, rerun a decision or resend UNKNOWN/BLOCKED/SENDING. Payment API authentication, response fields and error codes remain those in [the mock contract](mock-payments.md).

## Verification

The `failures` scenario in `tests/migrations.py` uses real TLS, independent generated member RSA keys and a restricted PostgreSQL writer. It pauses member A after one request reaches the mock core, verifies another A intent stays READY, verifies member B still completes, then allows the existing A request to finish. It rejects an unregistered scope and a correctly signed payment containing an extra control field. After resume it checks the original pending decision, one core receipt across retries, and unchanged UNKNOWN/BLOCKED behavior. Run:

```sh
python tests/migrations.py --pg-bin /path/to/postgresql/bin --race
```

The combined admission/circuit/database/pause fixture retained 23 decisions, 43 matching event/outbox rows and 20 authenticated mock-core receipts. A separate process-loss fixture covers existing dispatch uncertainty after actual child termination. The signed release tooling provides only [a local artifact-pointer rollback drill](releases.md), not running-service rollback.

## Pending production requirements

Pauses are in-memory, per handler and reset on restart. They do not stop other replicas, direct core clients or background routes. The method trusts its caller inside the test process and has no operator authentication, durable control audit, expiry, signed monotonic configuration or maker/approver separation. It must not be exposed as an administrative endpoint. A paused READY decision has no approved production age/revalidation policy; the fixture does not authorize holding live payments indefinitely.

P07.04.3 remains unchecked until Switch, Risk, Security and SRE approve the scope, mandatory controls, fleet distribution/fencing, stop authority, restart approvals and in-flight reconciliation/rollback procedure, and the target deployment is rehearsed. No stop drill here grants permission to resume real enforcement or bypass a mandatory control.
