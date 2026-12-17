# Synthetic outbox worker — independent core proof

`packages/sandbox/outbox.go` delivers committed mock events to a supplied test sink. The deployed worker still runs batch feature generation; no external notification job or staff destination is configured. The test sink writes only to `sandbox.mock_notifications` in a newly created disposable PostgreSQL cluster.

The claim transaction locks one ready outbox row with SKIP LOCKED, increments its durable attempt count, assigns an opaque owner and a lease, then commits before invoking delivery. Acknowledgment is conditional on that owner. A stopped worker leaves a recoverable lease rather than losing the event. Delivery is at least once, so the sink stores one unique receipt per consumer/event ID.

The prototype uses a 1-second callback deadline, 5-second claim lease, five attempts and exponential backoff capped at 30 seconds. Callbacks must respect their context. These are synthetic test settings, not approved operational SLAs. Failures retain only fixed error codes, not arbitrary transport error strings. Exhausted events are quarantined. Explicit fixture review/requeue writes a reviewer/reason audit record in the same transaction as the reset.

`Notice` contains only event/request IDs, kind and state. It has no signed payment body or account information. Notification replay does not call dispatch and cannot alter financial request states through this API. The synthetic reviewer string in the test is not a named real reviewer or production approval; no authenticated administration endpoint has been registered.

Delivery now runs with separate restricted publisher and receipt-sink database logins. Neither can read signed request payloads or update financial request states. Fixture setup and reviewed requeue use the isolated administrator; a publisher requeue cannot insert the required review record. Direct publisher retry-column updates are still permitted by its SQL grants, so production approval enforcement requires a separate reviewed design. See [database permissions](database-access.md).

The database race suite proves two workers deliver 54 unique receipts, recover a delivery completed before acknowledgment, reject an active-lease takeover, stop at the retry limit, retain sanitized errors, require a review record and avoid duplicate consumer effects or payment-state changes during replay.

```sh
python tests/migrations.py --pg-bin /path/to/postgresql/bin --race
```

P07.04.2 has an isolated implementation and evidence. Real queue/alert transport, service identities, release integration, retry/SLA limits, quarantine operations and acceptance are still pending. No staff messages or real payment requests are sent.
