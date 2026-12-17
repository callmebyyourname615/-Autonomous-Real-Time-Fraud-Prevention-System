# Synthetic populated upgrade and binary compatibility — P03.01.3

Run `python tests/migrations.py --pg-bin /path/to/postgresql/bin --race`. The command creates independent password-protected, loopback-only PostgreSQL clusters for clean-install, populated-upgrade and [process-loss recovery](process-recovery.md) scenarios in sequence and removes each one afterward. No existing database URL is accepted.

The first scenario applies all current migrations to an empty cluster and runs the existing signed payment, race, clock, permission, notification and constraint tests. The second starts at schema 002, seeds existing records and verifies populated upgrades to schemas 003 and 004.

## Compatibility fixture and limits

Git does not contain a released older database-backed mock service. `tests/fixtures/schema002` is an independent compiled SQL-contract fixture, not an archived or approved service release. It uses schema-002 column lists and its own old decision JSON type, with no import of the current sandbox store/types. The harness builds it once, prints its binary SHA-256 and verifies that digest before each later invocation. It never rebuilds the binary between the pre-upgrade and rollback checks.

The fixture connects using the disposable bootstrap identity after verifying the generated cluster identifier. Its rows have synthetic payloads and placeholder signature bytes, not valid RSA signatures. This checks storage/read/retry compatibility only. It does not register HTTP routes, authenticate member payments, forward anything, exercise a real signing service or prove historical service/runtime-credential compatibility. The separate clean-install scenario retains the real test-key signed HTTP checks.

## Sequence and observed checks

1. Apply migrations 001 and 002, then use the compiled fixture to create an ALLOW/READY decision and a BLOCK/BLOCKED decision, each with one event/outbox row.
2. Snapshot all existing request/event values and schema-002 outbox fields, including original payload/signature bytes, decisions, timestamps, fingerprints and states.
3. Inject a failure immediately before migration 003 commits. Verify the transaction removes its new tables/columns and preserves the original snapshot. Apply 003 successfully; verify existing outbox rows receive valid defaults and retain their old fields.
4. Inject the same failure into 004. Verify cluster-wide role creation rolls back and all existing data survives. Apply 004 successfully and verify the original snapshot again.
5. Re-run the unchanged schema-002 fixture to retry old intents without adding rows, then insert one new decision using its old explicit column lists after the upgrade.
6. Run the current store under an independently authenticated restricted writer login. It must read/retry all three old-format decisions without adding a business date or replacing their original bytes. It then adds exactly one new decision containing the current business-date field, with one matching event/outbox row. Retrying that decision must be stable.
7. Switch back to the same compiled fixture. It must read all four decisions, tolerate the additive JSON field and retry its own old intents without modifying any old or new record. The complete upgraded request/event/outbox snapshot must remain identical.
8. Verify ten invalid-data cases roll back without modifying that snapshot: BLOCK/state mismatch, malformed fingerprint, unsupported currency, empty payload, short signature, negative outbox attempts, unpaired lease owner, missing request/event foreign keys and a duplicate payment-intent key.

The latest local Windows/PostgreSQL 18.7 run passed with the race detector: four decisions, four events and four outbox rows remained. This is an application-fixture rollback over the upgraded schema; no downgrade migration drops new columns or data.

## Remaining acceptance

Production migration history/checksum enforcement, deployment orchestration, a genuine previous released service, runtime identity rollback, UAT traffic, real protocol/schema compatibility, retention and independent acceptance remain pending. These fixtures do not approve the production schema or close P03.01.3. Preserve UNKNOWN/SENDING records and reconcile through approved sources before any resend. Keep live routing and enforcement disabled.
