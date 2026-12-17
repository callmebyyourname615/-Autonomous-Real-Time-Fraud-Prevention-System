# Isolated logical restore drill — P03.04.1 partial evidence

The `restore` scenario in `tests/migrations.py` uses a new disposable loopback cluster. It seeds three synthetic requests (SUCCESS, UNKNOWN and BLOCKED), five events/outbox records, two local receipts, one review and one replay row. Inputs are storage fixtures with placeholder signature bytes, not authenticated bank requests. No real data or private signing keys enter the dump.

The harness creates a custom-format `pg_dump` of `sandbox`, records SHA-256, and verifies it before restore. A changed copy is rejected by the drill's checksum gate. It then writes a new source intent after the backup, creates a new database named `lmps_restore` (creation fails instead of reusing an existing target), and runs native `pg_restore` there. No live database is overwritten and no schema downgrade is performed.

The restored database is checked against all six original table snapshots, including original byte fields, request states, events, outbox metadata, receipts and review history. Table/view ownership and default privileges are compared. Member-filtered reads still return the correct cohorts; raw payload access by member roles and decision edits by the writer remain denied. UNKNOWN remains UNKNOWN.

A schema-only dump does not establish the target database's CONNECT/TEMP/CREATE policy or global default-function privileges. The fixture explicitly reapplies the restricted database grants, public-schema CREATE restriction and migrator's private function defaults before checking them. Production recovery must similarly verify environment/database policy, not assume a data restore recreates every security boundary.

## Observed result and recovery-point impact

Local PostgreSQL 18.7/Windows run: a 23,019-byte dump restored in approximately 0.469 seconds. The artifact `artifacts/restore-report.json` records the actual checksum, duration and assertions; later runs may differ. These are local fixture measurements, not production RTO/RPO targets.

The restored copy has three requests and five matching events/outbox rows. The source has four requests because `SIM-RESTORE-LATE` was committed after the backup. That missing intent is explicitly listed in the report. The drill demonstrates snapshot recovery-point impact; it does not authorize treating a missing restored record as permission to send a payment again. Reconcile missing or uncertain intents against approved authoritative sources before any retry.

## Pending requirements

The dump is plaintext synthetic test material inside the harness's temporary directory and is deleted with its cluster. This does not implement encrypted production storage/backups, managed key separation, WAL archive/PITR, replication recovery, legal-hold retention or loss of a node/region. No real approver or recovery owner is appointed. P03.04.1 remains open until those requirements and recovery acceptance are satisfied.

Reproduce using `python tests/migrations.py --pg-bin /path/to/postgresql/bin --race`; the race detector applies to Go scenarios, while this drill exercises native PostgreSQL tools and SQL checks. No live routing, enforcement, staff notification or frontend behavior is changed.
