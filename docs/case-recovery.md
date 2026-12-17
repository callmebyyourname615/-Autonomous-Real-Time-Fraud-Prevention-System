# Synthetic case backup and restore drill

P03.04.1 now includes the separate `case_lab` prototype. The `cases` scenario in `tests/migrations.py` runs `tests/case_restore.py` after case durability and signed export checks. It uses native pg_dump/pg_restore in the disposable loopback cluster; no existing/shared database is accepted.

The drill dumps the case schema, retains its SHA-256, rejects a modified dump before restoring, and restores the original into a newly created `lmps_case_restore` database. CREATE DATABASE fails if that target already exists. Both source and target belong to the harness and are removed with its temporary cluster.

## Verified results

- Exact actor, evidence, case, link, event and private-fixture table snapshots matched the backup point.
- Schema/table/function ownership, effective table ACLs, function grants, SECURITY DEFINER/search-path/volatility settings and default privileges matched. The initial catalog comparison failed because PostgreSQL represented equivalent default owner ACLs explicitly in the source and implicitly after restore. The comparison now expands implicit defaults; all runtime denial tests still run.
- The fresh database has explicit CONNECT isolation, no public schema creation/TEMP access, and the required private function defaults. Schema-only dumps do not establish those database-wide/global defaults automatically.
- Independent case logins retained scoped reads. Wrong-member, expired/unbound, read-only mutation, raw history/private helper, actor escalation and TEMP attempts were denied. New private tables/functions remained inaccessible after restore.
- The restored authorized audit envelope exactly matched the previously exported snapshot. Its original signature and independently retained manifest digest still verified.
- The restored recovery point contained five cases, 57 links and 24 events. Source-only `SIM-POST-BACKUP` was written after the dump and correctly remained absent from the restored database; the source then contained six cases, 58 links and 25 events. A logical backup cannot recover that later case without another approved recovery source.

The ignored report `artifacts/case-restore-report.json` records dump/witness digests, counts, checks and the local pg_restore duration. That duration measures the restore command on this fixture, not approved end-to-end RTO. Temporary dumps and local signing keys are removed by the harness.

## Reproduce

Run the full native harness with the pinned Node version, installed npm dependencies and PostgreSQL bin directory containing pg_dump/pg_restore:

```sh
python tests/migrations.py --pg-bin /path/to/postgresql/bin --race
```

The case SQL/psql/restore assertions are not Go race-detector coverage; `--race` applies to the other Go scenarios. See [development](development.md) for workstation runtime paths, [case storage](case-storage.md) for grants and [case audit](case-audit.md) for witness trust/expiry.

This is a plaintext synthetic logical backup into another database of the same cluster. Cluster-wide roles and credentials already exist; new-host role provisioning, encrypted storage/dumps, separate key custody, WAL/PITR, replicas, fencing, real recovery budgets, retention/legal holds and operator acceptance remain untested or unapproved. No frontend, real data, live routing or enforcement is introduced. P03.04.1 stays open.
