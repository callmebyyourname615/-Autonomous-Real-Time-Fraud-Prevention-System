# Isolated physical backup and WAL recovery drill

P03.04.1 now has an independent physical/WAL recovery fixture in `tests/pitr.py`, the `pitr` scenario of `tests/migrations.py`. It uses newly initialized loopback clusters, synthetic SQL storage fixtures and temporary files owned by the harness. No application registers a payment route or uses these callbacks in deployment.

The positive recovery now uses an [authenticated encrypted backup bundle](encrypted-backup-drill.md): the base, archive and checksum witnesses are encrypted with a separate disposable key, decrypted/authenticated and reverified before recovery. Original plaintext source files remain in the disposable fixture; this does not enable filesystem/storage encryption.

PostgreSQL supports restoring a base backup with archived WAL to a named recovery target. This fixture uses `SIM-PITR-CHECKPOINT`, `recovery.signal` and a pause action so the result can be inspected without becoming a writable primary. See the [PostgreSQL 18 PITR procedure](https://www.postgresql.org/docs/18/continuous-archiving.html) and [recovery settings](https://www.postgresql.org/docs/18/runtime-config-wal.html).

## Backup and recovery sequence

1. Initialize a new SCRAM-authenticated source cluster on literal `127.0.0.1` and a temporary port. Apply the existing four sandbox migrations. Configure local archiving only for this scenario.
2. Take a plain physical base backup with streamed WAL, fast checkpoint and SHA-256 file checksums. Retain the backup-manifest digest outside the backup directory. Run native pg_verifybackup, including its normal WAL checks. A separate damaged copy with a changed data file must fail integrity verification.
3. Commit synthetic UNKNOWN and BLOCKED requests with their decision/outcome/outbox, notice receipt and review records. Retain exact snapshots of all six sandbox tables. Create the named restore point.
4. Commit a later synthetic SUCCESS request, switch WAL and wait for the restore-point segment to be archived with its checksum witness.
5. Authenticate/decrypt the bundle, verify its retained digest, safely extract it and run native base verification again. Use a separate newly owned root with the decrypted base/archive/witnesses, excluding bundled WAL segments from the recovered data directory. Recover through its checked archive on a different temporary loopback port. Disable archiving on this instance, leave primary connection information empty and never create standby streaming configuration.
6. Wait for replay to pause at the named point. Confirm the exact owned data directory and physical cluster identifier, in-recovery status and replay position between the restore point and the later commit.
7. Compare the full snapshots, check UNKNOWN remains unresolved, verify member filtering/raw-data denial and reject a write even from the fixture administrator. Require a restore callback receipt for the target WAL segment. Stop the recovered instance without promotion; keep the source for the final unchanged-data check. The outer harness stops and removes its owned source after all assertions finish.
8. Before stopping the source, run two additional native recovery attempts in separate newly owned roots with fresh copies of the verified base and archive: remove the required restore-point WAL in one, corrupt a byte while retaining its checksum witness in the other. Require the exact segment's callback diagnostic and PostgreSQL's fatal target-not-reached error, terminal process shutdown, unavailable SQL and no target pause, promotion, writable readiness or successful receipt for the damaged segment. Verify source table snapshots, the original archive and the native base verification remain unchanged. Remove both failed-recovery roots.

The fixture uses storage-only signature bytes and administrator-seeded SQL rows; it does not authenticate or forward actual payment requests. Signed HTTP payment integrity remains covered by the separate mock flow. A named restore point is tested here; arbitrary wall-clock, transaction-ID and multi-timeline targets are not.

Native [pg_basebackup](https://www.postgresql.org/docs/18/app-pgbasebackup.html) produces the checksum manifest, and [pg_verifybackup](https://www.postgresql.org/docs/18/app-pgverifybackup.html) checks backup integrity. Passing verification alone is not a recovery drill; the separate archive-only startup and snapshot assertions exercise recovery as well.

## Archive callback safeguards

`tests/wal_transfer.py` accepts only a marked `artifacts/migration-*` root directly beneath this workspace's ignored artifacts directory. It rejects symlinked/escaping directories and files, invalid WAL/history names, arbitrary source paths and restore destinations outside the recovered `pg_wal` scratch area.

Archive copies are staged, synchronized, rehashed and published without overwriting an existing archive name. Repeating the same content is accepted; conflicting content or checksum witnesses are refused. Restore checks the archive against the separately stored checksum witness and checks staged bytes again before replacing a validated PostgreSQL scratch file. A receipt records which archived segment was actually supplied. Missing files return failure as PostgreSQL expects when probing unavailable history/WAL; failure never fabricates a segment.

Seven unit tests passed for repeated copy/restore, conflicting archive bytes, checksum corruption, corruption during copying, missing archive, path/name/root ownership, bounded CLI names and symlink rejection. Missing-file diagnostics identify only validated WAL/history names; invalid names are replaced with INVALID so caller-controlled line breaks are not echoed. PostgreSQL's normal absent-history probes also produce these diagnostics. The symlink case explicitly skips if a platform cannot create test symlinks; it passed on this workstation. Directory/witness custody is a local fixture assumption, not managed immutable storage. Interrupted/corrupt witnesses fail closed and need investigation rather than silent replacement.

Windows callback commands intentionally accept only a conservative plain path character set. This workstation supports it. Other Windows workspace paths fail before callbacks are configured; a managed callback executable/service would be needed to broaden that support. Unix commands use shell-quoted arguments. The fixture never builds destructive shell commands or follows caller-supplied database URLs.

## Measured result and reproduction

The targeted PostgreSQL 18.7 run passed. The recovered instance held two requests, three events and three outbox rows, with the original review/receipt history. The source held three requests; `SIM-PITR-LATE` was absent from recovery. UNKNOWN remained UNKNOWN and BLOCKED remained blocked. Replay was paused, writes were denied, no primary connection was configured and the target listened only on loopback.

Both missing/corrupt required-WAL native attempts also passed. PostgreSQL briefly announced read-only readiness before terminating; pg_ctl returned success at that transient stage in both runs. The harness therefore checks terminal process state and specific diagnostics rather than treating its startup return code as the recovery outcome. It rejects target-reached, promotion and writable-readiness logs and confirms SQL is unavailable after shutdown; it does not claim an observed SQL write-denial SQLSTATE for these negative attempts. The [PostgreSQL recovery target documentation](https://www.postgresql.org/docs/18/runtime-config-wal.html#RUNTIME-CONFIG-WAL-RECOVERY-TARGET) specifies fatal shutdown when archive recovery ends before a configured target.

The ignored `artifacts/pitr-report.json` contains encryption/key-separation and failed-decryption assertions, the retained manifest digest, restore LSN, archived segments actually used, counts, read-only assertions, per-fault diagnostics/startup status/terminal shutdown and cleanup, and local durations. Publication happens only after the positive recovered instance is stopped and both negative attempts succeed. Durations are not accepted production RTO measurements. The recovered instances are stopped without promotion; snapshots/archives/base copies and random fixture credentials are removed by the harness.

```sh
python -m unittest discover -s tests -p test_wal_transfer.py -v
python tests/migrations.py --pg-bin /path/to/postgresql/bin --race
```

The full harness now has nine independent scenarios. PITR requires the pinned Node runtime on PATH plus pg_basebackup, pg_verifybackup and pg_waldump alongside the existing native tools. Workstation Node/LLVM paths are in [development](development.md). PostgreSQL/process/filesystem assertions are not Go race-detector coverage; `--race` applies to Go scenarios.

## Remaining gates

P03.04.1 remains open. The encrypted bundle uses local disposable keys; source/working files remain plaintext, without managed storage encryption/key separation, independently protected manifest/WAL-witness custody, remote archive storage, retention/legal holds or production RTO/RPO acceptance. Local native failures cover missing/corrupt required WAL only; other recovery target modes, missing-base/WAL-range cases and infrastructure faults remain untested. It does not prove node failover, replica fencing, promotion safety, actual operator procedures or production availability. Existing logical payment/case restore drills remain separate.

All named representatives/reviewers and launch/stop authorities remain pending. No frontend, real data, live routing, enforcement, production configuration or existing PostgreSQL service is changed.
