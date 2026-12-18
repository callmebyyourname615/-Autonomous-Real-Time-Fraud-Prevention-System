# Failure handling and recovery drills

<a id="failure-handling"></a>

## Synthetic payment failure handling

P07.04.1 is implemented only for the isolated `MockHandler`. The deployed gateway does not register it. These settings are test budgets, not member-bank policy or production approval. Real routing and enforcement remain disabled.

### Admission and deadlines

Each handler admits at most 128 active requests to `POST /sandbox/transfers`. There is no waiting queue. Admission happens before reading the body, verifying signatures or touching the database. When full, the handler returns unsigned HTTP 503 (`Synthetic handler busy`) without a decision or core dispatch. It expires the unread input deadline so HTTP/1 cleanup cannot wait for that body. A permit is released on every handler exit, including authentication, database and signing failures.

The body limit is 8192 bytes with a two-second read deadline. The existing operation context is bounded to five seconds; the mock core client defaults to two seconds when its supplied timeout is unset. Outcome persistence gets a separate two-second context so caller disconnection does not discard post-dispatch uncertainty. Unsupported body-deadline control fails closed. These limits do not bound TLS handshakes, headers, connections, a blocking custom signer or total distributed concurrency; hosting limits and real stage allocation remain pending.

### Mock core circuit

One in-memory circuit belongs to each handler. Three consecutive ambiguous core outcomes open it for 30 seconds. Transport errors, non-200 responses and missing/invalid/oversize outcome bodies count as ambiguous. A verified transport response containing known `SUCCESS` or `FAILED` resets the failure count; a financial decline is not a dependency outage. If the operation context was canceled or expired, it contributes no circuit health result. It still leaves the dispatched intent uncertain under the existing persistence/reconciliation rules.

The gate runs after the durable decision and before `READY -> SENDING`. While open, requests retain their original decision and remain unclaimed. Their existing signed HTTP 202 response reports `READY`, never success. A retry can later claim that same intent when the circuit permits it. There is no background financial resend or new retry endpoint.

At the 30-second boundary, exactly one request can probe the core. Other requests remain pending. A healthy probe closes the circuit; an ambiguous probe opens it for another 30 seconds. If no dispatch occurs, its unused probe permit is released. Generation checks prevent late completions from an older circuit state from closing a newer open circuit. In-flight requests already claimed before the circuit opens may still complete.

`BLOCKED`, `SENDING` and `UNKNOWN` never acquire a new dispatch claim through this gate. Signing failure does not remove a block. UNKNOWN and stalled SENDING still require authoritative reconciliation, including when the core recovers. The circuit resets on handler restart and is not shared across replicas; database claims remain the dispatch authority. Distributed limits and durable control policy require the actual topology and owners.

### Observable behavior

The existing fixed-label metrics include `stage="admission"` and `stage="core_circuit"` for duration/count/error observations. Rejected admission and denied circuit gates count as stage errors. No account, member, request, payload or error string becomes a label. A stage observation is not a TPS target or a capacity benchmark.

| Condition | Response / durable effect |
|---|---|
| Full local admission | Unsigned 503, no request or dispatch |
| Slow / oversized input | Unsigned 408 / 413 before authentication or counting |
| Core circuit open / probe already active / member dispatch paused | Signed 202 with original READY decision, no new claim or dispatch |
| Ambiguous dispatched outcome | Signed 202 UNKNOWN when persistence/signing succeed; never automatically resend |
| Known core decline | Signed 200 FAILED, healthy core observation |
| Persisted block during signer outage | Unsigned 503; retry returns the same signed BLOCKED decision after signer recovery |

Authentication, exact request/response signing, examples and the complete status table are in [the mock contract](../runtime/payments.md#mock-payments). The circuit adds no API fields or production mode.

### Verification and remaining work

Run the native disposable-cluster harness:

```sh
python -m tests.integration.migrations --pg-bin /path/to/postgresql/bin --race
```

Its `failures` scenario uses a fresh password-protected PostgreSQL cluster, a restricted writer, real TLS and generated RSA keys. A two-slot test admission limit makes overload reproducible. It checks slow bodies occupying both slots, rejection before persistence, released permits, three ambiguous outcomes, open/half-open recovery, one probe, original decision reuse, known declines, caller cancellation and a signer outage during a block. It also disables only its isolated writer login and terminates that login's sessions, then verifies recovery; holds a request-table lock until the five-second operation deadline; and blocks event writes after a core receipt until the two-second outcome deadline. The failed decision leaves no record/dispatch. The failed outcome leaves SENDING with only the original decision event/outbox row; a retry does not resend, and explicit receipt-backed fixture reconciliation later resolves it. These are login/write-blocking failures, not a stopped database or HA exercise. With the later [member pause/drain/resume drill](../runtime/payments.md#dispatch-pause), the combined fixture retained 23 decisions, 43 matching events/outbox rows and 20 authenticated mock-core receipts. Unit race tests check stale completions, consecutive-failure resets, boundary timing and 64 concurrent probe attempts. The normal clean-install flow remains separately tested with the default 128 slots.

P07.04.1 remains open. Actual Redis/model runtimes, database process/network outage and fencing behavior, managed signers, approved member responses, stage/queue budgets, replica coordination and Security/SRE/Switch acceptance are pending. This fixture neither enables a production fallback nor proves node/database failover or throughput.

<a id="process-recovery"></a>

## Synthetic process-loss recovery — P03.02.3

`python -m tests.integration.migrations --pg-bin /path/to/postgresql/bin --race` includes a separate fresh cluster for process-loss tests. The parent test launches the compiled Go test executable as a child, waits for a deterministic database/application checkpoint, terminates the actual process, waits for its database sessions to disappear, then launches another process for the same payment intent. Both processes perform store operations with independently authenticated restricted writer logins.

### Checkpoints and results

| Termination point | Durable state at termination | Restart behavior |
|---|---|---|
| Before decision transaction commits | Parent holds an outbox table lock; PostgreSQL reports the child's actual INSERT waiting inside `Store.Decide`; request/event writes are uncommitted | Termination and lock release roll back the transaction. Restart creates one effective decision and sends exactly once |
| After decision commit, before claim | READY decision plus matching event/outbox row | Restart reuses that decision, claims once, sends once and records SUCCESS |
| After dispatch claim, before HTTP | SENDING; no mock core receipt | Restart does not resend. Fixture reconciliation records UNKNOWN; absence of a receipt is not automatically treated as success or permission to retry |
| After mock core HTTP receipt, before outcome persistence | SENDING; one surviving mock receipt | Restart does not resend. Fixture reconciliation appends UNKNOWN, then confirms SUCCESS using the surviving mock receipt |

Four processes are killed and four replacements are started in sequence. Each intent retains one effective decision and matching event/outbox history. Existing decision JSON, fingerprint, original bytes/signature marker, observation timestamp and request identity remain unchanged. The core receives the stored original bytes. Explicit checks read the final reconciled states; method return values alone are not treated as proof of persistence.

### Scope and limits

This fixture uses the current store and a TLS mock core on literal loopback, with the parent's test certificate as its sole trust anchor and redirects disabled. The parent survives child termination and retains mock receipts in memory. It never contacts a real bank or payment system. Rows use synthetic inputs and placeholder signature bytes because this scenario tests database/dispatch recovery; separate clean-install tests cover actual test-key RSA request/response authentication.

The child retains a bootstrap connection only for isolated-cluster validation and ephemeral login provisioning. All decision, claim and outcome operations use the restricted writer connection. The parent administrator injects the table lock and checks database state. There is no production crash hook or payment endpoint added by this test.

Process termination is not equivalent to losing the database, a host, an availability zone or the mock core. This does not validate split-brain fencing, PostgreSQL failover/PITR, loss of receipt authority, real reconciliation/ISO protocols or production signing. The two HTTP handler instances in the original 100-retry test still share one process; the process-loss scenario is additional evidence with four separate restart sequences, not a 100-process capacity or availability test.

Production P01 identity/state/reconciliation contracts and DBA/Switch acceptance remain pending. Keep P03.02.1–3 and P03.02 DONE open. No task here authorizes automatically resending UNKNOWN/SENDING requests, live routing or enforcement.

<a id="restore-drill"></a>

## Isolated logical restore drill — P03.04.1 partial evidence

The `restore` scenario in `tests/integration/migrations.py` uses a new disposable loopback cluster. It seeds three synthetic requests (SUCCESS, UNKNOWN and BLOCKED), five events/outbox records, two local receipts, one review and one replay row. Inputs are storage fixtures with placeholder signature bytes, not authenticated bank requests. No real data or private signing keys enter the dump.

The harness creates a custom-format `pg_dump` of `sandbox`, records SHA-256, and verifies it before restore. A changed copy is rejected by the drill's checksum gate. It then writes a new source intent after the backup, creates a new database named `lmps_restore` (creation fails instead of reusing an existing target), and runs native `pg_restore` there. No live database is overwritten and no schema downgrade is performed.

The restored database is checked against all six original table snapshots, including original byte fields, request states, events, outbox metadata, receipts and review history. Table/view ownership and default privileges are compared. Member-filtered reads still return the correct cohorts; raw payload access by member roles and decision edits by the writer remain denied. UNKNOWN remains UNKNOWN.

A schema-only dump does not establish the target database's CONNECT/TEMP/CREATE policy or global default-function privileges. The fixture explicitly reapplies the restricted database grants, public-schema CREATE restriction and migrator's private function defaults before checking them. Production recovery must similarly verify environment/database policy, not assume a data restore recreates every security boundary.

### Observed result and recovery-point impact

Local PostgreSQL 18.7/Windows run: a 23,019-byte dump restored in approximately 0.469 seconds. The artifact `artifacts/restore-report.json` records the actual checksum, duration and assertions; later runs may differ. These are local fixture measurements, not production RTO/RPO targets.

The restored copy has three requests and five matching events/outbox rows. The source has four requests because `SIM-RESTORE-LATE` was committed after the backup. That missing intent is explicitly listed in the report. The drill demonstrates snapshot recovery-point impact; it does not authorize treating a missing restored record as permission to send a payment again. Reconcile missing or uncertain intents against approved authoritative sources before any retry.

### Pending requirements

The dump is plaintext synthetic test material inside the harness's temporary directory and is deleted with its cluster. This does not implement encrypted production storage/backups, managed key separation, WAL archive/PITR, replication recovery, legal-hold retention or loss of a node/region. No real approver or recovery owner is appointed. P03.04.1 remains open until those requirements and recovery acceptance are satisfied.

Reproduce using `python -m tests.integration.migrations --pg-bin /path/to/postgresql/bin --race`; the race detector applies to Go scenarios, while this drill exercises native PostgreSQL tools and SQL checks. No live routing, enforcement, staff notification or frontend behavior is changed.

<a id="pitr-drill"></a>

## Isolated physical backup and WAL recovery drill

P03.04.1 now has an independent physical/WAL recovery fixture in `tests/integration/pitr.py`, the `pitr` scenario of `tests/integration/migrations.py`. It uses newly initialized loopback clusters, synthetic SQL storage fixtures and temporary files owned by the harness. No application registers a payment route or uses these callbacks in deployment.

The positive recovery now uses an [authenticated encrypted backup bundle](recovery.md#encrypted-backup-drill): the base, archive and checksum witnesses are encrypted with a separate disposable key, decrypted/authenticated and reverified before recovery. Original plaintext source files remain in the disposable fixture; this does not enable filesystem/storage encryption.

PostgreSQL supports restoring a base backup with archived WAL to a named recovery target. This fixture uses `SIM-PITR-CHECKPOINT`, `recovery.signal` and a pause action so the result can be inspected without becoming a writable primary. See the [PostgreSQL 18 PITR procedure](https://www.postgresql.org/docs/18/continuous-archiving.html) and [recovery settings](https://www.postgresql.org/docs/18/runtime-config-wal.html).

### Backup and recovery sequence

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

### Archive callback safeguards

`tests/support/wal_transfer.py` accepts only a marked `artifacts/migration-*` root directly beneath this workspace's ignored artifacts directory. It rejects symlinked/escaping directories and files, invalid WAL/history names, arbitrary source paths and restore destinations outside the recovered `pg_wal` scratch area.

Archive copies are staged, synchronized, rehashed and published without overwriting an existing archive name. Repeating the same content is accepted; conflicting content or checksum witnesses are refused. Restore checks the archive against the separately stored checksum witness and checks staged bytes again before replacing a validated PostgreSQL scratch file. A receipt records which archived segment was actually supplied. Missing files return failure as PostgreSQL expects when probing unavailable history/WAL; failure never fabricates a segment.

Seven unit tests passed for repeated copy/restore, conflicting archive bytes, checksum corruption, corruption during copying, missing archive, path/name/root ownership, bounded CLI names and symlink rejection. Missing-file diagnostics identify only validated WAL/history names; invalid names are replaced with INVALID so caller-controlled line breaks are not echoed. PostgreSQL's normal absent-history probes also produce these diagnostics. The symlink case explicitly skips if a platform cannot create test symlinks; it passed on this workstation. Directory/witness custody is a local fixture assumption, not managed immutable storage. Interrupted/corrupt witnesses fail closed and need investigation rather than silent replacement.

Windows callback commands intentionally accept only a conservative plain path character set. This workstation supports it. Other Windows workspace paths fail before callbacks are configured; a managed callback executable/service would be needed to broaden that support. Unix commands use shell-quoted arguments. The fixture never builds destructive shell commands or follows caller-supplied database URLs.

### Measured result and reproduction

The targeted PostgreSQL 18.7 run passed. The recovered instance held two requests, three events and three outbox rows, with the original review/receipt history. The source held three requests; `SIM-PITR-LATE` was absent from recovery. UNKNOWN remained UNKNOWN and BLOCKED remained blocked. Replay was paused, writes were denied, no primary connection was configured and the target listened only on loopback.

Both missing/corrupt required-WAL native attempts also passed. PostgreSQL briefly announced read-only readiness before terminating; pg_ctl returned success at that transient stage in both runs. The harness therefore checks terminal process state and specific diagnostics rather than treating its startup return code as the recovery outcome. It rejects target-reached, promotion and writable-readiness logs and confirms SQL is unavailable after shutdown; it does not claim an observed SQL write-denial SQLSTATE for these negative attempts. The [PostgreSQL recovery target documentation](https://www.postgresql.org/docs/18/runtime-config-wal.html#RUNTIME-CONFIG-WAL-RECOVERY-TARGET) specifies fatal shutdown when archive recovery ends before a configured target.

The ignored `artifacts/pitr-report.json` contains encryption/key-separation and failed-decryption assertions, the retained manifest digest, restore LSN, archived segments actually used, counts, read-only assertions, per-fault diagnostics/startup status/terminal shutdown and cleanup, and local durations. Publication happens only after the positive recovered instance is stopped and both negative attempts succeed. Durations are not accepted production RTO measurements. The recovered instances are stopped without promotion; snapshots/archives/base copies and random fixture credentials are removed by the harness.

```sh
python -m unittest discover -s tests -p test_wal_transfer.py -v
python -m tests.integration.migrations --pg-bin /path/to/postgresql/bin --race
```

The full harness now has nine independent scenarios. PITR requires the pinned Node runtime on PATH plus pg_basebackup, pg_verifybackup and pg_waldump alongside the existing native tools. Workstation Node/LLVM paths are in [development](../development/guide.md#development). PostgreSQL/process/filesystem assertions are not Go race-detector coverage; `--race` applies to Go scenarios.

### Remaining gates

P03.04.1 remains open. The encrypted bundle uses local disposable keys; source/working files remain plaintext, without managed storage encryption/key separation, independently protected manifest/WAL-witness custody, remote archive storage, retention/legal holds or production RTO/RPO acceptance. Local native failures cover missing/corrupt required WAL only; other recovery target modes, missing-base/WAL-range cases and infrastructure faults remain untested. It does not prove node failover, replica fencing, promotion safety, actual operator procedures or production availability. Existing logical payment/case restore drills remain separate.

All named representatives/reviewers and launch/stop authorities remain pending. No frontend, real data, live routing, enforcement, production configuration or existing PostgreSQL service is changed.

<a id="encrypted-backup-drill"></a>

## Isolated encrypted backup recovery drill

P03.04.1 now exercises recovery from an encrypted synthetic physical backup and WAL bundle. `tests/support/backup_encryption.py` packages the verified base, archived WAL and its checksum witnesses; `tests/support/backup_crypto.cjs` uses the existing Node runtime's built-in AES-256-GCM. The `pitr` scenario authenticates, decrypts and verifies the bundle before starting a fresh loopback recovery instance. Existing snapshot, privilege, UNKNOWN, named-point and missing/corrupt-WAL assertions remain in place. No application imports the helper or exposes an encryption/restore endpoint.

### Scope and sequence

1. Take and verify the physical base backup and archive the named restore-point WAL using the [PITR fixture](recovery.md#pitr-drill). Package only `base`, `archive` and `wal-digests` into a gzip tar file. Reject source symlinks and retain the plaintext archive digest outside the bundle.
2. Generate a fresh 32-byte key with Python secrets in a separate disposable directory outside the entire source fixture root. Request mode 0600 for key files. Key bytes never enter the bundle, command arguments, report or log. Windows chmod is not proof of an accepted Windows DACL or managed key policy.
3. Encrypt with a fresh random 12-byte nonce, a 16-byte authentication tag and a fixed synthetic version header authenticated as additional data. This is a small test-only envelope containing header, nonce, tag and ciphertext; it is not a deployed backup format, key service or custom cipher implementation. No crypto dependency was added.
4. Retain the encrypted-file digest separately and remove the intermediate plaintext tar. Attempt decryption with changed ciphertext, another random key and a missing key. Each must fail without creating a plaintext destination or starting a recovery process. Intact decryption must subsequently succeed; the original encrypted file must remain unchanged.
5. Keep decipher output in memory until authentication completes. Write an exclusive staging file, synchronize it and publish through a non-overwriting hard link. Remove only staging created by this invocation. An existing destination or staging-name collision is preserved. The [Node crypto documentation](https://nodejs.org/docs/latest-v24.x/api/crypto.html#decipherfinaloutputencoding) explains why decrypted update bytes must not be accepted before final authentication.
6. Require the decrypted tar to match the independently retained plaintext digest. Validate all entries before creating the extraction destination: only files/directories in the three expected roots, canonical relative names, no traversal, aliases, links, devices, duplicates or Windows drive syntax. Apply Python's data extraction filter as well. Limits are 128 MiB per crypto input plus envelope overhead, 256 MiB of expanded entries and 10,000 entries. This bounded in-memory design is for fixtures only.
7. Remove the decrypted tar and disposable key directory. Run native pg_verifybackup on the decrypted base and require the original manifest digest. Create a separate newly owned recovery root using only the decrypted base/archive/witnesses, omit bundled WAL and recover through its own checked archive callbacks. The source cluster and original archives remain available for unchanged-data assertions.
8. Verify the named point, full six-table snapshots, two requests/three events/outbox, UNKNOWN/review/notice retention, later-request absence, identity, member filtering and SQL write denial. Stop without promotion and remove its owned root. Retain the existing native missing/corrupt required-WAL failure attempts, then let the outer harness stop and remove its source and remaining temporary files.

### Verification and reproduction

Seven real-crypto/filesystem tests cover fresh nonces, exact binary round-trip, header/nonce/tag/payload changes, truncation/appended bytes, wrong/missing/invalid-length keys, input limits/types, symlinks, invalid modes, destination preservation, staging-name collisions, witness mismatch, unsafe extraction and interrupted publication. Symlink tests explicitly skip where the platform denies fixture symlink creation; they passed here.

```sh
python -m unittest discover -s tests -p test_backup_encryption.py -v
python -m tests.integration.migrations --pg-bin /path/to/postgresql/bin --race
```

Use the pinned Node version on PATH for both commands, including the standalone PITR scenario. The normal `scripts/dev.py test` command automatically discovers the new Python tests; no extra test runner was added. The full native harness still has nine scenarios. Go race checks apply to Go scenarios, not AES, filesystem or SQL assertions.

The ignored `artifacts/pitr-report.json` records encryption algorithm/tag size, retained digests, key separation/removal, three rejected decryption cases, authenticated plaintext publication and decrypted recovery-root cleanup alongside the existing PITR results. No secret key is retained in the report.

### Interrupted publication drills

Two tests preload fault shims into newly spawned Node children; the helper itself has no fault flags or extra production paths. Twelve cases cover encryption and decryption, failures during a real seven-byte staging write, file synchronization and publication, with both absent and already valid destinations. Checkpoint receipts prove that the intended operation ran. Handled errors return the fixed refusal, remove their own staging, preserve existing destination bytes and leave the key/source/original ciphertext unchanged. Retry after a failed new publication succeeds and its contents verify.

Six additional cases actually terminate the owned child using its Popen handle: after a partial write, after file synchronization before publication, and after the hard link before staging cleanup, in both directions. Tests wait for a bounded checkpoint and reap only that child, including on assertion failure. Before publication, the final destination is absent; truncated ciphertext cannot decrypt and partial plaintext fails its retained witness before extraction can create a restore directory. Complete synchronized staging is still unpublished and is not automatically selected as a backup.

After publication, a killed process can leave a complete valid destination despite a nonzero exit status. The test verifies the encrypted output by decryption, or the decrypted output by exact bytes, preserves it on a repeated write, and confirms that removing the owned staging hard link leaves the destination intact. Abrupt termination does not execute the child's finally block, so the parent validates the orphan's directory/symlink state before unlinking only that staging file. After pre-publication cleanup, a fresh attempt succeeds. No recovery process is started for a rejected partial file.

These tests exercise process loss and injected I/O exceptions on a running host. They do not demonstrate power-loss durability, directory-entry persistence after host failure, disk-full behavior of the target infrastructure or a general orphan-recovery service. Abrupt decryption can leave authenticated working plaintext in protected staging until owned cleanup; file removal is not secure erasure. No blanket staging scan/deletion or automatic promotion was added.

### Remaining gates

P03.04.1 remains unchecked. Encryption applies to a disposable bundle only: the source database, original base/archive, decrypted working copy, process memory and underlying filesystem are not encrypted by this change. Local key/witness separation is not KMS/HSM, independently controlled custody, ACL acceptance, WORM, offsite retention, key rotation or disaster key recovery. Cleanup removes files; it is not a secure-erasure guarantee. Production storage encryption, approved recovery targets/RTO/RPO, HA/fencing, operator procedures and Security/DBA/SRE acceptance remain pending. The owner retains the frontend; live routing and enforcement stay disabled.
