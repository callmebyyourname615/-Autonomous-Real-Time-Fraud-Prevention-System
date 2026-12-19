# Owned local core operation

Explicit [credential/certificate rotation](credential-rotation.md) operates on stopped owned roots with a retained configuration witness. Pending rotation journals fence ordinary operations until verified recovery completes.

[Controlled database upgrades](database-upgrade.md) use the admin-only ledger created for fresh owned roots, a verified signed target and a fresh encrypted backup. Earlier roots without a recorded baseline are refused. Pending upgrade journals also fence ordinary operations.

[Runtime health and shutdown](runtime-health.md) continuously checks capable owned processes, reports dependency degradation and uses supervised stdin for bounded Go draining on Windows and POSIX. Three failed health passes stop the runtime; they never trigger payment retry or automatic restart.

[Portable dispatch-history export](dispatch-audit.md) captures complete bounded signed status pages for offline verification with independently retained manifest/key witnesses. It is read-only audit evidence and supplies no production authority.

CR14 synthetic engineering verification is complete; see the [retained evidence](../evidence/core-cr12-14-2026-12-18.md) and current Plan handoff for exact scope and remaining production gates. These commands operate synthetic loopback services only. They do not authorize real data, target environments, deployment, enforcement or recovery promotion.

`scripts/core_ops.py` reuses the existing Go core, Nest case backend, SQL domains, outcome/catalog CLIs, migration checksum preflight, signed release implementation and authenticated encryption helper. It never adopts or migrates an existing cluster. An operator root must be a new `artifacts/core-*` directory without symlink/junction ancestors. Later operations validate its saved system identifier and PostgreSQL data directory. An operating-system file lock prevents overlapping managed operations and releases automatically when the process exits. A running cluster is refused rather than stopped or reused.

Select pinned Python 3.14.11, Node 24.24.0, Go 1.26.12 and local PostgreSQL 18 tooling. Install `requirements-ai.txt` in the selected Python environment. Provisioning also needs current OpenSSL with RSA/PKIX certificate support. Use the private tool paths documented in HANDOFF on Windows; do not replace global tools. Real managed database transport, signing/key custody, Windows ACL acceptance, recovery targets and receiving owners remain pending.

## Provision and run

Start an independently owned HTTPS mock on literal `127.0.0.1` with its own certificate, using the existing [mock contract](../runtime/payments.md). Provision refuses plaintext, hostnames, non-loopback endpoints, credentials, query/fragment values and unsupported paths. It copies only the explicitly supplied mock certificate. Nothing connects to LMPSCore.

```sh
python -B scripts/core_ops.py provision --root artifacts/core-demo --pg-bin POSTGRESQL_BIN --mock-url https://127.0.0.1:18443 --mock-certificate artifacts/mock/core.crt
```

The command creates an owned SCRAM cluster on an allocated loopback port, verifies all SQL migration checksums before startup, initializes `fraud_sandbox`/`fraud_cases`, and provisions separate core writer/publisher/sink/reconciler, case actor/notice, member outcome, builder, trainer and evaluator logins. It also provisions separate synthetic stop/resume signing keys and database logins for each mock member, with READ plus only the corresponding PAUSE or RESUME capability. It generates disposable RSA identities and one-day loopback certificates. Principal expiry is one day; no automatic renewal or production identity is implied. Partial initialization is retained for diagnosis; use a fresh root after failure. Migrations never run on service startup.

Provision prints only synthetic mode, root, port, OFF policy and `configuration_sha256`. Retain that digest independently. Credentials and test keys remain under the private root and never enter a release bundle or Git. POSIX roots/files use private modes; Windows chmod is not proof of a reviewed ACL policy. Private profile JSON must stay local and protected.

Create and verify a schema-3 release through the existing [release tool](releases.md), with an external trusted key, exact clean commit and independently retained manifest digest. New releases contain gateway/worker/signer binaries and Go inventories, compiled API and its locked runtime archive, Python AI sources and pinned platform packages/inventory, SQL/checksum manifest, configuration template and operator scripts. Explicit core bindings supplement the older replay bindings. No frontend is built or copied. Schema-1/2 verification remains available for historical evidence, but the complete operator requires schema 3.

```sh
python -B scripts/core_ops.py run --root artifacts/core-demo --bundle artifacts/releases/approved-local-build --public artifacts/release.pub --sha256 RETAINED_RELEASE_DIGEST --configuration-sha256 RETAINED_CONFIGURATION_DIGEST
```

Run verifies signature/inventory/digests, binds the private configuration, checks pinned Node and free loopback ports, extracts the signed API dependencies into a new bounded owned stage, and starts only that root's PostgreSQL, case API, gateway and independent notification worker. Fresh roots require the `synthetic-independent-outbox-v1` release capability and reserve worker TLS port 18082. The case child receives case URLs/configuration; the gateway receives writer/reconciler/control URLs; the worker receives only publisher/sink URLs. None receives outcome/training/evaluator credentials. Legacy roots retain embedded publishing unless explicitly configured for the independent worker. This does not establish separate OS identities or managed key custody. Signed policy fields are refused: operator mode stays OFF. Startup emits STARTING and then READY only after authenticated TLS readiness checks succeed; the bounded startup failure stops its owned children and database. Case-mode readiness uses the existing case database/actor checks instead of depending on replay. See [worker operation](notification-worker.md).

Ctrl+C unwinds the supervisor, stops its own child handles, stops its own cluster and removes its own runtime stage. It never kills by process name or adopts a saved PID. A hard termination of the supervisor or host is outside graceful cleanup; a still-running root fails subsequent operations with a busy/running error and requires investigation. Startup never resends SENDING/UNKNOWN. Actual fencing, host failover and fleet orchestration remain open plan requirements.

```sh
# The managed supervisor must be stopped first.
python -B scripts/core_ops.py inspect --root artifacts/core-demo
```

Inspection starts the stopped owned cluster with read-only defaults, verifies identity, reports its synthetic database inventory, then stops it. It does not change financial records.

## Dispatch control

New roots require the signed release capability `synthetic-durable-dispatch-v1`, including both control migrations and guides. Legacy releases without it remain verifiable as historical evidence. A control-enabled root refuses such an older runtime before service startup. An older profile that was explicitly migrated is also checked against the actual owned database schema before any child starts. There is no automatic downgrade or pause deletion. Only roll back to another control-aware runtime against retained data and an explicitly witnessed compatible configuration; no prior production approval is implied.

While the managed supervisor is running, use its independently retained configuration witness and generated actor IDs. The CLI reads witnessed private identity files, uses the pinned loopback TLS peer, verifies the gateway response signature and exact current request digest, checks scope/receipt/cursor bindings and checks configuration drift before returning metadata. It does not acquire the supervisor's exclusive operation lock, start a database, update a table directly, choose an arbitrary endpoint or activate a policy. Restored roots are refused, including STATUS, so copied recovery credentials cannot accidentally address the source runtime.

```sh
python -B scripts/core_ops.py dispatch --root artifacts/core-demo --configuration-sha256 RETAINED_CONFIGURATION_DIGEST --actor SIM-DISPATCH-STOP-A --member SIM-BANK-A --action STATUS
python -B scripts/core_ops.py dispatch --root artifacts/core-demo --configuration-sha256 RETAINED_CONFIGURATION_DIGEST --actor SIM-DISPATCH-STOP-A --member SIM-BANK-A --action PAUSE --operation-id SIM-STOP-001 --expected-revision 0 --reason SIM-INCIDENT-001
python -B scripts/core_ops.py dispatch --root artifacts/core-demo --configuration-sha256 RETAINED_CONFIGURATION_DIGEST --actor SIM-DISPATCH-RESUME-A --member SIM-BANK-A --action RESUME --operation-id SIM-RESUME-001 --expected-revision 1 --reason SIM-REVIEWED-001
```

Replace example revisions with observed state. Never advance an operation ID/revision automatically after a lost acknowledgement: retry the original intent and ID, with a fresh transport timestamp generated by the CLI. Receipt metadata remains historical and `control` shows current state. RESUME does not send READY work; already claimed work can drain after PAUSE. SENDING/UNKNOWN are not resent. For paginated STATUS, pass `--after-revision` from `nextRevision` and retain the first `historyThroughRevision` using `--through-revision` until that audit window is exhausted. Honor per-state backlog truncation flags. See the [API contract](../api/dispatch-control.md) for exact semantics and errors.

The CLI emits verified metadata, not an independently portable signed approval package. It removes its owned private request/response stage after each call. Error codes include the API's sanitized DISPATCH codes plus CORE_CONTROL_INVALID, CORE_CONTROL_IDENTITY_INVALID, CORE_CONTROL_UNAVAILABLE, CORE_CONTROL_RESPONSE_LIMIT, CORE_CONTROL_SIGNATURE_INVALID, CORE_CONTROL_RESPONSE_BINDING_INVALID, the existing configuration-witness error and RESTORED_CORE_IS_READ_ONLY. Signature/binding/transport failures can follow a committed command; reconcile with the original operation and a trusted STATUS call. Actual managed custody, authority appointments, durable fleet deployment/fencing and target acceptance remain pending.

## Back up and restore

Generate a separate random 32-byte encryption key in a protected directory outside both the operator root and backup directory. Keep it and the independently retained ciphertext digest separately from the encrypted backup. The backup contains every database/role, financial evidence, outbox/receipt/reconciliation history, outcome revisions/quarantine, frozen datasets, case audit and local runtime identities/credentials. Treat the complete encrypted backup as sensitive even though this workflow is synthetic.

```sh
python -B scripts/core_ops.py backup --root artifacts/core-demo --output artifacts/backup-demo --key artifacts/backup-vault/backup.key
python -B scripts/core_ops.py restore --root artifacts/core-restored-demo --encrypted artifacts/backup-demo/backup.encrypted --key artifacts/backup-vault/backup.key --sha256 RETAINED_CIPHERTEXT_DIGEST --pg-bin POSTGRESQL_BIN
```

Backup requires the managed supervisor to be stopped, excludes competing clients, takes a physical whole-cluster backup with streamed WAL, and runs PostgreSQL's native backup verifier. The shared Node AES-256-GCM envelope authenticates all ciphertext before publishing decrypted plaintext and never overwrites a destination. The receipt/returned SHA-256 is a witness to retain independently, not a replacement for protected custody.

Restore checks the externally retained ciphertext digest, authenticates/decrypts, validates every tar entry before extraction, and verifies the native base manifest before creating a destination root. It rejects traversal, duplicates, links, special files, unexpected roots and oversized archives. It allocates a new local port, retains original credentials/scopes/history and starts only isolated standby recovery with no upstream connection or archive command. PostgreSQL recovery enforces read-only behavior; changing a session default cannot enable writes. The operator refuses to run or back up a restored writer, and provides no promotion operation. Source records and configuration stay separate and unchanged. A retained backup represents its recovery point; later source writes are not silently recreated.

Current conservative bounds are 128 MiB for the encrypted envelope's in-memory plaintext, 10,000 tar entries/512 MiB extracted data, and 10,000 API archive entries/256 MiB extracted runtime. PostgreSQL commands, SQL, locks and child shutdown also have deadlines. Larger authorized workloads need an approved streaming/capacity design; these are enforced synthetic limits, not production SLO/RTO/RPO evidence.

## Rollback and errors

Retain the previous verified schema-3 bundle and its independent manifest witness, plus the prior local configuration and its witness. Stop the managed supervisor, select that bundle/configuration explicitly and run against the same retained owned database. A database with durable controls requires a control-aware rollback release; pre-control bundles are refused. Binary/configuration rollback never runs down-migrations or restores an older database over newer evidence. Incompatible or tampered candidates must fail verification before startup. The older simulation `activate` pointer remains a separate verification aid and does not control running services. Whole-cluster backups include control principals, state and immutable command evidence; standby restores retain pauses and cannot be used for operator commands or runtime promotion.

Packaged outcome/catalog commands use the retained runtime: set `PYTHONPATH` to the bundle's `python-runtime` and run the selected script with `python -B`. Disable bytecode writes to preserve signed bundle contents. Use the separately provisioned outcome environment variable and the [catalog role contract](../data/catalog.md); keep signing trust outside the database and release candidate. A snapshot in standby can serve already frozen datasets but cannot publish a new one.

CLI errors return nonzero with one sanitized JSON `code`, excluding database URLs, passwords, key bytes and tool output. Codes include `INVALID_CORE_ROOT`, `INVALID_CORE_PROFILE`, `CORE_OPERATION_BUSY`, `CORE_DATABASE_ALREADY_RUNNING`, `CORE_DATABASE_IDENTITY_MISMATCH`, `CORE_CONFIGURATION_WITNESS_MISMATCH`, `CORE_POLICY_MUST_REMAIN_OFF`, `COMPLETE_CORE_RELEASE_REQUIRED`, `CORE_STARTUP_UNAVAILABLE`, `CORE_PROCESS_EXITED`, `CORE_TOOL_FAILED`, `BACKUP_WITNESS_MISMATCH`, `BACKUP_KEY_MUST_BE_EXTERNAL`, `UNSAFE_CORE_BACKUP_ENTRY`, `UNSAFE_CORE_RUNTIME_ENTRY`, `RESTORED_CORE_IS_READ_ONLY`, limit/tool-version errors and `CORE_OPERATION_FAILED`. A failed command is not evidence that all cleanup or recovery has completed; inspect the owned log and current Plan handoff before resuming.
