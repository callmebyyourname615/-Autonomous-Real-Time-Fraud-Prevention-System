# Case storage, audit and recovery

<a id="case-storage"></a>

## Durable synthetic case storage experiment

P08.03.2 now has a PostgreSQL prototype in `database/experiments/cases.sql`. It is a separate `case_lab` experiment, outside the payment startup migrations and the payment schema. The native disposable-cluster harness installs it in its `cases`, `case-runtime` and `linkage` scenarios. The optional CR10 Nest runtime now registers signed case operations over these same functions after explicit fresh-database provisioning. The existing [TypeScript case domain](../api/cases.md#cases) remains the in-memory reference; no PostgreSQL driver or production identity integration is added; the thin adapter uses bounded psql processes.

### Stored data and transaction boundaries

| Table | Key | Purpose |
|---|---|---|
| `actors` | Database login | Administrator-provisioned synthetic subject, member, role and expiry |
| `evidence` | Member, evidence ID | Synthetic REQUEST/ACCOUNT registry, provisioned by the test administrator |
| `cases` | Member, case ID | Current state, assignee and expected revision |
| `links` | Member, case ID, evidence ID | Member-complete foreign keys to case and evidence |
| `events` | Member, case ID, revision | Actor, UTC time, operation/reason and before/after fields |
| `notice_cases` | Member, request ID; unique member/case ID | Durable mapping from a committed request notice to one case |
| `notice_receipts` | Member, event ID | Notice metadata, request/case mapping, exact signed payload/signature, actor and receipt time |

Every successful creation, lifecycle change or evidence link runs inside the caller's database transaction. An existing case is locked before checking its expected revision. The state/revision, links and history event change atomically. A deferred foreign key requires the current revision to have a corresponding event at commit; events also reference their case. Ordinary clients cannot update or delete these tables. CR11 consumes eligible notices with a separate lmps_case_consumer permission group; it can execute only consumer readiness and consume_notice. Its transaction creates the mapping, evidence, case/audit and signed receipt atomically, or appends a deduplicated receipt to the existing mapping. Notice ingestion never changes an existing case lifecycle/revision. See [notification authentication and recovery](../runtime/notifications.md#signed-case-delivery-cr11). A stale revision returns `VERSION_CONFLICT`, with no automatic retry or duplicate event.

The prototype supports OPEN → ASSIGNED → INVESTIGATING → RESOLVED → REOPENED → ASSIGNED under the reference's conservative role/assignee rules. Evidence is limited to known references in the authenticated member; a new case requires a REQUEST. Both an individual supplied batch and the combined link set are bounded to 50 references. A resolved case cannot gain evidence until reopened. Case resolution neither changes a financial outcome nor creates a verified fraud label.

Nested field/history reads share one statement snapshot. A concurrent reader must see one committed revision with matching fields and history. Ordering uses revision; stored timestamps do not establish causal order across cases. Event timestamps retain PostgreSQL precision in storage and are displayed as UTC milliseconds to match the reference shape.

### Authentication and least privilege

`lmps_case_owner` is a NOLOGIN, non-superuser owner. `lmps_case_client` is a NOLOGIN runtime permission group. Independent SCRAM-authenticated test logins inherit that group and receive only schema usage and execution of `write_case`, `read_case`, `list_cases` and the [scoped audit-export operation](cases.md#case-audit) `export_case`. They receive no raw table, internal helper, payment table, schema creation or TEMP access. Default function/table privileges also protect future objects created by the owner.

The administrator binds each test login to a synthetic actor. Entry functions use `session_user`; there is no actor, member or role argument. GUC claims and `SET ROLE lmps_case_client` cannot select a different tenant or supervisor. SECURITY DEFINER entry functions use a fixed search path and fully qualified private objects. Internal helpers remain ungranted.

Actor expiry is checked with the current database clock at each call. A writer rechecks its identity after acquiring a case lock and before adding the event. Changed or expired bindings fail closed; the regression explicitly expires an actor while its update waits. Read operations recheck before returning data. Extra database role memberships, administrative flags and combined client/consumer membership are rejected, including non-inheriting predefined grants with SET ROLE capability. Only READ COMMITTED transactions are accepted: other isolation levels could retain a stale registry snapshot after an administrator revokes or changes a binding.

This is database-login authentication for an isolated fixture, not operator SSO/MFA. Administrators still control role provisioning, registry entries and all stored evidence. Retired bindings must be removed before a login name is reused. The registry supplies synthetic references; it does not prove real payment/account provenance or per-evidence entitlements. A generic pooled service connection cannot impersonate users by passing a member/role parameter. The synthetic runtime maps a verified RSA subject to its own fixed database login; run_case validates that subject against the current registry and rechecks the actor before commit. Real server identity/delegation approval remains required.

### SQL operation contract

Run only through the disposable harness. Do not apply this experiment to a shared database.

```sql
-- Executed as a registered synthetic analyst login; never pass actor/member/role claims.
SELECT case_lab.write_case(
    'SIM-CASE-1', 0, 'CREATE',
    ARRAY['SIM-REQUEST-1','SIM-ACCOUNT-1'], 'SIM-REVIEW-REQUESTED');
SELECT case_lab.write_case('SIM-CASE-1',1,'ASSIGN',NULL,'SIM-SELF-ASSIGN');
SELECT case_lab.read_case('SIM-CASE-1');
SELECT case_lab.list_cases();
```

`CREATE` requires expected revision 0, a known evidence array and the fixed creation reason. `ASSIGN`, `INVESTIGATE`, `RESOLVE` and `REOPEN` require a matching positive revision, no evidence argument and a synthetic reason code. `LINK` requires a matching revision, evidence array and synthetic reason. All operations return JSON snapshots matching the reference fields: `id`, `member`, `state`, `assignee`, `revision`, sorted `evidenceIds` and history.

Details are scoped to the authenticated member. A missing or other-member case returns the same `NOT_FOUND`. Lists return at most the first 100 scoped cases in database ID order. This is a bounded prototype query, not the reference's unbounded list or a completed pagination/search contract; no existing HTTP endpoint changes. Callers must wait for transaction commit before publishing a successful result. A returned row inside a transaction that later rolls back is not durable success.

| SQLSTATE | Bounded message | Meaning |
|---|---|---|
| `42501` | `ACCESS_DENIED` | Missing/expired/changed binding, denied role or unsupported transaction isolation |
| `P0002` | `NOT_FOUND` | Case unavailable in the authenticated member |
| `23505` | `CONFLICT` | Existing case or link operation adds nothing |
| `22023` | `INVALID_INPUT` | Invalid synthetic input or missing/oversized/wrong-member evidence |
| `55000` | `INVALID_TRANSITION` | Disallowed command/state order or wrong assignee |
| `40001` | `VERSION_CONFLICT` | Stale expected revision |

Direct privilege violations also use PostgreSQL `42501`; their native text is not a public API error contract. Future adapters must sanitize PostgreSQL context and map errors under the authenticated API contract, rather than returning raw database diagnostics. The synthetic HTTP mapping, per-actor configuration, budgets and errors are documented in [case runtime](../api/cases.md#case-runtime); no real operator SSO contract is asserted.

### Verification

```powershell
$env:PATH = "$env:LOCALAPPDATA\LMPS-Secure\tools\node-v24.24.0-win-x64;$env:LOCALAPPDATA\LMPS-Secure\tools\llvm-mingw-20261215-ucrt-x86_64\bin;$env:PATH"
$env:CGO_ENABLED = '1'
$env:CC = 'clang'
python -m tests.integration.migrations --pg-bin "$env:LOCALAPPDATA\LMPS-Secure\tools\postgresql-18.7\pgsql\bin" --race
```

The `cases` scenario checks the pinned Node version and builds the backend API so the reference comparison uses current source. It needs installed npm dependencies and pg_dump/pg_restore for the [case recovery drill](cases.md#case-recovery). It runs SQL through authenticated psql processes, without adding a Python or Node PostgreSQL dependency. Its database is newly initialized on loopback with a random password, and the harness stops/restarts only that cluster, checking the cluster identifier afterward. The final cleanup removes its temporary data.

Verification includes 23 TypeScript/SQL lifecycle/error contract steps; two independent-login revision contenders with one winner; 100 reads during 12 separately committed changes; the combined 50-link cap; expired/unbound/readonly and cross-member denial; GUC/role/session-identity spoof denial; raw table/internal helper/future-object/payment-table denial; rejected input and explicit rollback; injected event insertion failures after case/link/state writes; expiry after a real row-lock wait; and exact retained case/link/event snapshots after an actual database restart. The expanded fixture expects five cases, 57 links and 24 events.

SQL/planner/restart assertions are not Go race-detector coverage. `--race` still applies to the other Go integration scenarios. The first case checkpoint passed with three cases/six links/ten events; the expanded five-case/57-link/24-event fixture and all eight native scenarios passed. Full backend regression, Ruff, secret checks and Go advisory checks also passed. Final evidence is recorded in [verification](../evidence/verification-2026-12-17.md#verification-2026-12-17).

### Remaining gates

P08.03.2 remains open. Local runtime API/storage wiring is now verified. Real SSO/MFA and role/delegation policy, approved evidence sources, per-case/evidence access, pagination/search, connection/resource budgets, request idempotency and production database/network failure behavior remain pending. Runtime clients cannot edit history through these grants, but the owner/administrator can; this is not independently tamper-evident/WORM audit storage. External audit anchors, retention/legal holds, encrypted backup/restore, operational ownership and Operations/Security acceptance remain open.

All named representatives and launch/stop authorities remain pending. No frontend, staff message, real data, live payment route, label/model promotion or production enforcement is introduced by this experiment.

CR10 adds run_case(text,text,text,integer,text,text[],text) as a granted entry point that validates the authenticated subject and rejects administrative/owner/payment-role membership before delegating to the existing operations. The script also explicitly revokes PUBLIC database privileges for a fresh dedicated fraud_cases database. Native legacy case contract/restart/export/restore checks and the new HTTPS runtime check pass independently.

<a id="case-audit"></a>

## Signed synthetic case-history exports

P08.01.3 now has a local audit-export fixture. It reuses the existing Ed25519 `tools/sign` command and `scripts/release.py` signature helper; no cryptographic dependency or administrative HTTP endpoint is added. It cannot publish staff messages, modify payments, promote labels/models or enable enforcement.

### Source identity and scope

`case_lab.export_case(case_id)` derives its synthetic actor/member/role/expiry from the authenticated database login. It obtains the same scoped snapshot as `read_case`, then rechecks that the binding has not changed or expired. Missing/expired actors fail with `42501 ACCESS_DENIED`; missing or other-member cases fail with `P0002 NOT_FOUND`. The existing read-capable fixture roles can export their member's cases. Actual operator export permissions and SSO/delegation remain pending.

The envelope contains exactly `exportedBy`, `authorizationExpiresAt` and `case`. The case includes its current revision and complete before/after history. The signing process trusts this already authenticated source envelope; the local file-signing command is not an identity provider. Do not expose it to client-supplied actor objects or arbitrary user uploads.

### Export and witness

`scripts/case_audit.py` creates a new bundle under ignored `artifacts/`, without overwriting existing exports. It contains:

| File | Binding |
|---|---|
| `audit.json` | Strict synthetic envelope and complete case history |
| `manifest.json` | Schema/mode/test-use, member, case ID, revision, creation/expiry and payload SHA-256 |
| `manifest.sig` | Detached Ed25519 signature using an externally supplied local test key |

Creation returns the SHA-256 of the exact manifest bytes. Retain this expected digest separately from the mutable bundle and database. Verification requires that retained digest, an independently trusted public key and the expected member/case scope. A correctly signed older export cannot substitute for the retained version. Replacing the digest along with the export would remove that protection; the fixture does not supply independent managed custody or WORM storage.

The artifact cannot outlive its source authorization, and verification accepts `createdAt <= now < expiresAt`. Creation rejects already-expired source authorization. Offline verification does not discover a later revocation before the recorded expiry; an online revocation policy remains pending. The verifier checks hashes/signature, explicit scope/test-use, sequential complete history, before/after continuity, agreement with the current snapshot, valid synthetic identifiers/clocks and a 50-reference maximum. It rejects unknown/raw fields, duplicate JSON fields, nonfinite numbers, future events, unexpected files, embedded trust keys and symlinked bundle files. Payloads are limited to 1 MiB, manifests to 64 KiB and detached signatures to 512 bytes.

These checks preserve and validate the recorded snapshot. They do not independently re-prove every historical actor's role, the truth of evidence, or an administrator's behavior before the first trusted witness. Revision order is authoritative; database wall-clock timestamps need not be monotonically increasing.

### Local commands

Use only an envelope from the authorized synthetic fixture and a separately generated local test key:

```sh
python -m scripts.case_audit create --bundle artifacts/case-export --key artifacts/audit-test.key --member SIM-BANK-A --case-id SIM-CASE-1 --input artifacts/authorized-envelope.json --expires-at FUTURE_UTC_TIMESTAMP
python -m scripts.case_audit verify --bundle artifacts/case-export --key artifacts/audit-test.pub --member SIM-BANK-A --case-id SIM-CASE-1 --expected-manifest-sha256 RETAINED_SHA256_FROM_TRUSTED_WITNESS
```

Replace the timestamp with UTC milliseconds, such as `2026-12-17T23:30:00.000Z`, within the envelope's authorization. The retained digest must come from the trusted creation/witness process, not be recomputed from an untrusted replacement. CLI validation/signing failures return a nonzero exit status and no successful witness. An incomplete directory after a signer failure is not a valid export.

### Verification and remaining gates

```sh
python -m unittest discover -s tests -p test_case_audit.py -v
```

Seven tests passed with actual generated keys/signatures: round trip/no overwrite, changed bytes/wrong key/scope, correctly signed older-history substitution, expiry boundaries, raw/invalid/incomplete/reordered/future history, re-signed raw fields/duplicate manifests and missing-signer/file/trust limits. Ruff initially rejected multi-statement test lines; formatting was corrected and Ruff passed. The native cases scenario also passed authorized database export/sign/verify, expired/unbound/cross-member denial and unchanged stored history. The main backend runner automatically discovers these seven tests.

P08.01.3 remains open for real operator identity, durable permission-change audit, managed signing and anchor custody, WORM/retention/legal holds and Security/Operations acceptance. A local test signature is not production approval. See [case storage](cases.md#case-storage) for database grants and [release signing](../operations/releases.md#releases) for the reused tool.

<a id="case-recovery"></a>

## Synthetic case backup and restore drill

P03.04.1 now includes the separate `case_lab` prototype. The `cases` scenario in `tests/integration/migrations.py` runs `tests/integration/case_restore.py` after case durability and signed export checks. It uses native pg_dump/pg_restore in the disposable loopback cluster; no existing/shared database is accepted.

The drill dumps the case schema, retains its SHA-256, rejects a modified dump before restoring, and restores the original into a newly created `lmps_case_restore` database. CREATE DATABASE fails if that target already exists. Both source and target belong to the harness and are removed with its temporary cluster.

### Verified results

- Exact actor, evidence, case, link, event and private-fixture table snapshots matched the backup point.
- Schema/table/function ownership, effective table ACLs, function grants, SECURITY DEFINER/search-path/volatility settings and default privileges matched. The initial catalog comparison failed because PostgreSQL represented equivalent default owner ACLs explicitly in the source and implicitly after restore. The comparison now expands implicit defaults; all runtime denial tests still run.
- The fresh database has explicit CONNECT isolation, no public schema creation/TEMP access, and the required private function defaults. Schema-only dumps do not establish those database-wide/global defaults automatically.
- Independent case logins retained scoped reads. Wrong-member, expired/unbound, read-only mutation, raw history/private helper, actor escalation and TEMP attempts were denied. New private tables/functions remained inaccessible after restore.
- The restored authorized audit envelope exactly matched the previously exported snapshot. Its original signature and independently retained manifest digest still verified.
- The restored recovery point contained five cases, 57 links and 24 events. Source-only `SIM-POST-BACKUP` was written after the dump and correctly remained absent from the restored database; the source then contained six cases, 58 links and 25 events. A logical backup cannot recover that later case without another approved recovery source.

The ignored report `artifacts/case-restore-report.json` records dump/witness digests, counts, checks and the local pg_restore duration. That duration measures the restore command on this fixture, not approved end-to-end RTO. Temporary dumps and local signing keys are removed by the harness.

### Reproduce

Run the full native harness with the pinned Node version, installed npm dependencies and PostgreSQL bin directory containing pg_dump/pg_restore:

```sh
python -m tests.integration.migrations --pg-bin /path/to/postgresql/bin --race
```

The case SQL/psql/restore assertions are not Go race-detector coverage; `--race` applies to the other Go scenarios. See [development](../development/guide.md#development) for workstation runtime paths, [case storage](cases.md#case-storage) for grants and [case audit](cases.md#case-audit) for witness trust/expiry.

This is a plaintext synthetic logical backup into another database of the same cluster. Cluster-wide roles and credentials already exist; new-host role provisioning, encrypted storage/dumps, separate key custody, WAL/PITR, replicas, fencing, real recovery budgets, retention/legal holds and operator acceptance remain untested or unapproved. No frontend, real data, live routing or enforcement is introduced. P03.04.1 stays open.

### CR11 restore and export boundary

The linkage trace additionally restores all seven populated case tables, including notice mappings, exact signed bytes and receipt identities, then replays the original event using the restored restricted consumer. It compares exact snapshots and retained financial state. The existing export_case contract continues to export lifecycle/evidence history; it does not package raw notice signatures into the operator export. Notice proofs remain private durable records, verified directly in the owned test. Full core release/backup orchestration remains CR14.
