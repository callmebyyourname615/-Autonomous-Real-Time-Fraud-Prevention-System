# Durable synthetic case storage experiment

P08.03.2 now has a PostgreSQL prototype in `database/experiments/cases.sql`. It is a separate `case_lab` experiment, outside the four startup migrations and the payment schema. The native disposable-cluster harness installs it only in its `cases` scenario. The deployed applications do not load it or register a case endpoint. The existing [TypeScript case domain](cases.md) remains the in-memory reference; no PostgreSQL driver or production API wiring is added to fraud-api.

## Stored data and transaction boundaries

| Table | Key | Purpose |
|---|---|---|
| `actors` | Database login | Administrator-provisioned synthetic subject, member, role and expiry |
| `evidence` | Member, evidence ID | Synthetic REQUEST/ACCOUNT registry, provisioned by the test administrator |
| `cases` | Member, case ID | Current state, assignee and expected revision |
| `links` | Member, case ID, evidence ID | Member-complete foreign keys to case and evidence |
| `events` | Member, case ID, revision | Actor, UTC time, operation/reason and before/after fields |

Every successful creation, lifecycle change or evidence link runs inside the caller's database transaction. An existing case is locked before checking its expected revision. The state/revision, links and history event change atomically. A deferred foreign key requires the current revision to have a corresponding event at commit; events also reference their case. Ordinary clients cannot update or delete these tables. A stale revision returns `VERSION_CONFLICT`, with no automatic retry or duplicate event.

The prototype supports OPEN → ASSIGNED → INVESTIGATING → RESOLVED → REOPENED → ASSIGNED under the reference's conservative role/assignee rules. Evidence is limited to known references in the authenticated member; a new case requires a REQUEST. Both an individual supplied batch and the combined link set are bounded to 50 references. A resolved case cannot gain evidence until reopened. Case resolution neither changes a financial outcome nor creates a verified fraud label.

Nested field/history reads share one statement snapshot. A concurrent reader must see one committed revision with matching fields and history. Ordering uses revision; stored timestamps do not establish causal order across cases. Event timestamps retain PostgreSQL precision in storage and are displayed as UTC milliseconds to match the reference shape.

## Authentication and least privilege

`lmps_case_owner` is a NOLOGIN, non-superuser owner. `lmps_case_client` is a NOLOGIN runtime permission group. Independent SCRAM-authenticated test logins inherit that group and receive only schema usage and execution of `write_case`, `read_case`, `list_cases` and the [scoped audit-export operation](case-audit.md) `export_case`. They receive no raw table, internal helper, payment table, schema creation or TEMP access. Default function/table privileges also protect future objects created by the owner.

The administrator binds each test login to a synthetic actor. Entry functions use `session_user`; there is no actor, member or role argument. GUC claims and `SET ROLE lmps_case_client` cannot select a different tenant or supervisor. SECURITY DEFINER entry functions use a fixed search path and fully qualified private objects. Internal helpers remain ungranted.

Actor expiry is checked with the current database clock at each call. A writer rechecks its identity after acquiring a case lock and before adding the event. Changed or expired bindings fail closed; the regression explicitly expires an actor while its update waits. Read operations recheck before returning data. Only READ COMMITTED transactions are accepted: other isolation levels could retain a stale registry snapshot after an administrator revokes or changes a binding.

This is database-login authentication for an isolated fixture, not operator SSO/MFA. Administrators still control role provisioning, registry entries and all stored evidence. Retired bindings must be removed before a login name is reused. The registry supplies synthetic references; it does not prove real payment/account provenance or per-evidence entitlements. A future pooled service connection cannot impersonate multiple users by passing a member/role parameter to these functions. An approved server identity/delegation design is required before application integration.

## SQL operation contract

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

Direct privilege violations also use PostgreSQL `42501`; their native text is not a public API error contract. Future adapters must sanitize PostgreSQL context and map errors under the authenticated API contract, rather than returning raw database diagnostics. No HTTP case request/response or operator authentication contract is asserted here.

## Verification

```powershell
$env:PATH = "$env:LOCALAPPDATA\LMPS-Secure\tools\node-v24.24.0-win-x64;$env:LOCALAPPDATA\LMPS-Secure\tools\llvm-mingw-20261215-ucrt-x86_64\bin;$env:PATH"
$env:CGO_ENABLED = '1'
$env:CC = 'clang'
python tests/migrations.py --pg-bin "$env:LOCALAPPDATA\LMPS-Secure\tools\postgresql-18.7\pgsql\bin" --race
```

The `cases` scenario checks the pinned Node version and builds the backend API so the reference comparison uses current source. It needs installed npm dependencies and pg_dump/pg_restore for the [case recovery drill](case-recovery.md). It runs SQL through authenticated psql processes, without adding a Python or Node PostgreSQL dependency. Its database is newly initialized on loopback with a random password, and the harness stops/restarts only that cluster, checking the cluster identifier afterward. The final cleanup removes its temporary data.

Verification includes 23 TypeScript/SQL lifecycle/error contract steps; two independent-login revision contenders with one winner; 100 reads during 12 separately committed changes; the combined 50-link cap; expired/unbound/readonly and cross-member denial; GUC/role/session-identity spoof denial; raw table/internal helper/future-object/payment-table denial; rejected input and explicit rollback; injected event insertion failures after case/link/state writes; expiry after a real row-lock wait; and exact retained case/link/event snapshots after an actual database restart. The expanded fixture expects five cases, 57 links and 24 events.

SQL/planner/restart assertions are not Go race-detector coverage. `--race` still applies to the other Go integration scenarios. The first case checkpoint passed with three cases/six links/ten events; the expanded five-case/57-link/24-event fixture and all eight native scenarios passed. Full backend regression, Ruff, secret checks and Go advisory checks also passed. Final evidence is recorded in [verification](verification-2026-12-17.md).

## Remaining gates

P08.03.2 remains open. Runtime API/storage wiring, real SSO/MFA and role/delegation policy, approved evidence sources, per-case/evidence access, pagination/search, connection/resource budgets, request idempotency and production database/network failure behavior remain pending. Runtime clients cannot edit history through these grants, but the owner/administrator can; this is not independently tamper-evident/WORM audit storage. External audit anchors, retention/legal holds, encrypted backup/restore, operational ownership and Operations/Security acceptance remain open.

All named representatives and launch/stop authorities remain pending. No frontend, staff message, real data, live payment route, label/model promotion or production enforcement is introduced by this experiment.
