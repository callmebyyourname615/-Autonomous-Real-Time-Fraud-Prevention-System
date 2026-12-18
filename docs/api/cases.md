# Case API and domain

<a id="case-runtime"></a>

## Durable synthetic case API (CR10)

The existing NestJS backend now connects to the existing login-bound PostgreSQL case domain. `apps/fraud-api/src/case-runtime.ts` is a thin authenticated adapter over `database/experiments/cases.sql`, not another case engine or frontend. The in-memory TypeScript domain remains its tested reference. No database driver or package dependency was added; the adapter uses the platform `psql` client with bounded child processes.

### Fresh isolated provisioning

Use only a new disposable loopback cluster/database. Case roles are cluster-wide, so never run the schema against a shared/production cluster. The service does not create databases, migrate schemas or provision actors. These commands assume the local disposable Compose PostgreSQL from the core guide is running, PostgreSQL client tools are installed and POSTGRES_PASSWORD is set. They fail if fraud_cases or the named roles already exist; do not drop existing databases/volumes to make them succeed.

```sh
export PGHOST=127.0.0.1 PGPORT=15432 PGUSER=postgres
export PGPASSWORD="$POSTGRES_PASSWORD"
psql -X -v ON_ERROR_STOP=1 -d postgres -c 'CREATE DATABASE fraud_cases'
psql -X -v ON_ERROR_STOP=1 -d fraud_cases -f database/experiments/cases.sql
export LMPS_CASE_ANALYST_A_PASSWORD="$(openssl rand -hex 24)"
export LMPS_CASE_SUPERVISOR_A_PASSWORD="$(openssl rand -hex 24)"
export LMPS_CASE_AUDITOR_A_PASSWORD="$(openssl rand -hex 24)"
psql -X -v ON_ERROR_STOP=1 -d fraud_cases <<'SQL'
\getenv analyst_password LMPS_CASE_ANALYST_A_PASSWORD
\getenv supervisor_password LMPS_CASE_SUPERVISOR_A_PASSWORD
\getenv auditor_password LMPS_CASE_AUDITOR_A_PASSWORD
CREATE ROLE lmps_case_analyst_a LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS
  PASSWORD :'analyst_password' IN ROLE lmps_case_client;
CREATE ROLE lmps_case_supervisor_a LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS
  PASSWORD :'supervisor_password' IN ROLE lmps_case_client;
CREATE ROLE lmps_case_auditor_a LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS
  PASSWORD :'auditor_password' IN ROLE lmps_case_client;
INSERT INTO case_lab.actors VALUES
 ('lmps_case_analyst_a','SIM-ANALYST-A','SIM-BANK-A','analyst',clock_timestamp()+interval '1 hour'),
 ('lmps_case_supervisor_a','SIM-SUPERVISOR-A','SIM-BANK-A','supervisor',clock_timestamp()+interval '1 hour'),
 ('lmps_case_auditor_a','SIM-AUDITOR-A','SIM-BANK-A','auditor',clock_timestamp()+interval '1 hour');
INSERT INTO case_lab.evidence VALUES ('SIM-BANK-A','SIM-REQUEST-1','REQUEST'),
 ('SIM-BANK-A','SIM-ACCOUNT-1','ACCOUNT');
SQL
unset PGPASSWORD
export LMPS_CASE_ANALYST_A_DATABASE_URL="postgresql://lmps_case_analyst_a:${LMPS_CASE_ANALYST_A_PASSWORD}@127.0.0.1:15432/fraud_cases?sslmode=disable"
export LMPS_CASE_SUPERVISOR_A_DATABASE_URL="postgresql://lmps_case_supervisor_a:${LMPS_CASE_SUPERVISOR_A_PASSWORD}@127.0.0.1:15432/fraud_cases?sslmode=disable"
export LMPS_CASE_AUDITOR_A_DATABASE_URL="postgresql://lmps_case_auditor_a:${LMPS_CASE_AUDITOR_A_PASSWORD}@127.0.0.1:15432/fraud_cases?sslmode=disable"
```

Manual evidence uses the administrator-provisioned synthetic registry. Optional signed CR11 notifications provision scoped REQUEST references automatically; see [notification delivery](../runtime/notifications.md#outbox). These disposable references do not establish real evidence ownership or a bank outcome.

Create a new private ignored directory, copy infra/cases.example.json to cases.json, and set `psql` to the installed client's absolute path. Generate separate RSA signing identities for analyst/supervisor/auditor and a local server certificate:

```sh
umask 077
mkdir -p artifacts
mkdir artifacts/cases
cp infra/cases.example.json artifacts/cases/cases.json
for actor in analyst supervisor auditor; do
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "artifacts/cases/${actor}.key"
  openssl pkey -in "artifacts/cases/${actor}.key" -pubout -out "artifacts/cases/${actor}.pub"
done
openssl req -x509 -newkey rsa:2048 -noenc -days 1 -subj /CN=SIM-CASES \
  -addext subjectAltName=IP:127.0.0.1 -keyout artifacts/cases/gateway.key -out artifacts/cases/gateway.crt
```

Use the pinned Node from .nvmrc, installed npm dependencies and the normal backend build:

```sh
npm run build:core
export LMPS_ENV=local
export LMPS_CASE_CONFIG="$PWD/artifacts/cases/cases.json"
node apps/fraud-api/dist/main.js
```

With explicit case configuration, the existing API listens on `https://127.0.0.1:13000` with TLS 1.3. Without it, default replay serving remains HTTP and case commands return 404. Do not run two processes on that port. Keys/certificates resolve relative to cases.json; database secrets remain in the named environment variables. Startup validates actor keys/configuration and executes a scoped LIST for each login, failing closed if any binding/permission/database is unavailable. Actor public keys require RSA 2048–8192. The server does not accept remote/database/host/user overrides; each actor has a distinct password-authenticated `lmps_case_*` login in the literal loopback fraud_cases database. PostgreSQL transport is plaintext in this local disposable lab only.

### Signed request contract

Send `POST /api/sandbox/cases` with application/json and `X-SIM-Signature`, base64 RSA-PSS/SHA-256 over the exact body bytes with digest-length salt. Requests contain a configured actor ID and fresh ISO requestedAt within two minutes. The key selects one server-configured database login. No request may supply member, role, expiry, database credentials or arbitrary SQL.

Example CREATE body:

```json
{
  "actor":"SIM-ANALYST-A",
  "requestedAt":"2026-12-18T06:00:00Z",
  "operation":"WRITE",
  "id":"SIM-CASE-1",
  "revision":0,
  "command":"CREATE",
  "evidenceIds":["SIM-REQUEST-1"],
  "reason":"SIM-REVIEW-REQUESTED"
}
```

Use current time when creating request.json, sign with analyst.key and transmit without changing its bytes:

```sh
openssl dgst -sha256 -sign artifacts/cases/analyst.key -sigopt rsa_padding_mode:pss \
  -sigopt rsa_pss_saltlen:digest -out artifacts/cases/request.sig artifacts/cases/request.json
curl --cacert artifacts/cases/gateway.crt -H 'Content-Type: application/json' \
  -H "X-SIM-Signature: $(openssl base64 -A -in artifacts/cases/request.sig)" \
  --data-binary @artifacts/cases/request.json https://127.0.0.1:13000/api/sandbox/cases
```

| Operation | Additional fields | Successful 200 response |
|---|---|---|
| LIST | None | First at most 100 cases in authenticated member/ID order; this is explicitly a bounded list, not a complete pagination/search contract |
| GET | id | Scoped case snapshot |
| WRITE / CREATE | id, revision=0, command=CREATE, evidenceIds, fixed creation reason | New OPEN snapshot with revision/history 1 |
| WRITE / lifecycle | id, current revision, command ASSIGN/INVESTIGATE/RESOLVE/REOPEN, synthetic reason | Updated snapshot; no evidenceIds field |
| WRITE / LINK | id, current revision, command=LINK, evidenceIds, synthetic reason | Snapshot with deduplicated known scoped evidence and next revision |

Snapshots preserve the existing fields: id/member/state/assignee/revision/evidenceIds/history. Analyst/supervisor/auditor privileges, assignee checks, reopening and 50-link combined limit are the existing [case domain contract](cases.md#cases). Responses use authenticated HTTPS; they do not carry the gateway's payment-response signature.

`case_lab.run_case` binds the verified signing subject to session_user's current database actor and calls the existing functions in the same transaction. It rechecks the binding after the operation, including lock waits. Missing/expired/changed identities, administrative/owner/payment-role membership fail closed. The runtime login cannot edit raw cases/history/evidence or reach the payment database. Current actor checks also reject every additional role membership (including non-inheriting predefined grants), combined interactive/consumer groups and administrative flags. Every configured actor has a separate signing key. Revoking/changing a database binding takes effect without trusting stale request roles. Real SSO/MFA, issuer/audience/delegation policy and managed keys remain pending.

### Errors, budgets and recovery

Unknown/duplicate fields, stale time, malformed IDs/commands/revisions/evidence and extra role/member claims return 400. Missing/wrong signatures return 401. Denied/expired/rebound actors or roles return 403. Missing/other-member cases return the same 404. Revision/conflict/invalid transitions return 409. JSON body size is limited to 8192 bytes (413). The framework also rejects malformed JSON before execution.

SQLSTATE errors map to fixed codes ACCESS_DENIED, NOT_FOUND, CONFLICT, INVALID_INPUT, INVALID_TRANSITION and VERSION_CONFLICT; connection/timeout/process/output failures return 503 CASE_UNAVAILABLE without raw PostgreSQL context or credentials. At most eight psql operations run concurrently with no unbounded queue. Connections have a two-second connect timeout, two-second statement/1.5-second lock budget, and a five-second owned-child deadline. Responses are capped at 2 MiB; split/paginate large histories before actual operator use. Server headers/request timeouts are two/five seconds with one-second checks. SIGTERM drains HTTP/children; the owned server closes overdue connections.

The adapter returns success only after psql exits successfully and its statement transaction commits. A client/process failure after commit can leave an uncertain HTTP result. Do not automatically retry mutations: GET current revision/history first. Repeating CREATE or an old revision conflicts instead of adding another event. Domain state/links/audit are atomic and survive API/database restarts. Case resolution is not a verified fraud label, payment outcome, reversal or replay instruction. No staff transport/model/payment connector is registered.

Verification reuses 23 TypeScript/SQL contract steps, actual database restart and signed audit/restore checks. One focused HTTPS scenario covers authenticated role/member/expiry/rebinding denials, concurrent revision contention, complete lifecycle/link/history, database outage sanitization, and Nest restart retention. Both use only harness-owned disposable clusters and identities.

`/api/healthz` remains process liveness. The existing `/api/readyz` still checks the replay gateway and does not certify case storage; startup actor checks and per-operation SQL/authentication errors describe the case dependency.

<a id="cases"></a>

## Synthetic management case domain

`apps/fraud-api/src/cases.ts` provides independent P08.03.2 backend preparation. `SyntheticCases` remains the in-memory reference. CR10 now provides a separate thin Nest adapter over the existing PostgreSQL case functions; see [runtime setup and HTTP contract](cases.md#case-runtime). Cases still have no payment/outbox/label/model connector. Existing replay APIs and the owner's frontend contract are unchanged. P08 remains open.

A separate [durable PostgreSQL experiment](../database/cases.md#case-storage) now tests this domain's state/error contract, transactional history, login-bound member access, concurrency and restart retention. It remains explicitly provisioned outside payment startup migrations; the optional case runtime now uses those same functions through authenticated actor-specific logins.

### Identity and member scope

The trusted test process supplies `CaseActor`: `subject`, `member`, `role` and an absolute UTC expiry in Unix milliseconds. Subjects, members and evidence IDs must be synthetic `SIM-` identifiers. Every method checks role and expiry again. Access expires at the exact supplied boundary. Invalid/expired identities fail before case lookup. The fixture does not authenticate these actor objects: an application must obtain them from a verified server identity context before using a future case API. Never construct them from request roles, headers or a submitted member name.

| Synthetic role | Read own member's cases | Create/self-assign/investigate/resolve | Reopen | Add evidence |
|---|---|---|---|---|
| analyst | Yes | Yes; investigation/resolution require the assignee | No | Assigned investigator only |
| supervisor | Yes | Yes; same assignee checks | Yes | Any unresolved case in own member |
| auditor | Yes | No | No | No |
| ML, SRE, member, unknown roles | No | No | No | No |

This is a conservative fixture policy, not an approved operator role matrix. Actual SSO/MFA, issuer/audience/keys, role/member mapping, session revocation and named Security/Operations acceptance remain missing. Existing service mTLS is not operator SSO. The explicit synthetic runtime uses separate RSA actor keys and login-bound SQL scopes; it is not approved operator SSO.

Case keys include member and case ID. A missing case and a case belonging to another member both return `NOT_FOUND`; lists contain only the actor's member. The same synthetic case ID can exist independently in two members. A constructor-supplied evidence registry binds each request/account reference to a member and kind. A case must include a known request; it can link up to 50 distinct known requests/accounts within the same member. It never fetches raw account data, payment payloads or another member's evidence.

### Lifecycle and audit history

```mermaid
stateDiagram-v2
    [*] --> OPEN: Create
    OPEN --> ASSIGNED: Self-assign
    ASSIGNED --> INVESTIGATING: Assigned investigator
    INVESTIGATING --> RESOLVED: Assigned investigator
    RESOLVED --> REOPENED: Supervisor
    REOPENED --> ASSIGNED: Self-assign
```

Reopening clears the former assignment. Resolved cases cannot accept new evidence until reopened. Commands require the expected case revision and a synthetic reason code. Every successful creation/change/link increments the revision and appends an event with UTC time, actor, command, reason and before/after state, assignment and evidence IDs. Stale commands, invalid transitions, unauthorized changes, duplicate-only links and invalid evidence fail without changing case/history. Two synchronous commands for the same revision cannot both succeed in one fixture instance.

Returned details/lists/history and constructor evidence are copied. Mutating them cannot edit internal cases. This protects ordinary callers from accidental mutation; it is not a durable or cryptographically tamper-evident audit system. This in-memory module's cases disappear on restart, and its revisions do not coordinate separate processes. The optional runtime now supplies transactional SQL storage without changing this reference module. Managed request idempotency/evidence authorization, durable audit anchors, retention/legal holds and maker/approver acceptance remain pending.

### Module contract and example

The optional synthetic [case runtime contract](cases.md#case-runtime) maps the existing operations to authenticated HTTP. The server-side module exports these operations:

| Method | Inputs | Result |
|---|---|---|
| `create` | Trusted actor, synthetic case ID, evidence IDs | Revision 1 OPEN snapshot |
| `get` / `list` | Trusted actor, optional case ID for get | Scoped copied snapshot(s) |
| `change` | Trusted actor, case ID, expected revision, allowlisted command, synthetic reason | New snapshot/history event |
| `link` | Trusted actor, case ID, expected revision, evidence IDs, synthetic reason | New snapshot/history event |

Example inside a trusted synthetic test process:

```typescript
const now = Date.parse("2026-12-17T10:00:00Z");
const actor = { subject: "SIM-ANALYST-A", member: "SIM-BANK-A",
  role: "analyst", expiresAt: now + 60_000 };
const cases = new SyntheticCases([
  { id: "SIM-REQUEST-1", member: "SIM-BANK-A", kind: "REQUEST" },
  { id: "SIM-ACCOUNT-1", member: "SIM-BANK-A", kind: "ACCOUNT" },
], () => now);
let result = cases.create(actor, "SIM-CASE-1", ["SIM-REQUEST-1", "SIM-ACCOUNT-1"]);
result = cases.change(actor, result.id, result.revision, "ASSIGN", "SIM-SELF-ASSIGN");
```

The resulting snapshot contains `id`, `member`, `state: ASSIGNED`, `assignee: SIM-ANALYST-A`, `revision: 2`, sorted `evidenceIds` and the two history events. It contains no fraud verdict, financial outcome or model update. Resolution means the investigation workflow closed; verified labels still require the separate [outcome provenance/correction process](../data/outcomes.md#outcomes). This module cannot replay or reverse a payment.

`CaseError.code` uses a bounded vocabulary, without raw evidence or role details:

| Code | Meaning |
|---|---|
| `ACCESS_DENIED` | Invalid/expired actor, denied role or evidence-edit permission |
| `NOT_FOUND` | Case unavailable within the authenticated member scope |
| `CONFLICT` | Case already exists or evidence link adds nothing |
| `INVALID_INPUT` | Invalid synthetic ID/reason/registry or unknown/oversized evidence set |
| `INVALID_TRANSITION` | Unsupported state order/command or actor is not the assigned investigator |
| `VERSION_CONFLICT` | Expected revision is stale; refetch before proposing a new change |

These remain domain errors. The optional runtime maps them to the documented bounded HTTP statuses and preserves SQL member/revision scopes.

### Verification

```sh
npm run build:core
node --test tests/contracts/cases.cjs
```

The main `python scripts/dev.py test` command now runs these tests after compilation. Six tests cover lifecycle/reopening, multiple references, cross-member lists/details/evidence, read-only/unknown roles, exact expiry, assignee restrictions, concurrent stale revisions, invalid transitions/control commands, defensive copies and unchanged history after failed edits. Only synthetic data is used. No new dependency, database migration, production route, staff notification or frontend change is required by this fixture.
