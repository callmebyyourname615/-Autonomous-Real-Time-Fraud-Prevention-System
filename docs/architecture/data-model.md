# Database schema and data contracts

<a id="database-schema"></a>

## Synthetic database schema — P03.01.1

This document describes the implemented `sandbox` schema after migrations 001–007. It contains seven tables, 51 table columns, five views and six foreign keys. It does not describe an approved production LMPS schema. The proposed production domains remain in [Plan/DATA_MODEL.md](../../Plan/DATA_MODEL.md). The actual P01 identity, protocol, currency, retention and signing contracts are pending, and no named DBA, Data or Security reviewer has accepted this design.

### Entity relationships

```mermaid
erDiagram
    mock_requests ||--o{ mock_events : records
    mock_events ||--o| mock_outbox : queues
    mock_events ||--o{ mock_notifications : receives
    mock_events ||--o{ mock_notification_reviews : reviews
    mock_requests ||--o{ mock_reconciliations : resolves
    mock_events ||--o| mock_reconciliations : proves
    mock_reconciliations {
        text actor PK
        text evidence_id PK
        text request_id FK
        text event_id FK
    }
    replay_decisions {
        text batch_id PK
        text reference PK
    }
    mock_requests {
        text request_id PK
        text member
        text service
        text idempotency_key
    }
    mock_events {
        text event_id PK
        text request_id FK
    }
    mock_outbox {
        text event_id PK,FK
    }
    mock_notifications {
        text consumer PK
        text event_id PK,FK
    }
    mock_notification_reviews {
        text review_id PK
        text event_id FK
    }
```

The independent replay table has no foreign key to mock requests. A request may have multiple append-only events. Each event may have at most one outbox row and multiple consumer receipts or review records. The application inserts an event and its outbox row in one transaction; the foreign key alone does not require every event to have an outbox row. All six foreign keys use the default NO ACTION deletion/update behavior; there is no cascading retention deletion.

### Data dictionary

Types below use the migration spelling. `No` means NOT NULL, including primary-key columns. A dash means no SQL default; required values must be supplied. Application checks can be stricter than SQL checks.

#### `sandbox.replay_decisions`

One independent replay result per `(batch_id, reference)`. A repeated reference in another batch is a separate replay result, not a payment retry.

| Column | Type | Nullable | Default | Meaning / validation |
|---|---|---|---|---|
| `batch_id` | text | No | — | Replay cohort identifier; part of the composite primary key |
| `reference` | text | No | — | Synthetic reference; SQL requires prefix `SIM-`; other primary-key component |
| `observed_at` | timestamptz | No | — | Replay observation instant |
| `amount_lak` | bigint | No | — | Positive whole-LAK attempted amount |
| `score` | smallint | No | — | Synthetic score constrained to 0–100 |
| `would_action` | text | No | — | ALLOW, MONITOR or BLOCK; a simulated action, not a fraud label |

#### `sandbox.mock_requests`

One effective synthetic decision per `(member, service, idempotency_key)`, with an independent primary key `request_id`. The unique constraint is not partitioned by date; a midnight retry reuses the same intent.

| Column | Type | Nullable | Default | Meaning / validation |
|---|---|---|---|---|
| `request_id` | text | No | — | Primary key; application generates an opaque `SIM-` identifier |
| `member` | text | No | — | Authenticated synthetic member; SQL requires prefix `SIM-` |
| `service` | text | No | — | Exactly `SIM-TRANSFER` |
| `idempotency_key` | text | No | — | Synthetic stable intent key; SQL requires prefix `SIM-` |
| `fingerprint` | text | No | — | 64 lowercase hexadecimal SHA-256 characters identifying financial fields |
| `sender` | text | No | — | Synthetic sender label, not a real account number or implemented HMAC token |
| `currency` | text | No | — | Exactly `LAK` |
| `observed_at` | timestamptz | No | — | Database observation/decision instant used for attempt windows |
| `payload` | bytea | No | — | Original synthetic signed request bytes; 1–8192 bytes |
| `signature` | bytea | No | — | Original test signature; 128–1024 bytes |
| `action` | text | No | — | ALLOW, MONITOR or BLOCK |
| `state` | text | No | — | READY, BLOCKED, SENDING, SUCCESS, FAILED or UNKNOWN |
| `decision` | jsonb | No | — | Original decision snapshot and version bindings; SQL does not validate its JSON shape |

SQL requires BLOCK and BLOCKED to occur together and prevents a blocked row entering a dispatch state. It does not enforce the entire transition graph. The application serializes intent/account decisions, performs conditional claims and validates permitted outcomes. The stored decision JSON retains its initial state; responses combine that snapshot with the current `state` column. See [mock payment behavior](../runtime/payments.md#mock-payments).

Amount, recipient, reference and transport timestamp currently remain in the original request bytes; they do not have separate request-registry columns. The fingerprint covers the typed payment fields except transport `requestedAt`. It is not a hash of the original signed byte sequence. Original byte preservation and signature verification remain separate checks. The SQL prefix checks are weaker than the handler's strict synthetic-ID validation.

#### `sandbox.mock_events`

| Column | Type | Nullable | Default | Meaning / validation |
|---|---|---|---|---|
| `event_id` | text | No | — | Primary key; application combines request ID and decision/outcome source |
| `request_id` | text | No | — | Foreign key to `mock_requests.request_id` |
| `kind` | text | No | — | DECISION or OUTCOME |
| `state` | text | No | — | State recorded by the application; no separate SQL enum/check here |
| `known_at` | timestamptz | No | `clock_timestamp()` | Database receipt/knowledge instant, not a core settlement timestamp |

The writer may insert/read events but cannot update/delete them. An owner or bootstrap administrator can still alter history; this is not an external tamper-evident audit archive. There is no separately modeled core occurrence time, reversal record or correction link yet.

#### `sandbox.mock_outbox`

| Column | Type | Nullable | Default | Meaning / validation |
|---|---|---|---|---|
| `event_id` | text | No | — | Primary key and foreign key to `mock_events.event_id` |
| `published_at` | timestamptz | Yes | — | Null until acknowledged delivery |
| `attempts` | integer | No | `0` | Nonnegative durable delivery-attempt count |
| `next_attempt_at` | timestamptz | No | `clock_timestamp()` | Earliest eligible retry instant |
| `lease_owner` | text | Yes | — | Opaque delivery claim owner |
| `lease_expires_at` | timestamptz | Yes | — | Claim expiry; must be null exactly when `lease_owner` is null |
| `quarantined_at` | timestamptz | Yes | — | Null until retry exhaustion/manual review is required |
| `last_error_code` | text | Yes | — | Application stores fixed synthetic codes; SQL does not restrict the text |

Null publication and null quarantine mean pending eligibility subject to time/lease checks. Null error means no retained delivery failure code. These five nullable fields are deliberate; they must not be replaced with fabricated timestamps or empty identifiers. Callback deadlines, retry limits and lease handling are documented in [outbox behavior](../runtime/notifications.md#outbox).

#### `sandbox.mock_notifications`

| Column | Type | Nullable | Default | Meaning / validation |
|---|---|---|---|---|
| `consumer` | text | No | — | Synthetic consumer prefix `SIM-`; part of the composite primary key |
| `event_id` | text | No | — | Other primary-key component; foreign key to `mock_events.event_id` |
| `received_at` | timestamptz | No | `clock_timestamp()` | Local receipt instant |

The `(consumer, event_id)` key deduplicates a local notification effect. This table is the test sink, not proof of delivery to a real staff system or bank.

#### `sandbox.mock_notification_reviews`

| Column | Type | Nullable | Default | Meaning / validation |
|---|---|---|---|---|
| `review_id` | text | No | — | Primary key; generated by the fixture review code |
| `event_id` | text | No | — | Foreign key to `mock_events.event_id` |
| `reviewer` | text | No | — | Synthetic reviewer prefix `SIM-`; not authenticated production authority |
| `reason` | text | No | — | SQL requires 8–256 characters |
| `reviewed_at` | timestamptz | No | `clock_timestamp()` | Review receipt instant |

Fixture requeue atomically inserts a review and resets the quarantined outbox row. The publisher cannot insert reviews, but it can directly change its granted retry columns. A production maker/approver workflow is not implemented.

#### `sandbox.mock_reconciliations`

One immutable signed terminal assertion per `(actor, evidence_id)`, linked to its payment and unique outcome event. Every column is NOT NULL. Only `received_at` has a default (`clock_timestamp()`).

| Column | Type | Meaning / validation |
|---|---|---|
| `actor` | text | Synthetic signing authority; first primary-key component |
| `evidence_id` | text | Synthetic source receipt identity; second primary-key component |
| `member` | text | Synthetic authorized member |
| `request_id` | text | Foreign key to the scoped mock payment |
| `event_id` | text | Unique foreign key to its outcome event |
| `state` | text | SUCCESS or FAILED |
| `reported_at` | timestamptz | Signed source time; application requires decision time ≤ reported time ≤ transport time |
| `received_at` | timestamptz | Database receipt instant |
| `fingerprint` | text | Lowercase 64-character SHA-256 of semantic fields excluding transport time |
| `payload` | bytea | Original signed control body, 1–8192 bytes |
| `signature` | bytea | RSA-PSS signature, 256–1024 bytes |

Application transactions enforce evidence identity, scoped conditional transitions and atomic outcome/event/outbox/proof persistence. SQL grants deny runtime proof modification/deletion, but do not independently enforce HTTP actor scopes or financial transitions. See [operations contract](../api/core.md#core-operations).

### Money, time and account identity

The prototype accepts positive signed-64-bit whole LAK amounts, up to 9,223,372,036,854,775,807 as a representation limit, not an approved payment limit. Go decoding rejects fractional or overflowing request amounts; the replay amount column uses PostgreSQL bigint. Cumulative replay-window overflow is rejected. No floating-point money, FX conversion, other currency scale, settlement amount or balance is modeled. Production currency precision and limits need the P01 contract and DBA review before new monetary columns are introduced.

All timestamp columns are `timestamptz` instants. Database/session/log display is explicitly UTC in the disposable harness and Compose configuration. Decision JSON uses UTC and adds an Asia/Vientiane `decisionBusinessDate` for new decisions; that date is derived from database observation time and is not an identity key or accepted settlement date. Signed request bytes retain their original timestamp offset. See [clock handling](time.md#time) for precision, expiry and midnight behavior.

Synthetic `SIM-` labels stand in for accounts. Deterministic production tokenization is not implemented. The proposed P03 contract must specify the authenticated member namespace, identifier type, exact canonical representation, HMAC key/version and rotation-to-stable-account mapping. Preserve meaningful leading zeros and do not infer account type from identifier appearance. Keys must be environment-separated and outside the database/Git. The unkeyed request fingerprint is not account tokenization and must not be repurposed for real identifiers. These decisions require Data/Security ownership before real data is permitted.

### Ownership and permissions

The SQL owner of the schema, all seven tables and all five views is `lmps_sandbox_migrator`. Named operational owners and reviewers are unassigned. The table below identifies intended responsibilities, not appointed people or production grants.

| Object | Intended responsibility | Runtime access |
|---|---|---|
| `replay_decisions` | Backend + Data replay fixtures | Fixture administrator; no current application role grant |
| `mock_requests` | Backend decision/integrity service | Writer SELECT/INSERT and UPDATE(state); readers use views |
| `mock_events` | Backend append-only decision/outcome history | Writer SELECT/INSERT; reconciler INSERT; publisher SELECT; sink SELECT(event_id) |
| `mock_outbox` | Background delivery + SRE operations | Writer SELECT and INSERT(event_id); reconciler INSERT(event_id); publisher SELECT and delivery-column UPDATE |
| `mock_notifications` | Background consumer receipt handling | Sink SELECT and INSERT(consumer,event_id) |
| `mock_notification_reviews` | Reviewed operations + Security | Fixture administrator; no runtime insert/update/delete grant |
| `mock_reconciliations` | Synthetic reconciliation authority | Reconciler SELECT/INSERT; no runtime update/delete grant |
| `case_notice_context` | Publisher routing metadata | Publisher SELECT(event_id, member, action, would_action); no account or signed payload |
| Member decision views | Member-scoped read access | Respective member-A or member-B reader SELECT only |
| `training_observations` | ML fixture analysis | Trainer SELECT only; no verified labels or model promotion |
| `decision_totals` | Aggregate operational analysis | Analyst SELECT only |

The views explicitly select allowed columns rather than exposing raw request/decision JSON. Fixed member predicates and security barriers protect the two fixture reader roles; they are not generalized tenant provisioning/RLS. The internal writer is intentionally multi-member. See the [complete permission matrix and trust limits](../database/operations.md#database-access).

### Migration order and indexes

| Order | File | Dependency / result |
|---|---|---|
| 001 | [001_shadow.sql](../../database/migrations/001_shadow.sql) | Creates `sandbox` and independent replay decisions |
| 002 | [002_mock_requests.sql](../../database/migrations/002_mock_requests.sql) | Requires schema; creates requests → events → outbox in foreign-key order |
| 003 | [003_mock_outbox.sql](../../database/migrations/003_mock_outbox.sql) | Requires events/outbox; adds delivery metadata, receipts and reviews |
| 004 | [004_mock_access.sql](../../database/migrations/004_mock_access.sql) | Requires initial tables and privileged fresh-cluster bootstrap; provisions roles, ownership, views and grants |
| 005 | [005_mock_reconciliation.sql](../../database/migrations/005_mock_reconciliation.sql) | Requires migrator, requests/events/outbox; adds restricted reconciler and signed evidence |
| 006 | [006_recovery_index.sql](../../database/migrations/006_recovery_index.sql) | Requires migrator/requests; adds a bounded member/state/time recovery access path |
| 007 | [007_case_notice_context.sql](../../database/migrations/007_case_notice_context.sql) | Requires events/requests; grants publisher a security-barrier member/action/wouldAction projection |

Each migration has an explicit transaction. The test harness verifies the committed manifest before initializing a new isolated PostgreSQL 18.7 cluster, then executes its verified SQL snapshot in the declared lexical order. A second disposable cluster exercises [populated upgrades and unchanged-fixture binary rollback](../database/operations.md#database-upgrades). Compose initialization applies files only when creating a new volume. There is no production migration ledger, approved upgrade runner or downgrade procedure. Migration 004 creates cluster-wide role names and must not be applied to a shared cluster.

There are twelve indexes, including the scoped mock_recovery(member,state,observed_at,request_id) index. The original indexes comprise seven primary-key indexes, the reconciliation event unique index, the request intent unique index, `mock_attempt_window(member,sender,currency,observed_at)`, and the partial `mock_outbox_ready(next_attempt_at)` index for unpublished/nonquarantined rows. Foreign keys do not automatically add separate indexes to their referencing columns. Query plans, partitioning and production capacity are pending P03.03; these indexes do not prove latency targets.

The following review digests cover UTF-8 SQL text after normalizing CRLF/CR to LF, as Python `Path.read_text()` does. They are portable source-review checksums, not raw release artifact digests, signed provenance or a migration ledger.

| Migration | Normalized-text SHA-256 |
|---|---|
| `001_shadow.sql` | `90fe3ae6952ecc908a8d6b1b5839ead1b67d082cd46324fa8a225f1bf2d7354c` |
| `002_mock_requests.sql` | `e294381893274396c2fe5595fbe241d695acad9158cbb9a573ccee594d3fc419` |
| `003_mock_outbox.sql` | `26777f92c8534d4f2d612d44c1eb9944dece34472d515989fea62abfcc03baa7` |
| `004_mock_access.sql` | `bb8114af55b930a31e75085e3be2ad1090a8beb2d4ef1de0b466a74dfa1281b3` |
| `005_mock_reconciliation.sql` | `cd8596ea4eb85230474c361e636f1f8ed11da3f17447d1bcf519c0e6aa066fd7` |
| `006_recovery_index.sql` | `133373455ac51f7f92afe15065a9282793b9d2df4febd6b9b1ce0bc737363334` |
| `007_case_notice_context.sql` | `bb40c8f6de10585ab5e7c19de4c95c3c3e04033962c8ccc7c54cf2d4e4f892e6` |

The machine-readable [manifest](../../database/migrations/manifest.json) now enforces these same normalized-text digests through `tests/support/migration_manifest.py`. Before creating a cluster or invoking a database command, the harness checks the exact SQL inventory, unique sequential names/order, strict JSON fields, lowercase SHA-256 values and regular non-symlink source paths. Duplicate JSON fields, unsafe paths, missing/extra/changed SQL and unsupported manifests fail closed. UTF-8 text normalizes CRLF/CR to LF before hashing. Clean and upgrade scenarios execute the captured strings rather than rereading paths after verification.

Four unit tests cover the current committed inventory, portable newline normalization, immutable text snapshots, malformed metadata/order/paths/digests, duplicate JSON, non-file sources and changed/missing/extra input denial before any database startup. Migrations 001–006 are unchanged by CR11; 007 adds only the notice projection and grant. Adding a migration requires reviewing its dependency order, updating this manifest/dictionary and extending the upgrade compatibility sequence; the harness never automatically accepts a changed digest. The manifest inherits trust from the selected source commit and its review, rather than an independent signature. It does not track applied migrations in an existing database, authenticate a DBA or make Compose initialization a verified upgrade runner. Those production requirements remain pending.

On 18 December 2026, local Windows PostgreSQL 18.7 passed all nine native scenarios with this preflight: clean, populated upgrade/unchanged compiled-fixture rollback, process recovery, partitions, queries, logical restore, failure handling, case recovery and encrypted physical/WAL PITR. The run used the default non-race mode; hosted Linux race verification is recorded separately. The upgrade retained four request/event/outbox rows and the case restore retained 5 cases/57 links/24 events. PITR retained 2 requests/3 events/outbox and UNKNOWN history, excluded the late request, and denied missing/corrupt required WAL without promotion. Raw local output remains ignored at artifacts/migration-manifest-native.log. Local full backend/41 auxiliary tests (one POSIX-only Windows skip), replay/strict mTLS, Ruff and dependency/secret scans passed. Exact hosted verification is next.

### Production gaps and acceptance

The proposed identity/accounts, authoritative outcomes/reversals, rule matches/feature snapshots, policies/watchlists, cases/feedback, verified labels/datasets/models and approvals/audit domains have no production migrations here. The request registry lacks separate amount/recipient/reference columns and agreed expiry/retention. Account tokenization, encryption/key separation, legal holds, PITR, partition management, host/database failover and actual released-service rollback are not established by this dictionary. Separate [process-loss tests](../operations/recovery.md#process-recovery) cover current child-process recovery; the compatibility fixture covers only the documented synthetic SQL/JSON contract.

Use `python -m tests.integration.migrations --pg-bin /path/to/postgresql/bin --race` to reproduce existing isolated schema/constraint, signed payment, retry, outbox, clock and permission checks. Successful mock tests do not approve the target production schema. Keep P03.01.1–3 and P03.01 DONE open until the relevant complete requirements and reviewer acceptance are recorded. Frontend ownership remains with the project owner; live routing and enforcement remain disabled.
