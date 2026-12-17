# Initial architecture and data contract

[Master plan](README.md) · Confirm these proposals in P01–P03 before writing migrations.

```text
Member → LB → Go Gateway [verify → reserve → features → score → policy → persist]
                     ↕ Redis                  ↕ PostgreSQL          ├─ ALLOW / MONITOR → LMPSCore
                     features                 registry + outbox    └─ BLOCK → signed reject
LMPS read-only snapshot / CDC → reconciliation worker → outcomes / features / analytics
Member reports → validation → labels → offline training → validation → approved artifacts
Outbox → alert + case worker → operations UI → reviewed feedback
```

Run the decision path inside one Go process per instance with shared state. Isolate Admin API permissions from the gateway. Choose Go or NestJS for administration and React/TypeScript for the UI. Run Python training inside the approved network. Add Kafka when several consumers need distribution or replay, and ClickHouse when measurements show analytics affecting core workloads. Restrict analysts to approved datasets.

## Core tables

| Domain and record scope | Keys, data and constraints |
|---|---|
| identity.members / accounts | member_id, account_id and unique(member_id, identifier_type, token_version, account_token). Map key rotations to the original account_id. Use HMAC over an agreed representation. first_seen_at records first observation, which may differ from account opening. |
| transactions.request_registry per payment intent | request_id, unique(scope, idempotency_key) per P01, fingerprint, decimal amount, currency, sender and receiver, state, decision pointer, created_at, expires_at. Retain through retry and dispute periods. Never purge UNKNOWN records. |
| transactions.events / outcomes per event | event_id, request_id, source_key, occurred_at, observed_at, source_status, mapped_status and correction_of. Append history including reversals and derive the latest state separately. |
| detection.decisions per effective decision | decision_id, decided_at, request_id, action, mode, would_action, rule/model/feature/policy_version, risk, reason and latency_us. Enforce one effective decision in the registry. Separate experiments by shadow_run_id. |
| detection.rule_matches / feature_snapshots | Reference the decision including its partition key. Store rule_version, actual, threshold, feature_as_of, missing mask and snapshot digest. Retain only data needed for explanation and replay. |
| transactions.outbox_events | event_id, aggregate_id, sequence, event_type, schema_version, created_at, published_at and attempts. Enforce a unique receipt per consumer and event_id. |
| intelligence.profiles / relationships | account_id+currency+window+as_of or sender+receiver+currency+window, counts, distinct counts, quantiles, sample_size, coverage and computed_at. |
| rules.versions / policy_versions / policy_rules | Immutable versions, scope, priority, typed predicates, approved_by, effective_at, expires_at and model mapping. Prevent ambiguous overlapping active versions. |
| watchlist.entries / history | Account, issuer, authorization, action, validity period, revision and revocation time. Preserve provenance and history. Prevent stale cache use after revocation. |
| investigation.alerts / cases / links / feedback | event_id, case_id, owner, status, SLA, many-to-many account and request links, evidence reference, outcome and reviewer. |
| ml.labels / datasets / models | issuer+report+revision, request_id, result, type, known_at, dataset cutoff, feature_version, metrics, digest, approval and rollback version. |
| governance.approvals / audit_logs | Actor, role, scope, time, decision, reason, before/after digest and trace_id. Retain a tamper-evident copy and restrict deletion. |

## Retry-safe forwarding

1. Authenticate and verify the signature before reserving the registry key. Return the agreed conflict response when the same key accompanies a different payload. Never reuse a decision for a different amount or recipient.
2. Reuse existing results according to contract. For in-flight work, bound the wait and return the agreed status. Never count or forward a retry twice.
3. After scoring, commit the decision, outbox entry and conditional registry update together. BLOCK means NOT_FORWARDED even if signing fails. A response failure cannot change the decision to ALLOW.
4. ALLOW / MONITOR → READY → SENDING. Authorize one worker to dispatch. Record SUCCESS, FAILED or UNKNOWN. After a crash during SENDING, reconcile through the approved status procedure before further action.
5. Append late outcomes and reversals as new events. Preserve the original evidence. A PostgreSQL commit alone cannot guarantee exactly-once HTTP payment delivery.
6. Redis may update before the database commit. Use retry-safe event tokens per account and repair from durable history. Redis and PostgreSQL do not commit atomically together.

## Capacity and scaling

At two million requests per day and 1 KB per decision, raw decisions consume about 2 GB per day or 730 GB per year before indexes, WAL, replicas and backups. Five events per request produce ten million events daily. Measure actual row sizes and estimate capacity per table before procurement.

- Store UTC timestamps and an agreed business date separately. Evaluate daily partitions with real data. Use PK (decided_at,decision_id) with complete child foreign keys or an equally consistent design.
- Move analytics reads to replicas or an analytical store. Do not rely on lagging replicas for deduplication. Consider sharding when the optimized primary cannot sustain writes.
- Place Redis keys requiring atomic updates in the same account hash slot. Test hot accounts, eviction and rebuild after failover. The cache cannot establish payment outcomes.
- Have the Data Owner set retention by dataset. Verify checksums and restore tests before detaching partitions. Reporting access to records since 2022 does not automatically allow training.
