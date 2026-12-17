# Synthetic daily-partition evaluation — P03.03.1

`database/experiments/daily_partitions.sql` is an isolated experiment, not a startup migration or a change to the current sandbox payment schema. The migration harness applies it only in a fresh `partition_lab` scenario. No application reads these tables and no live payment routing is configured.

## Evaluated design

Keep `request_registry` unpartitioned so `(member, service, idempotency_key)` remains globally unique across days. Its stable request ID points to one `(request_id, decided_at, decision_id)` decision. Partition decisions by `decided_at`; every primary/unique key referenced by children includes that partition timestamp. Reciprocal composite foreign keys ensure a request cannot point to another request's decision or acquire a second effective decision on another day. The registry-to-decision foreign key is deferred until transaction commit so both rows can be inserted atomically.

Partition events by their own `recorded_at`. A late outcome can be recorded in the next day's event partition while referencing the original decision's earlier `decided_at`. The event's parent reference includes request ID, decision timestamp and decision ID; substituting the event timestamp for the decision timestamp is invalid. An unpartitioned `event_registry` keeps event IDs unique across days, with a deferred reciprocal link to exactly one partitioned event.

The experiment creates two fixed day ranges using explicit UTC bounds for Asia/Vientiane midnight:

| Business day | Inclusive lower UTC bound | Exclusive upper UTC bound |
|---|---|---|
| 2026-12-17 | `2026-12-16T17:00:00Z` | `2026-12-17T17:00:00Z` |
| 2026-12-18 | `2026-12-17T17:00:00Z` | `2026-12-18T17:00:00Z` |

It deliberately has no default partition. An uncovered timestamp fails instead of silently accumulating in an unmonitored catch-all table. Real ahead-of-time partition scheduling, missing-partition alerts and recovery are still P03.03.3 work.

## Verified behavior

The native PostgreSQL 18.7 scenario checks the microsecond immediately before midnight and midnight itself route to different decision partitions. A next-day event referencing the prior-day decision is valid. Seven invalid operations are rejected without changing the data snapshot: cross-day duplicate intent, second decision with a mismatched registry pointer, duplicate event ID on another day, wrong parent timestamp, cross-request decision substitution, an uncovered day and detaching a partition still referenced by live registry/history rows.

`EXPLAIN (FORMAT JSON)` verifies a single-day predicate on the actual partition key scans only the corresponding day partition for both decisions and events. This checks pruning, not latency, load capacity or planner behavior for a lookup without a partition-key predicate. The fixture retains two requests, two decisions and two events with their global registry entries.

## Tradeoffs and decision status

Global registries preserve cross-day deduplication but remain write/index/retention obligations; daily partitions do not remove that bottleneck. Reciprocal foreign keys add writes and constrain transaction order. Composite references carry both request identity and partition timestamps into dependent records. Registry retention cannot be shorter than the approved retry/dispute/reconciliation requirements, and uncertain records cannot be dropped merely because a day is old.

Foreign-key protection blocks the tested unsafe detach. It is not a legal-hold/archive workflow, a backup or permission to delete data. A production retention design must coordinate registry references, events, archive verification and legal holds before detaching/dropping anything. Operational queries without timestamp predicates may still need registry lookup or scan multiple partitions.

This experiment demonstrates a feasible key/partition shape. It does not select an approved production partition policy or replace the existing sandbox tables. Actual P01 identity/time/state rules, measured query/write amplification, capacity, retention, deployment and DBA/Data/Security acceptance remain pending. Keep P03.03.1 and P03.03 DONE open until those complete requirements are satisfied.

Reproduce through `python tests/migrations.py --pg-bin /path/to/postgresql/bin --race`. The partition scenario uses SQL constraint/planner checks; the race flag applies to the Go scenarios, not to PostgreSQL itself.
