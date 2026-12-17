# Synthetic query and storage measurements — P03.03.2

The disposable `queries` scenario seeds 12,000 requests, 12,000 decision events and 12,000 outbox rows. Eighty percent of senders are one synthetic hot account; 1% of outbox rows are unpublished. Payloads and signature markers are synthetic storage fixtures, not authenticated payment requests. No fixture is routed to a real payment service.

Run `python tests/migrations.py --pg-bin /path/to/postgresql/bin --race`. The harness captures PostgreSQL `EXPLAIN (ANALYZE, BUFFERS, WAL, FORMAT JSON)`, actual index names, row counts, heap/index/total relation sizes and explicit assumptions in ignored `artifacts/query-plan-report.json`. The state-update measurement runs in a transaction that is rolled back, and the original row must remain identical.

## Observed local run

PostgreSQL 18.7 on Windows, warm cache; these timings are observations, not CI thresholds or approved latency targets:

| Query | Execution ms | Shared hit blocks | Observed index |
|---|---:|---:|---|
| Exact member/service/intent lookup | 0.182 | 3 | Intent unique index |
| Hot-sender five-minute range with stable time bounds | 0.236 | 31 | `mock_attempt_window` |
| Hot-sender range with volatile `clock_timestamp()` predicate | 6.422 | 1091 | Sequential scan in this fixture |
| Ten pending outbox rows | 1.572 | 480 | `mock_outbox_ready`, `mock_events_pkey` |
| One rolled-back request-state update | 0.881 | 30 | Request primary key; root node reported 1 WAL record / 80 bytes |

The first draft's index assertion failed for the volatile-clock variant. The actual store already captures database time once and passes it as bound range values. The corrected representative query uses stable bounds, and the volatile variant remains in the report to make the planner difference visible. Do not move a changing wall-clock expression into the account index range predicate when a captured decision instant is available.

No shared read blocks were observed in this warm run. This does not measure cold-disk throughput, durable commit cost or physical I/O latency. Root-node WAL for one update is not a full request/event/outbox write-amplification estimate. Raw plans remain in the artifact for inspection; production sizing requires representative payloads, insert/commit measurements, concurrency, checkpoints, vacuum, replicas and approved traffic.

## Hypothetical retention arithmetic

The generated report includes 30/90/365-day primary-storage arithmetic using measured per-row relation totals and explicit assumptions of two million requests/day and five events plus five outbox rows/request. Those are scenario assumptions from the planning baseline, not measured demand. The observed fixture extrapolates to approximately 154.1 GB, 462.2 GB and 1.87 TB respectively (decimal units).

These figures include only the three measured tables and their current indexes/overhead, scaled linearly from a small fixture. They exclude retained WAL, replicas, backups, cases, labels, profiles, snapshots, archival rules, real payload growth and operational headroom. They must not be used as procurement or production capacity approval.

## Blocked query coverage

- Member/reference history: `mock_requests` has no structured reference column or approved member reference/reuse contract.
- Incoming/outgoing account-token histories: the approved member/identifier/token schema and an incoming-account index are absent. The existing sender window covers only synthetic sender labels.
- Open cases: case tables and their status/access contract are not implemented.

These exact gaps are recorded in the report and Plan. P03.03.2 remains open for full query coverage, complete write-amplification/capacity validation and DBA/Data acceptance. Existing application SQL and production indexes are unchanged by this measurement task.
