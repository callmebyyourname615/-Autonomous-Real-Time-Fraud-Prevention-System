# Architecture

<a id="architecture"></a>

## ADR 001 · Local replay and the target decision path

**Status** Recorded for P02.01.2. Live integration awaits a signed payment contract.

Keep the Go decision path in one process per instance. A remote scoring call for every rule would consume the member timeout budget. The current demo evaluates a fixed batch in memory and exposes read-only results. Its latency cannot establish production capacity.

The explicit [synthetic core mode](../api/core.md#core-runtime) now wires the existing PostgreSQL-backed mock handler into the same gateway binary on a separate HTTPS loopback port. It runs signed request → durable decision/outbox → conditional mock dispatch → retained outcome independently of replay, Node and the frontend. It uses synthetic profiles/policy only; it does not authorize production forwarding or train a model.

1. Python fits the median amounts in synthetic history and generates an ordered one-hour batch.
2. The Go worker rejects conflicting references, counts identical retries once, and calculates sender attempts from the last five minutes, including the cutoff and current request.
3. The Go gateway combines amount and frequency points. The amount contribution is six times the amount-to-median ratio, rounded down and capped at 60. Each prior attempt adds 14 points up to 40. Scores below 40 simulate ALLOW, 40–79 simulate MONITOR and 80–100 simulate BLOCK. All data is synthetic. These thresholds have no approval for live use.
4. NestJS serves the React build and the read-only replay API. The browser plays the batch locally. Replaying never submits payments or modifies a database.

### Persistence and scaling decisions

- PostgreSQL will own durable request identity, decisions, outcomes and outbox events. The optional sandbox migration exercises only the simulated decision shape. No application stores live decisions.
- Redis will hold rebuildable low-latency counters and profiles. Keep payment outcomes in the authoritative payment system. Before clustering, test hot accounts, failover and duplicate events against the agreed peak.
- Introduce Kafka when independent consumers need durable replay or the measured backlog exceeds the agreed recovery budget. Continue to deduplicate events at consumers.
- Introduce ClickHouse when historical queries demonstrably degrade operational latency or exceed the reporting budget after indexing and preaggregation.
- Replicate for approved availability targets. Add application instances when sustained tests show saturation. Consider database sharding only when the optimized primary cannot meet measured write demand. A new instance cannot repair a shared database bottleneck.

See [the planned data model](../../Plan/DATA_MODEL.md) and [acceptance criteria](../../Plan/ACCEPTANCE.md). Identity, approval, signing, reconciliation and failure controls remain prerequisites to connecting any real payment route.

Explicit core mode also runs the existing durable publisher against a local SQL sink, exports operator-authenticated metrics, serves signed member inquiry and accepts separately signed synthetic reconciliation with atomic evidence retention. See [core operations](../api/core.md#core-operations). These operations preserve the existing payment decision and dispatch guards.

CR05–CR09 share the batch velocity calculator with bounded durable account replay, retain immutable decision-time evidence, verify scoped expiring synthetic policies (default OFF) and expose read-only recovery reporting. Dispatch checks original policy expiry after acquiring its row lock. CR10 uses the existing Nest/SQL case domain with a separate fraud_cases database and per-actor database logins; CR11 connects committed notifications to scoped durable cases through a separate signed service identity. Case work never dispatches payments or changes financial outcomes. See [the implementation review](../evidence/core-review-2026-12-18.md).
