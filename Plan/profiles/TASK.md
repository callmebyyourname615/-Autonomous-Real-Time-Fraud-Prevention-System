# Coordinator task

Status: READY
Task: BH16.LOCAL01
Mode: CONTINUOUS_UNTIL_BLOCKED (owner/MAC67/458c61e).
Writer: existing Continue LMPS fraud core only; coordinator never edits source.
Base: a67dd878d31ef96e1e52a01e6052bae328ee727f on core/si09-perf01.
Previous: FRAUD01.SOURCE01.DIAG01 REVIEWED_DONE at ef5b8f6; do not repeat it. Prior task details retained in that Git history.

## Existing backlog evidence and selected outcome

Plan/BACKEND_HARDENING.md BH16 explicitly states durable high-volume counters are compiled but migration/backfill/parity/concurrency/capacity unverified. Existing packages/sandbox/counters.go runtimeCounterActivity implements complete-second aggregates plus fractional-boundary source reads for1/5/10/60/1440 minutes, current-once count, amount and recipient fields. database/migrations/014_activity_counters.sql already defines transactional normalized attempts, accumulator/source triggers and populated backfill; payment.go selects this via existing ActivityCounters flag. No BH16 native-runtime completion evidence was found in targeted committed evidence/source search.

Close the independently actionable LOCAL counter migration/backfill/parity/concurrency/recovery gap using existing owned synthetic backend tools. If focused execution exposes an actual query/helper defect, fix only that defect in counters.go and verify it. Do not manufacture a feature or claim workload/capacity/production acceptance. Actual source sender rules/packet25 remain entirely separate and unchanged; POLICY=NONE/thresholds deferred.

## Exact scope

- packages/sandbox/counters.go: read/rehearse actual existing function; only minimal directly evidenced correctness fix if needed. No redesign/new option/window/threshold, payment.go or unrelated caller change without coordinator scope review.
- Existing database/migrations/014_activity_counters.sql and existing owned database/backend migration/runtime helpers: READ/EXECUTE only in independently identified NEW disposable owned literal-loopback synthetic databases. Preserve all existing migration SQL/digests/ledgers; no production or existing root migration/configuration. No manual substitute schema/trigger or modeled query to claim native behavior.
- Plan/BACKEND_HARDENING.md scoped local BH16 status, both compact CURRENT/HANDOFF/README as necessary, safe evidence and matching checkpoints. Keep capacity/real integration/parent production gates explicitly unverified. Existing counters documentation may receive a small actual-limit correction only if needed; name it in the narrow WINDOWS claim before editing.
- No tracked tests/fixtures/framework. Use existing helpers/checks and ignored disposable direct traces; preserve old evidence and dirty/private files. No new delivery/build/repack unless a real necessary scope change is reviewed first.

## Preserved invariants

Original idempotency/request identity, atomic source/attempt/aggregate transaction, per-account serialization/leases and UNKNOWN/payment outcome protections. Exact member/sender/currency isolation, inclusive fractional boundaries and knowledge cutoff, current once, recipient/amount semantics, count ceiling and exact overflow failure. Existing source-trigger validation/immutability/ownership/restricted grants/migration witnesses remain; rollback/failure must leave no partial attempt/aggregate or changed original request/evidence. No successful-payment/economic meaning or full-source coverage inference from attempts. No policy/default threshold/activation/dispatch/scoring, new real-data mapping/cohort, Portal/WhatsApp or target query/server/DDL/service/role/config/key/receipt/queue operation. Local synthetic isolated migration rehearsal is the only database setup permitted; no target credentials or endpoints.

## Focused acceptance

1. Publish narrow same-task WINDOWS claim before changes; preserve local status/diff and all old packets. Establish actual existing migration path and disposable ownership/literal-loopback isolation before executing it.
2. Actual native migration of populated pre-counter synthetic data, exact normalized-attempt/second aggregate backfill parity and rollback on invalid/conflicting backfill. Preserve original rows and migration witnesses; no edited applied SQL or bypassed trigger/guard. If schema/migration repair is required, preserve failure and report exact finding for coordinator scope review rather than rewriting014.
3. Actual runtimeCounterActivity parity with existing pre-aggregate runtimeActivity or an exact bounded raw-source reference over the SAME native rows: empty/current-once; five windows; fractional/exact-second lower and upper boundaries, simultaneous events/future exclusion; sender/member/currency/recipient isolation; recipient familiarity and exact attempted amount. Preserve legacy return/error/evidence semantics; no performance acceptance from tiny synthetic data.
4. Focused native idempotent duplicate and two-connection/concurrent insert/rollback behavior through existing source/trigger path, plus restart durability of committed normalized/aggregate data. Verify denied/failed transactions have no partial projections and existing immutable/request/unknown-state protections stay intact.
5. Count-ceiling and amount-overflow failures are explicit unavailable/errors, not wraparound/truncation or negative/zero fallback; cancellation/query failure remains bounded and nonmutating. Build/vet only changed package if source changes; reuse unrelated completed verification and do not run old full suites/DIAG01/packet25 pilot.
6. Publish actual scoped results/limitations in both compact Plans/checkpoints; normal source/handoff push and same-task WINDOWS PUSHED/DONE/released paths. If an actual blocker/failure prevents completion, publish exact preserved partial state/finding instead of claiming acceptance. Native verification is local only; BH16 real workload/capacity and broader acceptance remain open.

## Continuous handoff

Coordinator has finished READY publication before writer claims. Writer is the only committing party through claim/implementation/DONE and must not edit TASK/COORDINATOR/MAC. Coordinator performs read-only Git waits while that claim is active; after same-task PUSHED/DONE/release, reviews only relevant diff/evidence and immediately publishes next feasible READY in the same active conversation. No per-phase final,5min stop or await-owner-next; stop only owner STOP, genuine all-ready-work blocker/exhaustion, actual failure or low quota with exact checkpoint. No permanent poller/new session/cloud automation.

Prepared UTC: 2026-12-23T04:06:31.584233+00:00
