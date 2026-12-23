# Coordinator task

Status: READY
Task: BH18.LOCAL01
Mode: CONTINUOUS_UNTIL_BLOCKED / owner MAC67/458c61e.
Writer: existing Continue LMPS fraud core only; coordinator owns TASK/COORDINATOR only.
Base: 5d6c60d2ce7d76af83adadd67d404dc1ad51b3e9 on core/si09-perf01.
Previous: BH17.LOCAL01 REVIEWED_DONE with this handoff; WINDOWS51/f66a2ad PUSHED/DONE/released. Exact four-line UTC-only flow change/hash, unchanged behavior.go/canonical015 and both Plans/checkpoints reviewed. Reported71 native/build/vet results reused, no rerun. Previous task atfb13967 and source5d6c60d; BH16/DIAG01 complete too.

## Existing backlog evidence/outcome

Plan/BACKEND_HARDENING.md BH18 explicitly leaves richer behavioral profiles runtime unverified: dedicated authorized leased worker, completed-UTC-day7/30/90 median/P90/P99, observed days/hours/recipients, short-history/staleness/source limits. Existing analysis_worker.go RunAnalysis/refreshAnalysis already claims through sandbox.claim_analysis, reads sandbox.analysis_attempts, computes buildBehaviorProfiles and publishes sandbox.publish_analysis after snapshot validation. No new feature/domain threshold is needed.

Close ONLY that existing local runtime/profile gap through actual current worker/functions. Fix a directly evidenced small profile/worker-glue correctness defect if found; do not invent a change if current behavior passes. Real integration, capacity, profile calibration/production quality remain unverified. Existing technical short-history20-observation rule is not an owner fraud threshold and must not be changed; POLICY=NONE/owner thresholds deferred.

## Exact scope

- packages/sandbox/analysis_worker.go: only existing worker claim/read/profile/publication glue and buildBehaviorProfiles as necessary for an evidenced defect; no graph-algorithm/scheduler redesign. Use bounded refreshAnalysis invocation(s), no permanent worker/daemon/service.
- packages/sandbox/behavior.go: only directly related profile/snapshot validation/serialization if an actual observed defect requires it. Flow helper, prior UTC fixes, counters and real observation modules unchanged. If additional code/schema repair is necessary, preserve/report exact finding for coordinator scope review first.
- Existing canonical015/016 and required migration path READ/EXECUTE ONLY on new independently identified owned literal-loopback disposable clone, using original helpers/manifest/digests/roles/functions. Reuse prior owned prefix without rerunning BH16/BH17 checks; preserve those labs/evidence. Do not edit applied SQL/manifest/ledger or fabricate modeled auth/source schema.
- Plan/BACKEND_HARDENING.md scoped BH18 local results/overlap, compact both CURRENT/HANDOFF/README/safe evidence/checkpoints. No new tracked tests/fixtures/framework/action/worker packet/repack/operator execution.

## Focused acceptance/invariants

1. Narrow same-task WINDOWS claim; inspect/preserve actual dirty/private work and old packets. Owned literal-loopback physical/database identity before native setup; no target endpoint/credential operation.
2. Actual separately authorized restricted analysis worker claims/reads/publishes a bounded profile through existing SQL, not admin-mode product execution or bypassed grants. Verify meaningful wrong/unauthorized/expired or foreign scope denial and lease-owner/stale publication rejection using actual existing guards. Failure/cancellation must not publish partial/default-success profiles or mutate original source/payment/outcomes/normalized attempts; only intended local analysis job/cache/audit state may change.
3. Actual profile data across completed UTC days and7/30/90 boundaries, current-day/future exclusion, observed-day/active-hour/recipient counts, exact odd/even median and P90/P99 ranks including extreme positive amounts. Preserve existing source-time/knowledge and identity/member/currency isolation, no floats/overflow or account/raw-neighbor output. Compare computed profile fields to exact bounded reference over same validated native source; no claim that synthetic data calibrates behavior or implies full history.
4. Empty/19-versus20 short-history, source-limit/null/unavailable semantics and stale/future/missing snapshot integration through existing runtimeBehavior/read_analysis. Test source-limit with existing bounded helper where meaningful and label pure helper versus actual cap traversal honestly; no mass workload or new abstraction just for a test. Graph is only incidental existing snapshot validation here; BH19 graph/relationship semantics are NOT accepted by inference.
5. Bounded claim/read/publication failure and restart/retained profile behavior, immutable snapshot/idempotent same-owner publication or documented conflict semantics. Record common lease/auth/restart cases covered ONCE for later BH22/BH25 reuse; generation invalidation/requeue/full readiness matrices remain separate unverified gaps. No timer/background process left running; stop owned server and preserve private failure evidence.
6. Build/vet only changed package if needed. No old BH16/BH17/DIAG01/worker/LF/PC02/pilot suites. Both compact Plans/checkpoints and safe evidence record commands/results/failures/limits, migration/source witnesses and explicit parent gates. Normal source/handoff push, same-task WINDOWS PUSHED/DONE/claims RELEASED; stay active read-only for coordinator review and next READY.

Preserve closed validation, exact values/UTC/source/scope/privacy, receipt/lease/idempotency/UNKNOWN/payment guards and all old dirty/private/packet files. No real source success/mapping/calibration/full coverage inference. No target/server/DDL/recovery/grants/config/key/service/queue/receipt operation, policy/candidate rules/replay/scoring/dispatch/blocking/productionReady activation, Portal or WhatsApp. Isolated synthetic local setup is the only database activity allowed.

## Continuous baton

Coordinator completes READY push before writer claims. Writer sole committing party through claim/implementation/DONE; no TASK/COORDINATOR/MAC edits. Coordinator read-only20-30s waits until same-task DONE/release, then relevant review and immediate next existing feasible READY. No per-phase final/owner-next/5min stop. Stop only owner STOP/genuine exhausted ready backlog/necessary unavailable dependency/actual failure/low quota with exact checkpoint.

Prepared UTC: 2026-12-23T04:35:53.583252+00:00
