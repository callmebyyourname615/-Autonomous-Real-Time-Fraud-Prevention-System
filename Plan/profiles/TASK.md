# Coordinator task

Status: READY
Task: BH20.LOCAL01
Mode: CONTINUOUS_UNTIL_BLOCKED / owner MAC67/458c61e.
Writer: existing Continue LMPS fraud core only; coordinator owns TASK/COORDINATOR.
Base: f0d890cd2d685f69352e26fc04ffc2d9f38c3ef8 on core/si09-perf01.
Previous: BH19.LOCAL01 REVIEWED_DONE with this handoff; WINDOWS55/74e2a24 DONE/released. Documentation-only, unchanged graph/behavior/original015/016 witnesses and both Plans/checkpoints verified; writer60 native graph/cap checks reused, not rerun. Scope/history at83be80c/sourcef0d890c. Prior BH16/BH17/BH18/DIAG01 complete.

## Existing backlog/evidence/outcome

Plan/BACKEND_HARDENING.md BH20 explicitly leaves detection-quality/drift runtime unverified: scoped READER CLI, equal bounded baseline/current windows, corrected/withdrawn/conflicted cutoff-aware labels, delay eligibility, missing/unknown denominators and descriptive drift. Existing apps/fraud-ai/outcomes.py OutcomeStore.monitor already enforces READER, outcome_store.barrier, bounded snapshots/cutoff, monitoring_report and final identity recheck; monitoring.py supplies the report.

Existing MONITORING.VALUE01/CI01 repair (Plan/evidence/2026-12-22-monitoring-value-ci.json,19 focused checks/720 permutations) is COMPLETE and must be reused, not rerun or treated as a new defect. Select only the remaining actual native scoped CLI/database/knowledge-window integration gap. No new model/quality framework, metric, threshold/default, training or production quality claim. POLICY=NONE/owner thresholds deferred.

## Exact scope

- apps/fraud-ai/outcomes.py: existing monitor/CLI routing and directly required read/auth/error handling only for a minimal directly evidenced defect. apps/fraud-ai/monitoring.py: existing report validation/window/cohort/availability logic only if an actual new defect requires correction; preserve completed value fix and existing schemas/metrics.
- Existing intake.py/behavior.py helpers and original outcome-store migrations008/009/prior schema/owned backend tooling READ/EXECUTE ONLY in a new independently identified owned literal-loopback disposable database. No applied SQL/manifest/ledger edit, modeled schema/permissions, intake/feedback/rule redesign or new auth contract. Report exact out-of-scope/schema defect for coordinator review before expanding.
- Plan/BACKEND_HARDENING scoped local BH20 status, both compact CURRENT/HANDOFF/README/safe evidence/checkpoints. No tracked tests/fixtures/framework, full old intake/splits/monitoring-value/permutation/CI/gofmt/worker suites, worker/delivery/repack or frontend changes.

## Focused acceptance/invariants

1. Same-task narrow WINDOWS claim, actual dirty/private/packet preservation and owned physical/literal-loopback preflight. Original canonical outcome-store SQL/functions/role grants/immutability/barriers must be used; no target credentials/endpoints or admin-mode product query presented as READER execution.
2. Actual existing restricted READER OutcomeStore.monitor and existing CLI monitor on bounded native retained synthetic decisions/reports/conflicts; valid scope succeeds, inappropriate role/expired or revoked/foreign scope fails fixed without partial output. Verify final identity recheck/barrier behavior where directly feasible. Preserve source permissions and all transaction/report/conflict/auth/audit state under successful/denied reads.
3. Equal baseline/current half-open periods, exact boundaries/timezone-equivalent instants, cutoff<=capture and requested-delay eligibility. Controlled native report corrections/withdrawals/conflicts before/after cutoff must use only cutoff-known verified labels; unknown/unlabeled/ineligible values stay explicit, not silently legitimate/zero-risk. New cases exercise native snapshot/model/monitor integration, NOT rerun19/720 completed population repair cases.
4. Actual bounded snapshot row caps/unavailable or malformed evidence/input/future cutoff/timeouts produce fixed errors/no partial groups or raw data; no cap expansion or skipped bad row. Descriptive cohort/histogram/drift/ratio null behavior remains existing contract. No raw accounts/QR/reference/request/credential/SQL values in safe report/errors; any private fixture/log remains local/ignored.
5. No policy selection/activation/replay or new threshold numbers. Use no-candidate data and, only where needed, already-retained owned synthetic fixture decision evidence as READ-ONLY test input; do not create/activate candidate rules or real R002/R014 policy. Synthetic delay/window fixtures are query checks, not new real operational policy. No model selection/retraining, real labels/calibration/accuracy/FPR/recall/capacity inference or reuse of20-sender counts as labels.
6. Preserve exact money/large integer handling and existing missing-value denominators while reusing completed repair evidence. Pure-helper checks must be labeled separately from actual native CLI/SQL execution. Repeat only changed/new native path checks, no completed full suites/builds; Python syntax/Ruff target only if source changes and relevant existing check applies.
7. Stop owned synthetic server, preserve all old roots/failures/packets; actual local commands/results/witnesses/limits in both compact Plans/checkpoints. Broader BH20 real quality/production acceptance remains unchecked. Normal source/handoff push; same-task WINDOWS PUSHED/DONE/RELEASED, then remain active for coordinator review/next unique READY, no phase final/owner-next.

Preserve every canonical/source/time/scope/privacy/error/receipt/lease/idempotency/UNKNOWN/payment guard and all private/dirty/old packet work. No target/server/DDL/recovery/grant/config/key/service/queue/receipt operation, policy/activation/Portal/WhatsApp. Only new owned isolated synthetic local setup is allowed; scoring/dispatch/blocking/productionReady remain false.

## Continuous baton

Coordinator READY push first; writer sole committing party through claim/implementation/DONE, no TASK/COORDINATOR/MAC edits. Coordinator read-only20-30s waits until same-task DONE/release, reviews and immediately publishes next feasible existing READY. No duplicate ID/session/source writer or permanent daemon/cloud schedule. Stop only owner STOP/genuine exhausted ready backlog/necessary unavailable dependency/actual failure/low quota with exact checkpoint.

Prepared UTC: 2026-12-23T05:05:53.738511+00:00
