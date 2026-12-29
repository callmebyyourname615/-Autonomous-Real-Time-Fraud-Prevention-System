# WIN-04: reproducible chronological Core replay

Accepted in source after exact Windows submissions and Mac native combined review at 01f73161272a6b5840f577376d99a33169fcbf7b. See [review evidence](evidence/2026-12-29-win04-replay-review.json). This contract records the implemented scope; no live deployment or real accuracy acceptance follows.

Owner authorized next-phase implementation on29 December2026. Both existing Windows profiles implement disjoint scopes; Mac reviews/integrates. Preserve accepted WIN01/WIN02/WIN03 branches and the running app01. This adds a runnable offline evaluation audit and one-shot private runner, not a new testing framework, serving classifier, fraud confirmation, automatic trainer, model adoption or notification gate.

## Findings and smallest complete outcome

Existing ReplayCoreTraining and -core-training-replay already bound input to8MiB/10000 rows, restrict mode to SYNTHETIC, split chronological windows, exclude training cases seen in validation, respect outcome known-at cutoffs and compare daily review capacity. Reuse them. Existing report lacks the exact input fingerprint, feature-method inventory and explicit limits needed for reproducible operator review. Input features and reference scores are caller supplied: no marker can independently prove point-in-time construction, real outcomes or correspondence to the serving Core.

A adds additive audit metadata to the existing successful report, including insufficient-label results. B freezes the exact synthetic input and worker into one private run directory, invokes only the existing standalone flag, validates audit identity/limits and retains hashes/reports/follow logs. No real input importer, bank workflow, new model algorithm, DB/config access, online service or perpetual loop.

## Pinned additive Go output

Keep current ReplayCoreTraining signature/input schema/8MiB and10000-row bounds, all existing report fields/status/counts/metrics, selection, classifier fitting, reference ranking, clocks and error behavior. Every successful result after full validation has a required new audit object, even when status is INSUFFICIENT_LABELS. Invalid requests return the existing failure and no partial success report. Exact audit keys:

```
{
 "contract":"lmps-core-training-replay-audit-v1",
 "dataKind":"SYNTHETIC",
 "inputSha256":"<64 lower-case hex of exact stdin bytes>",
 "inputBytes":1234,
 "rowsRead":60,
 "trainStartUtc":"<actual RFC3339Nano UTC>",
 "trainEndUtc":"<actual RFC3339Nano UTC>",
 "validationStartUtc":"<actual RFC3339Nano UTC>",
 "validationEndUtc":"<actual RFC3339Nano UTC>",
 "freezeAtUtc":"<actual RFC3339Nano UTC>",
 "eventClock":"TX_TIME_LAO_ASIA_VIENTIANE_V1",
 "featureContract":"lmps-feature-snapshot-v1",
 "featureMethodCounts":{"current":0,"missing":60,"other":0},
 "featurePointInTime":"UNVERIFIED",
 "referenceScores":"CALLER_SUPPLIED_SYNTHETIC",
 "candidateKind":"IN_MEMORY_RETRAINED_SUPERVISED",
 "trainingOrder":"EVENT_TIME_THEN_SOURCE_ID",
 "caseOverlapPolicy":"EXCLUDE_TRAIN_CASES_SEEN_IN_VALIDATION",
 "metricBasis":"SYNTHETIC_BATCH_OUTCOMES_ONLY",
 "activationAllowed":false,
 "fraudAccuracyEstablished":false,
 "limitations":["FRAUD_ACCURACY_NOT_ESTABLISHED","INPUT_FEATURE_LINEAGE_UNVERIFIED","NO_DEPLOYED_CORE_COMPARISON","REFERENCE_SCORES_CALLER_SUPPLIED","SYNTHETIC_OUTCOMES_ONLY"]
}
```

featureContract is the existing CoreFeatureSnapContract, exactly lmps-feature-snapshot-v1. Method current means exact CoreHistoricalFeatureMethod, missing means empty, other means every other string, across all validated rows regardless of outcome/window/selection; sum equals rowsRead. This is inventory, not provenance verification and does not reject older accepted synthetic rows. Hash raw bytes before mutation/sorting; no generated wall-clock fields in audit. Same exact input must reproduce the report; permutations may change the raw fingerprint while preserving semantic counts/metrics. Do not include raw source/case/member/entity IDs, paths, feature rows or model coefficients in new metadata.

referenceScores is CALLER_SUPPLIED_SYNTHETIC only when dailyReviewBudget>0; otherwise NOT_REQUESTED and replace REFERENCE_SCORES_CALLER_SUPPLIED limitation with REFERENCE_COMPARISON_NOT_REQUESTED. Limitations sorted/unique. UTC clocks are actual parsed batch boundaries, not inferred feature coverage. Existing known-at rules remain: training outcomes known by validationStart, validation outcomes known by freeze; do not silently move cutoffs or claim a deployed reference model. Preserve unknown/late/outside/case-overlap accounting and legacy reviewComparison/metric names. metricBasis and fraudAccuracyEstablished make their synthetic limits explicit, not an authorization for live use. Existing standalone CLI exclusivity must remain.

## WINDOWS_A / WIN-04A

New isolated worktree/branch agent/windows-a-replay-audit from the posted exact base. Own packages/observations/core_training_replay.go and, only if necessary, core_training_review.go and a small adjacent Go audit helper. No Python/TypeScript/frontend/SQL/installer/main flag/shared Plan/permanent test changes. Add the audit to the existing coreTrainingReplayReport and populate it only after current input validation, before any successful early return. Reuse existing rows, clocks, constants and deterministic fitting/ranking. Do not add another replay/scoring implementation or change policy/thresholds/promotion.

Run existing Go observations/worker checks and focused disposable native traces: positive and insufficient labels; exact raw-byte hash; current/missing/other counts incl unknown/late/outside rows; input permutations and equal-time ties; train/validation case overlap; known-at boundaries; unknowns/negative controls; reference budget on/off and ranking preservation; invalid/over-limit input and sole-flag behavior; no filesystem/model/DB output. Report actual limits. No new committed tests/fixtures. Push exact task ref and READY_FOR_REVIEW, then hold.

## WINDOWS_B / WIN-04B

New isolated worktree/branch agent/windows-b-replay-runner at same posted base. Own only scripts/run-core-replay.py (one runnable standard-library Python tool). No Go/TypeScript/SQL/frontend/installers/candidate controller/shared Plan/permanent tests. CLI:

```
python3 scripts/run-core-replay.py --worker /absolute/worker --input /absolute/synthetic.json --output-root /absolute/private-review --max-seconds 300
```

POSIX Linux/macOS; native Windows can return a fixed unsupported-platform error, with WSL verification. --max-seconds default300, integer1..1800. No automatic discovery, root requirement, network, config, DB or scheduler. Source inputs must be existing regular non-symlink files (reject linked components/hard-linked inputs), input<=8MiB, worker<=256MiB and executable. Never chmod or modify originals. Source parent may be ordinarily accessible for synthetic input, but reject group/world-writable worker or source files. Create missing output-root privately only if its existing parent is safe and path has no symlinks; require existing root to be private, caller owned and a directory. Use a new never-overwritten700 run directory; all artifacts private600, frozen worker700, frozen input read-only400. Keep1GiB free-space reserve; bounded copies verify source identity/version and hashes, rejecting change/append/truncate/replacement. Source paths and content must never be re-tagged or altered. Do not follow links or invoke a shell.

Input JSON must be a single valid strict object with mode SYNTHETIC (reject duplicate keys, NaN/Infinity and parse/depth failures) before any invocation. Reuse existing Go validation for replay semantics rather than recreating training/splitting. Preserve exact bytes. Execute only [frozen-worker, '-core-training-replay'] with frozen input stdin, run-directory cwd and minimal environment (no inherited LMPS/DB/credential variables). Hash copied worker and input. This mode performs ephemeral in-memory fitting; never claim that it executes current serving models.

Keep manifest.json, input.json, frozen-worker, worker.stdout.json, worker.stderr.log, progress.log and status.json inside the private run. Before fitting record hashes/sizes and RUNNING. Log fixed stage/heartbeat elapsed values at most every5 seconds. Bound each worker output stream to1MiB and stop/reap the owned process group on overrun, timeout or SIGINT/SIGTERM; never touch unrelated sessions/processes. Retain private failure evidence and terminal status. Use atomic status/manifest writes and no unbounded subprocess buffering. Expose follow command for progress.log and a concise safe terminal summary; do not print raw stdout/stderr/features/identifiers/model metrics as proof of real accuracy.

On exit0, require one strict JSON report with mode SYNTHETIC, status INSUFFICIENT_LABELS or SYNTHETIC_VALIDATION_COMPLETE, required audit matching exact copied input SHA/bytes/row count, exact constants/false flags and bounded method counts/clock ordering/limitations. Validate the pinned audit shape; allow existing root report fields. Verify frozen input/worker hashes unchanged after run and report hash in manifest. No latest-file lookup or trusting a worker-supplied success flag without these checks. Unsupported old worker (missing audit), mismatch, malformed report, outputs/timeout/signal must not result in COMPLETED.

manifest/status contract lmps-core-replay-run-v1: status RUNNING/COMPLETED/FAILED/TIMED_OUT/INTERRUPTED; reportStatus null until validated; evaluationComplete true only for validated SYNTHETIC_VALIDATION_COMPLETE, false for INSUFFICIENT_LABELS; activationAllowed=false and fraudAccuracyEstablished=false always. COMPLETED is process/audit completion, never suitability for adoption. Fixed safe failure codes and precise artifact hashes; no model/config/bank/production metadata invention. No --resume/retention/daemon API is needed.

Run syntax/existing Ruff and disposable POSIX/WSL runner traces against an explicitly identified worker stub for independent guards; actual Go integration is Mac's task. Cover stable copies/hashes/private modes, old/malformed/mismatched report, insufficient labels, source mutation/link/path/budget/output/time/signal guards, child reaping and preserved sentinel files. Injected limits/stubs are reported as such. Push exact task ref and READY_FOR_REVIEW, then hold.

## Coordination and acceptance

Both actual ACK role/task/base/branch in Issue1, preserve accepted branches/unrelated work and native Windows Plan. No public raw input/log/model/credential material. Mac owns shared Plan; after exact combined native Go/runner review A alone synchronizes the native Plan checkpoint. No new acceptance checkboxes, main merge/deployment/app01 inspection, source history import, policy/model activation, notification/cooldown/cursor change, frontend or bank work. Current target historicalRows0/fraudAccuracyEstablished=false remains the last observed fact, not a new measurement. Master acceptance6/147,0/49,0/12. A separate coherent delivery and actual authorized bounded target inventory still follow this source increment.
