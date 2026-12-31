# WIN-02: inspect and freeze candidate feature inputs

Owner continuation authorized 28 December 2026 after WIN-01 acceptance. Both existing Windows profiles implement separate scopes; Mac reviews and integrates. Source only: no app01 action, new history trainer, installer, scope renewal, serving-model adoption, eligibility change, bank workflow, applied SQL or owner frontend change. Exact task base is posted in Issue1 after this brief is pushed. Preserve accepted WIN-01 branches.

## Problem and smallest complete outcome

The last actual target quality report has historicalRows0. That can reflect absent historical inputs, rejected old feature methods, population-sample eligibility, deduplication or recent-row capping. Existing candidate stages independently reload a changing serving feature directory. Provide a read-only diagnostic using the actual Go selector, then make each candidate cycle consume one private bounded feature snapshot. Allow an explicitly selected completed history run only after verifying its recorded configuration matches the current worker configuration. Never discover/import the latest run automatically, retag legacy rows, change selection/drift thresholds or claim complete retained coverage.

## Shared CLI contract

A owns the new worker action `inspect-core-feature-inputs`. It uses the ordinary validated observation configuration and `LMPS_SHADOW_FEATURES_DIR` (existing default when absent). It does not connect to PostgreSQL, train, write files or change serving state. It invokes the same selector as training with the unchanged180000-row cap. JSON stdout envelope:

```
{
  "action": "inspect-core-feature-inputs",
  "configuration": "<existing validated configuration ID>",
  "code": "CHECKS_PASSED",
  "readOnly": true,
  "sourceWrites": false,
  "blockingEnabled": false,
  "productionReady": false,
  "featureInputs": {
    "contract": "lmps-core-feature-inputs-v1",
    "selectionMethod": "LATEST_EVENT_TIME_V1",
    "maxRows": 180000,
    "filesScanned": 0,
    "rowsRead": 0,
    "skippedContractRows": 0,
    "skippedHistoricalMethodRows": 0,
    "compatibleHistoricalRows": 0,
    "selectedRows": 0,
    "selectedHistoricalRows": 0,
    "selectedLiveRows": 0,
    "historicalPopulationRows": 0,
    "livePopulationRows": 0,
    "earliestEventAtUtc": "",
    "latestEventAtUtc": ""
  }
}
```

All counts include explicit zeros, no raw feature rows/paths/accounts/member identities/entity prefixes. rowsRead counts decoded nonblank JSONL records, including rejected contracts. compatibleHistoricalRows counts records classified historical by the existing filename-or-sample-reason rule that pass the current method marker, before selection/capping. selectedHistoricalRows uses `SampleReason == HISTORICAL_1PCT`; selectedLiveRows is the remainder, matching quality splitting. Population counts use exactly quality's PopulationSample && LogAmountLak >0 and historical sample-reason split. Do not confuse method-marker ML counts with quality population counts. Event clocks cover selected records using the selector's existing clock/fallback. Preserve failure on malformed JSON/time/read errors and no partial success. Empty valid directory is a report with zero counts, not fabricated readiness. Fixed structured failures only; do not print private paths/raw rows. Additional aggregate counters are optional only if needed to explain actual selection.

## WINDOWS_A / WIN-02A — Go diagnostic

Branch `agent/windows-a-feature-inputs`, fresh worktree from the posted base. Own only `packages/observations/core_feature_selection.go`, new small Go observation helper if necessary, and `packages/observations/worker.go`. Reuse/refactor the selector without changing existing callers' output ordering, deduplication, cap, current historical-method guard, legacy live fallback or failure behavior. Add the action and exact shared report. No Python/TypeScript/shared Plan/test-suite edits. Existing Go checks and disposable direct traces must compare inspector counts with selected records and quality semantics for current/legacy/missing history, malformed data, empty files, population eligibility, duplicate live/historical events, recent-row capping, time fallback and no writes/DB access.

## WINDOWS_B / WIN-02B — frozen candidate input operations

Branch `agent/windows-b-candidate-inputs`, different fresh worktree from the posted base. Own only `scripts/run-core-candidates.py` and, only if unavoidable, one small adjacent Python helper. No Go, TypeScript, installer, history-helper or shared Plan edits. The new A CLI is the agreed dependency; use a clearly identified synthetic worker stub for local traces until combined review.

Before model stages, copy serving feature JSONLs into the fresh private cycle input directory using the existing features environment/default, preserving filenames and bytes. All three model stages must use this same cycle input directory through LMPS_SHADOW_FEATURES_DIR. Record private input manifest with source-byte bounds, hashes, file counts and capture times; do not pretend independently bounded per-file reads are a simultaneous global snapshot. Use real copies, never hardlinks/symlinks. Bound total bytes/files/time and retain the existing free-space/deadline/signal/STOP/single-controller protections. Explicit reasonable operational copy budgets are allowed; exhaustion/read/partial-row/mutation errors must fail the cycle before fitting, not truncate/rewrite data silently. Permit ordinary append after a captured complete prefix; do not require a permanently idle live writer. Preserve source files and all serving output paths. Baseline/feedback remain separate serving inputs; do not claim the entire model context is frozen by this feature snapshot.

Invoke the exact inspection action against the private snapshot before fitting; validate CHECKS_PASSED, envelope/report contract, configuration and required field shapes. Save its private stdout/stderr and aggregate record. A failed/malformed/missing-action inspection must fail the cycle, not silently skip. Candidate success remains review-only; input inspection does not establish drift sufficiency, accuracy or activation permission.

Add optional `--historical-run-dir` for an operator-explicit existing completed history-helper run. Require regular bounded private metadata: run.json status CANDIDATE_READY_FOR_REVIEW and current method, plus train-shadow-baseline.stdout.json CHECKS_PASSED with a nonempty configuration ID equal to the current inspection envelope and current feature method. Require its original features/features-historical.jsonl; copy unchanged under that same basename to preserve filename-based method safeguards. If the serving snapshot already has that basename, reject the collision rather than overwrite, rename around historical classification, merge arbitrarily or import a different run. Reject missing/unfinished/legacy/mismatched-scope evidence with fixed errors. Validate final combined input through the Go inspector again before fitting. Do not import the history run's baseline/model or write to its files. No DB query, discovery of /home/admin histories, automatic new training, credential prompt or scope bypass.

Keep all candidate/model/report outputs cycle-private and admin credentials removed. Status/follow logs must identify inspection/copy/model stages and failure causes without printing credentials or raw input. Preserve retry/retention and never resume a partial input directory as a complete snapshot. Validate with existing syntax/checks and focused disposable traces on Linux/WSL when fcntl/native signals are required, with actual environment limits stated. Cover bad/missing inspection, same/mismatched history configuration, malformed/incomplete metadata, filename collision, partial JSONL, appends, byte/disk/time exhaustion, signals/STOP/lock, stable hashes across stages, serving-file preservation and no adoption/network/DB call.

## Reporting and review

Post actual ACK with role/task/base/branch before implementation, then real blockers/milestones and READY_FOR_REVIEW with exact pushed SHA and actual check results. Preserve unrelated work and read native Windows Plan/instructions without checking unsupported acceptance. Source and aggregate facts only in public Issue1. Mac reviews both exact commits and combined native behavior, updates shared Plan, and integrates accepted source. Master acceptance stays6/147,0/49,0/12. Live historicalRows0 remains the last actual target result until new operator evidence exists.
