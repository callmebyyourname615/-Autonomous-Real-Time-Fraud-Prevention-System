# SI08 core review, descriptive baseline and candidate replay

Use the existing healthy folder8 observation/preparation/evaluation deployment and current approved scope. This continuation adds a short-lived owner-read-only review tool. No migration, scope renewal, persistent container replacement, key generation, data copy, ACK replay or policy activation is required. The evaluator keeps collecting snapshots while the review runs.

## One review workflow

After upload/internal checksum verification, use the image tag in this package's README:

```bash
sudo bash ./review-core.sh lmps-observation:review-RELEASE_TIMESTAMP
```

The helper builds a tool image and runs two separate read-only actions with the private admin environment/config mount:

1. Existing inspect-mapping: bounded approved-member source/identifier/state/clock/currency projection review. With no explicit mapping file, proposed financial states remain UNKNOWN. Public inspected status codes are bucketed; unknown raw result strings, account/QR/reference/amount/token/key values are not printed. Accepted and quarantined event samples are revisions, not unique payment counts.
2. New review-core: current-scope24-hour retained-snapshot baseline, job/gap denominators and optional candidate replay. It never calls configure, grant, claim, accept, ACK, retry or heartbeat. PostgreSQL queries run in a REPEATABLE READ READ ONLY transaction with5-second statement/1-second lock budgets. A final fresh current-scope/expiry query rejects a concurrent revocation/configuration change; an expired candidate cannot publish a successful review.

For current runtime readiness use the existing worker, independently of historical review:

```bash
sudo docker exec lmps-volume-evaluation /app/fraud-worker \
  -observation-config /run/observer/intake.json -observation-action check-evaluation
```

## Baseline meaning and bounds

Only verified completed evaluation result/job pairs under the exact current configuration are used. The reader checks all existing lineage hashes, original input digest, same binding/result safety and independently SQL-derived retained evaluation. It reuses EvaluateActivityRules for snapshot/witness/window/quantity validation, verifies the exact approved member set and capture start, and requires captured intake/preparation/normalization readiness. It does not replace frozen snapshots with later mutable activity buckets.

The observation window is `(current completed UTC cutoff -24h, cutoff]`, at most1440 snapshots and64MiB of input. Exceeding a budget, corrupt input/result, bad schema witness, incomplete query or changed scope fails without a partial review. Current live readiness/capacity is not inferred from a historical report.

For each member, INCOMING/OUTGOING and1/5/60 completed-minute width, only captureCoversWindow=true samples enter statistics. Valid observed zero directions remain zero. Missing cutoffs, warming samples and absent history remain explicit; absent history yields null statistics. No zeros are padded into missing minutes. expectedCapturedCutoffs starts at the first cutoff whose complete window is after capture activation and within the24-hour report. missingCutoffs includes any such cutoff without a verified completed snapshot, including pending, skipped or quarantined work; recordedGapMinutes is only the overlap of explicit MISSED_SCHEDULE ranges and need not equal all missing cutoffs.

Minimum/maximum and nearest-rank p50/p95/p99 use exact arbitrary-precision integers. meanExact is an exact rational string, such as `7/3`, or an integer when divisible. There is no floating-point rounding or automatic threshold selection. Overlapping windows are correlated, not independent validation cases. countBasis is DISTINCT_DATABASE_SOURCE_KEY and timeBasis FIRST_PREPARATION_UTC, not source-event time, successful economic payments, settled value, source completeness or real arrival latency. Source backlog processed now may contribute to preparation-time activity.

calibrationStatus stays DESCRIPTIVE_ONLY_NO_APPROVED_THRESHOLD. A few samples or a numerical percentile cannot establish a fraud threshold, false-positive rate, ground truth or whole-day/weekly behavior. Real reviewed thresholds remain an input.

## Optional private candidate and mapping documents

Use the existing closed schemas in MEMBER_VOLUME_RULES.md and source-state-mapping.md. Actual documents must remain server-private, UID/GID10001,0600 under the existing0700 private directory. No real candidate or mapping is bundled. References, credentials, keys and customer data must not be sent through chat.

```bash
sudo bash ./review-core.sh lmps-observation:review-RELEASE_TIMESTAMP \
  reviewed-volume-rules.json reviewed-source-mapping.json
```

To preview only a source mapping, pass an explicitly empty candidate argument:

```bash
sudo bash ./review-core.sh lmps-observation:review-RELEASE_TIMESTAMP \
  '' reviewed-source-mapping.json
```

Missing arguments explicitly clear preview variables inherited from admin.env; they do not clear any registered runtime policy. Source mapping is a preview through LMPS_OBSERVATION_MAPPING_FILE only, never the activating LMPS_OBSERVATION_RUNTIME_MAPPING_FILE. An invalid explicit document fails rather than becoming a silent empty/default policy.

Candidate rules must bind the exact current configuration, scope, mode and finite dates, at most24 hours and not past scope expiry. A registered same-version/different-bytes candidate is rejected. Valid candidates are replayed with the existing evaluator only for snapshots inside their declared validity; outside-date snapshots are counted, not backdated. Warm-up remains WARMING_UP with no partial-window comparison. Reports aggregate eligible/complete/matched/warming windows per rule and print no private evidence reference or per-snapshot source payload.

NO_CANDIDATE is the disabled default. DECLARED_NO_ELIGIBLE_SNAPSHOTS means structural validity with no applicable historical evidence; it is not a passed calibration. DESCRIPTIVE_REPLAY_ONLY remains a counterfactual activity signal, never a historical executed decision, fraud label or actual alert. Preview does not reserve a version or register/select a policy. A concurrent later activation is governed by the existing locked configure-evaluation checks.

## Source-contract evidence and remaining decisions

source-evidence.json and SOURCE_MAPPING_REVIEW.md retain the prior owner-supplied offline JAR findings; the JAR was not executed and equivalence to current production code remains unverified. In that inspected code an OK response can carry PENDING detail, and shouldrevert0 also occurs on an ERROR initialization. The inspected DB updater does not persist result_detail. These observations do not authorize an OK/zero=>final SUCCESS mapping. The prior source clock sample showed SYSTEM/+07; a newly opened SQL client's timezone does not establish Java/JDBC session or historical timezone semantics.

The optional existing review-source.sh gathers current source clock metadata and masked target status buckets with SELECT-only source credentials. Run separately on app01 if the SQL clients are installed:

```bash
sudo bash ./review-source.sh
```

Obtain confirmed member-specific result/reversal/finality, timestamp and currency-scale declarations before real financial projection. Canonical customer-account mapping remains separate; member, fromuser, settlement account, QR representation or missing LDB/EASYTAX sender must not be treated as verified customer identity. Mapping preview remains declaration-only and never changes immutable UNKNOWN/UNMAPPED financial facts.

After a real threshold declaration has been reviewed and chosen, use the existing SI07 configure-evaluation workflow with that private file to explicitly select it. No new scheduler, database or account placeholder is needed. This package does not autoactivate that step; worker score/dispatch/account verification/productionReady remain disabled. Keep all original records, keys, private policies and scope history. Seven-day scope renewal does not extend the separate24-hour declarations.

## Failure and evidence handling

The tool exits with sanitized fixed codes. Keep the healthy services running. Correct the failed scope/file/witness/query cause and rerun the read-only helper; no schema deletion, policy clearing, source cursor rewind, quarantine requeue or restore is appropriate. The report is point-in-time, not a promise that a candidate will still be unexpired or the same version available at later activation.

The bounded evaluator startup-wait source correction is included for future controlled upgrades. The current healthy folder8 evaluator requires no restart or image replacement for this read-only review. Actual target execution, sustained capacity, source completeness, real policy calibration, financial scoring/provider delivery and Patroni/backup/restore acceptance remain open.
