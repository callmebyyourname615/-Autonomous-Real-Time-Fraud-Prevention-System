# LMPS Secure Core • Fraud detection training plan

**Implementation checkpoint, 27 December 2026.** [The integrated Core alert upgrade](CORE_ALERT_UPGRADE.md) implements independent feature/order/fusion/evidence/recovery work and isolated candidate training. This does not complete all six phases below. Bank outcome work is deferred; real evaluation and model adoption remain open.

**Owner scope update — 27 December 2026.** Prioritize Core alert behavior and the existing isolated historical training flow. Bank integration and outcome collection phases are deferred until the owner resumes them. Continue independently verifiable alert work while confirmed-case accuracy remains pending.

**Proposal • 26 December 2026 • Six phases • Implementation pending**

The goal is to find more distinct, bank-confirmed fraud cases early enough for review, within the same daily workload. Keep legitimate customers out of unnecessary reviews. Measure both at the point where a member would receive an alert. Start with the existing Core and improve one part at a time.

This plan complements the [architecture roadmap](CORE_INTELLIGENCE_TRAINING_ROADMAP.md) and the master [data](P04.md), [feature](P05.md) and [evaluation](P06.md) requirements. The six phases below describe a single training cycle. All master acceptance items keep their current status. Use the [operational handoff](CORE_HANDOFF_CURRENT.md) for historical releases. A package or a startup health check alone cannot establish the active scoring version or detection quality.

**Operating boundary** — Local work uses synthetic inputs on loopback. Real data, access to a member scope, shadow execution and release activation follow the existing approvals. Preserve `ALERT_ONLY`, `blockingEnabled=false` and `productionReady=false`. No payment intervention, new WhatsApp messages, live retraining or production configuration changes are part of this document.

## Sequence and responsibilities

| Phase | Proposed lead | Deliverable | Decision |
| --- | --- | --- | --- |
| 1. Establish the baseline | Core engineer and Fraud Operations | Version inventory, queue counts, review budget | Can we reproduce what reviewers see? |
| 2. Verify outcomes | Member liaison and data owner | Coverage report, label ledger and sampling plan | Can we distinguish confirmed, missed and unresolved cases? |
| 3. Replay in time order | Data engineer and independent validator | Frozen timeline, feature checks and baseline scorecard | Is the comparison fair and repeatable? |
| 4. Improve one component | Core engineer and Fraud Risk | One selected change, comparison and error analysis | Does it catch more verified cases at the same workload? |
| 5. Observe side by side | Operations and reviewers | Paired shadow report and recovery drill | Does the improvement survive real operating conditions? |
| 6. Decide and monitor | Maker, independent checker and release owner | Scoped decision, rollback record and next review | Adopt, retain the incumbent or gather more evidence |

Start Phase 1 now with source inspection. In parallel, prepare the Phase 2 reporting specification. Real outcome maturity determines how soon a measured comparison can finish. Record missing evidence as pending. A calendar deadline cannot substitute for adequate verified cases.

## Phase 1 — Establish the baseline

### What the current source tells us

Reviewed on branch `core/mariadb-paged35` at `545e140`. These observations describe this checkout only.

| Source | Observation | Implication for the first report |
| --- | --- | --- |
| [Worker](../packages/observations/shadow_rules.go#L674) | The worker applies rules, feedback, member signals, behavior, Isolation Forest, graph and tactical fusion. It retains alerts, elevated rows and a deterministic sample of other rows before a Redis cooldown check. | Count scored events, eligible alerts, suppressed alerts, created reviews and delivered notifications separately. The snapshot store alone cannot supply the full queue or population denominator. |
| [Go trainer](../packages/observations/core_ml_supervised.go#L191) | Sender or receiver prefix feedback, restrictions, allowlists, multiple rule hits and sampled rows can supply weighted classes. | Trace the source of each example. A rule hit can teach the classifier to reproduce the rule. A sample can contain missed fraud. |
| [Capture clock](../packages/observations/core_fingerprint_v2.go#L363) and [split](../packages/observations/core_ml_supervised.go#L233) | Capture time uses the process clock. The trainer sorts on this time, caps negatives before splitting and assigns the first 75% of each class to training separately. | Historical backfill can sort by ingestion time. Class boundaries can overlap in calendar time. Use one event timeline and limit resampling to training. |
| [Input vector](../packages/observations/core_ml_iforest.go#L98) and [dataset catalog](../docs/data/catalog.md) | The Go classifier uses an 18-element extraction. The signed synthetic catalog describes a different nine-field vector. | Map exact fields and versions. Verify worker snapshot parity independently of the synthetic partition. |
| [Validation](../packages/observations/core_ml_supervised.go#L343) and [fusion](../packages/observations/core_tactical_ensemble.go#L289) | The classifier checks ROC-AUC ≥ 0.75 and validation negative error ≤ 1% at a score of 0.85. A005 combines several signals and includes a separate high-score branch. | These are existing implementation values. Measure the full alert path at the review budget before recommending a change. |
| [Quality cycle](../packages/observations/core_ml_supervised.go#L573) | A cycle can save a promoted artifact or attempt to restore backups. Some return errors are discarded. | Do not run the cycle against shared paths for evaluation. Verify the artifact actually loaded by the worker after any authorized recovery. |

### First work package

1. Record source revision, worker and trainer builds separately, active policy, enabled rules, feature order, baseline age, graph revision, loaded artifacts and their digests. Distinguish observed values from source defaults and unknown runtime values. Record whether training writes are possible and how the worker reloads state.
2. Define the eligible stream by member, route, service, currency and outcome status. Preserve current exclusions. Count late events, retries, failures, reversals, missing inputs and excluded rows with reasons. Reconcile counts before and after deduplication.
3. Trace a single synthetic event from intake to the final review decision. Show its feature time, applied rules, score, suppression, case grouping and delivery eligibility. Keep actual dispatch off. Repeat with a duplicate and an unavailable feature.
4. Ask Fraud Operations to specify daily review slots K, timezone, case grouping, review deadline, mandatory alerts, member allocations and capacity reserved for random review. Freeze the same allocation for each comparison. Deduct mandatory work before ranking discretionary cases.
5. Agree with Risk and Operations on minimum useful gain, label coverage, acceptable misses by severity, legitimate review limits, permissible subgroup regressions, latency and lag limits. Record values, units, owner, date and rationale before candidate selection. Leave unapproved values unset.

**Exit** — A reviewer can reconcile the count funnel and identify missing runtime evidence. If only sampled snapshots exist, report sample diagnostics and request an approved complete event period for queue replay. Never project full traffic from the sample alone.

## Phase 2 — Collect outcomes the Core can learn from

Follow the [member contract](MEMBER_DATA.md) and [outcome handling](../docs/data/outcomes.md). Maintain separate records for the event, evidence available at decision time, subsequent outcome and review selection.

| Evidence | Treatment in the initial training run | Treatment in evaluation |
| --- | --- | --- |
| Verified transaction fraud or legitimate outcome | Include the latest valid decision known by the training cutoff | Use an independently verified decision known by the evaluation freeze |
| Confirmed incident involving several transfers | Use only explicitly linked and adjudicated transactions | Count one case and separately report affected transfers and value |
| Account flag, restriction, merchant approval, allowlist, rule hit or anomaly | Preserve provenance as a possible historical signal | Never use as outcome evidence on its own |
| Unreviewed, pending, disputed, unmatched, withdrawn or conflicting report | Exclude from supervised targets and retain its reason | Keep in coverage and queue totals, outside verified outcome denominators |

1. Match on authorized member scope, stable transaction identity, time, exact amount and currency. Quarantine ambiguous matches. A short hash prefix or a shared receiver alone cannot identify the incident.
2. Keep event time, first observation, decision time, receipt, confirmation, revision and withdrawal times. Apply corrections only to subsequent freezes. Version the mapping, report source, reason, reviewer authority and case links. Keep sensitive fields in approved storage.
3. Request independent member reports of fraud that received no alert. Also sample from eligible non-alerts across member, route, amount band, hour and risk band. Record inclusion probabilities and nonresponse. Keep targeted uncertain cases separate from this random audit. Where feasible, conceal the scorer and its rank during adjudication.
4. Report coverage and time to confirmation by member and fraud type, including pending cohorts. Check later revisions and time to maturity before selecting a delay. Members with insufficient evidence remain unassessed. Unreviewed transactions never become legitimate by age alone.
5. Publish a versioned manifest with scope, cutoff, permitted use, expiry, reconciliation totals, case counts, duplicate and conflict counts, outcome delay distribution and excluded reasons. Keep raw data, hashes of individual accounts, model files and private member details outside Git.

**Exit** — Data owner and validator agree the eligible labels and selection process support the proposed comparison. If coverage is biased or insufficient, continue collecting outcomes and reviewing missed cases. Limit work to descriptive or synthetic analysis until the gap closes.

## Phase 3 — Reconstruct what the Core knew at each decision

Use the [chronological split reference](../apps/fraud-ai/splits.py) and the [catalog access model](../docs/data/catalog.md). Begin with one reconciled day for traceability, then seven days for operating variation. Expand to complete, mature intervals covering weekends, paydays, holidays and incident days if available. These are discovery steps. The final window depends on verified coverage.

```text
history warm-up | TRAIN | feedback gap | VALIDATION | feedback gap | TEST | maturity | freeze
```

1. Set common half-open event-time intervals for all classes. Record UTC instants and ICT reporting days. Replay decision order using availability timestamps and a stable tie-breaker. Reproduce late arrivals without letting a later observation influence an earlier decision.
2. Learn from outcomes known by validation start. Select changes using validation outcomes known by test start. Only the independent evaluator may open TEST after the candidate is frozen, using outcomes known at the final freeze. Choose gaps from reporting delays by member. Use a shared conservative delay or defer slow cohorts.
3. Purge earlier rows of incidents spanning partitions, including transitive links. Record purged counts. Keep future links out of scoring. Separately evaluate first-seen accounts, unseen members and connected groups where the data permits. Report unknown network independence.
4. Rebuild rolling windows, historical profiles, graph edges, merchant states and feedback from information already available. Warm up before measuring. Fit normalization, imputation, balancing and anomaly baselines inside training only. Apply changes to online state in the same order as serving. Never use final investigation status or later reversals as historical inputs.
5. Compare the exact ordered feature vectors, units, missingness, score, thresholds, cooldown and final decisions against available serving traces. Record mismatches and investigate clock or schema drift. Exclude incomplete periods with reasons or stop when the missingness affects comparability.
6. Replay twice with pinned versions and seed. Compare counts, unique cases, ranks and decisions. Use rolling validation windows for tuning and reserve one untouched final period. Any tuning after opening TEST requires a new future holdout.

**Exit** — Obtain a reproducible baseline, a feature parity report, an independent split review and a locked evaluation schedule. Unexplained leakage, duplicate cases across partitions, incompatible schemas or missing traffic denominators block performance claims.

## Phase 4 — Train the existing Core and compare one change at a time

### Start with the errors that matter

Rank confirmed misses by case count, value and delay. Rank confirmed legitimate alerts by analyst effort and repeat count. For each major group, inspect de-identified examples of a miss, a correct detection and a legitimate lookalike. Attribute the error to missing data, late evidence, feature calculation, score, fusion, suppression or delivery. Fix upstream data problems before changing how examples are weighted.

| Pattern to investigate | Evidence available at decision time to examine | Legitimate comparison group | Main question |
| --- | --- | --- | --- |
| Regular or near-regular bursts (R018) | Transfer intervals, variability, payees, observed history | Scheduled payroll or recurring payouts | How early was the first confirmed incident flagged? |
| Unusual accumulated outflow (A001, A002) | Current amount, rolling outflow, personal history, route and time | Seasonal activity or an established busy merchant | Did cumulative risk add verified cases beyond a single large transfer? |
| New account or new route (A003) | History depth, route peers, hour and missing baseline | First legitimate transfer and new customers | Are cold-start alerts concentrated at a member with sparse history? |
| Split transfers and rapid forwarding (A004) | Inflow, elapsed time, outward share and distinct sources | Merchant settlement or authorized fund consolidation | Are related movements grouped into one review? |
| Coordinated receipts and linked accounts (A007, graph) | Recent sender diversity, member spread and prior edges | Public collections or a popular payee | Did network context add cases without penalizing ordinary hubs? |
| Suspected account takeover or rapid drain (A008) | Personal amount change, new recipients, velocity | A documented large purchase or payroll run | How many confirmed incidents were caught before the last transfer? |
| Reversals and retries (A006) | Known reversals, service errors, cross-customer outage signals | Bank outage or repeated failed payment | Do incident days disproportionately fill the queue? |
| Suspicious inquiry patterns (R016, R046–R048) | Available inquiry history, recipient consistency and errors | Name lookup retries or degraded service | Was the feed available and was a later verified incident linked? |
| Confirmed cases with no rule hit | Independently reported misses and the original decision trace | Comparable normal traffic selected independently of alerts | Was the gap in visibility, feature coverage or ranking? |

These are investigation hypotheses. Require independent incident evidence before assigning a fraud type. Preserve unknown types and allow overlapping tags without double-counting totals. Verify the [behavioral](../packages/observations/core_fingerprint_v2.go), [anomaly](../packages/observations/core_ml_iforest.go), [transfer](../packages/observations/core_sharp_detector.go), [graph](../packages/observations/core_graph_ppr.go), [tactical](../packages/observations/core_tactical_ensemble.go) and [inquiry](../packages/observations/rules_wave3.go) sources against the recorded configuration.

**First recommended investigation** — Review A002 and R018 together and separately. Compare four groups across the same time period, including cases that triggered neither signal. For a small final transfer after many earlier transfers, display the single amount, 60-minute outflow and 10-minute cadence separately. Check actual timestamps, count, gaps, recipient spread and prior behavior. Compare with scheduled payouts. Count a repeated incident once and measure time to first alert. An anomaly or a regular interval alone does not establish fraud.

### Offline experiment order

1. **Reproduce the incumbent.** Preserve the deployed configuration and artifacts in an isolated, read-only baseline. Run rules alone as a diagnostic reference. Compare full Core with and without the current supervised contribution, keeping all other inputs fixed. Measure how often that contribution changes an actual review.
2. **Retrain the existing Go logistic classifier offline.** Use verified training rows on the common timeline, with the existing feature order. Record the amount of usable history per feature. Fit scaling on TRAIN, compare weighting choices on unchanged validation rows, and record the seed, code revision, parameters and artifact digest. If verified examples are insufficient, stop supervised fitting and continue collecting outcomes.
3. **Improve the largest measured error group.** Try one change per run, such as a history-depth indicator for cold starts or a cadence feature for repeated transfers. Require exact feature availability at serving time. Remove that change again and measure its incremental effect. Test any optional weak supervision in a separate training-only run.
4. **Measure final behavior.** Evaluate the isolated candidate score and its contribution through A005, mandatory rules, cooldown and actual review ordering. The reviewed [fusion path](../packages/observations/core_tactical_ensemble.go#L308) gates A005 by amount and allowance status. Report eligible and ineligible groups separately. Prove the candidate actually contributed during replay. An inactive scorer returning zero is an invalid comparison.
5. **Select on validation.** Choose the simplest reproducible change meeting the agreed objectives across rolling windows. If confidence is displayed as probability, check calibration on a separate time slice before final evaluation. Keep uncalibrated scores as ranks. Freeze the candidate, feature manifest, queue policy and thresholds before the independent TEST run.

The first cycle reuses existing components. Any further comparison required by P06 remains a distinct backlog item. No replacement of the live scoring system is proposed here.

### Scorecard and decision rule

For each ICT day, apply the same operational grouping, cooldown, arrival order, mandatory reviews and review capacity K. Never use future case links to change which events were selectable. Rank ties deterministically. Report end-of-day top-K ranking separately from a queue simulated at actual review times. Only the latter supports claims about timeliness.

| Measure | Definition and interpretation |
| --- | --- |
| Primary outcome | Distinct confirmed fraud incidents selected within the agreed deadline at equal daily capacity. Count the first qualifying selection once per incident across the window. Show gained, lost and shared cases. |
| Review burden | Report slots used, duplicate reviews, confirmed legitimate reviews, unresolved reviews, overflow and time spent. A missed delivery is a separate failure. |
| Verified precision and coverage | For selected review units, let F be confirmed fraud, L confirmed legitimate, U unresolved and N = F + L + U. Report F / (F + L), (F + L) / N and confirmed yield F / N. Show all counts and unused slots. |
| Known-case recall and value | Divide linked confirmed cases detected by all eligible confirmed cases in the common reference set, including known misses. Report verified transaction value captured by currency without counting a transfer twice. Value linked to an alert is not prevented loss. |
| Early detection | Report time and transfers from incident start to first eligible alert and to first actual review. Include missed cases and alerts arriving after the deadline. |
| Supporting diagnostics | PR-AUC, ROC-AUC and calibration by score band on eligible labeled data, with sampling caveats. Include p95/p99 latency, throughput, backlog, missing features, error and fallback rates. |

For example, a synthetic queue with 100 reviews, 12 confirmed fraud, 68 legitimate and 20 unresolved has 15% precision among verified reviews, 80% coverage and 12% confirmed yield. Check for repeated cases before counting distinct incidents. Report undefined ratios as unavailable. Never infer population recall from alert-only outcomes.

Compare the same days and incident groups by member, route, fraud type, amount band, customer segment, new versus established history and peak periods. Show denominators. Predefine a paired uncertainty method, such as resampling matched time blocks while preserving incident groups. Report 95% intervals when supported, with limitations for sparse groups or correlated incidents. Investigate unequal review coverage across scorers before interpreting gains.

**Exit** — Recommend shadow comparison only if the locked evaluation supports the agreed minimum gain, review burden and critical-segment limits, with no unresolved data or latency failures. Retain the incumbent for ambiguous results. Record any evidence gaps and the next data collection period. Never tune on the final report.

## Phase 5 — Observe both decisions safely

1. After approval, run the frozen candidate on the same eligible events as the incumbent. Give it isolated state, model paths and outputs. Prevent candidate writes to live feedback, cooldowns, cursors, model backups, cases, Portal and WhatsApp. Keep the incumbent as the sole source of operational decisions.
2. Pair observations by authorized event key and decision time. Track missing pairs, stale features, model loads, lag, fallback and score differences. Reconcile live parity on a bounded replay. Keep candidate failures visible in the denominator.
3. Sample four groups for review. Include incidents flagged by both systems, by the incumbent alone, by the candidate alone and by neither system. Include the random audit and known missed cases. Record reviewer disagreements and resolution. Restrict delayed outcomes to the next eligible freeze.
4. Cover ordinary and peak periods, paydays and member incidents where available. Wait for the approved maturity and minimum case coverage. Examine any concentration of errors by bank or fraud pattern.
5. Rehearse unavailable features, incompatible files, stale dependencies and recovery in isolation. Confirm the incumbent continues serving and no candidate notifications were emitted. Check actual loaded version, restored configuration and queue continuity after recovery.

**Exit** — Present a paired comparison, incident review, operating cost and rollback evidence to an independent reviewer. Stop the candidate if it interferes with live work, violates scope or breaches agreed limits. Incomplete evidence keeps the candidate out of operational use.

## Phase 6 — Decide, recover and repeat

- **Decision record.** The maker submits a model card with input scope, dates, exclusions, versions, limitations, segment results, confidence intervals, monitoring and recovery owner. The checker records accept, defer or reject, the evidence, eligible scope and expiry. Release authority remains separate.
- **Limited adoption.** Only after release approval, pin a small agreed member or route scope and retain the previous known-good policy, feature state and artifact versions. Keep advisory mode. Confirm service health, loaded digests, review flow, alert facts and duplicate controls before considering expansion.
- **Rollback.** On a safety violation, unexpected dispatch, incompatible features, severe missed-case regression or breach of agreed capacity or runtime limits, halt expansion. The release owner restores the approved prior bundle, verifies actual worker state, checks for missed or duplicate reviews and records the incident. Preserve evidence and transaction history.
- **Proposed cadence.** Daily, review input freshness, backlog, alert rate on the complete stream and member incidents. Weekly, review mature false alarms, misses and disagreements. Monthly or after a material change, reassess label delays, coverage, feature drift and segment performance. These are review intervals, not automatic training or release schedules.
- **Next cycle.** Prioritize a single measurable error group. Version any corrected outcomes, create a new freeze and repeat Phases 2–5. Return to Phase 1 when the worker, policy, inputs or review capacity change. Drift alone prompts diagnosis. Every candidate must earn approval through fresh evidence.

## Handoff for the first session

Read [project instructions](../AGENTS.md), [Plan README](README.md) and [HANDOFF](HANDOFF.md). Start with Phase 1. Prepare an aggregate baseline report from source and existing synthetic evidence only. Keep live fields pending and list the owner who could verify each one. Do not run the shared trainer or change services.

| First report section | Required fields |
| --- | --- |
| Provenance | Source revision, worker, trainer, policy, model and feature versions, observed or unknown status |
| Scope | Period, timezone, eligible members, exclusions, data completeness and sampling mode |
| Daily counts | Eligible events, scored, unavailable, pre-cooldown alerts, suppressed, queued, reviewed and delivered |
| Label quality | Verified fraud, verified legitimate, pending, conflict, withdrawal, unmatched, unique incidents and known misses |
| Decision inputs | K, review deadline, maturity delay, minimum gain, coverage, permitted regressions, latency bounds and responsible owners |
| Recommendation | Largest measured gap, evidence still missing and one next action |

Record evidence and the next action in the handoff after each phase. Keep unverified values explicitly unknown. Never turn a synthetic result into a production acceptance claim.

## Local training replay checkpoint

The worker can now fit the existing classifier from explicit synthetic outcomes and report a separate chronological validation result. Run it from the repository root with the JSON batch on stdin.

```sh
go run ./apps/fraud-worker -core-training-replay < synthetic-training-batch.json
```

The batch contains `mode` set to `SYNTHETIC`, UTC or offset-qualified RFC 3339 values for `trainStart`, `trainEnd`, `validationStart`, `validationEnd` and `freeze`, and a `rows` array. Supply a positive gap before validation and before freeze. Each row holds the existing `snapshot` object with contract `lmps-feature-snapshot-v1`, a unique positive `sourceId` from one synthetic source namespace and `txTimeLao` as a local wall time. Use complete synthetic feature vectors in meaningful replays. Add one canonical `caseId` per incident, an `outcome` of `CONFIRMED_FRAUD`, `CONFIRMED_LEGITIMATE` or `UNKNOWN`, and a reporting timestamp `knownAt` for confirmed outcomes. Supply finalized synthetic outcomes at the available cutoffs. The command trusts the synthetic producer to resolve corrections and supply features available at decision time.

The command accepts up to 8 MiB and 10,000 rows. It counts exclusions in the report, using the first applicable reason. `INSUFFICIENT_LABELS` returns null metrics. `SYNTHETIC_VALIDATION_COMPLETE` returns ROC-AUC and the legitimate false-positive fraction at the existing score threshold of 0.85. These diagnostics cover only the supplied labeled validation rows. The command fits in memory and emits aggregate JSON. The production worker continues to use the existing serving path.

The direct runtime trace used 95 synthetic rows. It fitted 70 and evaluated 20. The remaining five were excluded for unknown outcome, window, label timing or case overlap. Existing Go package suites passed. The next implementation step is the transaction-level join and feature parity audit described in [HANDOFF](HANDOFF.md), followed by a locked holdout and fixed-capacity comparison.

## Daily review capacity comparison — 27 December 2026

The offline replay now accepts an optional `dailyReviewBudget` from 1 to 10,000. Supply `referenceVersion` identifying the exact synthetic scoring configuration and a `referenceScore` between 0 and 100 on every validation row, including UNKNOWN rows. Higher reference scores receive earlier review slots. Use the recorded score from the reference configuration. Missing scores fail the request. Omit the budget or use zero for the earlier diagnostic output.

For example, add these fields to the batch and its validation rows before running the same `-core-training-replay` command.

```json
{
  "dailyReviewBudget": 2,
  "referenceVersion": "SIM-rule-reference-v1"
}
```

The fragment above extends the existing full batch. Each validation row also needs `"referenceScore": 60`, with the actual synthetic score for that row. It preserves the snapshot and outcome fields defined above.

The replay ranks all supplied validation events separately for each ICT calendar day. It assigns the same transaction review capacity to the trained classifier and the reference scores, breaking ties by ascending source ID. Training examples use a stable time and source ordering, so reordering an otherwise identical batch preserves the result.

The `reviewComparison` report gives selected transaction counts, confirmed fraud and legitimate counts, unresolved counts, unique confirmed fraud cases, verified precision and outcome coverage. It also gives the known fraud case denominator and cases gained, lost and shared across the two selections. A confirmation received after freeze counts as unresolved for this review comparison. Such a transaction still consumes a slot when selected. Repeated transfers in one case consume multiple slots but contribute one unique fraud case across the entire comparison interval.

This report describes end-of-day transaction ranking over the supplied synthetic rows. Full incident review ordering, mandatory alerts, cooldowns, delivery latency, independent holdout evaluation and population coverage need their own evidence before operational use. The producer supplies canonical case IDs, point-in-time features, label adjudication and versioned reference scores.

A direct executable trace used 70 training rows and 8 validation rows across two days. With two slots per day, both systems selected four transactions. The candidate selected two distinct confirmed fraud cases, while the synthetic reference selected one. The report counted one gained case, one shared case and zero lost cases. A larger budget retained late and unknown outcomes in the selected workload. These deliberately constructed examples verify counting and ranking behavior.

## Implemented source correction — 27 December 2026

The historical training action now reuses the Wave2 serving evaluator and feature calculator for each accepted event. It captures features before the existing online learner updates the account profile. Every event advances state before the deterministic 1% snapshot selection. Generated history carries `featureMethod=WAVE2_POINT_IN_TIME_V1`. Summary counts disclose late/invalid exclusions. Event-time regressions are excluded from this historical sequence rather than admitted into earlier windows.

The anomaly loader selects recent unique events across live and regenerated historical files within its existing row cap. For a duplicate, the stored serving snapshot takes precedence. Older live rows retain capture-time fallback when their transaction clock is absent. Historical files with no method marker require regeneration. JSON/clock/read failures stop the anomaly fit. The model's capped sample now spans the input through its newest endpoint.

Native loopback PostgreSQL traces verified the actual CLI and all 80 synthetic full snapshots against the serving feature path in a scope without feedback/model overlays. They also verified late/invalid exclusions, cold-start and new-recipient fields, model fitting and preservation on corrupt input. Existing Go suites and go vet passed.

The app01 seven-day scan remains evidence for the earlier trainer. Its historical snapshots predate this method marker. Helpers88–91 copy the running target worker, so changing a helper alone cannot install this correction. A worker rebuild and reviewed rollout, regenerated candidates, target load measurements and quality comparison remain pending. Shared SQL migrations and serving rule thresholds are unchanged.

## Method references

The [Fraud Detection Handbook on chronological validation](https://fraud-detection-handbook.github.io/fraud-detection-handbook/Chapter_5_ModelValidationAndSelection/ValidationStrategies.html) informs the separation of event periods and delayed outcomes. Its [top-K evaluation discussion](https://fraud-detection-handbook.github.io/fraud-detection-handbook/Chapter_4_PerformanceMetrics/TopKBased.html) informs fixed-capacity ranking. This plan adapts the unit of review to LMPS incidents and reports unresolved outcomes separately.


## Reproducible private replay audit —29 December2026

WIN-04 adds an audit to successful standalone replay results, including INSUFFICIENT_LABELS. It records the exact input byte hash, feature-method inventory, parsed split/freeze clocks and explicit synthetic/lineage/reference limits. Existing fitting and review-capacity results are preserved. See [the implemented contract](WIN04_REPLAY_AUDIT.md) and [combined review](evidence/2026-12-29-win04-replay-review.json).

Run the new POSIX helper only with an explicit reviewed worker executable and a prepared synthetic batch in the existing input format. Native Windows uses WSL; no data/config/DB discovery occurs.

```sh
python3 scripts/run-core-replay.py \
  --worker /absolute/reviewed-worker \
  --input /absolute/synthetic.json \
  --output-root /absolute/private-replay-reviews \
  --max-seconds 300
```

The helper prints a follow command for the private progress.log. Each new run retains input.json, frozen-worker, worker.stdout.json, worker.stderr.log, manifest.json and status.json. Source files are preserved; input/worker copies and outputs are hashed. Output root must be private and source files regular/nonlinked/non-writable by group or others. The helper enforces input/worker/output/time/disk bounds and cleans up its owned processes on failure or interruption.

COMPLETED means validated execution. Read reportStatus and evaluationComplete: INSUFFICIENT_LABELS keeps evaluationComplete=false. Every run retains activationAllowed=false and fraudAccuracyEstablished=false. Features/outcomes/reference scores remain caller-supplied synthetic inputs; a current method marker and artifact fingerprint do not attest point-in-time correctness, real fraud outcomes, a trusted build or the deployed Core. Do not promote a model or change routing from this report alone. No new model file or automatic trainer is created.

## Synthetic alert decision comparison

Run both Isolation Forest candidates through the same Wave 1+2 transfer scoring code as the shadow worker. Use the same Wave 2 policy and synthetic event stream for both arms.

```bash
go run ./apps/fraud-worker -core-alert-replay \
  infra/wave2-bcel-policy.candidate.json reference-model.json.gz candidate-model.json.gz \
  < synthetic-alerts.json > comparison.json
```

Supply two explicit candidate artifacts produced by `train-ai-model`. The SHA-256 values in the report identify the uncompressed model JSON, matching the training summaries. The report also hashes the policy and the input batch. Artifact origin and the windows used to train the supplied models must be established separately.

Generate a batch with a scheduled payout, a burst to new recipients and an unknown case.

```bash
python3 - <<'PYGEN' > synthetic-alerts.json
from datetime import datetime, timedelta, timezone
import json

start = datetime(2026, 12, 26, 12, tzinfo=timezone.utc)

def row(source, at, sender, receiver, amount, case="", expected=""):
    return dict(sourceId=source, transactionAt=at.isoformat(),
                fromMember="LDB", toMember="BCEL", sender="SIM-" + sender,
                receiver="SIM-" + receiver, amountMinor=amount * 100,
                result="OK", caseId=case, expected=expected)

rows = [row(99, start - timedelta(days=1), "warmup", "warmup-payee", 430000)]
for i in range(12):
    at = start + timedelta(seconds=55 * i)
    rows.append(row(i + 1, at, "payer", "recurring-payee", 430000,
                    "SIM-scheduled-payout", "ROUTINE"))
    rows.append(row(i + 101, at + timedelta(minutes=30), "burst", f"payee-{i}",
                    430000 + 100000 * i, "SIM-new-destinations", "REVIEW"))
rows.append(row(300, start + timedelta(hours=2), "unknown", "payee", 120000,
                "SIM-unknown", "UNKNOWN"))
print(json.dumps(dict(mode="SYNTHETIC", evaluationStart=start.isoformat(),
                      dailyReviewBudget=1, rows=rows)))
PYGEN
```

Use positive, unique source IDs and ISO 8601 timestamps with an offset. Amounts are in LAK minor units. Use distinct member codes from the evaluator's member set and SIM-prefixed synthetic accounts and case IDs. The CLI accepts at most 10,000 events and 8 MiB of input. It replays events in transaction time order and breaks ties by source ID. Optional `requestAt` and `responseAt` must appear together in order, with the response no later than the transaction. `result` is `OK` or `FAILED`. Set `shouldRevert` for reversal scenarios.

Rows before `evaluationStart` build in-memory history and cooldown state without scoring them in the report. Leave their case and expected outcome unset. Each evaluation case has one consistent synthetic outcome, `REVIEW`, `ROUTINE` or `UNKNOWN`. Each arm fills up to the same daily review capacity from eligible alerts in chronological order, resetting at midnight in Vientiane. It counts rows and distinct reviewed cases by outcome and measures first-alert delay from the first evaluation transfer in each case. Keep alert eligibility, the simulated review selection and the time to first alert separate when reading the results.

The per-transaction output shows scores immediately before and after A002, the Isolation Forest score, final score, matched rules and in-memory cooldown. The replay builds its own synthetic baseline and limits evaluation to Wave 1+2 transfer scoring with in-memory cooldown. Treat its outcome counts as scenario diagnostics. Real fraud accuracy requires approved independent outcomes.

### Compare the completed app01 candidates

From the clean Windows checkout of the replay branch, build the standalone Linux worker and its offline runner.

```powershell
py -3 scripts/prepare-core-alert-replay.py --output-dir "$env:USERPROFILE\Desktop\LMPS-deliveries"
```

Transfer the printed archive and SHA-256 companion using the existing Windows-to-app01 upload. On app01, substitute the exact filename printed by the builder.

```bash
cd /home/admin
archive=lmps-core-alert-replay-REPLACE_COMMIT.tar.gz
sha256sum -c "$archive.sha256" &&
  replay_dir="$(mktemp -d /home/admin/lmps-alert-replay-tool.XXXXXX)" &&
  tar -xzf "$archive" -C "$replay_dir" &&
  (
    cd "$replay_dir" &&
      sha256sum -c SHA256SUMS &&
      cat SOURCE_COMMIT &&
      sudo python3 ./run-core-alert-comparison.py \
        --worker ./fraud-worker-replay --policy ./wave2-bcel-policy.candidate.json
  )
```

The wrapper selects the completed `lmps-d35-compare.*` pair if there is exactly one directory. If there are several, rerun the final command with `--comparison-dir /home/admin/lmps-d35-compare.SUFFIX` from the original comparison. It verifies the shared six-file serving snapshot and checks that the two models match the training reports. The runner uses the bundled Wave 2 candidate policy, explicit model files and synthetic transactions. The full comparison is retained in a private directory. Share the `ALERT_REPLAY_RESULT` line for review.
