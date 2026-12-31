# Evidence-based alert accuracy implementation

Status: proposed implementation sequence, 28 December 2026. Core92/operations96 is running; the first candidate cycle succeeded. This document does not change live policy, notification routing, serving models or acceptance status. Bank integration remains deferred.

WIN-01 checkpoint: actual-score V1 FACT production/merge, nullable typed backend consumption and truthful WhatsApp assessment-score display are implemented and coordinator-reviewed in source at a4aa7b267822967ee86ad5eaa0e447523aae23d4. Both existing Windows profiles implemented disjoint parts and Mac reproduced the combined checks. This is the score-truthfulness increment within step1, not completion of every provenance/evidence requirement below. It is not yet deployed; [review evidence](evidence/2026-12-28-win01-score-review.json) records exact commits, checks and limits. Historical coverage, broader provenance/readiness and real accuracy remain open.

The goal is to issue explainable, reproducible risk alerts and measure their usefulness. An anomaly score or rule match is not a verified fraud outcome. No system change below guarantees that every alert is fraud or every unalerted transaction is legitimate.

## Source findings and first priority

- `packages/observations/shadow_rules.sql:58` constrains the persisted shadow alert score to100. The existing commit function inserts100 and writes100 into its outbox payload. This is a fixed shadow-alert marker, not the actual transaction decision score or calibrated probability.
- `apps/fraud-api/src/portal/whatsapp-waha.ts:1277` also falls back to100 when score is absent. The message currently labels that value as risk score out of100. Remove this ambiguity before using the message to assess decision confidence.
- `packages/observations/shadow_rules.go` calculates actual Wave2/Wave3 decision scores, rules, facts and component scores. `core_decision.go` publishes the latest committed batch; that file is not a permanent per-alert evidence ledger.
- The supervised routine uses `ENTITY_AND_RULE_PROXY`; two matched rules can become a proxy positive. A comment calling these independent is not an independence check. A normal sample is an assumed negative, not verified legitimacy.
- Actual first-cycle ML selected14364 rows and no compatible historical-method rows; quality historical population rows are0. Graph uses the retained baseline separately. Its209 risk seeds are not209 verified fraud accounts.

Do not edit applied SQL, remove its constraint, backfill invented scores or reconstruct missing old evidence. Preserve old rows/outbox and existing source/permission/idempotency guards.

## 1. Make the score and evidence truthful

Change the existing worker alert construction and backend/message path, preserving the current notification eligibility policy.

- Carry actual computed rule/decision scores, their score kind, engine/policy/model versions and relevant facts when creating an alert. Persist them atomically with that alert through a verified additive evidence path. Existing reason-code FACT transport is a candidate for the smallest compatible change; verify all merge/read/query paths before choosing it. Any necessary schema change must be a separate reviewed migration, not an edit of immutable shadow SQL.
- Keep Wave2/Wave3/inquiry/off-path score provenance distinct. The same transaction can have several scores; do not manufacture agreement or merge differing component scores into an unexplained100. Reuse current conflict detection and member scoping.
- Keep legacy score for compatibility if necessary, but identify it as a fixed marker. Add computed score availability/type fields. If actual score evidence is absent or invalid, display unavailable, not100, zero or a probability. Do not join old alerts to an unrelated latest-batch file.
- WhatsApp should distinguish risk level, computed score availability, evidence and unconfirmed fraud status. No percentage confidence until a suitable independent labeled evaluation/calibration exists. Preserve the current alert-only action and detailed Lao evidence format.

Verify with focused direct traces: real versus missing/invalid score, old payload compatibility, per-wave merge conflict, inquiry with no transfer amount, member scope, and retry/outbox atomicity. No message is sent during local verification.

## 2. Repair historical input coverage

WIN-02 source increment at b69be510fc4a8ba0354b16968bcdd690255bf455 implements shared-selector inspection, frozen per-cycle features and explicit completed same-configuration history import. Native combined synthetic checks passed. This supplies diagnostics/input wiring; actual app01 inventory, method/population coverage and any regeneration/import remain unverified. Existing feature rows lack per-record configuration lineage. Do not mark this entire step complete or substitute synthetic historical240/STABLE for last target historicalRows0.

- Inspect actual serving feature-directory metadata, historical method/population markers and existing history-loop outputs first. Do not start a duplicate trainer or change the held rollback trainer.
- If required, regenerate isolated historical features with the current Core92 point-in-time feature calculator. Evaluate each event using prior information before learning it. Record worker/configuration/method versions, covered dates/rows, excluded/late rows and source availability.
- Request only the currently authorized retained scope. A seven-day request does not prove seven-day coverage after renewal; old-scope rows do not automatically become readable under the new ID. Preserve the original rows and boundaries.
- Build a reviewed candidate input snapshot from compatible historical and live records with stable identity deduplication and bounded event-time selection. Keep serving model/baseline files unchanged. Do not relabel legacy snapshots to bypass feature-method validation.
- Recompute drift from eligible population samples on both sides. The current minimum100 per side is a computation prerequisite, not proof of representative coverage or acceptable accuracy. Do not force a STABLE result.

## 3. Assess evidence before changing alert routing

WIN-03 source increment at dfaab60bdb3b4f3b1be0d07a18b28215f54e1c77 records bounded per-wave evidence/families/runtime provenance and scoped API/WhatsApp summaries. Actual combined synthetic checks passed; see [review evidence](evidence/2026-12-28-win03-evidence-review.json). This is observation metadata with existing eligibility unchanged. Required history/freshness remain unverified; full per-rule readiness, nonalert retention, operational coverage and chronological/independent evaluation are not complete. It is not deployed.

Extend the existing decision record/fact construction and preserve the rule catalog, rather than adding another scoring service.

- Per-rule data readiness: identity, amount/currency, transaction outcome/reversal, event-time order, history coverage, freshness and required feed/model availability. Missing device or bank feed cannot be treated as present or as evidence that a transaction is safe. Do not block an otherwise valid critical rule solely because an unrelated feed is unavailable.
- Describe evidence families and their common inputs. R002/R014 both reflect velocity; a model and rule using the same burst are correlated. Count unique underlying facts and retain provenance rather than treating several rule/model votes as independent proof.
- Preserve contextual explanations: unusual cumulative exposure versus the customer's own prior baseline, new recipients, rapid movement or verified effective restrictions when available. Consider normal scheduled/batch activity, reversals and destination-bank outages without introducing a blanket allowlist.
- Proposed outcomes are high risk, needs review, insufficient evidence and no matching rule. Neither needs-review nor insufficient-evidence means legitimate. Keep proposed routing in observation until reviewed; do not silently suppress current alerts or require an arbitrary number of signals for every critical case.
- Before activation, place any eligibility change before cooldown consumption and durable alert/outbox commit. A post-score filter that consumes cooldown can hide a later supported alert. Preserve retry, commit-boundary, deduplication and critical-escalation behavior. Review/insufficient evidence needs retained records, not just an overwritten latest-batch view.

## 4. Evaluate without circular labels

WIN-04 source increment 01f73161272a6b5840f577376d99a33169fcbf7b adds exact synthetic input/method/clock audit and a private one-shot reproducible runner around the existing chronological replay. Actual legacy-result and Go/runner checks passed; see [review evidence](evidence/2026-12-29-win04-replay-review.json). This is evaluation plumbing, not completion of representative datasets, independently verified outcomes, real accuracy/calibration or deployed-model comparison.

- Freeze versioned training/validation datasets in chronological order, with features, preprocessing and thresholds fitted only from the training portion. Prevent the same case/episode and future knowledge leaking across the comparison.
- Compare candidate and current decision behavior on the same eligible observations and review workload. Include data coverage/unavailable states, duplicate alerts, latency/input age and operational resources.
- Use the existing synthetic replay for specified fraud-like and legitimate counterexamples. Regular55-second transfers alone do not establish a bot or fraud: a legitimate scheduled process can also be regular. Synthetic scenario success does not estimate real-world precision.
- When independently supported transaction outcomes are available, record fraud/legitimate/inconclusive with transaction identity, evidence reference, reviewer, known-at time and version. Keep entity watchlists and rule-derived proxies separate. Unknown remains unknown. This need not require a new bank connector now; do not start the deferred bank workflow.
- Estimate precision/recall and coverage only from valid independent outcomes, including appropriate reviewed nonalerts to examine misses. Set an operating threshold against the actual investigation budget and risk tolerance, with uncertainty/sample coverage reported. Do not invent a95% target or claim calibrated probabilities from proxy AUC.

## 5. Observe, then consider adoption

Run the proposed evidence/routing logic beside the current serving path, persist differences privately and review actual cases/input failures. Preserve alert-only operation and existing critical handling while evaluation is incomplete. A reduction in alert count alone is not evidence of improvement; a stricter gate can miss more fraud.

Model/routing adoption is a separate reviewed action with exact versions, comparison evidence, scope and rollback. Candidate training remains automatic; adoption does not. Keep rollback executable/context snapshots and the held trainer intact. Independently verify WhatsApp receipt, current worker identity/heartbeat, storage/CPU/RAM and the finite scope expiry before a rollout.

## Recommended delivery order

1. Truthful per-alert score/evidence transport and display, with unchanged eligibility.
2. Read-only historical-input inventory, then bounded compatible candidate regeneration/input wiring where justified.
3. Evidence-family/readiness assessment recorded in observation, with no notification gate activation.
4. Chronological scenario/operational comparison; independent outcome evaluation when available.
5. Separate adoption decision and guarded release.

This sequence is a proposal. None of these follow-up changes has been deployed by writing this document. Original acceptance remains6/147 tasks,0/49 subphases,0/12 phases.

References: [probability calibration](https://scikit-learn.org/stable/modules/calibration.html), [temporal evaluation](https://scikit-learn.org/stable/modules/cross_validation.html#cross-validation-of-time-series-data), [precision/recall](https://scikit-learn.org/stable/modules/model_evaluation.html#precision-recall-f-measure-metrics). These support evaluation principles, not a claim about this deployment's real fraud accuracy.
