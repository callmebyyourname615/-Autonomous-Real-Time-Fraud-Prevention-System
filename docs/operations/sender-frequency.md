# Standalone R002/R014 sender frequency

FRAUD01.REVIEW01 adds retainedReview through EvaluateSenderFrequencyWithWindowEvidence/the existing CLI and a private review-candidates.json publisher. Only authenticated complete supported retained counts plus an explicit valid member-bound candidate policy qualify. Original authoritative fields remain unchanged; no full-source completeness or production policy is inferred. [Contract, aggregate/private outputs and recovery](../../deploy/observations/RETAINED_REVIEW.md).

The existing Core worker action `evaluate-sender-frequency` and exported `observations.EvaluateSenderFrequency` evaluate R002 (60 seconds) and R014 (300 seconds). This is bounded retrospective source analysis, independent of receiver QR mapping, Portal and WhatsApp. No database is opened, source state written, score produced or payment/notification action taken.

## Definition and clocks

Rule implementation `lmps-r002-r014-sender-frequency-v1` pins `TXTIME_LAOS_UTC_PLUS_07`. Owner-confirmed `txtime` and `requesttime` are both Laos UTC+7; only txtime is this rule's event clock. The conversion subtracts seven hours from the validated source wall time. Neither requesttime, receipt, catch-up nor preparation time substitutes for it.

Identity is the owner's exact `(frommember, fromaccount)` sender key using the existing `lmps-exact-member-account-v1` contract. No trimming, numeric conversion, case folding, fromuser substitution or cross-member merging occurs; leading zeros remain distinct. Output contains the existing scoped account token and token version, never the account literal. This does not validate receiver accounts or all other domain identities.

For a selected current `(sourceId, sourceTxTime)` at event time t, count distinct source keys in `[t-60s,t)` or `[t-300s,t)`, then add the current source key once. The lower boundary is included. All other keys at exactly t are excluded and reported; this fixed tie definition is independent of input order. Multiple economic retries cannot be inferred from different source keys. Counts include source transactions irrespective of result/reversal state; they are neither authenticated attempt counts nor successful/finalized payment counts.

Use only the latest unambiguous revision known at or before `decisionAt`; future revisions cannot overwrite that snapshot. Exact duplicate revisions are removed. Conflicting latest same-time content makes coverage insufficient. A later unambiguous revision resolves that key only when known by the selected cutoff. Source key is `(id,txtime)`, never reference, payload hash alone or revision count. Current record is looked up under the same cutoff; a missing/future/ambiguous current key is unavailable, never a fabricated count of one.

Late arrivals known by decisionAt can participate by their event clock; arrivals/revisions known later are excluded. Replay may choose a later cutoff as a separate retrospective analysis, but never backfills the earlier result or claims historical live knowledge. A source event after its observed-at is unsupported. Missing sender/clock/conflicting history cannot become zero or a NO_MATCH.

## Input and coverage

Reuse the private closed `lmps-source-history-ndjson-v1` extract documented in SOURCE_FACTS_PROFILE.md. The shared parser retains all source/member/expiry/payload/private boundaries: at most1000 revision envelopes,16MiB,90 declared days, exact member set and bounded event/training/holdout/knowledge fields. This action additionally requires the authentic producer15 digest. Its provenance hash is a declaration, not independent source/receipt verification. Do not create an extract by bypassing an original source/schema/receipt guard. Raw extracts/requests/results/configuration/policies remain private and out of Git.

The JSON query on stdin has all fields in `infra/sender-frequency-query.example.json`. Bind it to the exact configuration digest and whole-extract SHA256, select1–100 distinct source keys, and choose decisionAt no later than the extract's knowledge cutoff. SourceTxTime is the existing UTC-tagged wall-time surrogate for the database primary key, not the UTC event instant. Duplicate targets, unknown/duplicate JSON fields, unsupported clock/contracts, out-of-scope payloads and over-limit input fail closed. Oversized work is rejected, not silently truncated; reports state limits and truncated=false.

Real/source extracts require coverage `UNVERIFIED`. A declared start date, owner history statement, full-looking sample or current projection cannot establish completeness. Results retain `sampleCount` and SAMPLE_ONLY/UNVERIFIED, with `count=null` and `matchState=UNAVAILABLE`. Sample counts are not proven global totals or lower bounds because revisions may be missing. Windows earlier than declared start are WARMING. `CURRENT_PROJECTION_HINDSIGHT` is always labeled hindsight and cannot acquire complete coverage.

`COMPLETE_SYNTHETIC` is accepted only for SYNTHETIC source mode and revision view. It is an explicit closed synthetic input assertion, bound to the exact input digest and declared interval, used for local boundary/MATCH verification. Complete windows without missing/ambiguous inputs report COMPLETE_AS_KNOWN_SYNTHETIC; it is never accepted for real/shadow data. Real complete-history/receipt/late-arrival verification remains a separate unavailable integration gate.

## Explicit threshold candidates and states

The offline `prepare-sender-policy` Core action and manual `prepare-sender-policy.sh` companion bind explicit version/reference/dates/member/count inputs to the currently loaded private configuration through the original parser. They provide no thresholds by default and open no database. See [preparation/publication/failure contract](../../deploy/observations/SENDER_POLICY.md). The deliberately invalid request example is `infra/sender-policy-request.example.json`.

No approved production threshold exists in the reviewed source. `LMPS_OBSERVATION_SENDER_POLICY_FILE` optionally selects a private closed `lmps-r002-r014-candidate-policy-v1` document. It must explicitly name both IDs/windows, positive integer minTransactions, version/evidence reference, current issued/expiry interval (at most24h and within source-scope expiry), configuration/member scope, the fixed event clock, exact identity/count contracts and CANDIDATE_REVIEW_ONLY purpose. No numeric default is provided. The checked-in example is deliberately unusable until the owner selects actual values and bindings.

Policy identity is version plus exact file digest; both must be retained to compare runs. No immutable production registry or policy approval is inferred from a private candidate file. An old decision cutoff can be analyzed using a newly selected current candidate policy; the report explicitly says retrospective policy applied now, not policy known/approved at historical decision time.

Per-rule fields separate inputState, featureState, coverage, policyState and matchState. Missing, invalid, not-yet-valid, expired, scope-mismatched or member-uncovered policy cannot produce MATCH/NO_MATCH. Features can still be measured without policy. Complete synthetic features plus a valid configured candidate compare `count >= minTransactions`; MATCH means a review pattern candidate, never fraud, score100, probability, alert or blocking authority.

The burden summary measures only the requested target cohort: available sample counts, sample-at-threshold counts, covered features and unavailable/MATCH/NO_MATCH counts. `sampleAtOrAboveThreshold` remains a sample comparison when coverage is unverified, never an authoritative negative. Supply actual approved private extracts to measure real candidate burden; no target burden has been fabricated or calibrated here.

## Execute and recover

```sh
# Approved existing private observation configuration/environment; no database credential variables.
# LMPS_OBSERVATION_SOURCE_HISTORY_FILE and optional LMPS_OBSERVATION_SENDER_POLICY_FILE point to private files.
./fraud-worker -observation-config /private/intake.json \
  -observation-action evaluate-sender-frequency < /private/sender-query.json
```

The existing Load/privateFile scope/Unix permission rules apply unchanged. Admin, source and query database URLs are forbidden for this offline action. Stdin is bounded to64KiB and5 seconds. Safe fixed errors expose no raw payload/key/DSN. Correct an approved private input/policy or reselect the cutoff after retaining failed evidence; rerun deterministically. No receipt/checkpoint/lease/queue reset, new migration, token rewrite or source replay is part of recovery. Existing Windows POSIX private-file rejection remains; local package-level native backend traces exercise the actual exported evaluator without modifying that guard. Linux/private-file CLI/target execution is not claimed from cross-builds.

Read the latest Plan/HANDOFF and matching evidence for actual focused runtime/build results. Receiver QR, other rules/composites, real coverage/threshold calibration, IdP/UI/provider and all production adoption/activation gates remain separate. Scoring, dispatch, blocking and productionReady remain false.
