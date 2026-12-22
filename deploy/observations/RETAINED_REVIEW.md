# R002/R014 private retained-snapshot review

FRAUD01.REVIEW01 adds retrospective human-review comparisons to the existing evaluate-sender-frequency Core/CLI action. No second detector, case database, scoring, dispatch, blocking, Portal or WhatsApp is activated. No production thresholds or full-source coverage are supplied. Lev permissions/memberships/attributes/ownership and existing intake/checkpoint/receipt/lease/query/DBA guards remain unchanged.

## Core eligibility

EvaluateSenderFrequencyWithWindowEvidence invokes the original evaluator and verifier, then adds retainedReview.contract=lmps-r002-r014-retained-review-v1. Original authoritative count/fullSourceCount/MATCH behavior is unchanged; real/unverified captures keep them null/UNAVAILABLE. The original synthetic benchmark contract cannot establish real completeness.

Each requested source target/rule gets a bounded comparison (maximum100 targets/200 comparisons):

- RETAINED_REVIEW_CANDIDATE: authenticated complete supported retained-query count meets the explicit candidate threshold.
- RETAINED_BELOW_CANDIDATE_THRESHOLD: the same supported count is below the candidate threshold; this is not no fraud or an authoritative negative.
- UNAVAILABLE: evidence/input/current member-bound policy cannot support a comparison.

Core alone compares the existing verifier's retainedQueryCount, after collectorAuthenticated/retainedQueryComplete, supported current input/identity and existing parseSenderPolicy's valid CANDIDATE_REVIEW_ONLY/member checks. No policy/threshold is selected by default. Missing/malformed/expired/not-yet-valid/foreign-config/member-uncovered policies remain unavailable. Features still work without policy. Existing64KiB private policy/closed-document limits also bound review content-identity work; oversized Core policy input fails without a partial review.

dataBasis=AUTHENTICATED_RETAINED_SNAPSHOT_CURRENT_APPROVED_MEMBER_PAIRS_NOT_FULL_SOURCE only when that retained count is supported. Capped/ambiguous/incomplete/no-proof queries and global-prefix samples cannot qualify or become below-threshold retained review, even when descriptive samples meet a candidate threshold. Invalid proof/record/current/cutoff/configuration bindings fail before any review. Missing-index/no-target collection still exits before evaluation; missing artifacts are not zero candidates.

The original UTC+7 txtime windows [t-60,t)/[t-300,t) plus current once, exact source(id,txtime), latest-known revisions, simultaneous-event exclusions and exact frommember+fromaccount/leading zeros/token versions are reused. Receiver mapping stays independent. Evidence is at retained snapshot K; observed_at/current ACK is not historical live/external knowledge. Retention/capture/reconciliation/late/correction/receipt/outside-pair gaps remain explicit. noFraudConclusion is always false.

## Private artifact

The existing helper summarize action writes review-candidates.json before summary.json inside the fresh capture. Existing UID/GID10001:10001 collection/evaluation, network-none/no-DB offline evaluation and host-root reporting remain. Existing exclusive0600/no-overwrite publication under0700 directories is reused. No config/key ownership/modes or new artifact permissions are broadened.

review-candidates.json.contract=lmps-private-retained-review-candidates-v1 contains:

- coreReview: Core comparisons, configuration/input/provenance/evidence/plan hashes, snapshot/decision/knowledge/evaluation times, identity/count/event-clock contracts, policy state/version/digest/submitted-file digest and limitations. Each comparison carries rule/window/event interval, retained count/threshold/state/reason, targetIndex/exact private source key and identity token/version.
- candidateLocators: only Core-qualified reviewId/targetIndex/source key/ruleId. targetIndex binds existing private sender-query.json/history; it is not a fraud label or customer ranking.
- eligibility: aggregate available/unavailable/candidate/below/reason counts. candidateComparisons=null means unavailable eligibility; zero means supported comparisons yielded no retained candidates. Neither means no fraud.

Python binds/serializes Core output rather than computing another threshold detector. Existing Core verifier/count/policy boolean outputs validate consistency. Console output contains aggregate eligibility/reasons only, never source/token/replay locators, raw account/QR/DSN. Authoritative matches/accuracy remain unavailable and every activation flag false.

reviewId is content/replay identity binding configuration/source key/decision/input/proof/plan/rule/window/count/state/sender-token-version/policy version+file digest, including submitted invalid file identity. Different keys/decisions/policies do not merge. Evaluation wall time is retained for audit but excluded from replay identity. Unchanged input/proof/policy replays the comparison identity; expired policy can no longer qualify. This is not a signature, authorization, production case ID or historical policy approval; no new cryptographic protocol is introduced.

## Execution and recovery

After existing source/index/configuration prerequisites and manual authorization, the unchanged optional-policy runner performs collection, Core evaluation and private publication:

```sh
# Manual only; basenames name approved private files, not an automatically chosen target/policy.
sudo bash ./run-sender-input.sh approved-window-request.json
sudo bash ./run-sender-input.sh approved-window-request.json approved-candidate-policy.json
```

No-policy mode remains functional feature output with unavailable review eligibility. Comparing candidates requires actual explicit owner-reviewed versioned thresholds; the checked-in policy example is deliberately invalid. The new packet operator only verifies/extracts and stops before collection, image build, policy selection or activation.

Offline tooling can replay the same private source-history/query/evidence through evaluate-sender-frequency using existing SOURCE_HISTORY_FILE/SENDER_WINDOW_EVIDENCE_FILE and optional SENDER_POLICY_FILE environment variables (all prefixed LMPS_OBSERVATION_), preserving scope/config/key and network-none/no-DB boundaries. Then the host-root helper serializes that matching result:

```sh
sudo python3 ./sender-input.py summarize /PRIVATE/capture.json /PRIVATE/evaluation.json /NEW_PRIVATE_CAPTURE_DIRECTORY
```

Use a fresh0700 destination holding matching private inputs. Old Core outputs without retainedReview fail closed in the new helper; use the matching new worker/helper without patching earlier packets. The new target Linux/container/artifact path is not established by local Windows checks.

No file is overwritten. Failed artifact publication retains its completed private partial and earlier evaluation/history/capture outputs without a successful summary. Failed final summary publication retains the complete review artifact and summary.partial; their presence is not a completed run. Preserve failures, inspect bindings and recover in a new directory. No case/receipt/queue/role/schema mutation or external message occurs.

Actual existing DBA access, approved index adoption, DB-server storage/WAL/replication budgets/window and owner apply approval remain separate packet24 gates. Retained candidates do not close full-source coverage or policy/calibration/fraud acceptance. Local verification uses explicit synthetic policies/source inputs only.
