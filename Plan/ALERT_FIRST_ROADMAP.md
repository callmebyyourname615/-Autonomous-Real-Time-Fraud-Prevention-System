# AF01 - Alert-first core and WhatsApp notifications

Windows continuation update: AF01 integration/operations repairs and signed batch14 now have64 scoped local assertions plus exported-release verification. This does not supply SI09 target diagnostics/audit, actual due optimization, provider integration or acceptance. Read the newest HANDOFF; all existing checkboxes/counts remain unchanged.

## Shared-source checkpoint — 21 December 2026

SI09 observation case infrastructure is installed, but its NO_RULESET/null-score/disabled-dispatch state does not exercise the complete-score100 alert predicate or WhatsApp delivery. AF01 accepted progress remains 0/25. See [shared-source status](SHARED_SOURCE_ROADMAP.md); preserve this separate workstream and its original prerequisites.

Owner-directed priority, 19 December 2026. Status: IMPLEMENTATION IN PROGRESS / SCOPED LOCAL RUNTIME VERIFIED; full acceptance remains pending. Read [HANDOFF.md](HANDOFF.md) before implementation.

## Confirmed scope

Current local checkpoint (21 December 2026): AF01.LOCAL01 passed44 shared-Go plus22 native/process assertions and14 actual standalone-worker assertions with authentic synthetic migrations001-016. Qualification, atomic retention, signed loopback requests, immutable retries, local receipt/process/database recovery and sink-outage/drain behavior have scoped evidence. Per-destination/provider and complete operator/case-path acceptance remain open; all WA acceptance checkboxes and0/25 remain unchanged. See the current HANDOFF and repository `docs/operations/score100-alerts.md`; earlier build-only paragraphs are historical checkpoints.

The owner confirmed automatic WhatsApp alerts only when the complete risk score is exactly 100, with automatic score-based blocking disabled for this delivery. Build and verify the local core first. The owner will create a WhatsApp group after the core succeeds; there is currently no configured group, provider or messaging identity.

AF01 is an additional engineering workstream with five phases WA01-WA05. It does not renumber P00-P11, replace CR15-CR19 or add accepted tasks to their denominators. The owner subsequently authorized BH16-BH20 core implementation; these now have build-only implementation evidence, with acceptance still open (see HANDOFF). Existing BH01-BH15 engineering evidence remains historical verification of its stated scope.

Current AF01 accepted engineering progress: **0/25 tasks, 0/5 phases**. Score-100 qualification, transactional retention, existing-worker local receipts and bounded signed inquiry/metrics now have implementation; none is runtime-verified in this session. Original accepted progress remains **6/147 tasks, 0/49 subphases, 0/12 phases**; existing core closure remains **14/20**. Planning completion is not implementation completion.

## Relationship to the original direction

The owner explicitly confirmed that the original project direction and phases must be preserved. AF01 is the starter delivery sequence: complete the alert-only core first, then continue the original core/feature/model and production-readiness roadmap under its existing prerequisites. The long-term goal still includes validated automatic blocking after the original approvals; AF01 neither cancels that goal nor resets any completed work. BH16-BH20 remain the previously proposed continuation, and CR15-CR20/P00-P11 keep their original identities and gates. Real WhatsApp integration can remain pending while eligible original local engineering work continues after WA01-WA04.

## Required behavior

1. Authenticate and validate the transaction through the existing core.
2. Calculate and retain the decision-time candidate score and its exact rule/feature versions.
3. When all required scoring inputs are available and the final candidate score is exactly 100, atomically retain an alert job with the decision.
4. Return through the existing financial path; a messaging service is never a prerequisite for transaction processing.
5. A separate worker delivers the retained alert to a configured destination and records delivery evidence.

Use complete retained candidate evidence as the alert source: existing OFF policy can retain effective ALLOW/0 while candidate risk is 100. An incomplete candidate's knownScore, request-supplied score, case closure or later rescoring cannot trigger this alert. Scores are ordinal risk points, not fraud probabilities or confirmed labels.

ALERT_ONLY describes this workstream's behavior; it is not permission to add a new financial policy mode, enable ENFORCE or bypass signature, authorization, integrity, pause or UNKNOWN safeguards. Existing immutable blocked decisions are not rewritten. External messaging failures cannot dispatch, resend, resolve or change payments. Keep the current local financial enforcement OFF.

## Comparison with the current implementation and original plan

| Planned phase | Existing implementation | Gap to implement | Original plan mapping |
|---|---|---|---|
| WA01 - Alert qualification | BH13 retains complete/incomplete candidate evidence; effective policy is separate. | A fixed score-100 alert predicate, versioned semantics and safe message contract. | P05.04, P07.02 |
| WA02 - Durable alert jobs | Decisions/events/outbox commit together; existing notification DTO omits risk score. | Restricted alert context, destination-scoped jobs and independently tracked receipts. | P03.02.2, P07.04.2 |
| WA03 - Local delivery worker | Independent outbox worker has leases, retry/backoff, quarantine and case delivery. | An isolated alert consumer and loopback transport, preserving existing consumer behavior. | P07.04.2, P08.03.1 |
| WA04 - Core verification and visibility | Existing backend checks, runtime health and recovery tools are available. | Alert-specific bounded visibility and end-to-end failure/recovery evidence. | P02.04, P08.02.1, P09 |
| WA05 - WhatsApp integration | No real staff channel, destination or provider credentials exist. | A verified group-capable provider adapter, receipts and authorized synthetic pilot. | P02.02, P08.03.1, P09 |

## WA01 - Alert qualification and message contract

Prerequisites: read both Plan handoffs, AGENTS.md and Ponytail; inspect the retained candidate, decision and notification contracts. Local synthetic design is eligible; no WhatsApp account is needed.

- [ ] WA01.1 Define one predicate over immutable decision-time candidate evidence: complete final score == 100; absent, incomplete and unavailable inputs are ineligible.
- [ ] WA01.2 Define the independent notification behavior and demonstrate that alert eligibility cannot select financial action, activate enforcement or alter an earlier decision.
- [ ] WA01.3 Define alert identity and scope: original event/request identity, member, service, rule/feature versions, decision time and destination binding. Do not recalculate old scores for delivery.
- [ ] WA01.4 Define a closed minimal message/context schema using opaque or approved masked references, score, reason codes and timestamps. Exclude account numbers, customer names, signed payment bytes, credentials and access-bearing URLs.
- [ ] WA01.5 Implement the shared qualification/context logic and document examples/errors; verify complete 99 versus 100, incomplete knownScore 100, missing evidence, forged overrides and retained retry behavior with focused local traces.

Acceptance: only a complete retained score of exactly 100 qualifies. A 100-point alert says HIGH RISK / ALERT ONLY, never confirmed fraud or 100% probability. Existing financial controls and payment contracts remain intact.

- [ ] **WA01 DONE** - Runnable predicate/context behavior and focused evidence recorded in both handoffs.

## WA02 - Durable jobs and per-destination receipts

Prerequisite: WA01 accepted within its synthetic engineering scope.

- [ ] WA02.1 Reuse the existing transactional decision/event/outbox path; append a migration if needed, preserve applied migration SQL and expose only the sanitized alert context to restricted consumers.
- [ ] WA02.2 Persist alert eligibility and the original context atomically with the decision. Demonstrate all-or-nothing behavior on rollback; retries cannot create a second logical job.
- [ ] WA02.3 Bind logical delivery identity to the original alert, channel and configured destination. Changing a route does not silently send historical alerts to a new group.
- [ ] WA02.4 Record alert delivery attempts, lease ownership, provider receipt identity and sanitized failure codes separately from financial state and existing case-consumer receipts.
- [ ] WA02.5 Verify simultaneous retries, rollback, restart retention, member/destination isolation and denial of raw-payment reads or financial writes by alert principals.

Acceptance: one logical alert job per eligible decision/destination, durable after restart, with independent delivery evidence. Neither existing case delivery nor a WhatsApp failure can falsely acknowledge the other consumer. No mass historical replay is introduced.

- [ ] **WA02 DONE** - Durable storage, least-privilege behavior and recovery evidence recorded in both handoffs.

## WA03 - Worker and loopback transport

Prerequisite: WA02 accepted; provision only disposable local identities and a literal-loopback message sink.

- [ ] WA03.1 Reuse the existing independent worker, admission/lease patterns and credential isolation to claim eligible alert jobs without payment-response-path delivery.
- [ ] WA03.2 Add the smallest loopback transport needed to exercise the message contract. The simulated sink records logical alert identity and delivery receipts; it sends no WhatsApp messages.
- [ ] WA03.3 Bound connection/request time, retry attempts, backoff and queue work. Retain exhausted jobs for reviewed recovery rather than dropping or endlessly retrying them.
- [ ] WA03.4 Distinguish provider acceptance from delivery confirmation. A timeout after possible acceptance becomes delivery-uncertain until provider-supported reconciliation or explicit review establishes the next step.
- [ ] WA03.5 Verify healthy delivery, duplicate worker claims, sink outage, lost acknowledgment, worker termination/restart and independence from existing case notifications and financial operations.

Acceptance: local end-to-end delivery is runnable and bounded; recovered work does not resend payments. Application deduplication is demonstrated without claiming exactly-once external message display. Alert transport has no financial credentials or dispatch capability.

- [ ] **WA03 DONE** - Actual local worker/sink and process-loss evidence recorded in both handoffs.

## WA04 - Core verification and operational visibility

Prerequisite: WA03 accepted. Use existing checks and ignored direct runtime traces; do not add automated suites or fixtures unless the owner explicitly requests them.

- [ ] WA04.1 Provide bounded, authorized backend/CLI visibility for pending, accepted, delivered, failed, uncertain and quarantined alert jobs, with original decision identity and timestamps.
- [ ] WA04.2 Add bounded-label alert counters/backlog/age diagnostics and sanitized errors through existing observability patterns; exclude account, raw reference and message-body metric labels.
- [ ] WA04.3 Run the complete local flow for complete 99, complete 100, unavailable inputs, repeated requests, concurrent workers and cross-member/destination denials.
- [ ] WA04.4 Rehearse worker/sink outages, process loss before/after acceptance, restart and reviewed recovery. Prove retained financial/decision evidence and UNKNOWN non-resend remain unchanged.
- [ ] WA04.5 Run applicable existing backend/build/security checks; record exact commands/results, measured local delivery timing, remaining limitations and both Plan updates. Refresh release-bound readiness reports after relevant changes.

Acceptance: every local alert can be traced from immutable decision to job and delivery evidence. Core success is independent of a real WhatsApp group. Measurements are local engineering evidence, not production delivery SLAs or fraud-detection accuracy.

- [ ] **WA04 DONE** - Consolidated local core evidence and operating instructions recorded; owner can prepare the real destination next.

## WA05 - WhatsApp provider, group and staged activation

Prerequisites: WA04 accepted; owner supplies the intended messaging account/provider and creates a compatible group after core success. Status: **BLOCKED for real integration** until these inputs and required channel/data permissions exist. Local interface design does not grant external access.

- [ ] WA05.1 Verify current provider documentation, business-account eligibility, actual group messaging support, permitted group creation/join method, limits and delivery/receipt semantics before choosing an SDK or endpoint. Do not assume an ordinary app-created group works with an official API.
- [ ] WA05.2 Have the owner prepare the compatible group and supply its verified destination identifier and membership/recipient scope. Document allowed message fields, destination owner, activation window and stop procedure.
- [ ] WA05.3 Implement the selected adapter with separate least-privilege credentials, explicit destination allowlisting, secure secret storage, bounded requests, supported receipt/webhook verification and sanitized failures.
- [ ] WA05.4 Run an authorized synthetic-only pilot to the agreed group. Verify message content, provider acceptance versus actual delivery, rejection/rate limits, uncertain-send handling and the ability to disable the channel without changing payment state.
- [ ] WA05.5 Record actual external evidence and receiving-team acceptance. Keep real transaction/customer data, live payment routing and enforcement subject to their original CR/P approval gates; update both handoffs with remaining blockers.

Acceptance: an authorized synthetic score-100 event reaches the intended group with verifiable delivery evidence and operational ownership. Real data use and production acceptance remain separately gated. Receiving a message never approves a payment, labels fraud or activates blocking.

- [ ] **WA05 DONE** - Compatible destination, selected provider integration and authorized pilot evidence accepted for their stated scope.

## Message example

```text
[HIGH RISK - ALERT ONLY]
Risk score: 100/100
Reference: SIM-****1234
Reasons: SIM-AMOUNT-RATIO, SIM-ATTEMPT-FREQUENCY
Decision time: <retained timestamp and timezone>
Action: Notify staff for investigation; no automatic score-based block.
```

This is illustrative synthetic content. Render actual fixed reason codes and approved reference masking; do not invent a reason or expose a customer identifier. An internal case link may be added only under an accepted authentication and disclosure contract.

## Execution and handoff

Execution order: **WA01 -> WA02 -> WA03 -> WA04 -> WA05**. Implement one phase at a time using Ponytail. Check tasks only after runnable behavior and actual verification; record evidence and the exact next task in both handoffs. Frontend remains owner-managed.

**Implementation checkpoint:** WA01-WA03 core code and WA04 inquiry/metrics have been added and compiled only. All acceptance checkboxes remain unchecked. No tests, fixtures, new mock, database migration execution, readiness refresh, external connection or WhatsApp message was introduced/run. Real WA05 integration still needs the provider/API contract, account credentials and group ID. The next core implementation is BH16; runtime verification of WA01-WA04 is pending explicit scope for a later session.

CR15/P00.01.1/P01 remains the next blocked production prerequisite. CR16-CR19, actual owners/contracts/history/model/UAT/shadow permissions, live routing and enforcement remain open. AF01 work does not close those gates.
