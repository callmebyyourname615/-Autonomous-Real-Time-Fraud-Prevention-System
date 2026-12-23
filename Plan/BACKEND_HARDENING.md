# Independent backend hardening

Owner-directed continuation, 19 December 2026. These five synthetic engineering increments address the existing per-process dispatch-pause limitation in P07.04.3. They do not replace CR15-CR19, appoint production authorities or close original acceptance gates. Use existing domains, authentication, database ownership and operator tools. Keep enforcement OFF, use loopback mocks and leave the frontend to the owner.

- [x] **BH01 - Durable scoped control storage** (P07.04.3/P02.02.2): append a migration for member/service pause state, immutable command evidence, revision/idempotency checks and separate expiring, scoped database principals. Verify transaction rollback, authorization, conflicts and restart persistence using a fresh owned database.
- [x] **BH02 - Dispatch claim barrier** (P07.03/P07.04.3): serialize scoped pauses against runtime claims in PostgreSQL. New claims stop after acknowledged pause; prior claims drain. READY, SENDING and UNKNOWN must retain their meanings. Verify two instances, blocked claims, expiry and non-resend without changing old request/response contracts.
- [x] **BH03 - Signed control commands** (P07.04.3/P02.02): add bounded authenticated pause/resume backend commands using separate keys and database logins. Check member/action scope, freshness, expiry/revocation, replay, revisions and atomic signed receipts. A resume command cannot dispatch or activate a policy.
- [x] **BH04 - Scoped operational visibility** (P02.04/P07.04.3): provide signed control status, bounded immutable history and explicitly capped READY/SENDING/UNKNOWN counts. No raw payment, account, signature or credential content. Verify unauthorized reads and consistent pagination/snapshots.
- [x] **BH05 - Owned operation and recovery integration** (P02.03/P03.04/P07.04.3): provision disposable separate control identities, package the capability, reject unsafe older runtimes for control-enabled roots and provide operator commands. Verify pause retention through restart/backup/standby restore, graceful cleanup and complete existing backend checks.

Only check an increment after runnable behavior and focused verification pass. Record results and exact next steps in both HANDOFF copies after each increment. Keep original phase counts at their independently verified values. Do not add committed test suites or fixtures; use existing checks and ignored direct runtime traces under the core-first project instructions.

Full CR15-CR19 remain BLOCKED on named owners/contracts, authorized history, independent model evaluation, target UAT and shadow/launch permissions. All representatives and launch/stop authorities remain pending; no production approval is granted. Follow-up: 20 December 2026.

## BH06-BH10 continuation

Owner authorized sequential implementation on 19 December 2026. All scope remains synthetic, loopback-bound and backend-only. These increments do not close CR15-CR19 or any original acceptance gate.

- [x] **BH06 - Independent notification worker** (P07.04.2/P02.02): run the existing outbox publisher in fraud-worker with separate credentials, bounded work and existing batch compatibility. Verify duplicate delivery, lease recovery, outage/restart and no payment resend.
- [x] **BH07 - Credential and certificate rotation** (P02.02/P02.03): witnessed explicit replacement/revocation of disposable local identities without recreating the database. Verify expired/revoked identity denial and preservation of pauses, decisions and history.
- [x] **BH08 - Controlled database upgrades** (P03.01/P02.03): forward-only upgrades of stopped owned roots with checksum verification, exclusive maintenance locking and retained backup evidence. Verify rollback on failure and retained compatibility/data.
- [x] **BH09 - Runtime health and shutdown** (P02.04/P07.03): dependency readiness, independent worker health, bounded draining and sanitized operational diagnostics. Verify dependency/child failures and shutdown without uncertain-payment resend.
- [x] **BH10 - Portable dispatch audit export** (P07.04.3/P02.03): bounded signed control-history export reusing existing signing/export patterns. Verify scope, tamper rejection, pagination completeness and privacy. Export signatures do not establish production authority.

BH06-BH10 implementation and local verification are complete (5/5). Original acceptance and all actual approval gates remain unchanged; follow the current HANDOFF for verified source/hosted evidence and exact resume steps.

## BH11-BH15 fraud capability continuation

Owner authorized sequential implementation on 19 December 2026. Use synthetic data and literal loopback only; preserve payment contracts, immutable decisions and uncertain-payment safeguards. No real-data, model-quality, enforcement or production approval is implied.

- [x] **BH11 - Point-in-time profiles** (P05.01/P05.03): signed versioned timestamped account baselines, member/account/currency scope, completed-day windows and coverage/freshness metadata. Verify exclusion of future/unavailable observations, short-history behavior, retries and restart retention.
- [x] **BH12 - Additional risk signals** (P05.02/P05.03): recipient familiarity and unresolved/in-flight activity known before the decision. Verify member/account/currency isolation, explicit unavailable values, bounds and no retry inflation under concurrency.
- [x] **BH13 - Versioned rule evaluation** (P05.04/P07.02): signed bounded candidate rules, deterministic reasons and correlated-group caps. Verify missing-input behavior, exact scoring, artifact/scope/expiry checks and immutable old decisions. Candidate results never change OFF dispatch enforcement.
- [x] **BH14 - Reproducible evaluation runs** (P06.01/P06.03): evaluate candidates on frozen synthetic datasets with retained run manifests and cohort/insufficiency reports. Verify reproducibility, trainer/evaluator separation and no test-guided selection or unsupported real-quality claim.
- [x] **BH15 - Isolated candidate comparison** (P06.04/P07.02): background replay compares candidate scores with retained baseline decisions, recording disagreements and measured local latency. Verify bounded/restart-safe operation and absence of payment mutation/dispatch capabilities.

Check only implemented and verified engineering scope. Record each result and the exact next task in both HANDOFF copies. Original accepted progress stays 6/147 tasks and core milestones 14/20; CR15-CR19 and all actual named owner/contract/data/model/UAT/shadow/launch-stop approvals remain BLOCKED. Enforcement stays OFF and apps/fraud-web/ remains owner-managed.

BH11-BH15 are implemented and locally verified (5/5; BH01-BH15 total 15/15 engineering increments). Read HANDOFF for final clean-source delivery evidence and the blocked approval-dependent next task. Original P00-P11 acceptance and CR15-CR19 remain open.

## BH16-BH20 core implementation continuation

Owner authorized implementation on 19 December 2026 with build/compile verification only. Implementation exists; all five acceptance items remain unchecked. This does not alter original P00-P11 acceptance, CR15-CR19 gates or earlier BH01-BH15 evidence.

- [ ] **BH16 - Durable high-volume counters** (P05/P07): transactional normalized attempts and second aggregates, exact inclusive fractional boundaries, unchanged idempotency, count ceiling and amount-overflow failure. BH16.LOCAL01 locally verifies canonical populated migration014/backfill, exact runtime parity, idempotency/concurrency/rollback/restart and bounded ceiling/overflow/cancellation checks (50 native assertions). Native evidence exposed/fixed recipient lastSeenAt host-timezone serialization to original UTC. High-volume capacity, real integration and production acceptance remain unverified; parent item stays unchecked.
- [ ] **BH17 - Known-success flow features** (P05.02): incoming/outgoing 5/60/1440-minute local SUCCESS windows, exact projected turnover, knowledge-time exclusion and explicit source-limit/zero-denominator handling. Connected to opt-in signed candidate rules and immutable evidence; BH17.LOCAL01 locally verifies canonical SUCCESS projection, exact current helper/current-v2 behavior integration, cutoff/ratio/privacy/failure semantics (71 native assertions) and fixes host-timezone LatestKnownAt serialization to UTC. Real integration/capacity/production acceptance remain open; parent stays unchecked.
- [ ] **BH18 - Richer behavioral profiles** (P05.01/P05.03): separately authorized leased worker, completed-UTC-day 7/30/90-day median/P90/P99, observed days/hours/recipient counts and explicit short-history/staleness/source limits. Frozen context and candidate replay are wired; runtime remains unverified.
- [ ] **BH19 - Account relationship analysis** (P05.02): bounded local known-success neighborhood fan-in/out, reciprocity and directed three-edge cycles; no raw neighboring identities in decision summaries. Same scoped worker/snapshot/candidate path; runtime remains unverified.
- [ ] **BH20 - Detection quality and drift monitoring** (P06/P08): existing scoped READER CLI, equal bounded baseline/current periods, cutoff-aware corrected/withdrawn/conflicted labels, requested-delay eligibility, explicit missing/unknown denominators, cohort histograms and descriptive drift. No automatic selection/retraining/activation; runtime and real quality remain unverified.

Initial BH16-BH20 evidence was compile-only. BH16.LOCAL01 now adds focused native local migration/runtime rehearsal using existing canonical SQL/helpers; BH17.LOCAL01 now also covers current flow helper/current-v2 integration (see [evidence](evidence/2026-12-23-bh17-local-flows.json)); BH18-BH20 runtime, historical/frozen replay and capacity gates remain unverified. See latest HANDOFF and [BH16 local evidence](evidence/2026-12-23-bh16-local-counters.json). No tracked tests/fixtures/framework or dependencies added, no old suite/target execution/repack. Default flags remain false; live routing and enforcement remain disabled.

## BH21-BH25 operations and analysis continuation

Owner authorized recommendations and implementation of these next five increments. They now have implementation and build/compile evidence only. All acceptance remains open; preserve original production gates and alert-first direction.

- [ ] **BH21 - Owned analytics configuration**: reuse offline rotation locking/staging/journaling for designated credentials, explicit finite registered scopes, immutable operation audit, recovery and precommit abort. No configuration operation was executed.
- [ ] **BH22 - Generation-fenced scheduling**: dirty-only analysis, successful-flow sender/receiver invalidation, in-flight generation retention and owner-bound duplicate publication receipts. SQL/runtime behavior remains unverified.
- [ ] **BH23 - Reviewed analysis recovery**: scoped bounded offline status and idempotent revision/reason-protected requeue of quarantined jobs with expired leases and immutable receipts. No payment mutation/dispatch or worker review privilege. Runtime remains unverified.
- [ ] **BH24 - Server-side flow aggregation**: three exact database aggregate windows, behavior-context-v2 with explicit larger count bound, historical v1 compatibility, frozen replay parity wiring and safe unavailable/deadline handling. Current flow-helper/current-v2 native runtime parity covered ONCE by BH17.LOCAL01; reuse that evidence rather than duplicate those cases. Historical-v1/frozen replay parity and capacity remain unverified, parent stays unchecked.
- [ ] **BH25 - Storage and scope readiness**: actual restricted reads, enabled projection/serialization/scheduler triggers, function-grant and review-denial checks, explicit worker/principal/registered member agreement, capability and retained-data guards. Runtime permission/degradation behavior remains unverified.

Final builds passed; no tests, fixtures, mocks, dependencies, database/migration execution or frontend changes. See the latest HANDOFF. These unchecked independent increments do not change CR/P acceptance or authorize production activation.
