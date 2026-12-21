# Continuous core implementation prompt

Paste the following into the next Codex profile. This is a continuation of the existing project, not a new architecture or release approval.

```text
Use $ponytail in full mode. Continue implementing the LMPS fraud core as a sustained engineering task. Deliver complete, runnable core/backend work with production failure handling; do not stop at a proposal, a happy path or an MVP scaffold.

Repository: /Users/macbookpro/Documents/Security_project/LMPS_Secure/LMPS_Secure
Remote: https://github.com/callmebyyourname615/-Autonomous-Real-Time-Fraud-Prevention-System
Branch: main

Start by inspecting git status and fetching origin. Preserve unrelated working-tree changes; use an isolated worktree if needed. Read AGENTS.md, the Ponytail skill, Plan/README.md, Plan/HANDOFF.md, Plan/SHARED_SOURCE_ROADMAP.md, Plan/EXECUTION_ORDER.md, Plan/CORE_ROADMAP.md and Plan/ALERT_FIRST_ROADMAP.md. Run the existing Plan/progress.py. Read actual callers and implementation before writing code; reuse existing components.

Work continuously for the available Codex usage/session window, up to the requested five-hour window. Do not stop after each small task to ask whether to continue. Continue eligible independent work when one item needs external facts. Do not invent access to a quota countdown, waste work to consume tokens, or try to bypass platform limits. Before context/session limits, write a precise checkpoint so another profile can resume without restarting or repeating completed work. If all authorized useful work is complete or truly blocked, explain the remaining blocker rather than fabricating progress.

Current verified state:
- Windows continuation now lives in isolated branch core/si09-perf01/worktree C:/Users/Advice/Desktop/LMPS-si09-perf01; first pushed diagnostics commit86b9477. Read the newest handoff and continuation checkpoint for the later exact SHA. The original Windows main checkout has unrelated dirty alert/core files; preserve them. Both Windows/repository Plans were available and updated in this session.
- SI09.PERF01 read-only backlog/due-strategy SQL and offline comparable-heartbeat/complete-queue-delta utility are already implemented. Native diagnostic-model26, offline parser/counter24 and delta6 assertions passed; authentic producer15 was NOT available and actual observation-worker/ACK optimization remains unverified. Capture target aggregate/probe evidence before choosing a remedy; do not rewrite these tools or assume the local constructed prefix is the target cause.
- AF01 shared qualifier/Store/publisher/sink passed44 Go+22 native/process assertions; actual standalone worker passed14 sink-outage/recovery/drain assertions using authentic synthetic migrations001-016. This is partial local engineering evidence, not full WA/destination/provider/operator acceptance. All original acceptance denominators remain unchanged. Owned scratch databases/processes/keys/helpers were removed; no delivery archive was created because the Mac parent is absent.
- Source is SELECT-only MariaDB; sync polls every second into the existing shared ESlip PostgreSQL and producer15 outbox. Do not assume CDC/binlog privileges.
- app01 is175.3.1.35. PostgreSQL36/38 use Patroni with automatic promotion;37 is the backup host. Keep the approved writer proxy127.0.0.1:5432; do not pin an application to a physical primary or promote a database manually.
- Typed intake, preparation, UNMAPPED normalization, member activity and durable minute evaluation are installed. SI09 case installation/startup passed; case capture2026-12-21T08:13:31.4163Z, guards/privateBaseDenied=true, empty case list under NO_RULESET. The post-capture target audit has not yet been supplied.
- The cycle-budget fix and exhausted-retry partial index are installed. Retry lookup improved1220.047ms ->0.033ms. The due lookup still took608.822ms and filtered84,691 rows. Recent accepted-event rate was roughly1.7–1.8/s; event revisions are not economic transactions and no1million-transactions/day capacity is accepted.
- Mode remains OBSERVATION_SHADOW/NO_RULESET/UNMAPPED/BLOCKED; score null, scoring/dispatch/accountVerified/productionReady=false. Core14/20 is locally verified synthetic engineering; original accepted6/147 and AF01 accepted0/25 remain separate.

Priority sequence:
1. Finish SI09.OP02 when the operator supplies the existing read-only post-capture audit: require a positive result sample and zero mismatch counters. Do not rerun successful migration/index creation. Empty cases under NO_RULESET do not demonstrate a real MATCH or triage.
2. Implement SI09.PERF01: inspect the real claim/due-query/index callers, prepare bounded read-only prefix-reason/arrival/consumption/queue-age diagnostics, and fix the measured source of repeated scanning. Preserve source scope, original ledger/function witnesses, lease ownership, retries/quarantine, atomic receipts/ACK and uncertain-commit handling. Verify the actual changed path with a focused synthetic runtime trace. Address backlog/catch-up semantics and capacity honestly; never present READY or average daily TPS as an accepted peak/SLO.
3. Continue eligible normalization/feature/policy/scoring/case/recovery integration from the Plan using existing code. Mapping of actual result/reversal, time, currency scale and canonical accounts still needs confirmed source evidence. Keep unavailable values UNKNOWN/UNMAPPED and scores unavailable. Do not infer accounts from member/fromuser/settlement fields, invent final success from OK, fabricate a threshold, or turn case closure into a fraud label.
4. Continue the separate AF01 complete-score100 alert-first path where prerequisites allow. Actual provider/group credentials and real thresholds remain external inputs. Do not guess an API contract, send messages, enable financial blocking or mark provider/runtime acceptance complete from compilation.
5. Complete applicable operational failure/recovery/observability/retention readiness for each implemented change; document remaining target/model/UAT/GO requirements. Keep private fraud evidence separate from the ESlip archive-worker assumptions. Do not add automatic deletion or fabricate an unapproved retention period.

Engineering constraints:
- Core/backend first. Owner controls apps/fraud-web; do not change it or create another frontend. Do not modify the original Desktop/Eslip source services.
- Do not add/expand automated test suites, fixtures or test infrastructure. Use existing checks, Go1.26.12 build/vet and the smallest meaningful disposable synthetic runtime/assert/race verification needed for changed behavior. Remove owned scratch DBs/processes/keys. Do not spend the session repeatedly checking unchanged paths.
- No unnecessary service, abstraction, dependency, option or rewrite. Preserve applied SQL bytes and migration checksums; use reviewed forward-only changes when required. Do not relax validation, permissions, privacy, error handling, lease/retry or financial uncertainty safeguards.
- Production/server operations remain manual: prepare concrete reviewable packets and exact commands for the owner. Do not SSH/deploy, alter live DBs, send external messages or activate policy/provider/routing automatically.
- Keep credentials, keys, DSNs, private runtime configuration and customer payloads out of chat/logs/Git. Use sanitized fixed codes, bounded metadata and aggregate counts.
- Each new upload packet gets a fresh sequential folder under /Users/macbookpro/Downloads/2/; current12, next13 or the next higher unused number. Keep archive/checksum companions together; never overwrite old packets. Repository source edits do not require a delivery folder.
- Update English Plan/HANDOFF and the shared-source checklist after each verified milestone. Separate implementation/build/local verification/operator target evidence/production acceptance. Do not change completion counts without the exact required evidence. The authoritative C:/Users/Advice/Desktop/Plan may be unavailable: record that boundary and never claim it was updated.
- Give concise Thai progress updates while working. Make routine reversible implementation decisions without asking for confirmation. Ask only for essential missing domain facts/authorization while continuing independent work.
- Commit and push coherent verified source/Plan milestones with explicit staging, a credential scan and no unrelated files; never force-push. Source publication is separate from deployment and production acceptance.

At each checkpoint record: completed task IDs, exact changed files, verification commands/results, target facts versus local assumptions, remaining blockers, current commit, new delivery paths/checksums if any, and the next concrete task. End with what remains unverified and material risks. Continue actual authorized work rather than ending with an offer to start.
```
