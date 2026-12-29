# Current Core status and Windows agent coordination — 28 December 2026

The owner assigned the Mac profile as coordinator and two Windows profiles to implement disjoint tasks with the Mac profile reviewing. Read [GitHub coordination](GITHUB_AGENT_COORDINATION.md) and [Issue1](https://github.com/callmebyyourname615/-Autonomous-Real-Time-Fraud-Prevention-System/issues/1) first. Current source integration branch is `core/mariadb-paged35`; use the exact BASE_COMMIT posted by the coordinator, not a historical transfer SHA.

## Verified current state

- Core92 installed through operations96; actual target output reached running and passed alert-only health plus root candidate-controller identity checks. Existing serving models, frontend, policies and rollback context are preserved.
- First candidate cycle completed all3 actions. ML trained14364 selected rows; graph750454 nodes/742317 edges/209 risk seeds. Quality has0 eligible historical reference rows; supervised is proxy-only and fraudAccuracyEstablished=false. Candidate activation stays disabled.
- Scope renewal already completed. Do not rerun recovery/renewal/install commands as part of a source task. Legacy trainer is held for rollback; preserve it and other existing sessions.
- The deployed shadow/outbox score100 remains a fixed marker. Accepted WIN-01 source carries and presents actual computed score evidence; that correction has not been deployed. Applied SQL remains immutable.

## Latest accepted source batch — WIN-04

Both existing Windows implementations passed Mac combined review at 01f73161272a6b5840f577376d99a33169fcbf7b. See [contract](WIN04_REPLAY_AUDIT.md) and [review evidence](evidence/2026-12-29-win04-replay-review.json). A25ce10c and B4195c17 (on original869ef24) are held stable. A confirmed native Plan synchronization in Issue1 comment8171941720: English HANDOFF-only append, complete558668-byte original-prefix hash retained, checker PASS before/after6/147,0/49,0/12, first open P00.01.1, no checkbox changes.

The existing synthetic replay now reports exact raw input identity, all-row method inventory and explicit lineage/reference/accuracy limits. A private bounded one-shot runner freezes input/worker, validates the report and retains hashes/status/follow logs; insufficient labels is evaluationComplete=false. Go tests/vet/build, Python syntax/Ruff,18 legacy/audit comparisons and19 native runner cases passed. An actual Darwin process-cleanup defect was reproduced and fixed before acceptance, including native descendant/timeout/signal/unrelated-process retests. No serving policy/model/score/threshold or prior batch behavior change.

All WIN01-WIN04 remain source only. Last observed target historicalRows0/fraudAccuracyEstablished=false is unchanged. Next is coherent delivery/actual authorized bounded target input inventory and representative chronological evaluation; adoption and bank work remain separate. No real accuracy or deployed-reference comparison is established by the synthetic replay.

## Latest accepted source batch — WIN-03

Both existing Windows profiles completed their disjoint scopes and Mac reviewed the actual combined application behavior. Source integration is dfaab60bdb3b4f3b1be0d07a18b28215f54e1c77. See [the pinned contract](WIN03_ALERT_EVIDENCE.md) and [review evidence](evidence/2026-12-28-win03-evidence-review.json). A originals8730d60842ca3315eb3e12119b56ccae1bc0b21d and B21d5a5a4fd92e96ff9ad87edb4d9853ffc84dec9 remain held stable. A confirmed the independent native Windows Plan checkpoint in Issue1 comment8144543919: complete original-prefix hash retained, progress checker PASS before/after6/147,0/49,0/12, no checkbox changes.

Per-wave durable FACT metadata records conservative readiness, overlapping families and binding/model provenance without changing eligibility. Scoped API and both existing WhatsApp paths derive nullable evidence/partial-unavailable/unconfirmed summaries. Go checks/vet, backend build,6 existing contracts,73 consumer cases and actual Go-to-TypeScript/API/formatter/provider-stub traces passed. No new permanent suite, SQL, frontend or notification gate. All batches are SOURCE ONLY; app01 still runs Core92. Freshness/history remain unverified and no real fraud accuracy is established. Next is coherent delivery/actual bounded input inventory and chronological comparison; model/routing adoption remains separate.

## Latest accepted source batch — WIN-02

WINDOWS_A delivered Go feature-input inspection at f9c7c5bf82c0b617ffa6ef4c0261ff9cf968cc40; WINDOWS_B delivered Python frozen candidate feature inputs at27a31a18acc33b5a83477dfa68bc1113c0cec41e. Mac reviewed both and integrated the exact source at b69be510fc4a8ba0354b16968bcdd690255bf455. See [the batch contract](WIN02_HISTORICAL_INPUTS.md) and [review evidence](evidence/2026-12-28-win02-input-review.json). Both task branches are held; no new implementation assignment follows automatically.

Native Windows Plan checkpoint was appended by A only; its actual checker passed before/after at6/147 tasks,0/49 subphases,0/12 phases, with no acceptance-box change (Issue1 comment8143229167). Existing Go checks passed with pinned Go1.26.12. Real native worker/controller traces passed with synthetic live240 and imported historical240 records, all3 actual model stages, source/sentinel hash preservation and rejected mismatched history before fitting. Additional partial-row, basename-collision, legacy-method and pre-inspection-worker cases stopped before fitting. Python syntax/Ruff passed. Agent Windows/WSL results and unrelated baseline suite limitations are distinguished in evidence.

This source is not deployed. The new controller and inspection-capable worker must travel together in any reviewed future package; an older worker is rejected before model fitting. Actual app01 input inventory, retained method/coverage/population and source configuration evidence are still needed. Last actual historicalRows0 remains authoritative; synthetic historical240/STABLE is not an app01 result or fraud-accuracy proof. Baseline/feedback remain separate serving inputs, and feature-row configuration lineage is not established merely by the inspector envelope.

## Accepted previous batch — WIN-01

WIN-01A: WINDOWS_A implements Go per-alert score/evidence production. WIN-01B: WINDOWS_B implements TypeScript backend/WhatsApp consumption and presentation. The Mac coordinator reviews/integrates both; eligibility stays unchanged. Both post actual ACK/progress/commit findings in Issue1. The coordinator integrates only reviewed source; no deployment or model adoption follows automatically.

Both existing Windows profiles received their prompts through Chrome Remote Desktop, posted actual ACKs and completed their disjoint implementations from base `5ec67351458665881103a2851fdd09c918c8f8ce`. Mac reviewed A commit `4f1671e6dc0325db876847a209f0c2f7283ef348` and B commit `18d19257bfc0200592edd0c3440c34240c453f10`, then integrated the exact reviewed source at `a4aa7b267822967ee86ad5eaa0e447523aae23d4`. Existing Go checks, backend TypeScript build, six existing Node contracts and disposable combined Go-to-formatter/API traces passed. See [launch evidence](evidence/2026-12-28-windows-agent-launch.json) and [review evidence](evidence/2026-12-28-win01-score-review.json). This source has not been deployed to app01; the serving Core92 release remains as above.

WIN-02 input inspection/snapshot/import source is now accepted. Actual historical-input coverage, broader provenance/evidence assessment and chronological evaluation remain open. Detailed scope and completion rules are in [the coordination brief](GITHUB_AGENT_COORDINATION.md) and [alert evidence plan](ALERT_EVIDENCE_ACCURACY_IMPLEMENTATION.md). Preserve existing dirty worktrees and owner `apps/fraud-web/`; do not revive old transfer tasks.

Current validation and actual app01 evidence are in [HANDOFF](HANDOFF.md) and [rollout evidence](evidence/2026-12-28-delivery92-rollout-progress.json). Bank integration remains deferred. Original master acceptance is6/147 tasks,0/49 subphases,0/12 phases; original Windows Plan must be read on Windows, and evidence-dependent items must not be guessed.

## Historical Delivery87 snapshot — superseded, do not execute its NEXT instructions

The following is retained as history. Its6/6 capability wording is not current acceptance or established fraud accuracy; its runtime/deploy/transfer assignments are superseded by the status above.

# Current Status — Live Shadow Core (6/6 Intelligence Phases) + MonitorPortal Live Integration (Delivery 87 — 26 December 2026)

## Runtime & Packaging Matrix
| Layer | Current Repo / Package | `app01` Runtime Status |
| --- | --- | --- |
| **Shadow Worker (`fraud-worker`)** | `core/mariadb-paged35` (`5f6a3e0`+), 41 calibrated locked rules + 6/6 AI/Graph/Ensemble training phases + `FACT:*` forensic per-round tags | **LIVE on `app01`** (Delivery 77 via helper 79: `/home/admin/lmps-portal-core-app01-5c5fd690459b.deploy-v2.jlbEs1`, `ALERT_ONLY`, `blockingEnabled=false`) |
| **24/7 AI Trainer (`ai-trainer`)** | Pure-Go 256-tree Isolation Forest (`A002`), 2-Hop Graph PPR, Walk-Forward Supervised Active Learning, PSI Drift Auto-Rollback, ClickHouse sync | **LIVE on `app01`** (preserve running session) |
| **Portal + WAHA BFF (`portal-live`)** | `MonitorPortal` `main` @ `8c6db79` + standalone zero-dep `portal-standalone-main.js` (4-section forensic Lao WhatsApp alerts) | **Delivery 85/86 live on `app01`**; **Delivery 87** packaged in `/Users/macbookpro/Downloads/2/87/lmps-portal-core-app01-290157c5c2de.tar.gz` (38/38 E2E PASS; portal-only rollout pending) |
| **Cloudflare Tunnel (`cf-tunnel`)** | Quick tunnel to `175.3.1.35:8887` | **LIVE on `app01`** (preserve running session) |

## Completed Capabilities
- **Core Shadow Engine & 6-Phase Intelligence (`packages/observations/`):**
  - 41 locked calibrated Wave 1–3 rules across all 27 LAPNet member banks (cross-bank only; `EASYTAX` excluded) + Member/Inquiry signal ingest unlocking all `58/58` Plan rules.
  - 21-day READ ONLY PostgreSQL historical baseline + 24/7 online learning (`shadow-baseline-v1.json.gz`), Behavioral Fingerprint v2, ClickHouse Feature Store + Redis hot state, 256-tree Isolation Forest (`A002`), Cold-Start Peer Ceiling (`A003`), Smurfing/Bridge (`A004`), 5-Brain Meta-Ensemble (`A005`), Tactical Detectors (`A006–A008`), 2-hop Graph PPR (`R008, R043, R045, C004`), Walk-Forward Supervised Active Learning + Uncertainty Queue, and PSI/Spike Auto-Rollback Guard.
  - Forensic Zero-PII `FACT:*` tags (`S_ROUNDS` / `R_ROUNDS`, `S_WIN_*`, `BOT_*`) powering 4-section Lao WhatsApp alerts (`apps/fraud-api/src/portal/whatsapp-waha.ts`).
- **Companion MonitorPortal (`monitoring_fraud_realtime_webportal` @ `8c6db79`):**
  - Streamlined 12-page / 4-group live Core UI (zero demo controls in production builds): `Overview`, `Realtime Monitor` (auto-play 2s stream + paced glide), `Monitors Member` (100% live Core `honest-animated-beam` hub, zero duplicates, permanently pinned fixed left/right member slots, center-locked live beam alignment, crisp `LFX` fallback badge contrast, unclipped labels, matte flat aesthetic, Green/Blue/Orange health legend, clickable inline Live Bank Detail Inspector, fixed `ACLE` bank logo), `Transactions`, `Reports & Analytics` (live aggregation + real CSV/PDF export), `Alerts` (+ embedded `Cases`), `Relationships`, `Lists` (syncs `core-feedback.json`), `Rules & policies`, `WhatsApp` (+ embedded `Alert Delivery Monitoring`), `User Management`, `Health & rollout`.
- **Verification:** `MonitorPortal` 9/9 suites PASS (`tsc`, `i18n:check`, `test:i18n`, `test:reporting`, `test:notifications`, `test:users`, `test:delivery`, `test:whatsapp`, `vite build`), `apps/fraud-api` `tsc` PASS, static Linux `amd64` `fraud-worker` build PASS, **38/38 E2E packager checks PASS** (Delivery 87 SHA256 `ac1c84e14d445a6d2ba8b5261e600cf102eef2b3bc43b516a63b607bc97a0d24`).

**NEXT:** (1) Operator deploys Delivery 87 (`portal-live`-only restart) on `app01` to inspect fixed-slot `#monitors-member` live, and (2) verify the first newly generated live alert's forensic 4-section Lao WhatsApp receipt on `app01`. `ALERT_ONLY`, `scoringEnabled=false`, `dispatchEnabled=false`, `blockingEnabled=false`, `productionReady=false`; original `6/147`, `0/49`, `0/12`, `CR 14/20`, `AF01 0/25` unchanged.
