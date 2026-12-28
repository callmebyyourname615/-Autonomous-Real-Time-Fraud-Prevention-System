# Active handoff pointer — 28 December 2026

The owner now assigns the Mac profile as coordinator and two Windows profiles as disjoint implementers with the Mac profile reviewing through [Issue1](https://github.com/callmebyyourname615/-Autonomous-Real-Time-Fraud-Prevention-System/issues/1). Start with [CURRENT](CURRENT.md), [GitHub coordination](GITHUB_AGENT_COORDINATION.md) and the latest [HANDOFF](HANDOFF.md). Core92 is installed; automatic candidate activation is disabled. WIN-01 is truthful score/evidence transport with unchanged eligibility; use the coordinator-posted base commit. No legacy transfer/installation command below is current.

## Historical handoff — superseded

# LMPS Secure Core — AI & Engineering Handoff (Delivery 77 worker + Delivery 85/86 portal live on app01; Delivery 87 packaged)

## Current task and verified boundary — 26 December 2026
- **Read first:** [WhatsApp 77 continuation handoff](WHATSAPP77_DEPLOY_HANDOFF.md). The owner wants the detailed Lao WhatsApp message deployed before resuming Windows SSH/VPN setup.
- **Source branch:** `core/mariadb-paged35`. Detailed-format source exists in `5f6a3e0`; the old Mac `main` checkout is a different source snapshot. Do not assume local `main`, this branch and app01 are identical.
- **Target rollout passed startup checks.** The operator reported `DELIVERY 77 RUNNING` with Core health and `ALERT_ONLY` passing on app01. Active release at rollout was `/home/admin/lmps-portal-core-app01-5c5fd690459b.deploy-v2.jlbEs1`.
- **Corrective companion** came from Mac folder `/Users/macbookpro/Downloads/2/79/`. The helper saved executables and configuration for rollback before replacing the worker with a deleted working directory. The first new alert and its WhatsApp receipt remain to be verified. See [the deployment helper](../deploy/portal/deploy-whatsapp77-v2.sh).
- **Original application archive:** unchanged folder 77, `lmps-portal-core-app01-5c5fd690459b.tar.gz`; all 153 internal hashes and the actual packaged formatter example were checked locally. The owner uses Mac -> Windows Desktop -> SCP -> manual app01 execution. No agent deployment was performed.
- **Preserve:** `ai-trainer`, `cf-tunnel`, shared WhatsApp/configuration/delivery state, baseline/models, cursors, applied SQL and original acceptance counts. The trainer also has a deleted cwd in the supplied output; no trainer repair/restart was requested or performed.
- **Companion Portal source:** `monitoring_fraud_realtime_webportal` (`main` @ `8c6db79`). All 14 active routes verified live in Core mode: 12-page/4-group sidebar including 100% live Core `Monitors Member` (`#monitors-member`, zero mock/demo data, all active member banks pinned to permanent fixed left & right slots with zero duplicates or live swapping, matte `honest-animated-beam` aesthetic with Green/Blue/Orange health-legend beams, clickable inline Live Bank Detail Inspector, fixed `ACLE` bank logo, locked live `AnimatedBeam` center-alignment, crisp `LFX` fallback badge contrast, and unclipped left labels), live `#reports-analytics` + real CSV/PDF export, live Core mutations in `#cases`, `#lists`, `#alerts`, and live `#alert-delivery`. Packaged into fresh immutable folder `/Users/macbookpro/Downloads/2/87/` (`lmps-portal-core-app01-290157c5c2de.tar.gz`, SHA256 `ac1c84e14d445a6d2ba8b5261e600cf102eef2b3bc43b516a63b607bc97a0d24`, 38/38 local E2E PASS; portal-only rollout on app01 pending).

## Implemented source architecture (not fresh target acceptance)
1. **Shadow Rule Engine & 24/7 Self-Training (`packages/observations/`):**
   - `rules_wave1.go`, `rules_wave2.go`, `rules_wave3.go`, `shadow_rules.go`: 41 locked calibrated rules across all 27 LAPNet member banks (cross-bank only; `EASYTAX` excluded).
   - `core_training.go`: 21-day READ ONLY PostgreSQL historical backfill (`train-shadow-baseline`) + 24/7 zero-leakage online learning (`shadow-baseline-v1.json.gz`) + Portal feedback loop (`core-feedback.json`: Watchlist `R010/C003`, Restriction `R001/R009`, `FALSE_POSITIVE >= 2x` allowlist, verified `#labels`, Maker-Checker approved merchants).
   - `core_fingerprint_v2.go`: Behavioral Fingerprint v2 (24h active clock, `p95`, corridor profile, bot cadence CV, `A001`, daytime merchant candidate discovery, 35-feature point-in-time JSONL snapshots).
   - `core_ml_iforest.go`: Pure-Go 256-tree Isolation Forest (`A002`) + corridor/slot robust MAD Z-score + anti-skew `FeatureActive` guard + `.prev` model backup.
   - `core_graph_ppr.go`: 2-hop decaying Graph Risk Propagation (`R008, R043, R045, C004`).
   - `core_sharp_detector.go`: Cold-start corridor×slot peer ceiling (`A003`), near-threshold smurfing & 10-min cross-bank bridge (`A004`).
   - `core_ml_supervised.go`: Walk-Forward 75/25 Supervised Active-Learning classifier (`Champion/Challenger` gate `AUC >= 0.75, FP <= 1%`), Uncertainty Sampling Top-20 review queue, and PSI/alert-spike Auto-Rollback Safety Guard.
   - `core_tactical_ensemble.go`: 5-Brain Meta-Ensemble Fusion (`A005`) + Tactical detectors (`A006` reversal storm w/ outage guard, `A007` 3-min multi-bank strike, `A008` 15-min account drain).
   - `core_redis_state.go`: Zero-dep fail-open (`40ms`) RESP2 client for Redis hot entity risk & restart-safe cooldown persistence.
   - `core_member_signals.go`: Zero-PII Member Bank Intelligence & Inquiry tailer unlocking `R011–R013, R016, R031, R035, R046–R050, C008` (all 58/58 official Plan rules).
   - `core_alert_facts.go`: Attaches structured Zero-PII `FACT:*` incident evidence tags inside `reason_codes` (including `S_ROUNDS` / `R_ROUNDS` per-round breakdown, `S_WIN_*` / `R_WIN_*` exact duration, and `BOT_*` cadence interval stats — zero DB schema change).
2. **Zero-Dependency Standalone Core Portal BFF (`apps/fraud-api/src/`):**
   - `portal-standalone-main.ts` + `portal/*.ts`: Serves built `MonitorPortal` static bundle + `PC03–PC08` APIs + live observation stream (`1.5s` cache TTL, `no-store`) + real zero-mock WAHA WhatsApp gateway (`whatsapp-waha.ts`, 4-section forensic Lao alert format separating single-tx amount vs 60m cumulative total, per-round `ຮອບ 1..N` breakdown, exact hours/minutes/seconds cadence, and bank special-review guidance) + Active-Learning / Signal Ingest endpoints.

## Critical Immutability & Safety Invariants
- **NEVER edit `packages/observations/shadow_rules.sql`** or applied SQL migrations `001–018` (`checkShadowRules` verifies SHA-256 against `immutable_shadow_migration` trigger).
- **NEVER modify `apps/fraud-web/`**.
- **Strictly Zero-PII** everywhere (12-char entity hash prefixes / 64-char SHA-256 hashes only).
- **Always enforce:** `ALERT_ONLY`, `blockingEnabled=false`, `scoringEnabled=false`, `dispatchEnabled=false`, `productionReady=false`.
- **WhatsApp / Lao wording rule:** Natural, concise Lao banking copy with exact live `FACT:*` counts & member bank names; never use `"AI"`, `"ຕົ້ນໄມ້"`, or `"ກວດພົບ"`.

## Standard Verification Commands
```bash
go test ./packages/observations/...
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /tmp/fraud-worker-linux-amd64 ./apps/fraud-worker
cd apps/fraud-api && npx tsc -p tsconfig.json
```
