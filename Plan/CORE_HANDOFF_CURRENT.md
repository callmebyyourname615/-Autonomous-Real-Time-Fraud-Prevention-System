# LMPS Secure Core — AI & Engineering Handoff (Delivery 77 rollout pending)

## Current task and verified boundary — 26 December 2026
- **Read first:** [WhatsApp 77 continuation handoff](WHATSAPP77_DEPLOY_HANDOFF.md). The owner wants the detailed Lao WhatsApp message deployed before resuming Windows SSH/VPN setup.
- **Source branch:** `core/mariadb-paged35`. Detailed-format source exists in `5f6a3e0`; the old Mac `main` checkout is a different source snapshot. Do not assume local `main`, this branch and app01 are identical.
- **Target rollout is NOT accepted:** operator ran folder 78's helper; archive checks passed but worker-launcher preflight failed before service stop. Owner then reported tmux 3.4, worker `%36`/PID `1166513` with a deleted working directory, and Portal `%43`/PID `1375854` in release `d19ab2fab373`. These IDs are historical observations, not constants to reuse for signalling.
- **Corrective companion:** Mac folder `/Users/macbookpro/Downloads/2/79/`, source [deploy-whatsapp77-v2.sh](../deploy/portal/deploy-whatsapp77-v2.sh). It discovers panes via `list-panes`, snapshots live executables/arguments/environment privately, and handles rollback without the deleted worker directory. Local controls/fixtures pass; actual app01 snapshot, switch, new alert and WhatsApp receipt remain pending.
- **Original application archive:** unchanged folder 77, `lmps-portal-core-app01-5c5fd690459b.tar.gz`; all 153 internal hashes and the actual packaged formatter example were checked locally. The owner uses Mac -> Windows Desktop -> SCP -> manual app01 execution. No agent deployment was performed.
- **Preserve:** `ai-trainer`, `cf-tunnel`, shared WhatsApp/configuration/delivery state, baseline/models, cursors, applied SQL and original acceptance counts. The trainer also has a deleted cwd in the supplied output; no trainer repair/restart was requested or performed.
- **Companion Portal source:** `monitoring_fraud_realtime_webportal`. No Portal UI source was changed in this continuation; application behavior was already packaged in 77.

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
