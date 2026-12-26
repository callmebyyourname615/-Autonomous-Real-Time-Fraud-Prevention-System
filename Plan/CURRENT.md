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
