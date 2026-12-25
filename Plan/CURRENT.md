# Current continuation - Full MonitorPortal <-> Core Backend API (PC03-PC08 + 41-Rule Shadow Core) & Thin Adapter verified PASS

Completed and verified all Core Portal API stages (`PC03`–`PC08`) + 41-rule Live Shadow Core Engine + non-destructive `MonitorPortal` adapter seam with **ZERO UI page deletions or visual edits**:

- **Core `apps/fraud-api/src/portal/`:**
  - `audit-store.ts`: Append-only `PortalAuditStore`, scoped `IdempotencyLedger`, CSRF, optimistic `expectedRevision` (`409`), and server-enforced member/org scoping.
  - `operations.ts` (`PC03`): `/overview`, `/transactions/stream` (cursor resync `409`), `/reconciliation` (ack/assign/note/close without payment dispatch), `/reversals` (`refundFinalityConfirmed: null`), `/members/monitoring` (`NO_PROBE_TELEMETRY`), `/latency`, `/reports/summary` (exact per-currency), `/report-jobs` + scoped CSV artifact download.
  - `investigations.ts` (`PC04`): Per-actor isolated `/notifications`, `/cases` (`lmps.case.inv.v1` + internal note redaction for member bank staff), `/appeals` (never alters payment/labels).
  - `intelligence-governance.ts` (`PC05`–`PC07`): `/accounts` (`UNMAPPED`), `/relationships`, `/lists` (watch/restriction history, no auto-enforcement), `/simulations`, `/approvals` (maker != checker `403`, no auto-activation), `/member-reports`, `/labels`, `/users` (self-suspend `403`, last-admin `409`, Bank Admin org isolation), plus disabled-UI backend `/models`, `/access/grants`, `/audit-events`.
  - `whatsapp.ts` (`PC08`) & `shadow-rules-service.ts`: All 12 `/api/portal/whatsapp/*` endpoints + 58-rule official Plan catalog (`41 SHADOW_LOCKED` + `17 BLOCKED`) + locked Wave 2+3 policies + `fraud-worker` shadow alert/outbox bridge.
  - `portal-dev-main.ts`: Loopback-only (`LMPS_ENV=local`, `127.0.0.1:8787`) dev BFF preserving `PC02` mTLS `portal-main.ts` untouched.
- **MonitorPortal Thin Seam (`MonitorPortal/`):**
  - `vite.config.ts` dev proxy (`/api/portal`, `/api/replay`) + `src/core-adapter/client.ts` & `mappers.ts` (all 9 MonitorPortal build/i18n/domain test suites PASS).
- **Verification:** `apps/fraud-api` `tsc` PASS, **59/59 live HTTP PC03–PC08 + persistence checks PASS**, **9/9 MonitorPortal suites PASS** (`tsc`, `i18n:check`, `test:i18n`, `test:reporting`, `test:notifications`, `test:users`, `test:delivery`, `test:whatsapp`, `vite build`). [Evidence](evidence/2026-12-25-portal-pc03-pc08.json).

NEXT: (1) Owner runs live local Core + MonitorPortal preview on Mac to verify in browser, (2) deploy Delivery 42 on `app01` for live shadow observation, and/or (3) push `core/mariadb-paged35` to GitHub when owner instructs. `ALERT_ONLY`, `scoringEnabled=false`, `dispatchEnabled=false`, `blockingEnabled=false`, `productionReady=false`; original `6/147`, `0/49`, `0/12`, `CR 14/20`, `AF01 0/25` unchanged.
