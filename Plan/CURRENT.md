# Current continuation - MonitorPortal <-> Core integration vertical slice (PC08 WhatsApp 12 endpoints + 41-rule Shadow Portal API + thin adapter) verified PASS

Implemented the first full vertical slice connecting `MonitorPortal` to `LMPS_Secure` Core with **ZERO MonitorPortal UI page deletions or visual edits**:

- **Core `apps/fraud-api` (`PC08` + Shadow 41-Rule Portal APIs):**
  - `apps/fraud-api/src/portal/whatsapp.ts`: Complete 12-endpoint `/api/portal/whatsapp/*` backend matching `MonitorPortal/docs/whatsapp-api-contract.md` byte-for-byte (valid backend PNG QR encoder, CSRF, atomic revision `409 conflict`, destination-lost checks, saving destinations/disconnecting pauses automation, idempotent test-messages, scope isolation).
  - `apps/fraud-api/src/portal/shadow-rules-service.ts`: Serves all 58 official Plan rules (`41 SHADOW_LOCKED` + `17 UNAVAILABLE_DATA_BLOCKED`), locked BCEL policies (`CAND-BCEL-W2-20261225-02` + `CAND-BCEL-W3-20261225-02`), and bridges `/api/portal/v1/alerts`, `/alerts/:id/commands`, `/deliveries`, and `/shadow/status` to `fraud-worker`.
  - `apps/fraud-api/src/portal-dev-main.ts`: Strictly loopback-only (`LMPS_ENV=local`, `127.0.0.1:8787`) dev BFF preserving `PC02` mTLS `portal-main.ts` untouched.
- **MonitorPortal Thin Non-Destructive Seam:**
  - `MonitorPortal/vite.config.ts`: Added dev proxy forwarding `/api/portal` and `/api/replay` to `VITE_PORTAL_API_TARGET` (`http://127.0.0.1:8787`) — `#whatsapp` "Production" mode now connects live with zero edits to `src/whatsapp.tsx`.
  - `MonitorPortal/src/core-adapter/client.ts` & `mappers.ts`: Thin same-origin client and pure DTO mappers into existing MonitorPortal types.
- **Verification:** `apps/fraud-api` `tsc` PASS, **25/25 live HTTP Portal API + all 12 PC08 WhatsApp checks PASS**, `MonitorPortal` `tsc --noEmit` + `pnpm test:whatsapp` + `pnpm build` PASS. [Evidence](evidence/2026-12-25-portal-pc08-core.json).

NEXT: Expand remaining operational/investigation Portal API stages (`PC03`–`PC07`: realtime stream, reconciliation, reversals, cases, appeals, lists, simulations, approvals, users) and/or push `core/mariadb-paged35` & deploy Delivery 42 on `app01`. `ALERT_ONLY`, `scoringEnabled=false`, `dispatchEnabled=false`, `blockingEnabled=false`, `productionReady=false`; original `6/147`, `0/49`, `0/12`, `CR 14/20`, `AF01 0/25` unchanged.
