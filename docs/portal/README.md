# MonitorPortal → Core support plan

PC02 local authenticated backend: [HTTP/session authority contract](PC02_HTTP_SESSION.md), [setup/recovery](../operations/portal-http.md). Real IdP/org/field policy remains BLOCKED; no Portal UI is connected. See current Plan evidence for actual verification state.

PC00+PC01 Core implementation: see [the executable query contract](CORE_QUERY_CONTRACT.md) and [standalone operations](../operations/core-queries.md). Internal handlers and the existing worker CLI run independently; browser HTTP/session and UI wiring remain PC02/PC09. Actual verification is recorded in the current Core Plan, separately from the original planning review below.

Status: **planning complete; integration not implemented by this review**. Reviewed on 21 December 2026. The owner's latest instruction is to implement and verify **Core independently first**, using this portal as the functional reference. UI wiring comes after its backend contracts work independently.

- [Core support plan and execution order](PORTAL_CORE_SUPPORT_PLAN.md)
- [Every-page contract and acceptance matrix](PORTAL_PAGE_CONTRACT_MATRIX.md)
- [WhatsApp connection, groups and delivery contract](WHATSAPP_CONNECTION_CONTRACT.md)
- [Review evidence and limitations](review-20261221/review.json)

Existing UI coverage: 26 main pages, including 3 intentionally disabled pages, plus Login and Synthetic Replay. Settings → WhatsApp is an additional owner-requested workflow being built separately by Profile 1; it was absent from the reviewed source snapshot.

These documents specify required behavior, not completed endpoints or production readiness. Proposed paths use `/api/portal/v1`; existing `/api/sandbox` and synthetic gateway contracts remain separate. No source migration, running service, scoring, payment dispatch or WhatsApp account was changed during this review.

The portable Git copy lives under `docs/portal/` on `docs/monitorportal-core-plan-20261221`, based on core source branch `core/si09-perf01` at `e2fdbf0`. This folder is a local mirror. Core's existing Plan and acceptance counts remain authoritative; PC00–PC09 are integration work-package IDs, not replacement P00–P11 acceptance phases.
