# Settings → WhatsApp: connection and automatic-message contract

Status: proposed backend/UI contract, 21 December 2026. Profile 1 is separately assigned the new frontend page. Core is implemented and verified independently first. This document neither connects an account nor authorizes sending real messages.

## Owner workflow

**Connections list → Connect WhatsApp → provider-supported onboarding/QR → confirmed account → list/search/select groups → save routing → enable/pause automatic messages.** Include a masked message preview and deliberate test-message action, plus reconnect/disconnect and useful failure states. Preserve existing portal design, responsive behavior, English/Lao text and accessible dialog/focus patterns.

Account connection, chosen group destinations, requested automation state, effective delivery readiness and real fraud eligibility are separate concepts. A connected account can have no permitted groups; a saved enabled route can remain effectively paused because provider access or the Core delivery gate is unavailable.

## Provider facts checked during planning

Meta's current Coexistence documentation describes onboarding an existing WhatsApp Business App number into Cloud API. Its feature table says Business App group chats are not synchronized/supported through that flow. Do not interpret a successful Coexistence login as access to the account's existing group chats. [Meta: Onboard WhatsApp Business app users](https://developers.facebook.com/documentation/business-messaging/whatsapp/embedded-signup/onboarding-business-app-users).

Meta separately documents a Groups API for Official Business Accounts, with a maximum of eight participants and invite-based groups. It excludes WhatsApp Business App numbers and Multi-solution Conversations numbers. Getting an API-capable account therefore does not prove access to the owner's intended existing groups. These provider/account eligibility conditions must be rechecked at implementation against the actual account. [Meta: Groups API](https://developers.facebook.com/documentation/business-messaging/whatsapp/groups), [Get started](https://developers.facebook.com/documentation/business-messaging/whatsapp/groups/get-started).

360dialog documents QR/access-code verification during its Coexistence onboarding. That is evidence that a provider-supported QR onboarding flow exists, not proof that LAPNET has that provider or that it enables existing group messaging. [360dialog: Coexistence onboarding](https://docs.360dialog.com/docs/hub/embedded-signup/coexistence-onboarding).

Decision: keep the requested QR and group-selection UX in the contract, but let verified provider capabilities determine the actual flow. Support an onboarding descriptor such as QR challenge, hosted signup or authorization redirect; never draw a fake production login QR or promise that one provider path satisfies both requirements. If the intended groups are unsupported, present the reason and resolve provider/group setup with the owner. Do not silently replace group alerts with direct messages or install an unrelated WhatsApp Web bridge.

No provider, OBA eligibility, account ownership, group access, callback endpoint or real send was verified by this review.

## Required backend resources

| Resource | Required fields / behavior |
|---|---|
| Provider capability | Provider ID, supported onboarding kinds, account/group eligibility result with reason and observation time, group listing/sending/status-check/receipt capabilities. Unsupported differs from unconfigured or temporarily unavailable. |
| Connection | Opaque ID, owner organization, provider/account reference, display name, masked phone, status/reason, last successful observation, revision and allowed commands. Credentials are server-managed secret references, not response fields. |
| Onboarding session | Opaque session/connection ID, actor/org binding, status, provider-supported challenge/URL, expiry, revision and correlation. Short lived, one-use completion, refreshed/replaced challenge invalidation. Never persist in localStorage or application logs. |
| Destination | Stable provider-scoped destination ID, group display name/type, allowed organization/member disclosure scope, access/eligibility status and last verified time. Same display name is not identity; renamed/revoked groups retain historical job references. |
| Automation route | Opaque ID, connection, selected destination IDs, event type, approved message-template/version, allowed source-member scope, requested enabled/paused state, effective state/reasons and revision. Start disabled; no arbitrary score/threshold override in Settings. |
| Test job | Explicit TEST origin, actor/reason, fixed masked synthetic content/template, selected eligible destinations, idempotency reference, status and actual delivery-job IDs. Not a fabricated fraud decision or financial transaction. |
| Delivery job | Reuse compatible existing durable alert/outbox/attempt/lease/dedup/recovery model. Link stored decision or explicit test origin, route/version, connection/destination IDs, provider result and receipt evidence. |
| Audit | Connection lifecycle/ownership changes, destination-route edits, enable/pause, test-send and privileged recovery actions with actor, effective scope, reason/revision and redacted result. Never log raw QR, tokens or unmasked message data. |

Retain only metadata needed for alert delivery. Do not sync unrelated chat history, contacts, conversations or group participants merely to populate a destination selector. Expose member-level delivery coverage only if the provider supplies meaningful permitted evidence; otherwise coverage is unknown, not universally delivered.

## Draft frontend interface and API surface

Late in this review, the separately created `src/whatsapp-service.ts` exposed a `WhatsAppService` interface and an HTTP adapter. This is an in-progress frontend contract, not a working backend. Core should implement compatible handlers after PC00 freezes the final interface. Preserve the existing client seam; do not create another frontend client or two independently implemented provider stacks.

The draft base is `/api/portal/whatsapp`, with `schemaVersion: 1` in bootstrap, same-origin cookies and CSRF headers for mutations. Paths below follow that actual draft, overriding the general proposed `/api/portal/v1` convention for this resource only. No backend endpoint is established at review. Use the common session/capability/error contracts; a `bank` selector narrows server-derived scope and never grants scope.

| Method / path | Behavior |
|---|---|
| `GET /?bank=…` | `bootstrap()`: `{schemaVersion:1,environment:"production",providers,connections,csrfToken}`. Return only authorized accounts; capabilities come from actual configured provider/account evidence. Never downgrade to demo on failure. |
| `POST /sessions` | `begin(providerId, connectionId?)`: start/connect/reconnect using selected bank scope. Return actual onboarding session; a request does not imply connected. |
| `GET /sessions/:id` | `session()`: private, non-cacheable status/challenge and authoritative expiry. Access only by the authorized originating session or explicitly permitted administrator. |
| `POST /sessions/:id/refresh` | `refreshSession()`: rotate a provider-supported challenge, invalidate the old one and return the new session state. |
| `DELETE /sessions/:id` | `cancelSession()`: cancel onboarding, not delete account/job/audit history. Late callbacks cannot revive the cancelled session. |
| `GET /connections/:id/destinations` | `destinations()`: provider-confirmed permitted groups with stable IDs/access state. Distinguish empty, unsupported, stale and unavailable. |
| `GET /connections/:id/configuration` | `configuration()`: saved selected destinations, requested `enabled`, revision, update time and last test. Map to durable versioned route bindings. |
| `PUT /connections/:id/configuration/destinations` | `saveDestinations(ids,revision)`: validate scope/access and update configuration only; do not send or auto-enable. |
| `PUT /connections/:id/configuration/automation` | `setAutomation(enabled,revision)`: save requested enable/pause; independently report effective blockers. Do not bypass provider or Core gates. |
| `POST /connections/:id/disconnect` | `disconnect()`: prevent new sends, revoke/release provider access as supported, retain configuration and in-flight outcome evidence. |
| `POST /connections/:id/test-messages` | `sendTest(ids,revision,requestId)`: deliberately enqueue an authorized TEST job, deduplicated by request ID; reject if the environment does not permit sending. |
| `GET /test-messages/:requestId` | `testStatus()`: durable pending/accepted/delivered/failed/unknown evidence; correlate actual delivery jobs. |

Required PC00 reconciliation before implementation: the current draft lacks a hosted-onboarding descriptor, cursor/coverage metadata, explicit effective automation blockers, connection revision/reason fields and common idempotency/reason handling for some mutations. Extend the existing interface only where the chosen provider and shared Core safety contract need it; do not force all provider flows into a QR DTO. Coordinate those field changes with Profile 1 before editing its files. The current `enabled` field must mean requested configuration, not proof that external delivery or fraud scoring is active. The draft's `qrLogin/groups/automaticMessages/testMessages` booleans are capabilities, not evidence of actual account readiness.

The draft frontend caps arrays and masks phone strings, but server authorization, destination pagination/completeness, exact bank scope, concurrency and durable recovery must still be enforced in Core. It is not safe to silently return only an arbitrary first group page as the complete destination list. Only add discovery-job endpoints if the selected provider actually needs asynchronous synchronization.

Provider webhooks use a separately specified public callback route, not the browser session. Verify provider challenge/signature, selected account identity and event origin; persist/deduplicate callbacks before deriving state, tolerate replay and out-of-order updates, bound payloads and redact logs. Browser query parameters or a frontend “scan complete” event cannot establish a connected account.

## State and UI behavior

- Connection: UNCONFIGURED, DISCONNECTED, CONNECTING, CONNECTED, DEGRADED, REAUTH_REQUIRED, ERROR, plus explicit unsupported capability reasons. Derive state from backend/provider evidence. Process startup or socket availability alone is not CONNECTED.
- Onboarding: CREATED → AWAITING_USER/QR_READY → AUTHORIZING → COMPLETED; EXPIRED, CANCELLED and FAILED are terminal for that session. The provider may use a hosted flow instead of QR. QR refresh invalidates the old challenge; timers are for presentation, server expiry is authoritative.
- Destination selection: loading, available, empty, unsupported, stale, permission lost and failed. Selected IDs survive a rename; removed/revoked destinations block new routing. Show previously saved unavailable selections rather than silently redirecting messages elsewhere.
- Automation: requested enabled/paused is stored separately from effective enabled/blocked/paused. Connecting, saving or reconnecting never automatically turns production delivery on. Scope expiry, lost destination permission and provider failure make effective readiness unavailable without deleting configuration/history.
- Test send: preview → deliberate submit → accepted/queued → actual job status. A request timeout yields uncertain submission; poll the job/idempotency result. Do not show a sent/success toast before evidence establishes the relevant state.

The frontend-only page may use the existing demo conventions with visible demo labeling. A demo QR must be explicitly nonfunctional. Production mode has no simulated connected accounts, fabricated groups, local timer auto-success or silent demo fallback.

## Existing delivery eligibility and recovery

Reuse the portal/Core's existing intended exact-score eligibility: only a complete, stored eligible decision at exactly 100 can generate the corresponding automatic fraud alert under the existing contract. Do not trust a caller-supplied score, UI label or fabricated decision. Missing/99/incomplete results do not qualify. Actual rule readiness and production dispatch authorization remain separate; this plan does not establish either.

Preserve logical alert vs destination job identity, atomic durable enqueue where required, per-destination deduplication, bounded leasing/retries, backoff/rate-limit handling and dead-letter review. Test messages use their explicit test-job contract rather than passing a dummy risk-100 decision through the fraud pathway.

An account disconnect/pause blocks new submissions; it does not erase evidence or prove an in-flight send failed. Unknown outcomes are checked/reconciled, not automatically resent. Provider acceptance is not delivery confirmation; partial receipts are not whole-group delivery. Duplicate/late callbacks cannot create duplicate sends or regress final evidence. Retry/check commands obey existing job-state and role guards and remain visible in Alert Delivery Monitoring.

Before dispatch, revalidate route revision, scope expiry, destination authorization, effective provider access and approved payload/template. Group messages contain only the minimum permitted masked alert summary and an authenticated portal link; never embed source QR payloads, credentials or raw account/customer records. A group name alone cannot establish an authorized audience.

## Standalone Core acceptance before UI integration

Use existing checks and focused runtime verification for: authorized/foreign connection access; two concurrent onboarding sessions; expired/refreshed/cancelled challenge; callback replay/wrong account; lost completion reply/restart; unsupported group capability; empty discovery; rename/revoked selection; stale route revision; reconnect without auto-enable; pause/disconnect with in-flight uncertainty; test idempotency; rate limit; late/partial receipts; expired source scope and cross-member disclosure denial.

Then wire Profile 1's existing page in PC09 and verify real provider onboarding/destination listing only with the owner's actual configured account and permitted environment. No provider credentials or private QR/session artifacts belong in Git. A manual external test-send requires the explicit test action and applicable environment authorization; creating a page or saving a route does not send one.
