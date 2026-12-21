# PC00 + PC01 executable Core query contract

Contract: `lmps-core-operational-query-v1`. The executable input/output schemas are the exported Go DTOs in `packages/observations/query_contracts.go`; `QueryCore` is the independently callable operator handler. The existing worker exposes it through `query-core`. [PC02](PC02_HTTP_SESSION.md) adds `/api/portal/v1` through `QueryCoreScoped` with mandatory user authorization intersected with service permissions; operator authority alone is never HTTP user authorization. No Portal connector is included. The imported planning review at beb94dc remains a planning snapshot.

## Authority and capabilities

The existing private observation configuration identifies the approved source database, source consumer, member set, mode and expiry. A separately provisioned unprivileged query database login is explicitly bound to that exact configuration in `fraud_query.principals`, with an expiry and a subset of `transactions.read`, `overview.read`, `health.read`, `capabilities.read`. No capability is inferred from a browser persona, request property or administrator label. Both source members must belong to the bound approved set. An optional member filter narrows participation within that set. The source principal, query binding, role restrictions and scope expiry are rechecked server-side on every request. Disabled/expired/rebound scope denies reads, including counts and nested history.

The query identity has EXECUTE only on the two public read functions and schema USAGE. It receives no source/receipt/binding table privilege, intake/ACK function privilege, role membership or schema CREATE right. The service opens a primary-only connection with default_transaction_read_only=on and performs each handler in a repeatable-read, read-only transaction. Source producer15/intake1/2 witnesses and the separate query schema digest are checked. Existing ingestion/preparation/evaluation/leases/checkpoints and all applied SQL remain unchanged.

PC02 must resolve genuine users, roles, organization/member bindings and capabilities before invoking these handlers; service database capabilities are not browser-user authorization. Actual IdP, persona mapping, cross-bank/counterparty field visibility, session/CSRF/rate-limit/audit and production grants remain open. The PC01 conservative policy returns only rows whose sender and receiver are both in approved scope, and masks all account/QR/raw receipt fields. No account unmasking permission is invented. Do not give browser code database credentials, private intake files, signing keys or arbitrary CLI/SQL access.

## Entity and fact schemas

| Entity/fact | Executable representation and meaning |
|---|---|
| Source transaction | Namespace `lmps.source.transaction.v1`; opaque canonical ID encodes logical source database + decimal source ID + naive source transaction timestamp at microsecond precision. Stable across source revisions, reference collisions, configuration renewal and backend restart. This version addresses the single configured logical source; additional independent source systems need a reviewed namespace binding. |
| Source revision | Namespace `lmps.source.event.v1`; event ID and source-observed UTC timestamp, independent of business reference. `sourceDigest` is the existing full payload/receipt digest. |
| Current view | `view=CURRENT` requires the latest retained event for that composite source key and matching source_heads fingerprint. It is a source-head projection, not proof of current receipt, payment completion or a runnable rule. Missing/mismatched current head yields FACT_UNAVAILABLE with a coverage reason. |
| Historical view | `view=EVENT_HISTORY` returns retained observed source revisions, with distinct revision IDs and the same source transaction ID. A repeated transaction ID across history rows is intentional; revisionId is the history-row key. No frozen knowledge-at-time/business history is claimed. |
| Intake receipt | Namespace `lmps.intake.receipt.v1`; exact source event + current configuration. VERIFIED_TYPED requires source digest/key, typed identity metadata, UNKNOWN/UNMAPPED and atomic source ACK agreement. Missing receipt, old-configuration ACK and receipt inconsistency are distinct. A new revision never borrows an older receipt. |
| Preparation result | Namespace `lmps.source.preparation.v1`; exact receipt/event digest and processing configuration. Real preparation remains BLOCKED/UNKNOWN/null score. Optional absent schema/result is UNAVAILABLE. |
| Activity evaluation | Namespace `lmps.activity.evaluation.v1`; scoped minute cutoff/configuration, exposed only as an optional aggregate Health lineage result. It is not an individual payment/gateway decision. |
| Other domains | Gateway requests/decisions, member signals, investigation cases, delivery jobs, verified accounts, typed current projections and Portal sessions remain distinct, unexposed query namespaces. Existing separate Core/synthetic services are not relabeled as implemented Portal resources. |
| Money | `SourceMoney` contains exact decimal string or null, source currency string or null, state and basis. SOURCE_DECLARED means syntax/presence, not verified currency units or final financial state. No binary float conversion, guessed currency, missing-as-zero or cross-currency total. Overview sums remain exact separate-currency source declarations from the returned sample; negative declarations mean sums are not lower bounds. |
| Time/large counters | Source business wall timestamp stays naive, sourceTimezone UNAVAILABLE. Observed/accepted/processed timestamps are explicit UTC instants. IDs and source/reported counters use decimal strings. Source clock semantics, status mappings and finality still require witnesses. |
| Unsupported facts | Financial state UNKNOWN; canonical accounts, account mappings, risk/gateway/dispatch outcomes UNAVAILABLE; score/action null. Raw OK/settled/revert flags remain separately labeled unmapped source flags. No flag proves successful settlement, refund, fraud or account ownership. All50 rules/8 composites remain represented and blocked. |

An unrecognized, oversized or invalid source envelope yields an unavailable fact row without source money/reference/account values. The database read boundary itself suppresses unknown/private payload fields before Go serialization. No private raw source object is returned by the public handler.

## Request schema

All inputs are closed JSON objects; duplicate/unknown keys are rejected. No role, capability, configuration, SQL, table or arbitrary function selector exists in the request.

| Field | Contract |
|---|---|
| resource | Required: transactions, transaction, overview, health or capabilities. |
| view | CURRENT by default; EVENT_HISTORY explicitly opts into observed revisions. |
| from / to | RFC3339 instants for the source-observed interval [from,to), at most90days, with to no later than the database request snapshot. Default previous1hour. Source transaction wall time is not converted into an assumed business timezone. |
| entityId | Required for transaction detail; optional exact source-key restriction for a collection/history request. Canonical opaque source transaction ID only. |
| reference | Optional exact display-reference match, at most200bytes; never a unique key. Duplicate references retain every permitted distinct source entity. |
| member | Optional participation filter within the effective approved set; it cannot widen authority. |
| limit | Default50, range1..100 returned list/history rows. Zero means the default in the Go request. |
| cursor | Signed, opaque continuation; supply resource plus cursor to continue. Nonempty accompanying filters/limit must match the frozen cursor query. Configuration/instance/filter tampering, expiry or restart returns RESYNC_REQUIRED. |
| maxAgeSeconds | Optional explicit caller age tolerance, at most604800seconds. Absent/zero means age-only reporting with FRESHNESS_POLICY_UNAVAILABLE. It never establishes a production SLO. |

Detail lookup ignores active list reference/member/date filters and checks its own composite identity/scope. It has an explicit90day retained-observation horizon. It returns the current source record plus bounded independently scoped event history, historyCoverage and a historyCursor. Continue that cursor with resource=transactions. An absent or foreign detail is non-enumerating NOT_FOUND with no nested data or continuation. Missing authorized current projection is FACT_UNAVAILABLE, not an invented record.

## Response schema, counts and freshness

`CoreQueryResponse` always carries contract, server requestId, state, metadata/data or null, safe error or null, and false scoringEnabled/dispatchEnabled/productionReady. States: AVAILABLE, EMPTY, FACT_UNAVAILABLE, STALE, NOT_AUTHORIZED, NOT_FOUND, INVALID_QUERY, SOURCE_UNAVAILABLE, RESYNC_REQUIRED.

Metadata includes actual mode/configuration/member authority/expiry, database snapshot time, consistent coverage fields, freshness and nextCursor. Each request is a transaction snapshot. Cursor traversal is LIVE_KEYSET_ANCHORED_NOT_FROZEN: it anchors a retained-event high-water mark and moves strictly backward by indexed event ID. It does not retain a database snapshot across calls, freeze mutable current heads/receipt arrival, prove historical retention or implement realtime stream resume. New revisions can remove older current rows from later pages; refresh to obtain a new current snapshot. Cursors are domain-separated HMAC-SHA256 using the existing private key material, bound to the exact configuration/query/database instance and valid for15minutes. They do not alter the identity token contract or authorize rows by themselves.

Every call scans at most1000 retained indexed candidates plus one overflow sentinel, then applies time/member/reference/current-head filters. The source-specific detail/history branch uses the existing `(source_id,source_txtime,event_id)` index. A collection uses the original event primary key. Counts are exact for the returned/sample set, not full-scope totals or economic-payment counts. `remainingScanComplete` describes the remaining retained candidate scan only. `retention`, `knownAtTimeHistory` and `scopedTotals` remain UNAVAILABLE. Explicit `truncated`, scan/page limits, unavailableReasons and continuation preserve incomplete coverage. An excluded prefix can produce no matches: state FACT_UNAVAILABLE with a cursor, never an approved-empty-queue assertion. A complete authorized empty retained query alone yields EMPTY.

Overview returns current-source or event-history sample counts, distinct source keys, verified/missing receipts, sampled pending/quarantine counts, member directions and separate exact source-currency declaration totals, fact-based attention and capability-labeled handler links. Telemetry requires the separate Health capability/query; absent decision/case/delivery/payment/fraud metrics remain null/UNAVAILABLE. Health returns the same scoped source/receipt sample basis, newest source/receipt timestamps, oldest sampled pending observation and newest receipted source-observed frontier, plus bound intake/preparation/evaluation telemetry and optional activity result lineage. Do not subtract unrelated maxima into a receipt latency or ETA. Stage inventories read at most10instances plus a sentinel; missing schema/instances are unavailable, capped lists explicitly truncate. A reported worker READY is not end-to-end readiness. Normalization telemetry without a supported query contract is UNAVAILABLE. Capacity, full history and ETA remain unavailable; readiness BLOCKED.

Freshness supplies source-observed and receipt-accepted ages for the scoped returned sample. No source, a future clock or no configured age tolerance has an explicit unavailable/age-only reason. Only a caller-supplied maximum can produce STALE/WITHIN_REQUESTED_AGE. Age cannot establish payment-time coverage, account correctness or capacity.

## Safe errors and recovery

| State/code | Behavior / later HTTP mapping |
|---|---|
| NOT_AUTHORIZED / CORE_QUERY_NOT_AUTHORIZED | Disabled/expired/rebound scope, absent capability or unsafe role/credential use. No data. Later403; browser-session401 belongs to PC02. |
| NOT_FOUND | Absent and foreign detail have the same non-enumerating shape. Later404. |
| INVALID_QUERY / CORE_QUERY_INVALID | Unknown/duplicate fields, malformed/noncanonical ID, invalid range/filter/limit. Later422; no raw input echoed. |
| RESYNC_REQUIRED / CORE_QUERY_RESYNC_REQUIRED | Cursor changed, invalid, expired, new configuration/instance or restart. Clear cursor and take a fresh snapshot; no source replay/reset. Later409. |
| SOURCE_UNAVAILABLE | Missing/drifted schema, source/receipt contract mismatch, lock/statement/cancellation/connection failure. Safe fixed message and retryability; no database/credential/payment diagnostic or partial rows. Later503. |
| FACT_UNAVAILABLE | Query completed but facts/projection/coverage are unavailable; metadata and explicit bounds remain usable. Never substitute mock rows or verified financial facts. |

Request limits:5s statement,1s lock,6s handler plus bounded independent cleanup. CLI input and primary connection establishment are separately bounded. Queries write no source/checkpoint/receipt/lease/heartbeat/job/result. Retry a failed read with a new request or valid continuation; after restart resnapshot. A lost read reply has no uncertain payment command to replay. Source/receipt/result recovery remains the existing Core service responsibility, never a query side effect. Keep PC02 HTTP, PC03 realtime/operational extensions, PC08 transport and PC09 UI integration separate.
