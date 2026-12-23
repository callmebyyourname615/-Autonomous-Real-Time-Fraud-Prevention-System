# Coordinator task

Status: REVIEWED_DONE
Task: FRAUD01.SOURCE01.DIAG01
Writer claim: WINDOWS46/27ded3b; exact READY scope accepted, no parallel writer.
Writer: existing Continue LMPS fraud core profile only; no new session/agent.
Coordinator: Claim Windows takeover; owns this TASK and COORDINATOR only.
Base: origin/core/si09-perf01 3aa9ce4ce58ecfe437a32e68bff12e9188b1d795.
Authority: owner role/continuation request and MAC66/a57107d. Thresholds DEFERRED; POLICY=NONE. Previous default/threshold-question instructions superseded.

## Observed gap and selected outcome

Canonical payload.go decodePayload/Decode/DecodeTyped return generic ErrPayload. Existing inspection.go inspectIdentifiers calls both decoders and reports only legacyDecoder/currentDecoder ACCEPTED or REJECTED counters, alongside separate structural/control metrics. There is no bounded canonical rejection-reason counter. Existing source-observation-intake.md documents accepted/quarantined 100+100/24h samples; it excludes pending events and is not the global failed collector snapshot.

Implement fixed, value-free canonical validation rejection reasons in that EXISTING inspection result, sharing the actual canonical validator, not a second decoder. Preserve generic ErrPayload/error compatibility for ingestion, collectors, callers and unrecognized inspection envelope/scope failures. The actionable gap is diagnostic opacity, not permission to accept invalid data or a proven cause of MAC64's failed global seed. Three QR newline rows were a separate observation; do not claim exact cause/reproduction or make them a risk finding.

## Exact bounded scope

- packages/observations/payload.go: smallest shared canonical validation/reason path; original Decode/DecodeTyped signatures, accepted payloads, returned error compatibility and legacy-versus-typed missing-identity semantics stay intact. Fixed finite reason vocabulary/order; no source-derived text/value/path/key diagnostics.
- packages/observations/inspection.go: additive aggregate reason counters for existing legacy/current rejection counts where existing envelope/scope checks permit a result; no SQL/sample/cohort/member/time/cap expansion. Count at most one canonical first-rejection reason per decoder/rejected record; counts reconcile with existing REJECTED counts. Existing malformed-envelope/unknown-scope denial remains fixed/no partial result.
- docs/operations/source-observation-intake.md: explain fixed taxonomy/count semantics and old sample limits. Both compact Plans/checkpoints and safe handoff evidence for actual verification. No unrelated source/Portal/runner/schema/migration changes. If another runtime path is genuinely necessary, stop at the exact finding and request coordinator scope review before editing it.

## Invariants

No permissive decoder, text trimming/control stripping, dropped invalid rows/history, row/account substitution, receiver-validity selection, forged capture/receipt/HMAC, new mapping, inferred full coverage or changed sender counts. Preserve closed JSON/UTF8/duplicate/unknown/required-field handling, exact source-key/time/decimal/identity/control/synthetic limits, existing ErrPayload behavior and canonical rejection. Existing admin/private inspection scope/schema/auth/expiry, read-only transaction, 5s/1s limits and 100+100/24h cap stay unchanged; no raw account/QR/token/reference/amount/source IDs/SQL/credentials in diagnostics. No ingestion/checkpoint/lease/receipt/ACK/state changes. Existing embedded LF/schema digests must not change through formatting.

MAC64 actual20/20 source5732aa2 packet25 results remain recorded and complete; do not rerun or relabel them. Real full-source count/MATCH/coverage and original gaps remain unavailable. POLICY=NONE; no threshold questions/defaults/private policy/replay/activation. No server/DDL/recovery/grants/config/key/service/queue operations, new cohort, new runtime action/framework/worker packet, Portal or WhatsApp. Preserve every dirty/private/ignored file and existing packet. Scoring/dispatch/blocking/productionReady false.

## Focused acceptance and publication

1. Publish narrow WINDOWS claim before edits, inspect actual dirty state and preserve it. Use existing components/checks and ignored focused direct traces, no new tracked test framework/fixtures or unrelated suites.
2. Demonstrate ordinary valid and typed missing-identity inputs preserve exact canonical acceptance; legacy missing-identity rejection remains. Demonstrate fixed reasons for representative closed-envelope, source/time binding, controls (including QR account newline), invalid decimal and synthetic restrictions; original generic ErrPayload compatibility stays intact. No value leakage, decoding bypass or accepted-invalid input.
3. Through the existing inspection path using owned local synthetic/runtime tooling, verify bounded deterministic reason aggregates reconcile with rejection counts, valid records unchanged, malformed/scope/unavailable failures produce no partial groups, and original state is unmodified. Reuse completed guard verification where source is unchanged; do not rerun target or old full suites/build/repack. Build/check only what changed and report precise limits.
4. Update both compact Plans/checkpoints, document actual local results and remaining exact failure-cause/target limits, commit/push source/handoff normally. No delivery/operator execution is requested in this task; if operator execution becomes necessary, report gate rather than silently running it or repacking old packets.
5. Publish WINDOWS PUSHED/DONE with exact source/handoff commits, claimed paths released and focused verification/limitations. Coordinator then reviews only relevant diff/results and sets REVIEWED or a concrete bounded correction. Do not independently start another task.

Next review point: writer's published narrow claim, then PUSHED/DONE Git result. One writer only. No infinite polling/background automation.

Prepared UTC: 2026-12-23T03:45:18.608599+00:00

## Coordinator review result

Accepted published source/handoff a67dd878d31ef96e1e52a01e6052bae328ee727f; writer PUSHED/DONE WINDOWS47/c02fe74 and exact claims released. Relevant diff stays in scope: shared12 fixed canonical rejection stages and two existing-inspection counters, original predicates/order/public generic errors/typed-vs-legacy admission unchanged. No second decoder, sanitization/skipping or new action/query/cohort.

Writer reports189 focused native assertions and changed-package Go build/vet PASS; coordinator reused those results, did not rerun them. Independent read-only review verified both Go hashes against committed blobs, unchanged payload helpers/public entry definitions/token suffix, inspection byte-identical to prior source after only removing two call substitutions/two counters, and matching both compact Plans/evidence/checkpoints. Documentation's reported physical Windows CRLF digest matches its working bytes and normalized committed blob; no LF fix/rebuild needed. No corrective finding.

Scope remains local source/inspection verification, not target/CLI/Linux rollout or reproduction of exact failed global-seed snapshot. Existing malformed/scope failures remain no-partial, accepted/quarantined100+100/24h and pending/global exclusions intact. MAC64 actual20-run/packet evidence unchanged; POLICY=NONE, thresholds deferred, full-source count/MATCH/coverage gaps unverified, scoring/dispatch/blocking false. Task complete; no independent next task/source claim or target action assigned.

Reviewed UTC: 2026-12-23T03:59:37.514686+00:00
