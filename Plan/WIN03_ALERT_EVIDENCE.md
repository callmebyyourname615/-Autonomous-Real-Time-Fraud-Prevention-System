# WIN-03: per-alert evidence readiness and provenance

Source accepted after both exact Windows submissions and Mac combined review at dfaab60bdb3b4f3b1be0d07a18b28215f54e1c77. See [review evidence](evidence/2026-12-28-win03-evidence-review.json). This pinned contract remains the implemented scope; no deployment or measured accuracy is implied.

Owner authorized continuation after the WIN-03 recommendation, 28 December 2026. Both existing Windows profiles implement disjoint Go/TypeScript scopes; Mac reviews and integrates. Read the exact posted Issue1 base. Preserve accepted WIN-01/WIN-02 refs and running app01. This is observation metadata, not a notification gate, new score, independent fraud verdict, model adoption, bank connector, frontend change or SQL migration.

## Smallest complete outcome

Persist bounded per-wave assessment with each existing alert/outbox through reason_codes, and expose/read/display that assessment in the existing backend/WhatsApp paths. Reuse current rule/source/window/baseline/model context, but distinguish loaded/readable data from usable, fresh, complete or actually used evidence. The existing coreRuleCoverage function prioritizes MATCHED; a match is not a readiness certificate. Unknown inputs stay unknown. Existing source records do not prove complete historical coverage or end-to-end freshness, so report those limits explicitly. A regular55-second transfer rhythm is a timing observation, not confirmed automation/fraud or an automatic legitimate exception.

## Pinned durable transport and payload

One fact per wave:

- `FACT:DECISION_EVIDENCE_V1_WAVE1_2=<compact JSON>`
- `FACT:DECISION_EVIDENCE_V1_WAVE3=<compact JSON>`
- `FACT:DECISION_EVIDENCE_V1_OFFPATH_GRAPH=<compact JSON>`

The JSON is one compact object produced by Go json.Marshal, maximum8192 UTF-8 bytes. Exact required fields (shown as a shape, not a production readiness claim):

```
{
  "contract":"lmps-alert-evidence-v1",
  "wave":"WAVE1_2",
  "kind":"TRANSFER",
  "dataReadiness":"PARTIAL",
  "fraudStatus":"UNCONFIRMED",
  "historyCoverage":"UNVERIFIED",
  "freshness":"UNVERIFIED",
  "observedWindowSeconds":null,
  "families":["VELOCITY"],
  "rules":[{"id":"R002","families":["VELOCITY"],"readiness":"PARTIAL","gaps":["WINDOW_COVERAGE_UNVERIFIED"]}],
  "limitations":["FRESHNESS_UNVERIFIED","HISTORY_COVERAGE_UNVERIFIED"],
  "provenance":{
    "configuration":"<64 lower-case hex>",
    "policyId":"<lower-case UUID>",
    "policyVersion":"<actual bounded policy bundle version>",
    "wave2Sha256":"<actual 64 lower-case hex>",
    "wave3Sha256":"<actual 64 lower-case hex>",
    "engineVersion":"lmps-shadow-rules-41-v1",
    "models":[
      {"name":"graph","state":"NOT_APPLICABLE","version":"","digest":""},
      {"name":"iforest","state":"LOADED","version":"<actual version>","digest":"<actual 64 lower-case hex>"},
      {"name":"supervised","state":"UNAVAILABLE","version":"","digest":""}
    ]
  }
}
```

- Required waves are exactly WAVE1_2/WAVE3/OFFPATH_GRAPH; payload.wave equals its fact key. Kinds TRANSFER/INQUIRY/OFFPATH_GRAPH: WAVE1_2 requires TRANSFER, OFFPATH_GRAPH requires OFFPATH_GRAPH; WAVE3 supports TRANSFER or INQUIRY. Do not borrow the trigger/anchor transfer's account baseline/window/amount as group-graph or inquiry evidence.
- Readiness states READY/PARTIAL/UNAVAILABLE. In this increment, historical coverage and end-to-end freshness remain UNVERIFIED. Do not emit or accept overall READY while those required measurements remain unverified. Overall PARTIAL means some observed rule/input evidence with gaps; UNAVAILABLE covers no supported assessment. Per-rule readiness is separate from MATCHED/NO_MATCH. Missing required data does not mean legitimate. No probability/independence count/automatic fraud confirmation is introduced.
- observedWindowSeconds is the actual nonnegative safe integer session observation span for a transfer if known, otherwise null. It is not complete source-history coverage. No guessed stale threshold, positive freshness, days-covered, independent labels or externally authorized signal completeness.
- Rules describe matched IDs for that wave, unique ID, maximum66; ID pattern `[A-Z][0-9]{3}`. Unknown/unmapped IDs retain their ID with family UNKNOWN/readiness UNAVAILABLE and a fixed gap. Existing full untriggered rule coverage remains the decision record's separate diagnostic, not a new per-alert claim that all66 rules were fully observed.
- Family vocabulary: VELOCITY, AMOUNT, RECIPIENT_PATTERN, FLOW, TIMING, HISTORY_BASELINE, TRANSFER_GRAPH, EXTERNAL_INTELLIGENCE, DEVICE_AUTH, INQUIRY_ACTIVITY, IDENTITY_INTEGRITY, UNKNOWN. Each rule has a sorted unique nonempty family array (max12); top families is the sorted union. R002/R014 share VELOCITY. Composite/model rules describe their actual overlapping input families; do not call different model/rule IDs independent proof. A builds the mapping from actual rule code; B consumes it without recreating the taxonomy.
- Per-rule gaps and top limitations are sorted unique arrays, max16 entries each; codes match `[A-Z][A-Z0-9_]{0,63}`. Always retain FRESHNESS_UNVERIFIED and HISTORY_COVERAGE_UNVERIFIED in limitations. Add model/input correlation and missing dependency limitations where supported. No raw bank/account/entity/source IDs, file paths, references, amounts, device/IP/session values or personal data in this metadata.
- Provenance uses current validated runtime binding (configuration, policyId/version, exact bound policy digests), logical engine contract, and actual loaded model identifiers/digests already available in memory. No latest-file lookup/backfill. Version strings must be nonempty ASCII `[A-Za-z0-9_.:+-]{1,96}` when required; fixed engine contract as shown. Model names graph/iforest/supervised exactly once, sorted; states LOADED/LOADED_UNVERIFIED/UNAVAILABLE/NOT_APPLICABLE. Loaded states require actual bounded version and lower-case64-hex digest, others have empty version/digest. LOADED does not claim used/fresh/independent/calibrated. Preserve supervised LOADED_UNVERIFIED where appropriate. WAVE3 and OFFPATH_GRAPH do not use the separate Wave2 ML/PPR/supervised overlays: mark these NOT_APPLICABLE rather than credit globally loaded models. The internal Wave3 graph belongs to TRANSFER_GRAPH, not the PPR model.
- Consumer accepts only this known shape/version, valid enums/types/bounds, exact key/wave/kind, safe integer clocks and union consistency. Require compact JSON canonical round-trip (`JSON.stringify(JSON.parse(raw)) === raw`) with the above ASCII strings/integer fields; Go json.Marshal is compatible. This rejects duplicate JSON keys, noncanonical numbers and hidden whitespace. Unknown fields, oversized/noncanonical/malformed metadata are unavailable. No new parsing dependency.
- Equal duplicate facts are harmless. Same-wave differing facts or incompatible configuration/policy/engine provenance across merged waves make the evidence view unavailable; retain both conflicting facts plus existing conflict marker in the Go merge. Different loaded model states across different waves are expected; do not falsely conflict LOADED versus NOT_APPLICABLE.
- Compare payload rule IDs with the durable matched_rules. Extra unrelated metadata rule IDs invalidate evidence; incomplete union means PARTIAL with EVIDENCE_RULE_COVERAGE_MISSING. When valid score facts reveal a wave without evidence, retain available metadata as PARTIAL with EVIDENCE_WAVE_MISSING. Do not synthesize the missing wave. No facts/old alerts/invalid/conflicting evidence => null evidence view. WIN-01 score parsing remains independent and unchanged; evidence failure must not invent or erase actual score facts or alter delivery.

## WINDOWS_A / WIN-03A — Go producer

New branch `agent/windows-a-alert-evidence` and fresh worktree at the posted base. Own only packages/observations/core_alert_evidence.go (small new helper), core_decision.go, shadow_rules.go, and core_inquiry_alerts.go only if needed. No TypeScript/Python/SQL/installer/frontend/shared Plan/permanent test edits.

Attach per-wave metadata at original alert construction, after actual evaluation and before existing transfer/outbox commit or inquiry pending save. Cover Wave1_2, Wave3 transfer/inquiry and both off-path R044 sites. Freeze evidence before online learning can contaminate that transaction's baseline context. Keep policy/model provenance tied to actual evaluation, and preserve old pending inquiries without fabricated backfill. Optional typed per-wave evidence on existing CoreDecisionRecord can retain the same observation assessment; do not claim that overwritten latest-batch file is a durable full nonalert history.

Use current data availability conservatively: sender/receiver baseline only when actually known for that entity before learning; readable signals/feedback are not proof that each required authoritative feed is present/current. Loaded models without validated context/history do not make dependent rules ready. Preserve critical-rule alerts even if metadata is partial/unavailable; never filter after consuming cooldown. Unknown/invalid/oversized evidence omits that metadata, not the existing alert/score, and remains unavailable to the consumer. Clone reused slices/maps; retain differing evidence facts across merges. No source/score/eligibility/cursor/cooldown/inquiry identity/atomicity behavior changes.

Existing Go checks plus disposable direct traces must cover actual rule/source dependencies, same-family R002/R014, regular scheduled-like cadence without fraud claim, missing history/feed/model, cold start, critical single rule, unknown IDs, per-wave models/provenance, before-learn capture, inquiry no fabricated window, R044 anchor isolation, range/size failures, durable JSON/merge/conflicts and pending retry/old pending compatibility. Emit synthetic Go-produced facts for Mac combined review if useful; never publish real records.

## WINDOWS_B / WIN-03B — TypeScript consumer and message

New branch `agent/windows-b-evidence-display` and different worktree at the posted base. Own only apps/fraud-api/src/portal/shadow-alert-evidence.ts (new shared reader), shadow-rules-service.ts and whatsapp-waha.ts. No Go/Python/SQL/installer/frontend/shared Plan/permanent test edits. Existing WIN-01 score reader should not need modification; import it if needed to identify valid expected waves.

Shared function `readShadowAlertDecisionEvidence(reasons: unknown, matchedRules: unknown)` returns null or a validated view with kind DECISION_EVIDENCE_V1, data_readiness, fraud_status UNCONFIRMED, families, limitations and by_wave. Validate types and canonical payloads strictly, avoid prototype keys, retain source reason codes/conflict visibility and reduce merged readiness conservatively. The existing alert API adds nullable decision_evidence while keeping legacy fields and decision_score compatible. Formatter independently uses the same reader in both send paths, never trusts a caller-supplied computed view.

Add a concise Lao evidence summary: partial/unavailable (or genuinely supported ready), correlated evidence families and missing-context warning, plus explicit unconfirmed fraud status. Keep full model/policy provenance in the typed scoped backend view; do not dump raw JSON/long hashes into the message. Family labels are not a confidence/independence count. Preserve current high-risk classification/eligibility, detailed cumulative/round amounts, inquiry/link semantics, existing auth/member scope, retry and idempotency. No fallback to latest batch, numerical fraud probability, automatic case/bank workflow, unknown-as-legitimate or new notification gate.

Use existing backend checks and disposable parser/formatter/scoped API/provider-stub traces for old/missing/malformed/duplicate/conflicting/oversized/canonical/type/provenance cases, multiwave missing coverage, repeated same-family rules, missing models/history, Lao copy, amounts/links/inquiries, auth/member scope and retry/idempotency. Identify stubs and native/runtime limits. Mac will test actual Go-produced metadata against the compiled consumer before acceptance.

## Coordination and acceptance

Both ACK role/task/base/branch, preserve unrelated work and native Windows Plan, then implement/validate/push exact branch and post READY_FOR_REVIEW. Hold source for Mac review; no automatic main merge/deploy/model adoption or direct app01 access. Use public Issue1 for source and aggregate results only. Mac owns shared repo Plan and assigns one profile for native Plan synchronization after review. No new permanent tests/fixtures. Master acceptance remains6/147,0/49,0/12; last target historicalRows0 and fraudAccuracyEstablished=false are unchanged. Full release environment/migration-inventory limits from WIN-02 remain open.
