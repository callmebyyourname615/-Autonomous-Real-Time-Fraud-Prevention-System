# SI09 durable member-volume signal cases

Contract: lmps-member-signal-cases-v1. This is a database-owner operational case workflow over explicitly declared member-volume MATCH results. It does not establish fraud, canonical customer identity, financial finality, risk score or permission to notify/block. Existing SIM-only case_lab/SSO/API/frontend boundaries remain unchanged.

## Install with the existing evaluator

Use the exact tool-image tag in the package README, after archive/internal checksum verification:

```bash
sudo bash ./deploy-signal-cases.sh lmps-observation:cases-RELEASE_TIMESTAMP
```

The helper requires the healthy owned lmps-volume-evaluation container with its original run-evaluation command and known image/label. It serializes against evaluator cutovers, builds the new tool image, preflights current evaluation readiness, briefly stops only that evaluator, invokes migrate-signal-cases, then restarts the same container/image/settings. It polls check-signal-cases up to6 times at5-second intervals and lists current open cases. Sync/API/observer/preparation/archive and DB routing remain running. No key/config/scope renewal or real policy selection occurs.

The new independent case1 migration creates four private tables and wraps the existing complete_evaluation(text,timestamptz,uuid,text,jsonb) API. The exact original verified body is retained under private _signal_complete_evaluation_base; no base SQL source checksum is rewritten. The wrapper and original body digests are bound in the immutable case ledger. Runtime EXECUTE on the private base and PUBLIC access are revoked; the public completion API retains its signature/return shape and restricted-consumer grant. Old clients must reconnect, which the evaluator stop/start ensures. The original verification, lease, result and job transition remain in the same transaction as case/evidence/audit creation. No new daemon or source queue is introduced.

Migration, current capture registration and grants commit together. Any DDL collision/guard/privilege/scope failure rolls them back, including the rename. The helper attempts to resume the existing evaluator on migration failure. An uncertain commit requires checking ledger/status; it is never repaired by dropping tables or overwriting a checksum. The old evaluator protocol works with either fully committed layer. A restart failure, killed shell, Docker failure or bad storage still requires operator inspection. Retain metadata/evidence; no automatic down-migration or case disable is performed.

The rollout intentionally refuses more than one enabled observation principal until a wider consumer cutover is reviewed. All old functions/table/role privileges are not broadened. A global owner/default-ACL issue can cause preflight or guard failure and must be corrected separately.

## Case creation, completeness and failure behavior

Capture starts at explicit case activation under the exact current consumer/configuration. Already retained pre-activation results are not backfilled. New completed results produce one MEMBER_VOLUME_SIGNAL case per MATCH rule/cutoff; NO_RULESET/NO_MATCH/WARMING_UP produce none. The source configuration/minute, policy binding/version/digest, input digest and exact rule outcome are immutable evidence. Actual amounts/accounts/QR/reference/policy evidence-reference strings are absent.

The natural unique key is (minute_end,consumer,configuration,rule_id). Concurrent completion or a repeated original completion token cannot duplicate a case/audit event. Consecutive matched cutoffs remain distinct cases; no unrequested cooldown/episode merge or real threshold is inferred. Review expected match volume before selecting any actual policy.

Case and event guards, original/wrapper function bodies, private base privilege closure and finite capture scope are checked. Table locks keep guard-disable DDL from racing the case write. A new result timestamp before activation fails as clock regression; it cannot silently masquerade as an old result. Failure during case/audit insertion rolls back the result and original DONE transition too. Existing evaluation retries/leases/quarantine/reviewed recovery retain the same frozen work, so failure is visible instead of silently dropping a signal. This can temporarily prevent evaluator progress while source intake/preparation continue; fix the actual cause and preserve all work.

## Status, list and immutable evidence

Use the operator helper; it keeps admin and runtime credentials separate and explicitly overrides command variables inherited from env files:

After this layer is installed, use its status command to check case guards/private-base closure as well as evaluator health. The older check-evaluation alone does not certify the new case layer.

```bash
sudo bash ./signal-case.sh lmps-observation:cases-RELEASE_TIMESTAMP status
sudo bash ./signal-case.sh lmps-observation:cases-RELEASE_TIMESTAMP list
sudo bash ./signal-case.sh lmps-observation:cases-RELEASE_TIMESTAMP list ALL
sudo bash ./signal-case.sh lmps-observation:cases-RELEASE_TIMESTAMP inspect CASE_UUID
```

Replace CASE_UUID with an actual returned ID. list defaults OPEN; allowed filters are OPEN/ACKNOWLEDGED/RESOLVED/ALL. Pages contain at most50 cases, sorted by created_at/id, with hasMore and nextCursor. Supply both returned cursor fields for the next page:

```bash
sudo bash ./signal-case.sh lmps-observation:cases-RELEASE_TIMESTAMP list ALL RFC3339_CREATED_AT CASE_UUID
```

Pagination is a current view, not a frozen multi-page export. State changes may change a filtered set; the keyset prevents offset drift for retained ordering. Inspection shows fixed evidence and at most3 events; private review references are represented only by presence, not echoed. Source/private table grants are never given to the runtime.

## Acknowledge and resolve

States are OPEN(revision1) -> ACKNOWLEDGED(revision2) -> RESOLVED(revision3). This is operational triage, not a fraud verdict. The database owner is the authenticated actor; no human identity/SSO claim or analyst/supervisor role is fabricated. Multi-user SSO/UI integration remains a separate requirement. The existing sandbox case API is not reused for real member data.

Generate and retain a new operation UUID for each intended transition, then use an actual case ID, returned revision and non-sensitive review-ticket reference:

```bash
signal_operation="$(python3 -c 'import uuid; print(uuid.uuid4())')"
sudo bash ./signal-case.sh lmps-observation:cases-RELEASE_TIMESTAMP ack CASE_UUID 1 "$signal_operation" OPS_REVIEW_TICKET
```

After inspecting the acknowledged revision, resolve with a different operation UUID and explicit ticket:

```bash
signal_operation="$(python3 -c 'import uuid; print(uuid.uuid4())')"
sudo bash ./signal-case.sh lmps-observation:cases-RELEASE_TIMESTAMP resolve CASE_UUID 2 "$signal_operation" OPS_RESOLUTION_TICKET
```

Placeholders are not runnable case targets. Never put customer accounts, personal details, passwords or keys in the reference. Current-scope membership, owner identity, expected revision, command, operation UUID and ticket are required. A repeat of the identical operation returns the original stable receipt, including after later resolution or DB restart; different content using the same UUID conflicts. Stale revisions and invalid transitions reject without an extra event. On a lost/uncertain response inspect the case/history for that operation UUID before retrying; do not invent a new UUID to bypass uncertainty. There is no delete/reopen/force-resolve operation or unaudited direct update.

Old-scope evidence remains retained. A new approved scope for the same consumer may inspect/triage old cases only when the member remains allowed; each new event records its current authorization configuration separately from immutable source evidence. Reusing an old operation UUID under a different authorization configuration conflicts; inspect the retained receipt. Removed members and expired/revoked current scopes deny access. No old evaluation work is replayed by triage.

## Audit and expected initial state

Run audit-signal-cases.sql with the established owner psql method on writer127.0.0.1:5432. Require scope_active/guards_enabled/private_base_denied=true, non-null capture start and zero missing_or_wrong_cases/evidence_mismatch/policy_mismatch/history_mismatch/safety_mismatch. It separately samples100 current-scope post-capture results and100 visible retained cases; it is not whole-history reconciliation. No-match initial deployment legitimately has expected_match_cases=checked_cases=0. This verifies installation/readiness only; actual MATCH/case/triage target behavior remains unverified until a real reviewed policy yields evidence. Local synthetic coverage is recorded separately.

Current source financial/time/currency/account mapping and actual calibrated thresholds remain unconfirmed, so the existing policy stays NO_RULESET unless explicitly selected through SI07. Case install does not register a threshold or activate score100/provider delivery. No automatic payment block, notification or financial scoring is enabled.

## Recovery, scope changes and storage

No full DB copy/backup or old-row rewrite occurs. Include new private tables/functions in the actual backup/restore and retention plan; the ESlip transfer archive worker does not archive case/evaluation data. No private purge/drop is enabled. Cases/events remain retained, and foreign keys preserve their evaluation evidence.

Keep the private base function denied; accidental grants are reported by status and rejected by the normal wrapper. Database owners are trusted administrators and can change schema/permissions, so no claim is made to resist a malicious owner deliberately granting/calling private internals or altering guards. Preserve the reviewed grants and inspect audit output after maintenance.

A future scope change needs configure-signal-cases after the existing dependency configuration, before evaluator completion resumes. Reusing the old scope/key or restarting a container cannot authorize expired work. Existing renewal helpers intentionally refuse an active evaluator and do not perform this wider cutover automatically. Migration replay is idempotent only with matching case1/base/wrapper witnesses; unknown objects or mismatches stop for review. A repeat may briefly pause the evaluator, so routine status/list/audit should use the operator helper instead of reinstalling.

Actual target installation/cases/triage, real thresholds and financial inputs, multi-user SSO/UI, sustained capacity, real Docker/host/Patroni recovery and private archive/restore remain open. score/dispatch/account verification/productionReady remain disabled.
