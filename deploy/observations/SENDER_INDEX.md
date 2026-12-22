# Guarded manual sender/event index operation

FRAUD01.WINDOW01.INDEX01 is an operational package, not a migration or startup hook. It reuses packet21's unchanged worker/runner, source4f5ae7f, worker SHA256483fe833e9c6c12bd52b989030c696c2fb51570342e2bcd5e2a3a5d3715feb61. No worker is rebuilt or relabeled. Core remains fraud-first; Portal/WhatsApp/scoring/dispatch/blocking remain deferred. No target DDL is authorized by publishing this package.

## Actual prerequisite and approval boundary

Owner-returned MAC37 packet21 run exited3 at09:18:35.774105Z with SENDER_EVENT_INDEX_REVIEW_REQUIRED, all candidate/revision counters0. This establishes missing access, not zero activity or verifier/evaluator success. The original private request is window-request-ee76589a6c247fb7335c567a.json, release /home/admin/observation-releases/sender-window21-run.1falwn9j; preserve both.

MAC38 diagnostic25 EXIT_CODE0/read-only metadata at09:24:16.259866Z reports primary lapnet_eslip_db/PG180006, ordinary persistent owner-bound outbox,2822709248 heap bytes/569294848 index bytes/3392815104 total bytes, about3.160GiB. reltuples2501020/live2588122/dead187665 are estimates. All5 original B-tree indexes are valid/ready and none supplies the sender contract. No active build/waiting relation lock/DB transaction>5min was seen at that instant. Definitions remain private. Actual resource review is still missing; an app01 filesystem check cannot establish DB-server headroom. Safe details and reported metadata digest are in Plan/evidence/2026-12-22-sender-index-target.json.

Owner approval follows publication of this verified reviewable package. Before any apply, the DBA/owner must review the **actual DB server's** destination index tablespace, temp and WAL space, build/sort/WAL/replication/I/O impact, storage reserve, monitoring/cancellation responsibility and an exclusive coordinated DDL maintenance window. Record real measurements/limits and approval reference in a new private0600 resource-review.txt (directory0700). No example number is an approved budget. The controller verifies that private document's digest and explicit approval flags; it cannot independently measure remote filesystem headroom or impose a WAL/I/O ceiling. Missing resource facts remain UNVERIFIED and block approval. No parameter/role grant or storage change is performed.

## Review without mutation

Require existing trusted host psql/libpq supporting PostgreSQL18, host Python3, host root, existing private admin.env containing one unquoted LMPS_OBSERVATION_ADMIN_DATABASE_URL with an explicit PostgreSQL URI (host/user/database, existing SSL settings), owner/primary connection and current original producer15/intake1/intake2/scope-index/pkey/source-index/trigger witnesses. URI connection fields and supported SSL/channel-binding/target-session options are passed as explicit libpq environment values; unknown/duplicate options or keyword DSNs fail closed without changing existing files. Complete activity visibility (superuser or inherited pg_read_all_stats) is required so hidden transaction columns cannot imply safety. Apply also requires permission to set its explicit temp_file_limit. Missing binaries/permissions fail closed; no installation or privilege escalation is attempted. Existing admin/config/key/token files and owners/modes remain unchanged.

After independently verifying the outer checksum and all SHA256SUMS in the new operation packet directory:

```sh
sudo python3 ./sender-index.py review
```

This runs bounded READ ONLY metadata queries (5s statement/1s lock/30s client deadline), even while another operation holds the administrative advisory lock. It writes fresh0700 sender-index-evidence.* with0600 logs/summary/attempt files and their retained partial aliases. Raw baseline/index definitions stay private. Console output contains only status and the evidence directory. Read the private psql.stdout state for baselineSha256, original immutable catalog/ledger/function/trigger bindings, target OID/filenode/semantics, active builds, relation locks and transactions older than the review diagnostic's300s cutoff. This300s cutoff is diagnostic only; mutation requires the owner's explicit transaction-age limit. Metadata inventory is capped at64 indexes/256 functions. This is a fresh review, not a reuse of diagnostic25's safety snapshot.

## Explicit apply

Create a new private approval JSON using sender-index-approval.example.json's exact field set. The example is deliberately invalid. Bind action APPLY, a new32-hex operationId, expiresAt no more than24h ahead, database, fresh baselineSha256, exact packageSourceCommit and scriptSetSha256 from packet.json, maintenanceWindow/reference, private resource-review file/digest and true review attestations. Supply all five positive integer budgets: buildTimeoutSeconds, lockTimeoutSeconds, maintenanceWorkMemMB, tempFileLimitMB, maxTransactionAgeSeconds. Hard ceilings3600s/30s/1024MiB/65536MiB/3600s respectively are rejection limits, not suggested/default production values. Lock time cannot exceed build time. Resource review and owner approval must cover the chosen values.

Only after separate owner approval and completed prerequisites, the **operator** may run:

```sh
sudo python3 ./sender-index.py apply sender-index-approved-UNIQUE.json
```

The wrapper verifies source/checksums/private approval/document/expiry bindings before opening a connection. Credentials are in the child environment, never command arguments or console. psql ignores startup files and cannot prompt for a password. The SQL rechecks primary/session identity/table ownership/original witnesses and rejects changed reviewed baseline, any active DB index build, waiting relation lock or over-age transaction. It holds the existing observation admin session advisory lock15701000 across the operation. All original index OIDs/definitions/owner/collation/opclass/options/ACLs/validity/witnesses, source/intake ledgers, function definitions/security/ACLs and original source/receipt triggers are compared before/after. Live ingestion row/queue counts are not mistaken for immutable catalog state.

Any existing object at the proposed name, or any semantically equivalent sender index under another name, blocks apply for review. Invalid/conflicting/unwitnessed objects are never silently adopted; no IF NOT EXISTS path. Only this exact supplementary proposal can be created, outside a transaction:

```sql
CREATE INDEX CONCURRENTLY transfer_outbox_sender_event_v1
ON fraud_core.transfer_outbox
 (((payload->>'frommember') COLLATE "C"),
  ((payload->>'fromaccount') COLLATE "C"),source_txtime,event_id);
```

The session uses the reviewed build/lock timeout, maintenance_work_mem, temp_file_limit, zero parallel maintenance workers and database-default destination tablespace. Its lifetime is bounded by build budget+30s client/idle deadline. Build timeout includes concurrent-build snapshot/lock waits; no timeout escalation or retry. This limits a session's configured work memory/temp use, not total server WAL/disk/I/O. DDL outside this cooperative advisory protocol must be excluded by the approved maintenance window; independent DBA DDL can race separate SQL statements, so the package cannot guarantee exclusion of an uncooperative administrator.

Success records a comment lmps-sender-event-index-v1:operationId:scriptSetSha256:baselineSha256 only on the new index and verifies valid/ready/live, persistent owner-bound B-tree, exactly4 keys/no INCLUDE, exact two payload text expressions/C collations, default pg_catalog text_ops/text_ops/timestamp_ops/int8_ops, zero ASC/NULLS-LAST option bits, source_txtime/event_id order and no predicate/uniqueness. Expression spelling is checked without stripping characters from quoted payload keys. Original indexes/source/functions/ledgers/receipts/queues/services/scopes/keys are untouched. CATALOG_VERIFIED_PRIVATE_PILOT_REQUIRED is not a usable-plan or complete-history assertion.

## Interruption, unknown commit and separately approved recovery

Any SQL failure, statement/lock timeout, disconnect, cancellation or client deadline is FAILED_OR_UNKNOWN_NO_RETRY. Stop and retain every private log/partial; a client exit does not prove the backend stopped or the DDL rolled back. A concurrent build may leave no object, an invalid index, a valid unwitnessed index (disconnect before COMMENT), or a valid witnessed index (disconnect before final report). The wrapper makes no automatic second attempt, drop, rebuild, service action or timeout increase. A subsequent read-only review must inspect active builds/locks and actual catalog state; if active, wait for the DBA's resolution rather than changing budgets.

For valid witnessed catalog state use separate read-only verify; do not repeat apply. For absent object after a failed attempt, obtain a fresh reviewed baseline/resource window and a new explicit apply approval before any new build. For invalid/unwitnessed state, preserve the original evidence and obtain independent DBA identification plus **separate RECOVER approval**. No success can be inferred merely from CREATE exit or a matching name.

```sh
sudo python3 ./sender-index.py review
sudo python3 ./sender-index.py verify
```

Recovery JSON uses the APPLY fields with action RECOVER and the original operationId/baseline/script bindings, plus indexOid/indexRelFileNode from the independently reviewed actual object, applyEvidenceDirectory basename, applyEvidenceSha256 of that directory's attempt.json, independentlyIdentifiedNewObject=true, identityReviewFile and identityReviewSha256. The new private identity review must identify the exact object as created by that attempt, not merely same name/shape, especially if COMMENT was never committed. The wrapper checks the original attempt/log digests and durable BEFORE_DDL record that this name was absent before creation. Missing/corrupt attempt evidence blocks automated recovery; a DBA must investigate separately, not manufacture a manifest or widen this script.

Only after separate owner recovery approval:

```sh
sudo python3 ./sender-index.py recover sender-index-recovery-approved-UNIQUE.json
```

Recovery rechecks original baseline/primary/owner/active-build/lock/transaction gates and exact new object shape, OID, filenode and either original operation witness or explicitly reviewed unwitnessed state. It can only DROP INDEX CONCURRENTLY fraud_core.transfer_outbox_sender_event_v1, without CASCADE, then verify absence and unchanged original catalog. It cannot drop another name, an equivalent index, an original index, a differently witnessed object or a newly substituted OID. It does not recreate anything. Failed/interrupted drop is again unknown and requires new read-only inspection/review; never blindly repeat it. Private approvals are trusted owner files, not independent identity attestation or a signature against a malicious owner.

## Exact unchanged packet21 pilot after approved access

After catalog verification, operator manually reuses the already verified release and exact existing private request; no request editing or new target selection is implied:

```sh
cd /home/admin/observation-releases/sender-window21-run.1falwn9j
sha256sum -c SHA256SUMS
# Independently retain worker SHA256483fe833e9c6c12bd52b989030c696c2fb51570342e2bcd5e2a3a5d3715feb61.
sudo bash ./run-sender-input.sh window-request-ee76589a6c247fb7335c567a.json
```

The unchanged collector verifies its private ordered parameterized plan and current scope/time/key/receipt guards; a stale/changed/expired request/config may fail and must not be silently edited/renewed. Retain fresh evidence and return only sanitized status/summary/hash/path. Plan/index readiness and retained counts come only from actual returned output. Complete real coverage/MATCH still requires independent retention/capture/reconciliation/late-correction/historical-receipt/approved-pair evidence; policy thresholds remain explicit and owner-reviewed. Packets19/20/21 and original operational evidence stay unchanged.
