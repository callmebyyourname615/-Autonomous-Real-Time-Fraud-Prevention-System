# Guarded manual sender/event index operation

## Explicit local OS-postgres path (LOCAL01; scoped Linux READ ONLY adopted)

MAC55 records actual packet27 DB01 READ_ONLY_REVIEW_COMPLETE/EXIT0 at instance3f167ced4cd87f86a99b91778401eb0b964e1d79e1e17662cc85b299421142fe. This closes only that exact read-only adoption, not mutations/resources/failover/pilot/policy. Reuse its existing profile/expiry; [resource evidence handoff](LOCAL27_RESOURCES.md) is next. Historical local-only limitations below do not negate this later scoped operator evidence. No packet/controller/lev change or bootstrap rerun is required merely to record it.

Owner-returned primary metadata establishes `sudo -u postgres psql` access on the DB host, database lapnet_eslip_db, port5432, Unix socket directory /var/run/postgresql, actor postgres and outbox owner lev at that snapshot. Password is unknown, not proven wrong; no password reset/grant/pg_hba change is needed or authorized. The named sender index was absent then. Current primary/failover, exact authentication method, resource headroom and guarded tool adoption still require actual review. Local access is not DDL/resource/policy approval.

Choose only the explicit `--local-postgres-config BASENAME.json` path on the actual Linux DB host. It never auto-selects/falls back from TCP/OWNER. The private owner-created profile uses the exact closed field set in sender-index-local-postgres.example.json (intentionally invalid), binds postgres OS/database actor, original owner lev, /var/run/postgresql:5432, database, exact packet source/script set and an independently retained access-review document/hash; owner supplies a real approved future expiry no more than24hours. No URI/password is accepted. Existing private files remain0600 in0700 directories. Preserve partial files from prior attempts; never overwrite/adopt them or invent approval/expiry/budgets. No profile or access document is shipped as approved.

```sh
# Root operator, on the current actual DB host only, after packet/checksum/profile review:
sudo python3 ./sender-index.py --local-postgres-config OWNER_CREATED_PROFILE_BASENAME.json review
# STOP. Retain private evidence; return only fixed status and safe digest/aggregate summary.
```

Linux must already supply trusted root-owned runuser/env/psql in standard system paths and a non-root existing postgres OS account. Root creates fresh secret-free SQL-only staging (root:postgres,0750; files0440) and runs psql through `runuser -u postgres -- env -i` with explicit socket/port/user/database/read-write-primary selection, a nonexistent staged PGPASSFILE and no inherited passwords/services/PGOPTIONS. SQL staging is retained and recorded privately; it contains no profile, approval, key, URI or data. Existing source directories, admin.env/intake/keys/profiles/approval/evidence/archives are never chowned/chmodded/copied to the child. Output descriptors remain fresh root-private evidence. psql startup files/prompts remain disabled. No SET ROLE/SESSION AUTHORIZATION or OS/DB account creation occurs.

SQL requires current_user=session_user=postgres, superuser/capability/complete visibility, unchanged lev table owner, primary database, NULL inet client/server address/port and exact configured socket/port. Local physical identity uses actual server-read /etc/machine-id and /proc/sys/kernel/random/boot_id, strict nonzero formats, actual postmaster epoch/database OID/name and socket/port. Node values are hashed inside private state; missing/unreadable/malformed identity is unavailable/fail-closed. These trusted host identifiers are not independent hardware attestation. Boot/node/postmaster change conservatively invalidates old approvals; replicas sharing cluster identifiers/data paths do not share an approval merely because those logical values match. Existing TCP instance JSON/hashes remain unchanged; local fingerprints have a separate contract. No assumed client IP or empty TCP address substitutes for local identity.

Any later local APPLY/RECOVER requires a separate lmps-sender-index-local-approval-v1 document including every current connection witness field (mode/actor/owner/OS user/socket/port/profile/access hashes), exact fresh baseline/instance/source/scripts, real resource document, window and all five explicit budgets. The invalid local approval example supplies no values or approval. Recovery adds the original exact object/attempt/profile/baseline/instance proof fields described below; original local channel/actor/owner must match. Current separately approved recovery instance may differ from the original, while original instance must match original BEFORE_DDL evidence. No cross-mode/foreign-object adoption, retry, rebuild or guard relaxation. Existing lock/index-shape/unknown-state/catalog/permission preservation logic remains in force.

Interruption bounds the fresh local process group, retains evidence/staging and reports FAILED_OR_UNKNOWN_NO_RETRY. Exit alone does not establish backend cancellation/DDL outcome; only a separately reviewed read-only inspection can resolve it. Native Windows has no Linux/socket/OS-user proof; this release's first target step is READ ONLY, with mutating adoption blocked until that changed path is actually verified and separately approved. Do not rerun old LF/worker/Portal suites, reconnect/pin application routes or change lev/services to clear a failure.

FRAUD01.WINDOW01.INDEX01 is an operational package, not a migration or startup hook. It reuses packet21's unchanged worker/runner, source4f5ae7f, worker SHA256483fe833e9c6c12bd52b989030c696c2fb51570342e2bcd5e2a3a5d3715feb61. No worker is rebuilt or relabeled. Core remains fraud-first; Portal/WhatsApp/scoring/dispatch/blocking remain deferred. No target DDL is authorized by publishing this package.

## Explicit existing-DBA path; lev remains unchanged

MAC42/8b663c5 records the binding owner decision to keep lev's permissions, memberships, attributes and ownership exactly unchanged. MAC41's grant proposal is withdrawn; no grants happened and no compensating revocation is needed. Actual diagnostic29/EXIT0 at10:34:59.454555Z reports current/session/table-owner lev, nonsuperuser, inherit=true, stats MEMBER/USAGE=false/direct grants[], temp_file_limit SET=false. Packet22 REVIEW exited3 at10:31:43.812988Z with COMPLETE_ACTIVITY_VISIBILITY_REQUIRED before catalog state; that is not a DDL failure or index-absence proof. Preserve its evidence and packets19–22.

The original owner mode and admin.env remain unchanged and still fail closed for this restricted lev connection. New DBA mode requires an **explicit existing approved** connection in a separate private0700/0600 JSON file under /home/admin/fraud_observation/private. MAC45/48464b0 records the owner's confirmation of an existing postgres admin account for PostgreSQL lapnet_eslip_db, not upstream MariaDB. This is reported capability, not a verified connection, permission/resource review or APPLY approval; no private target profile has been supplied to this agent. Do not send credentials in chat, change admin.env/config/keys, create/grant a DBA role, alter lev or inject the DBA URI into any worker/runtime. No identity fallback or retry occurs. No SET ROLE or SESSION AUTHORIZATION is used.

Start from sender-index-dba-connection.example.json, which is deliberately invalid. The closed profile binds contract lmps-sender-index-dba-connection-v1, database, exact expectedActor and expectedOwner, private connectionUri, packageSourceCommit=packet.json.sourceCommit, scriptSetSha256, expiresAt within24h, existingAccessApproved=true and private existing-access review file/digest. For this production database expectedOwner must be lev; actor must be a different already authorized role, not an invented production identity. URI user must match expectedActor. Missing/expired/unapproved/foreign profile fails without falling back to lev or another DBA. The native packet operator requires this basename and defaults to READ ONLY review, then stops before DDL.

```sh
sudo python3 ./sender-index.py --dba-config approved-existing-dba-UNIQUE.json review
```

SQL separately verifies current_user=session_user=expectedActor and the actual persistent table owner=expectedOwner. Even a superuser is rejected if not the explicitly bound actor. The actor needs existing usable owner authority (or existing superuser authority), full activity visibility and temp_file_limit SET capability; nothing is granted. New index ownership is inherited from the original table owner by PostgreSQL, never reassigned by this package. Normal owner mode still requires the connected role to own the table itself.

For DBA APPLY/RECOVER use sender-index-dba-approval.example.json's contract lmps-sender-index-dba-approval-v1 and the original resource/budget/expiry/package/baseline fields, plus operationMode=DBA, expectedActor, expectedOwner, connectionConfigSha256 and accessReviewSha256 matching the exact private profile. Existing DBA access approval authorizes neither DDL nor a budget: resource evidence, coordinated window and separate owner apply/recovery approval are still required.

```sh
# Owner/operator only after separate approved prerequisites; not invoked by the native bootstrap.
sudo python3 ./sender-index.py --dba-config approved-existing-dba-UNIQUE.json apply approved-dba-apply-UNIQUE.json
sudo python3 ./sender-index.py --dba-config approved-existing-dba-UNIQUE.json verify
sudo python3 ./sender-index.py --dba-config approved-existing-dba-UNIQUE.json recover approved-dba-recovery-UNIQUE.json
```

DBA recovery adds applyConnectionConfigSha256 from the original attempt, alongside the original OID/filenode/attempt/independent-identification fields below. The recovery approval binds the current approved profile; original apply actor/owner must match it. Thus an expired access profile can be separately renewed for the same actor/owner without erasing the original connection evidence. Switching actor, owner or mode requires independent investigation, not automatic adoption.

Each private state records true actor/session/owner and ownerPermissionsSha256. Before/after comparisons include lev's role attributes and effective stats/temp permissions, a conservative cluster role-attribute/membership graph and parameter-ACL fingerprint, database ACLs and original application/schema/object owners/ACLs, plus all existing index/function/trigger/ledger witnesses. Permission drift raises OWNER_PERMISSIONS_CHANGED and catalog drift fails preservation; neither is repaired automatically. This conservative fingerprint may also stop on unrelated cluster role/ACL changes during the approved window. No role passwords are queried; pg_roles masks them. Application credentials/config/keys and existing permission state are never rewritten.

After separately approved DBA apply/verify, run the exact existing packet21 pilot below using its original restricted lev connection. The worker is not given the DBA profile. Actual retained-window facts still do not establish full-source completeness, a threshold or MATCH.

## Physical instance resource approval

REVIEW and the private summary expose `instanceSha256`; the console prints only that safe digest alongside the existing status/evidence directory. The private state contains its `lmps-sender-index-instance-v1` input: actual server address/port, postmaster start epoch, database name and database OID. PID, connection start, snapshot wall time and mutable WAL LSN are excluded, so fresh connections to the same running instance have the same digest. TCP server metadata is required; absent physical identity fails closed. Raw backend metadata stays in private evidence.

Both owner and DBA APPLY **and** RECOVER approvals must include the exact reviewed `instanceSha256`. Resource review must identify that instance and cover the actual destination/temp/WAL/replication conditions and explicit budgets. No approval or resource number is inferred from a hash. The SQL compares the approved hash on the actual operation session before DDL, separately from the logical catalog baseline; mismatch/restart/failover denies without retry, adoption or drop. A restart terminates that PostgreSQL session; psql does not reconnect. Keep the approved session-affine writer proxy and existing session advisory lock, never pin application connections or use a transaction-pooling proxy for this manual session.

After a different instance or restart, obtain fresh read-only review, actual resource assessment and a separate explicit action approval. For RECOVER, bind the **current** instance while retaining the original exact attempt/source/scripts/actor/owner/profile/logical baseline and OID/filenode/shape/witness/absent-before-create proof. The original attempt's reviewed instance must match its private BEFORE_DDL evidence; it need not equal the separately reviewed current recovery instance. Changing the physical resource binding never authorizes logical-object substitution, a changed baseline, another actor or blind retry. Historical packets/approvals are not silently upgraded to this new script set. Local restart verification is not Patroni failover or target proof.

## Actual prerequisite and approval boundary

Owner-returned MAC37 packet21 run exited3 at09:18:35.774105Z with SENDER_EVENT_INDEX_REVIEW_REQUIRED, all candidate/revision counters0. This establishes missing access, not zero activity or verifier/evaluator success. The original private request is window-request-ee76589a6c247fb7335c567a.json, release /home/admin/observation-releases/sender-window21-run.1falwn9j; preserve both.

MAC38 diagnostic25 EXIT_CODE0/read-only metadata at09:24:16.259866Z reports primary lapnet_eslip_db/PG180006, ordinary persistent owner-bound outbox,2822709248 heap bytes/569294848 index bytes/3392815104 total bytes, about3.160GiB. reltuples2501020/live2588122/dead187665 are estimates. All5 original B-tree indexes are valid/ready and none supplies the sender contract. No active build/waiting relation lock/DB transaction>5min was seen at that instant. Definitions remain private. Actual resource review is still missing; an app01 filesystem check cannot establish DB-server headroom. Safe details and reported metadata digest are in Plan/evidence/2026-12-22-sender-index-target.json.

Owner approval follows publication of this verified reviewable package. Before any apply, the DBA/owner must review the **actual DB server's** destination index tablespace, temp and WAL space, build/sort/WAL/replication/I/O impact, storage reserve, monitoring/cancellation responsibility and an exclusive coordinated DDL maintenance window. Record real measurements/limits and approval reference in a new private0600 resource-review.txt (directory0700). No example number is an approved budget. The controller verifies that private document's digest and explicit approval flags; it cannot independently measure remote filesystem headroom or impose a WAL/I/O ceiling. Missing resource facts remain UNVERIFIED and block approval. No parameter/role grant or storage change is performed.

## Shared guard reference and unchanged owner-mode commands

The unflagged commands in the reference sections below select OWNER mode. Restricted production lev remains denied and must not be elevated. Use the explicit DBA profile/commands above for the approved separate-actor path; all resource, concurrency, evidence and recovery requirements below still apply.

Require existing trusted host psql/libpq supporting PostgreSQL18, host Python3, host root, existing private admin.env containing one unquoted LMPS_OBSERVATION_ADMIN_DATABASE_URL with an explicit PostgreSQL URI (host/user/database, existing SSL settings), owner/primary connection and current original producer15/intake1/intake2/scope-index/pkey/source-index/trigger witnesses. URI connection fields and supported SSL/channel-binding/target-session options are passed as explicit libpq environment values; unknown/duplicate options or keyword DSNs fail closed without changing existing files. Complete activity visibility (superuser or inherited pg_read_all_stats) is required so hidden transaction columns cannot imply safety. Apply also requires permission to set its explicit temp_file_limit. Missing binaries/permissions fail closed; no installation or privilege escalation is attempted. Existing admin/config/key/token files and owners/modes remain unchanged.

After independently verifying the outer checksum and all SHA256SUMS in the new operation packet directory:

```sh
sudo python3 ./sender-index.py review
```

This runs bounded READ ONLY metadata queries (5s statement/1s lock/30s client deadline), even while another operation holds the administrative advisory lock. It writes fresh0700 sender-index-evidence.* with0600 logs/summary/attempt files and their retained partial aliases. Raw baseline/index definitions stay private. Console output contains only status and the evidence directory. Read the private psql.stdout state for baselineSha256, original immutable catalog/ledger/function/trigger bindings, target OID/filenode/semantics, active builds, relation locks and transactions older than the review diagnostic's300s cutoff. This300s cutoff is diagnostic only; mutation requires the owner's explicit transaction-age limit. Metadata inventory is capped at64 indexes/256 functions. This is a fresh review, not a reuse of diagnostic25's safety snapshot.

## Explicit apply

Create a new private approval JSON using sender-index-approval.example.json's exact field set. The example is deliberately invalid. Bind action APPLY, a new32-hex operationId, expiresAt no more than24h ahead, database, fresh baselineSha256 and instanceSha256, exact packageSourceCommit and scriptSetSha256 from packet.json, maintenanceWindow/reference, private resource-review file/digest and true review attestations. Supply all five positive integer budgets: buildTimeoutSeconds, lockTimeoutSeconds, maintenanceWorkMemMB, tempFileLimitMB, maxTransactionAgeSeconds. Hard ceilings3600s/30s/1024MiB/65536MiB/3600s respectively are rejection limits, not suggested/default production values. Lock time cannot exceed build time. Resource review and owner approval must cover the chosen values.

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
