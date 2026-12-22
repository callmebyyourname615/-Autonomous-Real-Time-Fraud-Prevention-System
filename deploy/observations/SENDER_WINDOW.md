# Private one-sender300s retained-history evidence

Packet20 has an actual owner-reported app01 Linux/Docker collection→history handoff→offline evaluator→report PASS at2026-12-22T04:12:55.459333Z, EXIT_CODE0. Its257 revisions occupied only40s of a capped global prefix, with missing current-scope receipts and no policy. That establishes the exact runnable path, not complete sender history, thresholds or fraud acceptance. Both rules'98-at1/2-at2 distributions remain descriptive. See the matching Plan target evidence; raw app01 data remains private.

`collect-sender-window` is a separate exact-sender300s path in the same Core worker/runner. It never increases or promotes the legacy global-prefix sample. An explicit private request binds the approved sender member, exact customer fromaccount and current source `(id,txtime)`. A bank/member alone is insufficient. Leading zeros/case/Unicode strings are unchanged; no receiver QR binding is needed. SourceTxTime is the existing UTC-tagged wall-component key carrier; the rule event clock remains txtime at owner-confirmed UTC+7.

## Select the sender privately

Use an explicitly reviewed source transaction in the existing successful private capture, without printing its payload/account/token. A target index chooses a source transaction, not a recommended customer or fraud candidate. The helper checks its latest unambiguous revision at the original cutoff and writes only a new0600 request plus its retained partial alias. It refuses overwrite/missing/ambiguous sender. The new collector rechecks that the exact sender still belongs to the requested current key in its new snapshot; identity drift fails.

```sh
# Manual host-root operation in the independently verified new packet directory.
# Replace TARGET_INDEX with an explicitly reviewed target ordinal; choose a new request basename.
sudo python3 sender-input.py select-window \
  /home/admin/fraud_observation/sender-input-evidence.WkMnJT/capture.json \
  TARGET_INDEX /home/admin/fraud_observation/private/window-request-UNIQUE.json
sudo bash run-sender-input.sh window-request-UNIQUE.json
```

The intentionally unusable infra/sender-window-request.example.json shows the closed five-field shape. Do not send account/source-key values through chat, command arguments or Git. The runner selects only a fixed allowed collection action from the private request contract; account data reaches Core through host-opened stdin. Existing UID/GID10001:10001, cap-drop ALL/read-only/no-new-privileges, root-host publication and0700/0600 rules remain. Only newly generated history/evidence inodes and their expected partial aliases plus the new directory are handed to10001; existing private/config/key/policy/admin ownership stays unchanged.

## Resolve access before scanning

The collector first verifies the original primary/owner/config/key/member/producer15/intake1/typed2/source-key/scope-index/trigger guards. Catalog inventory is capped at64 indexes. Customer window discovery runs only through an existing valid, ready, nonunique, nonpartial B-tree whose key expressions are exact frommember/fromaccount under C collation, followed by source_txtime/event_id and default operator classes. Pending-only partial indexes cannot represent retained history.

It captures an actual parameterized `EXPLAIN (FORMAT JSON)` without ANALYZE and accepts an ordered Index Scan/Index Only Scan on that access path, with sender/account/time index conditions. Seq/bitmap/sort/gather plans are rejected rather than forced or silently scanned. The raw plan may contain the exact account and stays only in the signed private evidence; console output includes hashes/metadata only. Missing index or unsuitable plan returns a specific review gate and empty unavailable input, never zero activity. The runner preserves its collection summary/partials and exits3 before evaluation.

The concrete access-path proposal below is **review-only**. No runner, migration or application action executes it. A DBA/owner must review actual relation size/statistics, existing equivalent indexes, build/WAL/lock/storage impact and the private pilot plan before separately authorizing any target DDL. An approved analytics/history path may be preferable; this package does not adopt one by declaration.

```sql
-- PROPOSAL ONLY: not authorized for automatic target execution.
CREATE INDEX CONCURRENTLY transfer_outbox_sender_event_v1
ON fraud_core.transfer_outbox
 (((payload->>'frommember') COLLATE "C"),
  ((payload->>'fromaccount') COLLATE "C"),source_txtime,event_id);
```

The following metadata-only evidence SQL is for a separately approved operator connection. Redirect its output to a new private0600 file under a0700 directory; do not paste raw definitions/plans into chat. It makes no schema or statistics change. The collector's next run supplies the parameterized private pilot plan and verifies catalog semantics independently.

```sql
BEGIN READ ONLY;
SET LOCAL statement_timeout='5s';
SET LOCAL lock_timeout='1s';
SELECT r.relname,i.indisvalid,i.indisready,i.indisunique,i.indnkeyatts,
       pg_get_expr(i.indpred,i.indrelid) AS predicate,pg_get_indexdef(i.indexrelid)
FROM pg_index i JOIN pg_class r ON r.oid=i.indexrelid
WHERE i.indrelid='fraud_core.transfer_outbox'::regclass
ORDER BY r.relname LIMIT 65;
SELECT c.reltuples,pg_relation_size(c.oid) AS heap_bytes,
       pg_indexes_size(c.oid) AS indexes_bytes,s.last_analyze,s.last_autoanalyze
FROM pg_class c LEFT JOIN pg_stat_user_tables s ON s.relid=c.oid
WHERE c.oid='fraud_core.transfer_outbox'::regclass;
COMMIT;
```

A source-key or latest-event index alone cannot enumerate a complete sender window. No new index is installed merely to make this pilot pass. Metadata/plan output does not establish retention or capture continuity.

## Bounded as-of revisions and verification

One repeatable-read READ ONLY snapshot K pins database instance/snapshot, original guards and source data. Discovery reads at most1000 exact-sender candidate events plus one overflow sentinel in `[t-300s,t]`, across all processed/pending/quarantine states. Each candidate source key's revisions are read through the original source-key index under one shared1000-row budget plus sentinel, including the current key. Source observed-at after K is excluded before adaptation; latest same-time conflicts and missing sender/clock remain unavailable. Latest changed sender or out-of-approved-member-pair keys are excluded explicitly, without exporting their foreign payloads. Payload/file size and5s statement/1s lock/6s handler limits remain; overflow/timeout cannot claim completeness.

The extract contains one latest authorized exact-sender revision per key, including the selected current key once. The existing evaluator still computes `[t-60s,t)` and `[t-300s,t)` plus current once and excludes other exact-t ties. A retained earlier snapshot is never backfilled by a later arrival/correction. Header training midpoint is compatibility metadata only; no backtest or historical live decision is claimed.

Collector evidence binds configuration/mode/key version, sender token/current key, K, clock/window, actual original/schema/index/plan witnesses, bounded discovery/revision/exclusion counters and selected record digest. It uses the existing loaded private scope key with standard HMAC-SHA256 in a separate evidence domain. No new key or signature algorithm is introduced. Only trusted holders of those scope keys can produce authenticated collector facts; this is not an external bank attestation or protection against a malicious key-holding host. Key/configuration changes and expiry, tampered records/manifest/plan/sender/current/cutoff or unsupported COMPLETE fields fail verification.

`sender-window-evidence.json` remains private0600 and is passed to the same offline evaluator using LMPS_OBSERVATION_SENDER_WINDOW_EVIDENCE_FILE, with network none/no DB environment. Core verifies the MAC, exact scope/window/target/K, original source digests and record set before reporting `windowEvidence`. Host preparation cannot assert authenticated counts by editing a declaration.

When both enumeration budgets complete, the reviewed ordered access path is used, the current key is present, latest revisions are unambiguous and input is supported, Core can expose `retainedQueryCount` for each rule. Its precise scope is **snapshot-visible retained outbox, exact sender, current approved member pairs**. It is separate from `fullSourceCount`, the existing authoritative `count` and MATCH, which stay null/unavailable. Capped/ambiguous/missing evidence leaves retained counts unavailable too; descriptive sample counts may remain with explicit reasons.

## Gaps that remain independent

No query/index/MAC can prove data that was never captured or was purged. Real coverage remains UNVERIFIED until independently verifiable retention/partition/purge inventory, source capture/reconciliation continuity, correction/late-arrival closure and historical receipt/ACK knowledge are available. observed_at is not commit/external knowledge proof; current ACK/accepted-at is not historical visibility. Activity outside current approved member pairs is unavailable. Even a complete retained query and current typed receipts do not close those gates.

No-policy features remain the default. Owner-reviewed versioned candidate thresholds are separate; this package invents no limit, label, probability, score100 or confirmed fraud. Actual new target index/plan/window/verifier execution is pending operator output. Core remains priority; Portal/WhatsApp/provider and scoring/dispatch/blocking stay disabled. Preserve successful packet20, failed packet19, every private partial and all original services/source/schema/leases/checkpoints/receipts.
