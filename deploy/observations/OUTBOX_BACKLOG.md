# Bounded due-query, backlog and throughput investigation

SI09.PERF01.SCHEDULE01 adds healthy full-batch intake continuation and an independent bounded member-pair backlog report. See [INTAKE_SCHEDULING.md](INTAKE_SCHEDULING.md) for the contract, manual capture, caps and failure/recovery boundaries. Existing global-prefix snapshots/comparator remain unchanged.

Actual batch13 now identifies a dominant out-of-scope prefix and an eligible member-pair access pattern. See [OUTBOX_DUE_CLAIMS.md](OUTBOX_DUE_CLAIMS.md) for the separately witnessed forward-only claim change and its locking/recovery boundary. The diagnostic remains read-only; original historical measurements below are not changed-claim acceptance.

SI09.PERF01 remains open. The supplied target plan filtered 84,691 rows before returning one due event (608.822 ms). It does not distinguish scope, retry, availability or lease exclusions. The installed retry-limit index already addresses the separate exhausted-attempt lookup; do not reinstall it or rerun successful migrations. Use these read-only diagnostics before selecting another target optimization.

## Manual commands

Run from the reviewed source revision in the existing private table-owner environment on app01. Keep its existing authorized PGUSER/password-file setup private. Use the approved loopback writer proxy, including after Patroni promotion. Neither SQL file changes a table, function, index, role, scope, lease, ACK, cursor, policy or heartbeat. The comparison utility works offline and opens no network connection.

```sh
umask 077
psql -XqAt --no-password --host=127.0.0.1 --port=5432 --dbname=lapnet_eslip_db \
  --file=deploy/observations/inspect-outbox-backlog.sql > backlog-before.json
# Wait at least one normal intake heartbeat, e.g. 15 seconds, without stopping workers.
sleep 15
psql -XqAt --no-password --host=127.0.0.1 --port=5432 --dbname=lapnet_eslip_db \
  --file=deploy/observations/inspect-outbox-backlog.sql > backlog-after.json
python3 scripts/observation_backlog.py --before backlog-before.json --after backlog-after.json

# Run separately if the aggregate prefix warrants a due-strategy investigation.
psql -XqAt --no-password --host=127.0.0.1 --port=5432 --dbname=lapnet_eslip_db \
  --file=deploy/observations/inspect-outbox-due-strategies.sql > due-strategies.txt
```

Use fresh evidence filenames/directories for another capture. Accept a capture only after psql exits zero; failed runs can leave partial files. Do not use `--echo-all`, log credentials, or return customer rows. SQL emits aggregate counts, timestamps, configuration digests and generic query plans; it prints no accounts, amounts, references, payloads or event IDs. Retain outputs in the private operator evidence location, not Git. These are read-only source tools and need no image replacement. The earlier Windows session exported no packet. The owner now selected Windows-native delivery: create and verify packets in `%USERPROFILE%/Desktop/LMPS-deliveries/<number>/` using14 or the next unused higher number. No Mac filesystem or export is required.

Both scripts require the expected database writer, actual table-owner session, producer15/intake1/intake2 ledger values, active existing lmps_observer scope and the original valid witnessed scope index. The strategy probe additionally verifies the unchanged original claim body and its owner/SECURITY DEFINER property. A mismatch requires review; do not amend a witness or widen grants to make the diagnostic pass. READ ONLY transactions use repeatable-read snapshots, a six-second per-statement budget, one-second lock budget, ten-second idle-transaction limit and thirty-second transaction limit. A timeout is unavailable evidence. Row caps bound materialized samples/output, not physical blocks read; a planner may still scan/sort before LIMIT. Run once, retain the failure, and review its safe plan/maintenance metadata instead of raising production worker timeouts.

## Interpret the snapshots

The prefix contains at most the first 100,000 unprocessed/nonquarantined rows in the actual `(available_at,event_id)` order. Mutually exclusive reasons are assigned in order: outside/missing approved participants, retry limit, future availability, active lease, eligible, then unavailable metadata. The reason counts sum to sampled rows. Their ordering means a row blocked by scope and a lease contributes to the scope reason. This is a queue-prefix decomposition, not a reconstruction of every executor filter counter. Lease/time eligibility uses one fixed diagnostic cutoff and READ ONLY does not emulate `FOR UPDATE SKIP LOCKED` or concurrent locks.

`complete=false` means a capped prefix, even when no eligible row appears. Pending/eligible counts are lower bounds. `firstEligiblePosition=null` means no eligible event in that sample, not an empty queue. If `complete=true`, the prefix covers all visible nonquarantined pending rows in that snapshot; it still excludes quarantine and later commits. Oldest observation time measures source-observation age; oldest due availability measures queue wait after retry scheduling. Neither is payment time, settlement delay, source completeness or an accepted lag SLO. Preserve future timestamp/unavailable metadata anomalies for review.

The recent sample takes only the last 10,000 retained event IDs. Arrivals and source ACKs in the previous sixty seconds are lower-bound counts, including when a full sample spans less than sixty seconds. An ACK may belong to another authorized source consumer; the utility never equates it with this worker's durable receipts. Quarantine counts cover that same retained sample, not the whole queue. Late commits, source revisions, archival gaps and event-ID allocation prevent a claim of full economic-transaction coverage. Do not subtract sliding-window counts between captures or extrapolate either lower bound into accepted peak/day capacity.

The offline utility validates duplicate keys, nonfinite numbers, size, schema marker, timestamps, prefix counts and counter types without echoing input. It uses the difference between two published heartbeat times and the matching reported accepted/retried counters. It returns `UNAVAILABLE` with null rates for an expired/changed scope, changed database instance, missing/rebound runtime, stale/future heartbeat, nonadvancing heartbeat window or decreased counters. Repeated counters with an advancing heartbeat legitimately yield zero reported completions. A READY status is unnecessary for measuring reported deltas and does not establish backlog clearance. Missing/uncertain commit replies can undercount; counters are not reconciled transaction totals. A restart/failover boundary needs a new comparable baseline, not subtraction across instances. Malformed input exits nonzero with `INVALID_BACKLOG_SNAPSHOT`; a valid unavailable window exits zero with its explicit reason.

The comparison also reports the two scoped pending lower bounds. It subtracts them only when both prefixes are complete and scope/instance/expiry checks pass; otherwise `pending.delta` is null. A valid queue snapshot can still be compared when heartbeat rates are unavailable. A decrease can include quarantine or other authorized consumers, not just this worker's successful receipts; it is not proof of successful catch-up, historical completeness or evaluator payment-time coverage.

## Due-strategy probe and next decision

The probe includes the backlog snapshot, then runs two parameterized SELECT-only plans with forced generic planning: the original due candidate, and a per-member-pair LATERAL candidate using the original witnessed scope index. The latter needs up to `memberCount²` index seeks (at most 10,000 under the existing scope limit). It can avoid repeatedly scanning out-of-scope prefixes but can still scan exhausted retries/active leases within a pair. Small and wide scopes can have different costs; it is not selected automatically.

A separate comparison freezes the cutoff and checks both strategies select the same oldest candidate, returning only parity/counts. The EXPLAIN executions use `clock_timestamp()` like the current claim, so lease expiry between plans can change their candidate. Forced generic plans investigate the cached-parameter case; they do not prove which plan an existing PL/pgSQL session is using. Supplied literal-array plans can differ. These probes omit actor checks, retry cleanup, row-lock skipping, update, commit, receipt and ACK cost. Candidate parity is not concurrency/recovery acceptance and the LATERAL SELECT is not a replacement claim function.

After operator evidence, identify whether scope exclusions, exhausted attempts, leases, future availability, planner choice or contention dominates. Only then prepare a forward-only reviewed change retaining applied SQL bytes/ledgers, original function witnesses, authorized scope, oldest-eligible ordering, lock skipping, lease ownership, bounded retry/quarantine and atomic receipt/ACK. Verify its actual worker path with the authentic producer15 source before any target packet. Retain NO_RULESET/UNMAPPED/null score and disabled scoring/dispatch. An index-only or query-only speedup does not certify catch-up semantics, sustained capacity, approved workload/SLO, recovery, private-evidence retention or production acceptance.

## Local verification boundary

Native PostgreSQL 18.7 on Windows passed 26 disposable assertions against a deliberately modeled diagnostic schema: exact aggregate exclusions for an 84,691-row filtered prefix, positive/empty fixed-cutoff parity, capped-prefix handling, unchanged full queue fingerprint, no private sentinel output and denial on wrong database/non-owner/disabled or expired scope/ledger/index/claim-body drift. The exact original claim source body and original scope-index DDL were reused for their read-only probes. Modeled ledger inputs are guard simulation, not proof that producer15 ran. The actual producer15 bytes, restricted observation worker execution, ACK/retry recovery, target prefix causes, target strategy plans and sustained workload remain unverified in this session. See Plan/HANDOFF for the offline comparator verification and exact local artifact locations.

## Windows-native continuation

Create the SQL/utility packet from this Windows checkout and verify its own manifests; do not ask the Mac profile to generate diagnostic source or an archive. The original producer15 source is now in `database/source-contracts/015_shared_fraud_feed.sql` with pinned SHA256 `b71022c934f916da305b8fa297c4ce7c77faa0d0f6acc410c590ef8c47f86459`. Its `.gitattributes` entry preserves LF on Windows; verify actual bytes before applying it only in an owned local compatibility database. This availability does not upgrade earlier modeled checks to authentic worker verification.

The existing batch13 operator capture can finish unchanged: these source/guide updates do not alter its two diagnostic SQL files or offline comparator. Actual backlog-before/after, strategy and post-capture case-audit evidence must still come from the operator, not a generated fixture. After those outputs arrive, implement and verify the demonstrated forward-only claim remedy on Windows. Production remains manual and scoring/dispatch remain disabled.
