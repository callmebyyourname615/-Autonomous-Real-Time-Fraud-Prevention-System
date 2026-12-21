# SI09.PERF01 intake scheduling and scoped backlog

The intake `run` action continues after a cycle of exactly50 accepted items only when no retry/error or cycle-budget stop occurred and its heartbeat succeeded. The next cycle checks cancellation and scope expiry again. Each cycle still has at most50 sequential items and20seconds, with the existing3second item and independent cleanup limits. No concurrency, claim function, lease, receipt/ACK transaction, token, migration or scope change is included.

Empty, partial, retry-containing and budget-limited cycles retain their one-second wait. Errors (including heartbeat failure) retain exponential2/4/.../30second waits. Immediate continuation leaves the normal interval in backoff state, so a subsequent error still starts at2seconds. Preparation and evaluation keep their existing intervals. Cancellation interrupts waits and uses the existing bounded STOPPED heartbeat/uncertain-commit cleanup. Receipt counters can undercount a lost commit reply; they are not economic payment totals.

Removing one wait per full batch is a source-reviewed scheduling improvement. It does not establish that the wait accounts for the target bottleneck, backlog catch-up rate or sustained capacity. Target service adoption and before/after measurements require a separate owner-manual operation under existing approvals; this packet does not perform or authorize a service replacement.

## Manual bounded visibility

`inspect-scoped-backlog.sql` is a new independent SELECT-only diagnostic. Existing global-prefix contracts and `scripts/observation_backlog.py` are unchanged. Do not feed the new contract into that comparator. Use legacy snapshots for its reported-heartbeat rates, and retain the scoped reports alongside them. Neither lower-bound deltas nor source receipt age give a reliable ETA.

The query requires the existing table-owner writer connection, active `lmps_observer` scope, original producer15/intake1/2 ledger hashes and valid original scope-index witness. It takes one repeatable-read, read-only snapshot. Statement6s, lock1s, idle10s and transaction30s limits remain. It creates no index or function, changes no grants and reads no replica. Missing/drifted witnesses, scope expiry, locks or timeout fail closed. Do not raise limits or rerun migrations/tuning to make it pass.

The query enumerates distinct approved member pairs (at most10000) and reads an ordered prefix per pair through the existing witnessed `(frommember,tomember,available_at,event_id)` index. `perPairLimit=floor(100000/pairCount)`. One extra row per pair is an overflow sentinel, excluded from reported counts. At most100000 pending rows and10000 sentinels enter the bounded aggregates; PostgreSQL may visit additional dead/index pages, and the statement timeout still applies. No unrelated global prefix competes for the row budget.

`sampling.complete=false` and positive `truncatedPairs` explicitly mean undercoverage. An uneven queue can exhaust one pair's budget even when other pairs are empty. A complete empty report means no pending/nonquarantined approved-pair rows at that snapshot only; it says nothing about outside-scope/quarantined/removed events, unexported history, later arrivals or fraud absence. `pendingLowerBound` includes future-due, leased and retry-limit rows. Eligibility and exclusion counters use the same snapshot cutoff. `oldestSampledObservedAt` is a sampled minimum; `oldestEligibleAvailableAt` uses queue availability, not payment time. No rows, members, event identifiers, payloads, accounts, QR strings or financial values are printed. Scope fingerprint/times, counters and database-instance identity remain private operational evidence. ETA is null; capacityAccepted/productionReady stay false.

Run once from the reviewed extraction directory on the existing authorized host, retaining its private `PGUSER` and password-file configuration. The packet has the SQL at its root; repository users prefix `deploy/observations/`:

```sh
umask 077
capture_dir="$(mktemp -d /home/admin/lmps-scoped-backlog.XXXXXXXX)"
if psql -XqAt --no-password --host=127.0.0.1 --port=5432 --dbname=lapnet_eslip_db \
  --file=inspect-scoped-backlog.sql >"$capture_dir/scoped.json.partial" 2>"$capture_dir/scoped.stderr"; then
  mv "$capture_dir/scoped.json.partial" "$capture_dir/scoped.json"
  printf 'SCOPED_READ_ONLY_CAPTURED %s\n' "$capture_dir"
else
  capture_status=$?
  printf 'SCOPED_CAPTURE_FAILED status=%s evidence=%s\n' "$capture_status" "$capture_dir" >&2
  exit "$capture_status"
fi
```

Accept only exit0 with one valid `lmps-scoped-outbox-backlog-v1` JSON object and the expected configuration/expiry/instance. Preserve failed partial/stderr files. Review errors privately and correct only an approved connection/input problem before a new capture directory. Read-only recovery is another bounded inspection; it never resets queues, leases, cursors or receipts. Tool rollback selects a previously reviewed diagnostic. Any manual worker rollback must use a previously compatible canonical-LF image, retain all durable state and follow existing service approvals; failed batch16 is not a rollback candidate.

## Verification and open gates

See the matching Plan evidence for actual native worker traces, authentic producer15/schema compatibility, source bindings and packaged-binary verification. Local traces use synthetic loopback data and are not target throughput results. Windows package-local runtime checks retain the private-file loader's existing fail-closed behavior; they do not prove Linux CLI/Docker execution of the new worker.

Real50 rules/8 composites and unsupported financial/account/business facts remain UNAVAILABLE. UNKNOWN/UNMAPPED/BLOCKED/null score and disabled scoring/dispatch/productionReady remain. Original acceptance counts, target tuning revision1 and the successful read-only batch17 evidence are unchanged. Production operations, real-source evidence, capacity acceptance and domain policy remain manual/open.
