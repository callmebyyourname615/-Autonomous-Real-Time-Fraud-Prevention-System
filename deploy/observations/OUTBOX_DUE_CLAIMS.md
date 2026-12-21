# Scoped oldest-unlocked claim tuning

SI09.PERF01.CLAIM01 is an explicit forward-only SQL change for the existing observation intake. It is separate from producer15, intake schema1/typed2, preparation/case and synthetic payment migrations. Preserve all their bytes and ledger rows. The already installed exhausted-retry index is a checked prerequisite; this packet never creates it again.

The actual owner-supplied batch13 evidence identifies scope exclusion as the dominant sampled prefix reason: 89,232 of 100,000 sampled pending rows were outside/missing scope. The original forced-generic SELECT filtered 87,648 rows and took 696.165 ms; the existing scope-index member-pair probe took 87.152 ms for 361 seeks and selected the same oldest candidate at a fixed cutoff. These are single SELECT measurements, with different cache/IO conditions, not actual changed-claim timings or accepted capacity. The two pending prefixes are capped; their lower bounds must not be subtracted. See the sanitized Plan evidence for source bindings and audit limitations.

The new function probes one eligible head for each approved member pair without locking them. It orders those heads by the unchanged `(available_at,event_id)` key, then tries to lock and revalidate only the global oldest candidate. If that row is locked or has changed, the original global ordered `FOR UPDATE SKIP LOCKED` query selects the oldest remaining unlocked eligible event. This fallback is essential: an outer lock on a single preselected head can otherwise miss the next event in the same pair. Eagerly locking all pair heads would also hide unselected work from concurrent workers. Neither behavior is used here.

The original actor, exhausted-attempt cleanup, lease duration, attempt increment, retry/quarantine, source digest and return contract remain unchanged. `CREATE OR REPLACE` preserves the function OID and exact ACL; both are witnessed and verified before commit. Receipt insertion, typed identity and producer ACK still commit together in the existing accept function. A lost commit reply still triggers the existing ownership-aware retry and can leave the caller reporting uncertainty after a durable ACK; it never authorizes resend/reset. This SQL change needs no new runtime configuration, scope renewal, worker image or financial mapping.

The tuning uses the current scope's member-count squared index probes (19 members/361 pairs in the supplied evidence, at most the existing 100-member scope limit squared). It can still scan leased/retrying rows within a pair. Contention/change falls back to the older scan and can retain its cost. Existing caller/statement/lease bounds remain in place; no guessed scope cutoff, financial policy or timeout increase is introduced. A future scope/workload needs its own evidence. Local synthetic measurements cannot accept target peak/SLO or whole-history catch-up.

## Manual reviewed application

Do not run against a production database from an agent session. After operator review, use the existing private table-owner environment and approved writer proxy. Verify the complete packet checksum inventory first. Keep SQL files byte-identical (LF); do not paste/edit function bodies or log private credentials.

```sh
psql -X --no-password --host=127.0.0.1 --port=5432 --dbname=lapnet_eslip_db \
  --file=optimize-outbox-due-claims.sql
```

The script requires the writer/database, actual source table owner, known producer15/intake1/typed2 hashes, exactly two intake ledger entries, the valid witnessed original scope index and existing valid retry-limit index. It verifies the original claim body, SECURITY DEFINER/search path and absence of PUBLIC EXECUTE. It takes the existing transaction-level observation admin lock; concurrent configuration/migration fails closed. `fraud_observation_lab` is allowed only for an owned synthetic local rehearsal.

Function replacement and the new private immutable `fraud_ingest.claim_tuning_revisions` witness commit in one transaction. The witness binds the original and replacement body hashes, original source-index digest, function OID and ACL. No queue snapshot, receipt, lease, attempt, identity or applied migration is backfilled or reset. A missing prerequisite or drift rolls back the transaction with a fixed error code.

After an interrupted connection or lost reply, repeat the same reviewed file. An exact already-committed revision validates and completes without replay; an uncommitted transaction leaves the original function and no witness. An unknown body, extra/mismatched revision, invalid index, changed owner/ACL or disabled immutable witness guard is rejected for review. Do not delete the witness, rewrite history or downgrade the function to clear an error. A later correction requires a separately reviewed forward-only revision. Preserve existing backup/recovery policy; this packet does not establish production restore or HA acceptance.

## Read-only post-application review

```sh
psql -X --no-password --host=127.0.0.1 --port=5432 --dbname=lapnet_eslip_db \
  --file=inspect-outbox-due-claims.sql > due-claim-after.txt
```

This runs the guarded aggregate/SELECT strategy diagnostics and emits the witnessed tuning revision/body hash. It never executes the mutating claim. The existing strategy guard now accepts only the original unwitnessed body or this exact body with matching immutable tuning witness; unexpected drift still fails. Keep all included SQL siblings together for relative includes.

Retain actual command exit status/stderr, new before/after aggregates, queue ages and worker runtime counters separately from local reports. Recheck actual target claim/progress behavior and a comparable counter window; a successful migration marker or faster SELECT alone does not establish worker/concurrency/recovery/capacity acceptance. Do not subtract capped samples, reset ACKs/leases/cursors, broaden membership or rerun producer/intake/index creation. Keep NO_RULESET/UNMAPPED/null score and scoring/dispatch/productionReady disabled. SI09.OP03 real MATCH/triage and sustained capacity remain open.
