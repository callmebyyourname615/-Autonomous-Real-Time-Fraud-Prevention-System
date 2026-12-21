# Standalone operational Core queries

PC00+PC01 use the existing fraud-worker and database with a separate read-only identity. Read [the executable contract](../portal/CORE_QUERY_CONTRACT.md). These commands are local synthetic operator examples; target migration/adoption remains a separate owner-manual approval. The separately configured [PC02 boundary](portal-http.md) intersects verified user and service scope for HTTP; these operator commands do not establish user authorization or connect a UI. Batch18 target measurement remains independently operator-owned.

## Provision and verify independently

Use an already configured, private observation configuration and compatible canonical-LF Core schemas. Do not rerun successful producer/intake/processing/evaluation migrations or claim tuning. An authorized administrator must provision a separate LOGIN with NOSUPERUSER/NOCREATEDB/NOCREATEROLE/NOREPLICATION/NOBYPASSRLS, no role memberships, no source/private table or ingestion-function privileges and no schema creation right. No role or password is created automatically by the new CLI. Select exact approved read capabilities; no browser persona is an authority source.

In an owned loopback synthetic environment, with private existing admin connection variables already supplied (never print them):

```sh
./fraud-worker -observation-config /private/intake.json -observation-action migrate-query
export LMPS_OBSERVATION_QUERY_ROLE=lmps_query
export LMPS_OBSERVATION_QUERY_CAPABILITIES=transactions.read,overview.read,health.read,capabilities.read
./fraud-worker -observation-config /private/intake.json -observation-action configure-query
```

`migrate-query` creates only the independent fraud_query schema/ledger, binding table and fixed SECURITY DEFINER read functions. Applied query SQL is hash-checked on replay; source/ingest migrations, indices, roles, ledgers, receipts, queues and jobs are not rewritten. `configure-query` binds the existing unprivileged login to the exact existing source configuration/expiry and explicit capability subset, granting only new-schema USAGE and the two public read functions. No PUBLIC execute/table grant is introduced. Conflicting/drifted schema, missing scope/role or uncertain administration commit fails safely. Reissue the same reviewed admin operation only in an authorized environment to resolve uncertain setup; never reset source queues/leases or relax guards.

For reads, use a new process environment containing only the private query connection in `LMPS_OBSERVATION_QUERY_DATABASE_URL`, expected `LMPS_OBSERVATION_QUERY_ROLE` and normal mode/configuration inputs. Set the connection through an approved private secret mechanism. It must use the configured database, exact expected query login and loopback primary endpoint. It accepts only the existing approved sslmode/sslrootcert overrides. Query operations reject an environment containing either LMPS_OBSERVATION_ADMIN_DATABASE_URL or LMPS_OBSERVATION_DATABASE_URL. Keep the original private-file loader restrictions, including700configuration directory/600files on supported Unix platforms; Windows rejection is unchanged.

```sh
printf '%s\n' '{"resource":"capabilities"}' | ./fraud-worker -observation-config /private/intake.json -observation-action query-core
printf '%s\n' '{"resource":"transactions","limit":20}' | ./fraud-worker -observation-config /private/intake.json -observation-action query-core
printf '%s\n' '{"resource":"transactions","view":"EVENT_HISTORY","reference":"SIM-DUP"}' | ./fraud-worker -observation-config /private/intake.json -observation-action query-core
printf '%s\n' '{"resource":"overview"}' | ./fraud-worker -observation-config /private/intake.json -observation-action query-core
printf '%s\n' '{"resource":"health","maxAgeSeconds":60}' | ./fraud-worker -observation-config /private/intake.json -observation-action query-core
```

The60second age tolerance is a caller request in this synthetic example, not a production SLO. For detail send resource=transaction with an exact opaque id returned by the list. For continuation send the same resource plus the returned nextCursor; do not decode/build/edit a cursor. Detail historyCursor continues through resource=transactions. Read the mode, state, coverage and freshness of each result. Missing current receipts and source clocks/account/outcome/risk semantics remain explicit. Original synthetic API/signing/startup and scoring/dispatch guards are unchanged.

## Failures, cancellation and recovery

CLI emits one versioned envelope and a nonzero exit for denied/invalid/unavailable/resync errors after valid private configuration loading. NOT_FOUND, EMPTY, FACT_UNAVAILABLE and STALE are explicit completed query states; callers must inspect them instead of treating exit0 as available/healthy. Private configuration/startup failures retain the existing CLI fail-closed errors. Keep stdout/stderr private; if redirecting use a fresh directory and `.partial` file, publish the complete JSON only after exit0 and contract/state review. A failed dependency is not an empty result. Do not echo environment, DSNs, keys, source rows or raw SQL diagnostics.

A read-only retry neither re-ACKs an event nor changes a checkpoint. After a database restart/failover, discard old instance-bound cursors and resnapshot; source entity IDs remain stable. Lock/cancellation/timeout responses contain no partial rows. Existing pgx connection destruction may finish its bounded cleanup after a connection loss. Correct only approved input/environment failures; do not raise timeouts, add broad grants, reuse an owner password for reads or force lease expiry. Any query-tool rollback selects a compatible previous binary/handler and preserves its new read schema/bindings and all original source state. Disable/revoke the query binding if retiring access; no down migration or source deletion is required.

## Verification boundary

Use the matching Plan evidence for actual native PostgreSQL/authentic producer15/current Go/CLI traces, denial/missing facts/malformed payloads, exact money and source identity, bounded pagination/history, preparation lineage, non-mutation, timeout and restart recovery. Direct native verification preserves the Windows POSIX file rejection through the existing package-local harness; it does not claim Linux private-file CLI/production execution. Build from a fresh full-directory Git clone with core.autocrlf=true and the existing embedded-input guard so all canonical SQL/JSON inputs match their Git bytes. No new test framework, automated suite or fixtures are required.

PC02 browser authentication/HTTP, IdP/member/persona and field-visibility acceptance, PC03 operational extensions/telemetry/realtime/export, PC08 real provider/group support and PC09 UI wiring remain open. Real50/8 rules/domain semantics, actual retained-history completeness, target load/capacity and original production approvals remain unavailable or unaccepted. No deployment, source backfill, provider send, scoring or dispatch activation is performed by this package.
