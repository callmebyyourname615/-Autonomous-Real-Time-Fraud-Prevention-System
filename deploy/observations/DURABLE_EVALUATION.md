# Durable evaluation deployment and operations

Prerequisites: current SI05 scoped activity is healthy; admin/runtime environments and private configuration/key already exist on app01; writer routing is127.0.0.1:5432. The existing finite approval must still be active. No production thresholds are included. No source service stop, source SQL rewrite, cluster role change, database copy or automatic scope renewal occurs.

## Install or upgrade

Verify the upload checksum, extract into a new release directory and verify SHA256SUMS. Use the exact image tag from the package README:

```bash
sudo bash ./deploy-evaluation.sh lmps-observation:evaluation-RELEASE_TIMESTAMP
```

The helper takes a host flock lock, verifies ownership of any existing named evaluator, builds/preflights SI05, applies the new transactional evaluation1 migration and configures the binding/cursor/functions. On first install no file means NO_RULESET. On a compatible upgrade no file preserves a current same-scope policy; an accidental admin.env file variable is explicitly removed. Metadata preparation completes before an evaluator cutover. Today/tomorrow UTC partitions are precreated. Default table grants unsafe for future legacy intake children are rejected, not silently changed.

It starts `lmps-volume-evaluation` under UID/GID10001 with the existing restricted runtime environment, host writer routing, read-only filesystem/private mount, dropped capabilities and rotated logs. Healthy polling is five seconds; one snapshot is captured per newly scheduled minute. It checks readiness and inspection after startup. Expect evaluatorReady=true, matching guards/hashes, NO_RULESET and ruleExecutionConfigured=false until a real policy is explicitly selected. NO_RULESET still produces retained per-minute disabled results, with zero matched rules, null score and no dispatch.

Local helper correction after the21 December operator trace: startup now allows up to6 check/inspection attempts with5 seconds between attempts, retaining failure restoration when exhausted. The original3-second check could stop a first installation before the worker's first retry after upstream intake became ready. Both readiness and inspection must pass; a successful inspection cannot hide a failed readiness check. This source correction is for the next export; already published packages are immutable. An existing healthy deployment does not require a new worker image or restart for this helper-only correction.

For a compatible upgrade only the managed evaluator is stopped/renamed; source/API/observer/preparation/archive services keep their lifecycle. Prior evaluator and failed-candidate containers are retained under release-specific names. Failed cutover attempts restore the prior name/running state while retaining all metadata/policy selections/evidence. Same-image healthy repeats check/configure without replacing the container. Unexpected names/labels, reserved recovery names and a concurrent deploy are refused. No image/container/data pruning is performed.

## Read-only checks and bounded audit

```bash
sudo docker exec lmps-volume-evaluation /app/fraud-worker \
  -observation-config /run/observer/intake.json -observation-action check-evaluation

sudo docker exec lmps-volume-evaluation /app/fraud-worker \
  -observation-config /run/observer/intake.json -observation-action inspect-evaluations

sudo docker logs --tail 50 lmps-volume-evaluation
```

Run audit-evaluation.sql with the existing owner/password-environment method on the writer using psql -X -w -v ON_ERROR_STOP=1 -P pager=off -f. Require scope_active=true, checked_results>0 and zero job_mismatch/snapshot_mismatch/evaluation_mismatch/policy_mismatch/safety_mismatch. no_ruleset_results is informational and expected with no policy. matched_rules counts source-volume rule outcomes only, not fraud cases. The audit samples at most100 recent completed results; it does not certify complete delivery, history, throughput or every worker.

## Select, preserve or clear rules

A real reviewed/calibrated SI06 declaration must be created privately on the server: file0600/UID10001 in the existing0700 private directory, exact current configuration/mode/member subset and valid dates not beyond scope expiry. Do not send keys, credentials or actual customer identifiers through chat. The example in MEMBER_VOLUME_RULES.md is synthetic documentation, not a suggested real threshold.

Explicit selection, using the same helper and a basename:

```bash
sudo bash ./deploy-evaluation.sh lmps-observation:evaluation-RELEASE_TIMESTAMP reviewed-volume-rules.json
```

The same running image is not replaced. A different original document cannot reuse the same version under the same configuration. New selections retain prior policies/bindings and fence pending/leased old-binding work. The current cutoff is not recaptured under different rules.

To explicitly clear to NO_RULESET without touching the container, run the tool with admin.env and an explicitly empty LMPS_OBSERVATION_ACTIVITY_RULES_FILE, read-only private mount and configure-evaluation action. Absence of that variable preserves an existing same-scope selection; empty means clear. Runtime never loads a file; selection is administrator-only database state. Expired policy stays EXPIRED and is never automatically cleared/renewed. No MATCH sends a notification or financial action.

## Recover a quarantined minute

Inspect its fixed error, policy/scope dates, underlying storage/guard cause and retained snapshot first. Restore the cause through normal maintenance; never change snapshot bytes or clear processed/financial flags. Automatic leases/retries recover ordinary crashes; retry exhaustion requires a reviewed table-owner request:

```bash
sudo bash ./recover-evaluation.sh lmps-observation:evaluation-RELEASE_TIMESTAMP \
  2026-12-20T00:00:00Z NONSENSITIVE-REVIEW-TICKET
```

The timestamp/reference above are placeholders, not an actual recovery target. Use the exact quarantined UTC minute and a non-sensitive review identifier. The helper uses admin.env; the DB function enforces the private table owner even if runtime EXECUTE were accidentally granted. It atomically appends immutable review history and resets only the retry budget/availability for the same unchanged snapshot/current policy binding. Repeating the same review reference returns the same operation ID, including after completion. A later quarantined generation needs a new review. DONE/SKIPPED, superseded binding, expired scope/policy and invalid review requests cannot be replayed through this path. There is no force-accept option.

## Failure handling

- **Process/client death or uncertain completion:** inspect job/result first. The original commit may have succeeded even when the response was lost. Completion is token/body-idempotent and leases recover after60 seconds; do not manually duplicate or rewind a completed minute.
- **DB connection loss/restart:** the pool reconnects and work backs off up to30 seconds. Durable cursor/input/lease/results remain in PostgreSQL. Runtime requires a writable primary; keep the existing HAProxy/Patroni writer endpoint and do not point at the backup node or promote anything with this helper.
- **Upstream unavailable:** no fabricated snapshot/cursor advance. After recovery, missed cutoffs are retained as MISSED_SCHEDULE ranges and only the current cutoff is captured. Fix the upstream cause; gaps are evidence, not an instruction to invent historical decisions.
- **Policy change/expiry:** old work is SKIPPED with BINDING_SUPERSEDED/POLICY_EXPIRED. Keep historical records. An expired policy or approval cannot be replayed using a new declaration/configuration.
- **Privilege/guard/hash drift:** stop activation and restore the reviewed private schema/permissions through owner maintenance. Never mark a bad checksum as valid or grant the runtime raw-table access. Unsafe legacy-intake default privileges require a separate reviewed fix, not an automatic global ACL rewrite.
- **Clock regression:** fix writer time/operational cause. The scheduler refuses to rewind a durable cursor. Do not lower the cursor or claim past windows were evaluated.
- **Failed cutover, killed shell or uncertain migration:** inspect ledger/hash and candidate/prior containers. Preserve metadata and failed-container logs. Restore only a compatible evaluator container when appropriate; do not drop schemas or overwrite the shared database. SIGKILL/host failure can prevent shell restoration.
- **Scope expiry/reapproval:** this package never edits intake.json or its key/expiry. A new explicit approval must configure the dependent intake/preparation/normalization/activity components, then evaluation. The new configuration gets a fresh cursor/default binding; earlier scope jobs/results remain retained and are not executed under the new approval. A restart policy cannot authorize expired work.

No private snapshot/partition purge is enabled. Include new private schemas in the approved storage/backup/restore plan. Preserve existing ESlip archive settings; they do not archive evaluation data. Real thresholds, financial/account contracts, score100 provider delivery, capacity, host boot, actual Patroni failover and restore acceptance remain open.
