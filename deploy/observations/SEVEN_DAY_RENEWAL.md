# Explicit seven-day observation renewal

The operator confirmed expired scope at 2026-12-21T00:35:43.663550Z, with expiry2026-12-20T19:06:16Z and correct0700 directory/0600 config ownership10001:10001. The owner explicitly selected seven days from command execution, retaining the same19 members and observation-shadow mode. Previous image evaluation-20261220T174258Z built but stopped at initial check-activity; no evaluator container or evaluation migration was reached by that helper.

The new binary changes only the configure scope ceiling from24 hours to7 days. Previously applied SQL bytes remain identical, with no new migration. Runtime expiry checks, key continuity, exact member scope, restricted login and writer routing remain enforced. Financial mapping and activity-rule documents retain their separate24-hour limits. Scoring/dispatch remain disabled.

## Run on app01

After verifying the archive and internal SHA256SUMS in the new release directory, run the image tag from its README:

```bash
sudo bash ./renew-scope.sh lmps-observation:evaluation-RELEASE_TIMESTAMP
sudo bash ./deploy-evaluation.sh lmps-observation:evaluation-RELEASE_TIMESTAMP
```

The renewal helper requires root, Docker, Python3, flock, the existing admin/runtime env files and the existing two source-worker containers with their exact run/run-processing command and read-only private directory mount. It refuses an existing evaluator; later evaluator-scope changes need a separate reviewed cutover. It takes the existing evaluator deployment lock and builds the new image before touching a worker.

For an expired scope it prepares private intake-renewal.json, changes only expiresAt to execution UTC time plus7 days, and retains a tiny hard-linked original JSON backup. No key or database backup is made. Members, mode, database, role, token contract and key declarations must remain unchanged. The existing19 exact member codes are checked. Pending renewal is reused on retry; a currently active configuration is reused without extending its expiry. Malformed, duplicated, insecure, changed-scope, stale pending or over-limit inputs stop for review.

It stops only lmps-source-preparation and lmps-observation-consumer. The candidate is explicitly registered through configure, configure-processing, configure-normalization and configure-activity, all with the existing admin environment. Normalization starts UNMAPPED under the new configuration; no declaration is inferred or old mapping adopted. After all commands succeed the private candidate is atomically published as intake.json, directory-fsynced, and the two existing containers are started with their original images/settings. Older runtime images can load a seven-day date; only their administrator configure action imposed the old ceiling. The helper polls current-scope check-activity at most6 times,5 seconds apart, and reports SEVEN_DAY_SCOPE_READY only after readiness succeeds.

Source sync/API/archive and PostgreSQL/Patroni are untouched. Existing source/outbox/ACK/receipt/preparation/key/account/history data is retained. Eligible unfinished preparation jobs may resume under the new scope only with the same consumer and both members still allowed; old completed records are not replayed. Scope-specific activity capture starts fresh, so windows warm up again; old captures/buckets remain retained. Historical evaluation jobs/policies are not adopted or executed under the new scope. The separate evaluator install follows upstream readiness and starts NO_RULESET when no current policy exists.

## Interrupted renewal

Keep intake-renewal.json and its original backup. If an admin action fails, some scope metadata may already have committed while workers remain stopped. Do not restore the old expired JSON or reset ACKs/checkpoints. Correct the reported cause and rerun the same helper in the same verified release; it reuses the exact pending expiry and repeats the explicit configure commands idempotently. It does not automatically revert an uncertain database commit. If publication succeeded but readiness failed, the current active expiry is retained on retry without another seven-day extension. A killed process/host outage requires inspecting the private pending/current config and container state before proceeding.

No automatic renewal, private purge, key regeneration, retention change, raw-table grant or financial activation occurs. Seven days is the scope ceiling, not authorization for a24-hour mapping/rule to remain valid for a week. Real target execution, Docker/host/Patroni recovery, sustained capacity and private archive/restore remain unverified.
