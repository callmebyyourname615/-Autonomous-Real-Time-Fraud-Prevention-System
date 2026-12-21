# Current-source reader — one-off operation

Keep the active typed-v2 observation consumer and all ESlip services running. This package adds a read-only source-input adapter/aggregate report. It does not start scoring, dispatch, a daemon or a new ingestion pipeline. No migration, configure, key generation, privilege change or container replacement is needed.

Copy the release archive and its `.sha256` file to `/home/admin` on app01, then use the exact release/image names in the packaged README. Verify the archive, extract into its own release directory and verify SHA256SUMS before building. The packaged source review copy is text, not a standalone Go module.

Run the new image once using the existing `/home/admin/fraud_observation/admin.env` and private read-only mount, action `inspect-current`. Do not use runtime.env or grant table privileges to lmps_observer. Passwords/configuration/keys remain private on the server and are not printed. The reader returns only aggregate counts; do not send raw tables, environments or Docker configuration.

`CURRENT_TYPED` counts source keys whose current-head content has a verified typed receipt. Other statuses describe unavailable coverage and are not zero-risk or failed payments. `scopedEvents` counts sampled snapshots; `sourceRecords` counts distinct composite keys; `currentRecords` counts private source inputs returned. These denominators differ. The 1000-event/one-hour sample is not a reliable cursor, whole history or bank-finality proof. Every report keeps coreStatus BLOCKED and score null. Read [the adapter contract](../../docs/architecture/current-source-adapter.md).

Existing scope expiry is `2026-12-20T19:06:16Z` (21 December 02:06:16 +07). An expired scope must be handled explicitly; this package does not renew it. The candidate has focused synthetic native/build evidence, not target execution or production acceptance.
