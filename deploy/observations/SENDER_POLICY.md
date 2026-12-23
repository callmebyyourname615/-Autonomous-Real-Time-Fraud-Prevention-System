# Explicit candidate policy preparation

`prepare-sender-policy` prepares the existing R002/R014 candidate-policy document from explicit review inputs and the currently loaded private observation configuration. It does not collect data, select thresholds, approve production policy, produce a score or dispatch anything. Existing evaluation, retained-query proofs, coverage and receiver/domain limitations remain unchanged.

The closed stdin request follows `sender-policy-request.example.json`:

- `schemaVersion`: `lmps-r002-r014-policy-request-v1`.
- Explicit `version`, nonblank `evidenceRef`, approved subset `members`, `issuedAt` and `expiresAt`.
- Explicit positive integer `r002MinTransactions` and `r014MinTransactions`, within signed int64. No defaults or inferred values.

The checked-in example deliberately has null counts and invalid dates. It cannot become a policy until actual inputs are supplied. General authorization to continue does not specify numeric values or establish calibration. Do not use the previous20 convenience-cohort counts to claim fraud labels, representative calibration, full coverage or production approval.

Core supplies the actual mode/key-bound configuration digest, exact identity/count/event-clock contracts, fixed60s/300s windows and `CANDIDATE_REVIEW_ONLY` purpose. It validates the complete result using the original policy parser. Current source scope must remain unexpired; policy must be valid now, last at most24h and end no later than source expiry. Unknown/duplicate fields, caller configuration overrides, missing/null/noninteger counts, foreign/duplicate members and invalid clocks fail with no policy bytes. Stdin is limited to64KiB and5seconds. Admin/runtime/query DB credential environment variables are forbidden. No DB connection is opened.

## Manual execution on the existing operator host

Stage the NEW packet in a fresh directory and verify its complete `SHA256SUMS` before importing helpers or building its image. Never patch an old packet. Use the existing private observation configuration and keys without changing owner/group/mode/bytes. Place the explicit request under the existing private directory, mode0600, with a new basename. Review its scope, dates and numeric inputs privately. No real request/policy is included in a delivery.

```sh
# Existing operator session; run from the verified NEW packet directory.
# Both arguments are explicit basenames under the existing private directory.
sudo bash ./prepare-sender-policy.sh reviewed-policy-request.json candidate-policy-new.json
```

The companion verifies the pinned packet/image worker and current UID10001 access, then invokes the new Core action with network-none/read-only/UID10001/no capabilities and a read-only private mount. No admin env-file, DB credentials, history or source query enters this step. It retains private image/access/stdout/stderr evidence in a fresh `sender-policy-evidence.*` directory.

Only after successful Core output does the existing helper's new `publish-policy` route use exclusive0600 publication and a retained `.partial` hardlink. It verifies that the completed file/partial are exactly the new root-owned inode, with two links and matching output bytes, then transfers ONLY that new inode to10001:10001. It never changes the existing private directory, configuration, key or earlier policy. An existing final/partial, unexpected alias, altered bytes or ownership failure stops without a success report. Any failed files remain private evidence; use a new request/policy basename after review, not overwrite/retry cleanup.

The printed publication hash identifies the exact file bytes; it is not a signature or approval. Core remains the authority for policy validation when evaluating. The publisher checks the envelope and safe publication, not numerical calibration or source authenticity. Its presence does not activate a service or change the worker configuration.

## Bounded retained review after preparation

After existing index/source/request/configuration guards and current operator scope review, invoke the unchanged runner manually:

```sh
sudo bash ./run-sender-input.sh approved-window-request.json candidate-policy-new.json
```

This runs the existing bounded exact-sender retained collection, authenticated evidence, network-none offline evaluator and private review-candidates publisher. A selected old request still analyzes an old event window at a later snapshot; it does not become live monitoring. New transaction selection requires actual current approved source/request evidence; do not silently substitute senders, renew config or rerun the previous cohort.

Review `collectorAuthenticated`, `retainedQueryComplete`, coverage/unknown reasons and per-rule retained candidate/below/unavailable counts. `RETAINED_REVIEW_CANDIDATE` is a review pattern, not confirmed fraud; below-threshold is not no fraud. Original full-source counts/MATCH stay unavailable for unverified real coverage. Raw accounts/source locators/plans/proofs/private policy stay out of console/Git. Existing `review-candidates.json` supplies private queryable locators only for qualified comparisons.

No migration, role/lev/ledger/receipt/queue reset, service restart, account verification, scoring, dispatch or blocking is part of this preparation. Local Windows native API/adapted publisher checks and Linux cross-builds do not establish actual target/Linux ownership execution. Retain all failures and earlier packets. Policy/config expiry or proof/source drift must be resolved through the existing reviewed contracts, without widening scope or relaxing validation.
