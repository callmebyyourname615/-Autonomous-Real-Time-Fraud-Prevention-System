# MariaDB30: private read-only transaction TSV package

The owner selected original MariaDB instead of PostgreSQL transaction mirrors and authorized30 completed days. The supplied `lmps_schema.sql` declares database `lmps`, MariaDB11.1.2, four InnoDB partitioned source tables, exact `DECIMAL(24,2)` and source primary key `(id,requesttime)`. The owner states the data exists100%; the exporter measures the extraction separately. No actual target row has been accessed by this implementation profile. Raw schema dump/host/definers/data/credentials are not packaged; `review-mariadb-schema.json` contains only the reviewed selected column types/key/clock contract and dump digest.

Packet32 staged successfully but owner execution stopped before source reads: EXIT1, safe diagnostic ROOT0700 / CONFIG_SCOPE_KEYS / EXPORT_ADMIN_ENV_INVALID. Preserve32 unchanged. The corrective version reuses the original sender-index exact-key parser: existing admin.env may contain unrelated keys/comments, with exactly one nonempty LMPS_OBSERVATION_ADMIN_DATABASE_URL. No shell sourcing, quote stripping or duplicate/empty-key fallback. The owner also explicitly requests entering the MariaDB password personally; this version prompts once and never reads SOURCE_DB_PASSWORD. Use the newly verified corrective packet; do not edit old staged files or existing env/key permissions/values.

Packet33 then staged with archive+11 hashes PASS at the owner-reported FTgLPY/release. Actual run1 stopped at MARIA_SOURCE_USER_INVALID before password/source query; run2 reached source authentication/schema and stopped at MARIA_ACCESS_PLAN_REVIEW_REQUIRED. Retained first-day transfer EXPLAIN is range/idx7_transfer, estimated1,916,871 rows, Using where; Using filesort. This is an estimate, not an actual transaction count. The adaptive correction keeps the same existing-index/100,000-plan guard and divides a rejected time interval into adjacent halves until it passes or reaches the finite minimum/budget; it does not disable the guard or change indexes/permissions. Preserve33 and both failed captures unchanged.

## Operator command

Use a NEW verified release directory. Preserve all older packets/releases, especially19–32. The archive/checksum path is in the delivery evidence after publication. This package builds no worker/image, installs no software/service, applies no DDL and changes no existing ownership, permissions, policy, checkpoints, leases, receipt or ACK. It reads only the existing source host/port/database/default-username metadata from `eslip-sync-worker`; it does not read the service password. No new connection profile or credentials are invented. The operator runs it manually through the existing authorized terminal; this is not an agent target operation.

```bash
# Inside the NEW extracted and archive-checksum-verified MariaDB30 packet:
sha256sum -c SHA256SUMS
sudo bash ./export-mariadb-review.sh --root /home/admin/fraud_observation --member BCEL
```

After the registered Core scope check, the script displays `MariaDB user [existing reader]:`. Press Enter for that real existing username or type the actual MariaDB username you normally use. It then displays `MariaDB password:`: type the database password personally; characters are hidden. This is separate from the Linux sudo password. The password is requested only once for the whole run, remains in process memory and each source client's environment, and is never written to SQL/TSV/log/report/argv/archive. No password flag or environment-input fallback is offered; noninteractive input or an insecure getpass fallback fails closed. Keep this command in the existing interactive server terminal. Do not paste credentials into chat.

Existing prerequisites: Python3 standard library, mariadb/mysql and psql clients, Docker access to the existing sync worker, and the current private Core root. The original root/admin.env/private/intake.json/key parents must already satisfy0700/0600 private-file requirements; retain original bytes/UID/GID/modes. Do not fix denial by broadening permissions, changing lev, editing keys/expiry, granting privileges, removing guards or making another profile. The wrapper does not start/reconfigure the sync service. Existing client TLS defaults are retained; no skip-ssl or invented CA setting is added. Actual endpoint/TLS adoption is an operator gate, not locally certified.

PostgreSQL is consulted **only for registered authorization metadata**: exact current consumer/members/mode/expiry, real key fingerprints, enabled principal and authentic producer/intake/typed witnesses, using existing admin.env/outbox-owner actor. No PostgreSQL transfer rows are collected in this MariaDB command. The registered check occurs before/after each source day; membership selected on the command line only narrows that scope. Both frommember and tomember must belong to it, with BCEL on at least one side. MariaDB SELECT permission alone is not user authorization. Cross-database checks are not an atomic distributed authorization snapshot; expiry/drift/revocation detected after a read preserves private partials and prevents TSV publication for that day.

`--end-date YYYY-MM-DD` optionally specifies the exclusive Laos date (today by default, no future date, at most60 days old). Always30 completed days; for end2026-12-23: `[2026-11-23 00:00:00,2026-12-23 00:00:00)` in UTC+7. First day also retains300 seconds of warmup before the interval. Both source clocks remain unchanged. Transfer selection explicitly uses **txtime UTC+7**; inquiry acquisition explicitly uses **requesttime UTC+7**, retaining txtime too. Inquiry rule-event semantics are not approved by this acquisition choice. Setting the client's UTC+7 session does not prove historical JDBC settings; the owner confirmed these wall-clock meanings separately.

## Actual tables and selected columns

| MariaDB table | Selected columns | Notes |
|---|---|---|
| `transfer` | `id, txtime, requesttime, reference, frommember, fromuser, fromaccount, totype, toaccount, tomember, responsetime, result, amount, ccy, isreconciled, issettled, settletime, txtype, fee, originalreference, shouldrevert, qrtype, receipt, fromchannel` | Current source projection; both PK fields plus txtime retained. |
| `transfer_hist` | Same fields except `receipt, fromchannel`, which are absent in the supplied historical schema | Separate file, not a substitute for authenticated Core revision/receipt history. |
| `inquiry` | `id, txtime, requesttime, reference, frommember, fromuser, fromaccount, totype, toaccount, tomember, responsetime, result, amount, accountccy, qrtype, fromchannel` | Raw inquiry/request evidence. `accountccy` is not assumed to be transaction currency; response codes are not approved outcomes. |
| `inquiry_hist` | Same inquiry fields except absent `fromchannel` | Separate historical copy; missing sender/member data remains explicit and cannot widen authorization. |

Source-row identity for extraction is `(source_table,id,requesttime)`, with txtime also retained. It is NOT the PostgreSQL `(id,txtime)` contract and not a verified economic attempt. Do not merge/deduplicate current/history rows or retries by reference. Overlap/archive semantics require analysis, not a silent UNION DISTINCT. Personal phone/location/name, freeform purpose and derived request date are deliberately outside this initial extraction. Raw QR/toaccount does not verify receiver identity; terminal/channel/device meanings are not invented.

Every TSV also includes `source_table` and `null_fields_json`. Source values are transported as JSON strings/NULL then written using CSV-aware TAB quoting. Exact decimal strings, leading zeros, literal backslashes/NULL-like text, TAB/newline/quotes and true NULL remain distinguishable. A raw invalid canonical source value stays raw; no Core admission, relaxed decoder, sanitization or row skipping is performed. Canonical rejection and original evaluator/receipt guards remain authoritative. Use a CSV-aware TSV reader and import columns as TEXT, not spreadsheet numeric/formula auto-detection.

The owner's1,000–200,000,000 LAK analytical band is recorded without filtering. All authorized amounts/currencies/results/reversals stay in the extract. No float/FX conversion, bank-limit claim, financial finality or approved monetary-unit mapping is inferred. DECIMAL24,2 is source storage precision, not a bank-approved minor-unit meaning.

## Access-path and resource bounds

Runtime metadata must match the reviewed selected column types, exact identity charset, InnoDB engine, `(id,requesttime)` primary key and a pre-existing leading index on the acquisition clock. Missing/mismatched schema stops; absent fields are never fabricated. Catalog/query failures preserve evidence. No migration, force-index hint, index creation, statistics update, grant, FILE privilege or server-side OUTFILE is used.

Each selected table/time interval receives bounded EXPLAIN before source rows. A missing key/full scan/unsupported plan or estimate above100,000 rejects that interval. Only that fixed plan-rejection code triggers subdivision: split into two adjacent half-open ranges, read the earlier range first, and keep the rejected plan evidence. All active tables must pass the unchanged guard before reading an accepted range. Other SQL/permission/timeout/transport errors fail immediately. There are at most255 plan windows/day and a1-second minimum interval; a still-unsafe dense/simultaneous interval or exhausted budget stops for real review, never skips data or raises the guard. Transfer filtering always remains on txtime; no guessed requesttime constraint or partition omission is added to hide late rows.

Estimates are engineering guards, not approved headroom or proof of runtime capacity. Every source statement still has5-second max_statement_time,1-second metadata/row lock timeouts, and a12-second client lifetime including connection; disconnect rolls back a READ ONLY transaction. If small intervals still cannot use the existing path, stop for actual owner/DBA review rather than raising bounds or changing indexes/permissions. No target resource facts are invented. Initial source metadata is read-only and bounded too.

Within each accepted interval, all active uncapped tables share one REPEATABLE READ / WITH CONSISTENT SNAPSHOT / READ ONLY transaction. Different intervals, including those in the same day, have different snapshots. This is neither a whole-day nor30-day point-in-time backup; whole-day sourceSnapshot is explicitly NULL/UNAVAILABLE. Each private window.json retains its exact bounds, actual source timestamp/timezone, active tables and cumulative row counts, alongside raw transport and Core before/after scope witnesses. Source rows are checked against the exact interval and approved member pair before appending to the daily transport. Source changes between snapshots remain a coverage limitation; no economic deduplication or as-known historical reconstruction is invented.

Client/table ordering is `(acquisition_clock,id,requesttime)`. The same10,001-row allowance applies to each table across the ENTIRE day, not per slice: each query gets only the remaining allowance. Reaching10,001 is explicitly truncated, stops further reads of that table/day, and records any pending ranges; every returned row and lookahead is retained. A capped day is never full coverage. Time slices otherwise cover the requested interval without gaps/overlap, including only the first day's300-second warmup. Byte monitoring remains32 MiB/file and256 MiB logical total including retained aliases/transport files; it is not a filesystem quota. Any overrun fails without claiming a complete extract. Actual target duration is unknown and depends on source plans/rows; source progress is printed after each verified interval.

## Outputs, errors and safe return

New files are under `/home/admin/fraud_observation/mariadb-review30.<random>/`, mode0700/0600 without transferring old config/key ownership. Each day has four TSV files, private raw transport/SQL/stderr, digest evidence and `day.json`. Exclusive private publication retains `.partial` aliases. Every row returned by each bounded SELECT is retained; authorization intentionally excludes foreign or unidentifiable member pairs. Source-history completeness still requires retention/archive/late-update and scope reconciliation even without a cap.

Only a successful30-day run publishes `manifest.json` and `safe-summary.json`. The summary contains row counts, empty/truncated dates and nonempty-field counts, no accounts/QR/passwords/raw references. This can show data availability for a descriptive review; it cannot certify fraud precision or all42 rules. Return **only safe-summary.json, fixed status/exit code and the private path**. Keep all raw data on the server; no chat/Git/raw public upload.

Failure retains `failure.json`, verified previous days and all private partials/logs. No automatic retries/resume/cleanup/overwrite. Stop on the first missing prerequisite, invalid plan, drift/expiry/revocation, SQL timeout, size overflow, malformed transport or scope failure. Correct the approved prerequisite separately and use a fresh output directory. Keep the failed evidence. A missing manifest or any truncation is not a complete30-day dataset. Partial/rejected data is never treated as absence of fraud.

Next: inspect actual safe availability/coverage, then analyze private records to propose review-only trial thresholds and item evidence. A21-day draft /9-day later holdout is a proposal, not a validated accuracy promise. R002/R014 remain original60s/300s exact-sender rules with pinned txtime clock and original canonical/history gates. Other42 requested rules require their original implementations and verified dependencies; blacklist/cases R001/R009-R013 are excluded by the owner. Receiver mappings, final status/refund meanings, device/authentication feeds, fraud labels, limits and long-history facts remain UNAVAILABLE until supplied/verified. POLICY=NONE; scoring, dispatch, blocking and productionReady remain disabled.

## Packet35: Paged resumable 30-day TSV export + offline TSV analyzer & rule drafter

Packet34 ran on app01 (`mariadb-review30.mwgvor6s`) and verified 6 days (`2026-11-23..28`) before stopping at `MARIA_EXPORT_BYTE_LIMIT` (256 MiB) with all 6 days `truncated=true` under the 10k/table/day cap. Packet35 adds two standalone, read-only scripts while preserving `export-mariadb-review.py` byte-for-byte:

1. **`export-mariadb-paged.sh` / `export-mariadb-paged.py` (`lmps-private-mariadb-paged-tsv-v1`)**:
   - Removes the 10k/day and 256 MiB limits using exact keyset `(clock, id, requesttime)` pagination (`--page-rows 5000`, `<=30 MiB` per `.page-NNNN.tsv` file) and an operator-supplied `--max-total-gb` budget (default `20` GiB, leaving `>=5 GiB` disk headroom, inode-deduplicated).
   - Retains all original guards: existing `eslip-sync-worker` endpoint metadata, interactive hidden MariaDB login once, PostgreSQL registered scope checks before/after every page, `EXPLAIN` plan review (`<=100k` rows, key required) with per-table adaptive binary clock splitting, 5s statement / 1s lock / 12s client limits, and `REPEATABLE READ READ ONLY`.
   - Durable `--resume <output_dir>`: verifies existing day/page SHA-256 receipts, quarantines leftover interrupted partials without deletion, and resumes cleanly from the exact last verified keyset cursor with zero gaps or duplicates.
2. **`analyze-mariadb-tsv.sh` / `analyze-mariadb-tsv.py` (`lmps-mariadb-tsv-analysis-v1`)**:
   - Streams exported TSVs day-by-day (bounded RAM, supports both Packet34 and Packet35 layouts), verifies page SHA-256 checksums, deduplicates `transfer`/`transfer_hist` and `inquiry`/`inquiry_hist` overlaps analytically, and splits chronologically into Draft (21d) vs Holdout (9d).
   - Sweeps alert burden across `R002` (60s), `R014` (300s), `CAND-AMT-5M`, `CAND-FANOUT-5M`, `CAND-FANOUT-60M`, `CAND-FANIN-60M`, `CAND-INQ-PROBE-5M`, `CAND-FAIL-BURST-5M`, and `CAND-NIGHT-HIGHVAL`.
   - Emits zero-PII `safe-analysis-summary.md`, `safe-analysis-report.json`, and review-only `candidate-rule-drafts.json` (including an unapproved `lmps-r002-r014-policy-request-v1` template).

```bash
# 1. Full paged 30-day export (interactive MariaDB password prompted once):
sha256sum -c SHA256SUMS
sudo bash ./export-mariadb-paged.sh --root /home/admin/fraud_observation --member BCEL --max-total-gb 20

# 2. If interrupted, resume cleanly from the last verified page receipt:
sudo bash ./export-mariadb-paged.sh --root /home/admin/fraud_observation --member BCEL --max-total-gb 20 \
  --resume /home/admin/fraud_observation/mariadb-paged30.<id>

# 3. Analyze the exported TSV directory (works on Packet35 or Packet34 outputs):
sudo bash ./analyze-mariadb-tsv.sh --export-dir /home/admin/fraud_observation/mariadb-paged30.<id>
```

Keep raw TSVs and private logs on the server. Return only `safe-analysis-summary.md`, `safe-analysis-report.json`, and `candidate-rule-drafts.json` (zero PII) to finalize candidate rule thresholds before any activation.
