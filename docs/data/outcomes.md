# Verified outcomes and reproducible datasets

<a id="outcomes"></a>

## Synthetic member-outcome intake — P04 fixtures

`apps/fraud-ai/intake.py` implements the proposed UTF-8 CSV contract in `Plan/MEMBER_DATA.md` for test fixtures. This is a single-writer in-memory prototype. It has no live import endpoint, no real member authentication, no durable label database and no model-promotion capability. Every export is explicitly synthetic. Real imports and P04 completion remain blocked on authority, schema agreement, datasets and review.

The harness supplies the authenticated reporting identity, approved originating-member scope and receipt time. Those values are not accepted as CSV authentication claims. Only `SIM-`/`TEST_` member namespaces, synthetic references and synthetic report IDs are accepted. Transaction fixtures have immutable IDs, exact decimal amounts, currencies and offset-aware event timestamps.

Matching requires origin member, service, reference, exact transaction time, amount and currency. Zero or multiple matches are quarantined. References preserve their leading zeros. The parser rejects malformed/duplicate headers, unsupported labels/categories, missing confirmations, invalid chronology, out-of-scope members, nondecimal/invalid amounts and incomplete rows. Raw rejected rows are not copied into error logs; quarantine entries contain only checksum, line and review status.

FRAUD, LEGITIMATE and UNKNOWN remain distinct. A decision such as BLOCK/ALLOW is not a verified label and is rejected. Mule account status is a separate source. Known outcomes require confirmation time. Bank report/confirmation times and LAPNET receipt time are preserved separately; a historical confirmation received later cannot appear in an earlier LAPNET dataset.

The import key is reporting member + report ID + revision. Identical re-delivery is idempotent. Revisions append; higher versions need the optional `correction_reason` field. Out-of-order old revisions cannot replace a newer version. UNKNOWN retraction removes a source from later datasets while older dataset cutoffs remain reproducible.

Conflicting same-revision content is quarantined and excluded from training truth. Opposite outcomes from different reporters are also excluded. A later withdrawal does not silently clear a conflict; an actual reviewer workflow is still required. Reports sharing a case link are counted as reported case groups, which do not establish statistical independence.

`quality_report(as_of)` reuses the same cutoff-aware consensus and returns aggregate counts by originating member, UTC transaction month, label and reported fraud type. LEGITIMATE and unlabeled rows have no fraud type. A confirmed FRAUD label with type UNKNOWN remains distinct from an UNKNOWN label. Disagreeing reported types are counted once under TYPE_CONFLICT; opposing outcome labels remain unresolved/unlabeled.

Reported case groups are deduplicated across the full report by reporting issuer and case reference. A case spanning months may appear in multiple cohort counts, so those counts must not be summed as independent cases. The report sets `independent_cases` to null and network independence to NOT_ASSESSED. It emits no request/report/case IDs or raw CSV. Aggregate member codes remain synthetic fixture identifiers, not a real-data anonymization guarantee.

Coverage means the supplied fixture registry with transaction occurrence at or before cutoff. The registry has no ingestion-observation timestamp, so this is not proof of actual source completeness or historical knowledge of every transaction. Quarantined rows do not become labels; quarantine-history totals are not presented as cutoff-aware because that fixture history does not retain receipt timestamps.

The [dataset-bundle utility](outcomes.md#datasets) binds confirmed cutoff snapshots, aggregate coverage, mapping version, expiry and synthetic test uses with hashes. It provides no live publication or model approval.

Run fifteen intake/quality scenarios, five dataset-bundle scenarios, five chronological-split scenarios and the baseline test (26 AI tests total):

```sh
python -m unittest discover -s apps/fraud-ai -v
```

Covered fixtures include future-label cutoff, repeated batches, missing confirmation, unknown outcomes, rule decisions rejected as labels, exact decimal/currency/member/time matching, ambiguous matches, reused references on different days, multi-transaction cases, out-of-order corrections, withdrawal, cross-reporter conflict and corrupt re-delivery. These tests do not provide real label coverage, detection metrics or permission to train/enforce a production model.

<a id="datasets"></a>

## Synthetic dataset bundles — P04.04.3 fixture implementation

`apps/fraud-ai/datasets.py` builds and verifies in-memory JSON bundles from the existing synthetic outcome intake. It does not publish to a service, register a model, create real permissions or activate enforcement. Actual dataset access/publication and Data Owner acceptance remain pending.

`make_bundle(intake, cutoff, issued_at, expires_at)` records the mapping/schema version, cutoff, issue/expiry instants, row count, synthetic label-coverage report and permitted uses. Accepted uses are exactly SYNTHETIC_REPLAY and TESTS. The dataset contains only the existing confirmed consensus rows; UNKNOWN, unresolved opposite outcomes and reports received after cutoff cannot become confirmed labels. Statistical case independence remains unassessed.

The data digest is SHA-256 over Python JSON with sorted keys, compact separators, ASCII escaping and nonfinite values disallowed. The bundle version hashes both that dataset and its manifest, binding expiry, permissions and coverage as well as rows. This is the declared fixture serialization, not a claim of a general JSON canonicalization standard. Pretty-printing the outer JSON does not change the semantic version once parsed.

Consumers call `verify_bundle(bundle, expected_version=retained_version, now=aware_datetime, use="TESTS")`. The expected version must come from a trusted retained creation record, not be accepted blindly from the received bundle. Verification checks mode/schema/mapping, exact fields, hashes, issue/cutoff/expiry chronology, permitted use, unique synthetic request IDs, known-at cutoff, confirmed labels, provenance fields and label-coverage cohorts/totals. The exact expiry instant is rejected. Future-issued or naive clocks are rejected. Additional raw fields in dataset rows or coverage are rejected, even when a fixture recomputes hashes.

Hashes provide an integrity binding. Real artifacts still require a trusted signer and an authenticated distribution channel. Operational ownership must cover expiry, revocation, storage and access. Those services and real authorization are outside this fixture module. Synthetic identifiers are not a real-data anonymization service. No account numbers or raw CSV/case IDs are generated into the bundle; synthetic request/report provenance remains for traceability.

Later intake corrections produce a new version at a later cutoff; an already built bundle is not rewritten. Tests cover deterministic versions, metadata/data tampering, rehashed invalid/future/UNKNOWN/raw rows, coverage mismatch, expiry and prohibited production use, plus immutable earlier snapshots after a correction.

```python
from datasets import make_bundle, verify_bundle

# intake and clocks come from the synthetic test harness.
bundle = make_bundle(intake, cutoff, issued_at, expires_at)
retained_version = bundle["version"]  # Retain independently before distribution.
rows = verify_bundle(bundle, expected_version=retained_version, now=issued_at, use="TESTS")
```

Run `python -m unittest discover -s apps/fraud-ai -v`. P04.04.3 stays open for approved real datasets, actual publication/access/expiry enforcement and Data Owner review. No production training or blocking approval follows from a valid synthetic bundle.

<a id="evaluation-splits"></a>

## Synthetic chronological evaluation splits — P06.01.2 fixture work

`apps/fraud-ai/splits.py` prepares reproducible outcome-row splits from the synthetic intake. It does not train, select, calibrate, register or approve a model. Actual reporting-delay distributions, usable real datasets, approved features and independent validation remain pending.

`chronological_split` requires explicit offset-aware training/validation/test boundaries and a freeze instant. Periods are nonempty and half-open, with positive feedback gaps between them. Training labels must be known by validation start; validation labels by test start; test labels by the freeze instant. A label received after its period's label cutoff is excluded even if the transaction occurred earlier. UNKNOWN and unresolved conflicting outcomes never become training labels.

Known reported case links are unioned transitively across candidate transactions, using issuer plus case reference from reports received by freeze. If a component spans periods, the latest period is retained and its earlier-period members are purged. This conservative offline curation can use case links known by freeze; those links are not injected into historical model features. Later reports/corrections after freeze do not rewrite the earlier split. Raw case references are not emitted.

The output records the schedule, cutoffs, rows, purged synthetic request IDs, case-component counts, a version digest and a test-row digest. `verify_locked_test` compares test rows with an independently retained expected digest and rejects changes. This is a local integrity check, not a model-selection access lock, authenticated registry, signature or permission workflow.

Case components are known reported links, not statistically independent cases or complete fraud networks. `independent_cases` remains null, network independence stays NOT_ASSESSED and `feature_point_in_time_validated` is false. Unseen-account/member holdouts, actual feature snapshots, bank-specific maturity delays, real prevalence and feature leakage validation are separate pending requirements. Empty/insufficient splits do not authorize model training or enforcement.

Five scenarios cover phase-specific label cutoffs, exact half-open boundaries/gaps, transitive multi-reporter case overlap, immutable freezes/test-digest rejection and invalid schedule clocks/order. Run `python -m unittest discover -s apps/fraud-ai -v`; all 26 AI tests currently pass.

Keep P06.01.2–3 and P06 DONE open until real distributions/data, feature/holdout validation and reviewer acceptance are supplied. Synthetic split checks cannot establish model quality or eligible blocking thresholds.

## CR12 — Durable outcome intake

`apps/fraud-ai/outcomes.py` connects the existing intake engine to PostgreSQL through pinned Psycopg 3.3.10. Install `requirements-ai.txt` in the selected Python environment. Migration `008_verified_outcomes.sql` creates a separate `outcome_store` schema in the owned synthetic database; startup never migrates an existing database automatically. Financial request/event/outbox records are not writable through these identities.

An administrator explicitly provisions a login belonging only to `lmps_outcomes_ingest` or `lmps_outcomes_reader`, then binds that exact login in `outcome_store.principals` to a synthetic issuer, INGEST/READER capability, approved member array and finite expiry. Do not use a group name as a login. No principal is created or enabled by the migration. Superuser/admin/bypass and additional memberships, including non-inheriting memberships, are denied. Identity comes from `session_user`, never a CSV field, session claim or command argument. Revocation/rebinding/expiry is rechecked after locks and before commit/data release.

The source connection must use literal loopback, an explicit port, database `fraud_sandbox`, a dedicated `lmps_outcomes_*` login and a password supplied through the named environment variable. These local profiles use the same explicit `sslmode=disable` loopback boundary as the existing synthetic core. This is not an approved target-environment transport or real member authentication contract. No password, raw CSV, payment signature or account field is emitted in CLI errors. The matching projection exposes only registered transaction identity/amount/time/currency and immutable decision evidence; it excludes account identifiers and signed payload bytes.

```sh
# Set LMPS_OUTCOMES_DATABASE_URL through the approved local secret mechanism first.
python apps/fraud-ai/outcomes.py ingest --source artifacts/member-report.csv
# Use a separately provisioned READER login for these commands.
python apps/fraud-ai/outcomes.py dataset --database-env LMPS_OUTCOMES_READER_DATABASE_URL --cutoff 2026-12-18T12:00:00Z
python apps/fraud-ai/outcomes.py quality --database-env LMPS_OUTCOMES_READER_DATABASE_URL --cutoff 2026-12-18T12:00:00Z
```

Successful ingestion returns JSON with `mode`, database-bound `issuer`, `source_checksum`, first `received_at` and the existing received/matched/duplicate/conflicting/quarantined counters. Receipt output occurs after commit. Exact byte re-delivery returns the same committed receipt; logically identical rows in different batches retain their original report/source provenance. Source, accepted revisions, quarantine and conflict markers commit atomically. A deferred database constraint refuses incomplete batches. Only the transaction that created a source may append its reports/quarantine/conflicts; committed batches cannot be reopened. No runtime identity can update, delete or truncate history.

Same-issuer imports serialize while matching prior revisions. Source commit and dataset snapshots share a database barrier and monotonic acceptance watermark, preventing later writes from backdating an earlier snapshot's cutoff when the clock moves backwards. The watermark is local database acceptance metadata, not an independently trusted timestamp or proof of actual bank confirmation. Reports retain separate reported/confirmed/known times, exact raw-source SHA-256 and corrections/withdrawals. Raw CSV is not stored. Conflicting reports stay unresolved; a withdrawal cannot erase an observed disagreement. Payment SUCCESS/FAILED, a rule match or case closure never becomes a fraud label.

Reader snapshots use one MVCC statement for transactions/reports/conflicts and return only the bound member scope. They include decision observation and occurrence cutoffs, reject future cutoffs and fail rather than silently truncate when bounds are exceeded. The reader may advance the internal snapshot clock but cannot write outcome reports. The returned intake object uses the existing consensus, quality-report and split rules; no second matching or label engine is introduced.

Operating bounds: 1 MiB UTF-8 CSV, 1,000 logical records per import, and 10,000 records per context/snapshot collection. Physical CSV line numbers remain valid for quoted multiline records within the byte limit. Connections have a three-second deadline, statements three seconds, locks one second, idle transactions five seconds and total transactions fifteen seconds. Busy/time-limited work rolls back and can retry using the same source bytes. These bounds are enforced limits, not an approved capacity/SLO result; real workload targets remain pending.

Failures return nonzero with a single stderr JSON `code`: `INVALID_OUTCOME_DATABASE`, `INVALID_OUTCOME_SOURCE`, `INVALID_OUTCOME_INPUT`, `OUTCOME_ACCESS_DENIED`, `OUTCOME_IDENTITY_CHANGED`, `OUTCOME_ROW_LIMIT`, `OUTCOME_SOURCE_LIMIT`, `OUTCOME_CONTEXT_LIMIT`, `OUTCOME_SNAPSHOT_LIMIT`, `INVALID_OUTCOME_CUTOFF`, `FUTURE_OUTCOME_CUTOFF`, `INCOMPLETE_OUTCOME_SNAPSHOT`, `OUTCOME_REVISION_CONFLICT`, `OUTCOME_SOURCE_CONFLICT`, `OUTCOME_BUSY` or `OUTCOME_UNAVAILABLE`. Library callers receive the underlying structured exception; the CLI sanitizes database details. Existing HTTP contracts and frontend behavior are unchanged.

Direct execution against the existing real-process signed core and owned PostgreSQL 18.7 verified exact retry, opposing issuers, corrections, withdrawal, historical cutoffs, quarantine, eight concurrent retries, privileged/revoked identity denial, incomplete-batch rollback and database restart. Follow-up direct execution also verified actual process loss before commit and after commit/before acknowledgment, exact retry after both, committed-batch denial and 1,000-row acceptance/1,001-row rejection. Financial request rows stayed byte-for-byte unchanged. Evidence is retained under ignored `artifacts/cr12-runtime-final.log`; these are direct runtime traces using existing checks, not a new checked-in test suite. CLI verification and the full existing backend matrix are recorded in the current Plan handoff before closure.

A scope-change runtime trace reproduced and corrected historical access through issuer identity after member removal. Current policies require current member access for reports/conflicts and the complete original batch scope for source/quarantine metadata. The complete rerun, including CLI commands and direct SQL denial, passed in `artifacts/cr12-rebinding-fixed.log`; the full existing backend matrix reached its successful final progress stage in `artifacts/cr12-existing-backend.log`. Original phase acceptance and real-data permissions remain open.
