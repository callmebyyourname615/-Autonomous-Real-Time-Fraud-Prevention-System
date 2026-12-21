# EMVCo source facts and bounded source profiling

Batch16 is retained as failed evidence: its actual worker contains CRLF baseline SQL and fails the unchanged canonical-LF target guard. Replacement builds require a fresh clone, the existing build-input guard and verification of the actual packaged worker's canonical SQL bytes. A locally compatible CRLF-created schema does not prove compatibility with the original target. No migration, ledger/configuration edit or service restart is needed for this build correction. A replacement target profile remains unverified until the operator supplies a successful run.

This packet adds two explicit, nonactivating actions to the existing fraud-worker. It does not apply SQL, replace the deployed image or change any producer, receipt, token, queue, tuning or policy state. All target operations remain manual. Run metadata discovery first on the existing approved connection using `psql -X -v ON_ERROR_STOP=1 -f discover-source-metadata.sql`; retain exit code and stderr privately. It reads catalog metadata only, with a five-second statement budget and no source row scan. Candidate tables that are absent are reported absent. Catalog presence is not proof of source completeness, account semantics or usable inquiry/device data. Session timezone is not historical JDBC timezone.

Batch16 failed target inspection because its binary embeds CRLF baseline SQL while the original target witnesses use canonical LF. Do not retry batch16 or alter any schema ledger/guard/configuration to clear that failure. The replacement build pins embedded SQL checkout to LF and rejects stale CR-bearing inputs in the existing build entrypoint. Inspect actual packaged worker bytes as well as source/VCS provenance; locally compatible CRLF schemas do not prove canonical-LF compatibility. Only a successful operator run of the replacement can confirm target inspection. Preserve failed packet and private partial/stderr evidence. Once capture starts, command failures retain partial outputs; preflight failure can occur before an evidence directory is created.

After independent archive/checksum review, the one-shot helper collects metadata and current aggregates without replacing a managed container:

```sh
# Existing privately configured authorized PGUSER and PGPASSFILE/PGPASSWORD; do not print them.
sudo --preserve-env=PGUSER,PGPASSFILE,PGPASSWORD bash ./profile-source-facts.sh lmps-observation:source-facts-SOURCE_COMMIT
# Optional evidence-bound private basenames follow IMAGE: SCHEME.json MAPPING.json.
```

Replace SOURCE_COMMIT with the packet's exact hexadecimal source revision (shown in its verification metadata). The helper checks SHA256SUMS before Docker build, uses the existing admin.env/intake.json/key mounts, creates a fresh private evidence directory and publishes each result only after its command exits zero. A failure exits nonzero, retaining private .partial/.stderr files and any earlier completed result. Review the failure before another bounded run; never reset queues, change scope, widen grants or raise runtime deadlines to pass. Both optional declarations are explicitly empty by default, preventing accidental inherited selection. No original service is exec'd/stopped/restarted. New read-only container/image execution remains an operator action, not a deployment authorization.

Do not copy customer rows to Git or this delivery directory. No customer payload may be sent to emvqrhub.com, EMVCo, a browser service or another third party. The reference website is a behavior reference only; the backend has no network lookup or payment action.

## Current source inspection

After source/build review and separate operator approval to run the image, invoke its existing private configuration:

```sh
fraud-worker --observation-config /private/observation.json --observation-action inspect-source-readiness
```

This reuses `ReadCurrentSources`: approved member pairs, verified producer/intake/typed receipt witnesses, repeatable-read read-only transaction, latest1000 outbox IDs within one hour, five-second statement and one-second lock limits. It performs no source write, cursor advance, claim, ACK, dispatch or scoring. The output contains field-presence, QR path/diagnostic counts and the preserved50-rule/8-composite readiness catalog. It does not contain QR text, values, GUIDs, accounts, references, source IDs, per-record timestamps or amounts. The denominator is sampled source records; current-head selection is hindsight, not historical event velocity or complete coverage. Empty samples never imply readiness. A timeout or contract mismatch fails without a partial success report; rerun is read-only and deterministic for an unchanged snapshot, apart from collection clocks.

The existing Unix private-file checks are retained. Configuration/scheme/history files must be regular files with mode0600 inside0700 directories; symlink files and broader permissions are rejected. Native Windows `Execute` continues to fail closed because that existing POSIX permission contract is not implemented for Windows ACLs. The backend functions and Windows build are verified separately; no ACL bypass is introduced.

## Evidence-bound scheme declarations

Optional `LMPS_OBSERVATION_QR_SCHEMES_FILE` selects a private, closed JSON document. Every field is required; unknown/duplicate fields are rejected. Root fields: `schemaVersion="lmps-qr-schemes-v1"`, `version`, `mode`, `issuedAt`, `expiresAt`, `schemes`. Scope expires within24h and no later than the observation configuration. Each scheme requires `name`, exact scoped `fromMember`/`toMember`, `template`26–51, actual exact `gui`, private authoritative-document `evidenceSha256`, and `fields`. Each mapping has `path`, `meaning`, `namespace`; paths are that template's primitive subtag or standard62.01/62.05 for REFERENCE, or62.07 for TERMINAL_ID. Permitted meanings: RECEIVER_ALIAS, MERCHANT_ID, RECEIVER_INSTITUTION, REFERENCE, TERMINAL_ID. No sender-account or canonical-account/ownership meaning is accepted. Different matching network templates are ambiguous and do not select a receiver. A GUID is not a bank approval or an ownership credential.

The operator must check the evidence digest against the actual authoritative profile and review its semantics. A declaration is always DECLARED_FIELDS_REVIEW_REQUIRED. Missing/expired/unknown scheme documents leave scheme interpretations unavailable while standard field facts still decode. No guessed Lao/LAPNET dictionary is supplied. Standard merchant/reference/display fields remain distinct from deposit accounts. Existing `lmps-source-identity-v2`/`lmps-exact-member-account-v1` contracts and receipts are unchanged.

## Historical/current extracts and temporal profiling

Start with the metadata and approved source inventory. Larger work requires the DBA-approved analytics replica or consistent snapshot, explicit pilot windows/partitions, verified indexes/EXPLAIN and archive coverage. Begin one day, then seven, then up to90 complete days only after review. Do not run unbounded primary scans, COUNT(*), yearly exports or guessed WHERE clauses. Do not run an inferred historical extraction query against a live writer. `transfer_hist`/archive names and a statement that records exist since2022 do not prove coverage. Inventory must retain schema versions, hot and archive partition bounds, overlaps/gaps, extraction budget, source snapshot/clock, late-arrival/correction behavior and approved member scope before extraction is authorized.

The offline action consumes an already approved private NDJSON extract, at most16MiB/1000 revision envelopes. It opens no database and rejects inherited observation DB credentials:

```sh
unset LMPS_OBSERVATION_DATABASE_URL LMPS_OBSERVATION_ADMIN_DATABASE_URL
export LMPS_OBSERVATION_SOURCE_HISTORY_FILE=/private/source-history.ndjson
fraud-worker --observation-config /private/observation.json --observation-action profile-source-history
```

The first line is a closed header containing every field: `schemaVersion="lmps-source-history-ndjson-v1"`, `mode`, `view` (`SOURCE_REVISIONS_AT_KNOWLEDGE_CUTOFF` or `CURRENT_PROJECTION_HINDSIGHT`), `sourceSchemaSha256`, `provenanceSha256`, `members`, `start`, `trainingEnd`, `holdoutEnd`, `knowledgeCutoff`, `coverage="UNVERIFIED"`. Times are explicit RFC3339 instants; `start < trainingEnd < holdoutEnd <= knowledgeCutoff <= now`, with at most90days between start/holdout end. Schema/provenance hashes must be actual retained private witnesses, not placeholder zeros. Scope must match the configuration exactly. These are declared provenance witnesses, not automatic authentication or approval.

Each following line contains exactly `sourceId`, `sourceTxTime` (RFC3339 wall-component carrier, not a new timezone interpretation), `observedAt`, `payload` (complete authentic producer15 JSON). Identity is `(id,txtime)`, never reference alone. All revisions through the cutoff must retain their actual knowledge clocks; a current row cannot be assigned an invented historical knowledge time. Later corrections/reversals are distinct revisions, not extra economic payments. Same-key/same-time conflicting contents are excluded; repeating equal content or JSON whitespace changes does not inflate the source-key profile. Future revisions cannot poison earlier cutoffs. Current-projection mode suppresses temporal train/holdout proposals entirely.

Optional existing `LMPS_OBSERVATION_MAPPING_FILE` supplies explicit clock/currency scale previews. Without it, exact raw decimals remain private but temporal/currency-normalized proposals are unavailable. Operator declarations do not prove clock or financial semantics. Training snapshots use knowledge no later than trainingEnd; heldout samples use knowledge no later than holdoutEnd. Declared7/30/90-day source-record windows end at trainingEnd, are clipped to the extract start, and explicitly mark short declared histories/UNVERIFIED coverage. Source amount distributions are separated by declared currency using exact integers and nearest-rank P50/P95/P99. Heldout exceedances use the frozen training P99, with strict `>` comparison. These describe source-record burden only: no approved alert threshold, sample sufficiency policy, account profile, fraud accuracy/recall or financial flow is inferred. They cannot activate a ruleset or manufacture score100 from correlated rules.

Reports may contain aggregate currency/amount quantiles and should remain private until disclosure review; never publish a tiny cohort's amounts. Input hash, schema/provenance/mapping witnesses, bounds and missing-data limitations make local results reproducible. Restart/replay writes nothing and returns the same result for unchanged input/configuration/time-valid declarations; do not relabel this as target or point-of-decision acceptance. Source history, account identities, financial finality, effective lists, inquiry/member sources, calibration, segmentation and production policy remain explicit blockers.

For an approved existing extract on the operator host, the same reviewed image can run with no network or inherited database environment:

```sh
docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
  --env LMPS_ENV=observation-shadow \
  --env LMPS_OBSERVATION_SOURCE_HISTORY_FILE=/run/observer/source-history.ndjson \
  --mount type=bind,src=/home/admin/fraud_observation/private,dst=/run/observer,readonly \
  IMAGE -observation-config /run/observer/intake.json -observation-action profile-source-history
```

Use IMAGE from the verified packet, and redirect stdout/stderr to a fresh private evidence location with the same partial/exit-code discipline. No extract, scheme or mapping is included in the packet. Explicitly supply the existing mapping/scheme file variables only after reviewing their scopes and private evidence. Missing declarations produce unavailable previews rather than fabricated calibration. A packet/image rollback changes only which read-only tool is invoked; do not down-migrate or rewrite receipts/tokens to roll back a profiling tool.

Metadata discovery now returns actual primary-key columns and bounded index-key/direct-partition metadata, including default partitions. Index expressions/predicates and non-time partition values are not exported. Time bounds require an actual single-column date/timestamp/timestamptz range partition key; numeric-looking account/text boundaries remain hidden. Samples cap at101 indexes and501 direct children per candidate and explicitly flag truncation; deeper/archive coverage stays UNVERIFIED. The archive metadata candidate is catalog-only; archive contents are not read. Event-time unavailable/inconsistent/outside-window counts explain exclusions from private temporal proposals; never reinterpret them as final financial outcomes.
