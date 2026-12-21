# Source normalization and mapping review — 20261220T130803Z

This candidate implements the scoped normalization projection library and an explicit read-only inspect-mapping action. The operator helper collects source clock metadata and bounded status combinations. It does not implement or activate a live fraud detector, real rule policy, financial finality, canonical identity, notification or payment action. Keep the active typed-v2 observation consumer and ESlip services running; no migration, new grants, scope renewal, key generation or consumer replacement is needed.

## Why this review is required

Static inspection of the verified offline baseline LMPSCore.jar found an API path with result=OK, result_detail=PENDING and shouldrevert=0, plus an ERROR/zero initialization path. The inspected database response update does not persist result_detail. An API OK/zero pair alone is therefore not a global final-success rule, and these findings do not prove that the live DB stores the exact pending response. The inspected source INSERT/UPDATE uses MariaDB NOW() for txtime/requesttime/responsetime. Actual deployed JAR equivalence, application JDBC/historical timezone and bank semantics remain unverified. Read source-evidence.json and source-state-mapping.md.

## 1. Transfer, verify and run source metadata review on app01

Copy this archive and its .sha256 companion to /home/admin on 175.3.1.35. Then run:

```bash
sudo bash <<'BASH'
set -euo pipefail
mapping_release="lmps-source-normalization-20261220T130803Z"
mapping_dir="/home/admin/observation-releases/$mapping_release"
cd /home/admin
sha256sum -c "${mapping_release}.tar.gz.sha256"
mkdir -p "$mapping_dir"
tar -xzf "${mapping_release}.tar.gz" -C "$mapping_dir"
cd "$mapping_dir"
sha256sum -c SHA256SUMS
bash ./review-source.sh
BASH
```

This requires the already installed mariadb/mysql and psql clients. It installs nothing. Source credentials come privately from the existing sync worker's SOURCE_DB_* environment and use its SELECT-only account; target credentials are read privately from TARGET_DB_*. No password/key/environment output or password command-line argument. Session timeout settings are connection-local; both database transactions are read-only.

The first result is MariaDB clock metadata for a newly opened client. This is not proof of the application's JDBC session or historical timezone. The target query examines at most the latest 1000 outbox event IDs, filtered by the current enabled/unexpired lmps_observer member scope and last hour; it prints at most 50 aggregate groups. Public inspected result codes are allowlisted; unknown raw messages are OTHER. Source event IDs are sampling order only, not a commit cursor or transaction count. Missing output/zero samples must not be interpreted as success. Send only the metadata output, never raw accounts/QR/reference/result messages, environments or keys.

## 2. Optional projection coverage preview

The source-clock/status review above needs no image build. To exercise the new projection coverage command separately, use the same extracted directory:

```bash
sudo docker build -t lmps-observation:mappingreview-20261220T130803Z .
sudo docker run --rm --network host --read-only \
  --cap-drop ALL --security-opt no-new-privileges \
  --env-file /home/admin/fraud_observation/admin.env \
  --mount type=bind,src=/home/admin/fraud_observation/private,dst=/run/observer,readonly \
  lmps-observation:mappingreview-20261220T130803Z \
  -observation-config /run/observer/intake.json \
  -observation-action inspect-mapping
```

Without a mapping file the report is expected to show mappingVersion=UNMAPPED, proposed UNKNOWN counts, coreStatus=BLOCKED and score=null. CHECKS_PASSED means the bounded inspection completed, not that fraud scoring, bank finality or account identity was verified. The existing source scope expires 2026-12-20T19:06:16Z (21 December 02:06:16 +07); this package does not renew it.

No production mapping is included or inferred. Only after actual contract review, an optional private mapping document can be selected for this preview using LMPS_OBSERVATION_MAPPING_FILE and the existing read-only private mount. Its schema, strict scope/expiry/privacy/decimal/time constraints are in source-state-mapping.md. A loaded file and proposed SUCCESS are not bank approval or a stored financial verdict. Every preview remains blocked from real scoring because canonical accounts and a real adapter/ruleset are absent. The existing synthetic evaluator is not repurposed through fake SIM member/account values.

## Preservation and evidence

Runtime run ignores the preview mapping environment, retains UNKNOWN/UNMAPPED financial facts and uses the same typed-v2 SQL. No applied SQL, ingestion/token/key behavior, role grant, source checkpoint, prior receipt/alias or quarantine replay changes. Existing inspect-identifiers output is preserved. New inspect-mapping reuses its read-only five-second statement/one-second lock budget and 100 accepted/100 quarantined 24-hour scoped sample. Reports contain only approved member codes and fixed status/availability/blocker counters; no actual amount, normalized per-row timestamp, account, QR, reference, token or unknown result text.

Go1.26.12 build/vet/static Linux amd64 build, 39 disposable assertion cases and 35 native PostgreSQL18.3 checks passed. Native checks consumed 110 events unchanged, proved no runtime activation, null score even for explicit proposed mappings, exact unchanged 16-table snapshots, compatibility of the old identifier action, privacy and scope/file/role/expiry denial. The operator shell syntax and PostgreSQL current-principal/privacy/revocation query passed locally. The actual source MariaDB timezone query, target preview, real business mapping, account verification, adapter/rules/model, capacity and HA remain unverified. No automated suite or fixture was added. This is a candidate from the current dirty workspace, not a clean production release attestation.
