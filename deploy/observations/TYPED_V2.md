# Typed observation v2 upgrade — 20261220T123804Z

This candidate retains missing identities explicitly and keeps QR representations separate from account aliases. It does not certify accounts, map financial outcomes, replay quarantine, backfill history, score, notify or dispatch payments.

The operator's active consumer is the previous SI01 release. This candidate has not been executed on the target. Read the packaged schema-002-review.sql and runtime-report.json before running the upgrade. The existing approved scope expires at 2026-12-20T19:06:16Z (21 December 02:06:16 +07); no renewal is performed. An expired/private or revoked unchanged configuration must be resolved explicitly, with the existing keys retained, before proceeding.

## Changes and evidence

- New private migration 2 preserves applied migration 1 and producer migration 15 checksums. It makes only fraud_ingest.observations.sender/receiver nullable, adds a nullable worker heartbeat identity_version marker, and creates daily UTC immutable identity_observations metadata and a receipt foreign key. There is no ESlip transfer/partition/checkpoint schema change or table copy.
- Missing null/empty source identities have no fabricated UUID/token. New declared QR receivers have receiver=NULL and no account alias. Present non-QR representations retain exact source token/key continuity and remain unverified. Both financial and identity mappings stay UNKNOWN/UNMAPPED. No fromuser/member/settlement-account fallback.
- Existing receipts/aliases/keys and source snapshots are not rewritten. V1 receipts remain legacy unverified history without retroactive typed metadata. Existing quarantine is retained and is not automatically replayed, including older missing-account events. Control-containing QR stays rejected; tag-59 observations do not authorize stripping characters.
- Old runtimes are fenced after migration. Keep the old image/container for reference, but it cannot serve as a v2 rollback runtime. New status requires fresh version-2 heartbeat evidence; a retained old READY heartbeat is insufficient.
- Go1.26.12 full build/vet/static Linux amd64 build, 24 assertion cases and 85 native PostgreSQL18.3 checks passed. Populated/fresh migration used a nonsuperuser owner. Prior columns/counts in 14 tables were preserved; atomic receipt/metadata/ACK, two workers, NULL/QR handling, validation, storage rollback, old-client fencing, stale READY, scope/guard/checksum denials and restart passed. Target PostgreSQL18.6/Docker, capacity/HA/recovery and actual bank mapping remain unverified.

## 1. Transfer and build on app01

Copy this archive and its .sha256 companion to /home/admin on 175.3.1.35. Keep the original ESlip API, sync worker, archive worker and HAProxy/Patroni services running throughout this upgrade.

```bash
sudo bash <<'BASH'
set -euo pipefail
typed_release="lmps-observation-typedv2-20261220T123804Z"
typed_dir="/home/admin/observation-releases/$typed_release"
cd /home/admin
sha256sum -c "${typed_release}.tar.gz.sha256"
mkdir -p "$typed_dir"
tar -xzf "${typed_release}.tar.gz" -C "$typed_dir"
cd "$typed_dir"
sha256sum -c SHA256SUMS
docker build -t lmps-observation:typedv2-20261220T123804Z .
BASH
```

## 2. Preserve and stop only the observation consumer

These image tags are pointers, not a database backup or database copy. Preserve the existing server-managed private directory, admin.env and runtime.env; do not print their contents, regenerate keys or pass the admin environment into the running consumer.

```bash
sudo bash <<'BASH'
set -euo pipefail
typed_prior_id="$(docker inspect --format '{{.Image}}' lmps-observation-consumer)"
docker image tag "$typed_prior_id" lmps-observation:before-typedv2-20261220T123804Z
docker stop --time 45 lmps-observation-consumer
BASH
```

## 3. Explicitly migrate, then configure

The two administrative actions below are intentional database writes. They are not the previous read-only inspection. The valid existing source index is verified and reused. Private DDL has a two-second lock/30-second statement budget and is transactional. Continue to startup only if both actions return CHECKS_PASSED. A nonzero command stops this block.

```bash
sudo bash <<'BASH'
set -euo pipefail
for typed_action in migrate configure; do
  docker run --rm --network host --read-only \
    --cap-drop ALL --security-opt no-new-privileges \
    --env-file /home/admin/fraud_observation/admin.env \
    --mount type=bind,src=/home/admin/fraud_observation/private,dst=/run/observer,readonly \
    lmps-observation:typedv2-20261220T123804Z \
    -observation-config /run/observer/intake.json \
    -observation-action "$typed_action"
done
BASH
```

Do not run the review SQL directly; the runner verifies hashes, source-index witness, migration lock/ledger and commits both schema/ledger together. No synthetic core migrations 001-016 are used. Do not drop/rebuild the source index or reset processed/quarantined flags to advance this upgrade.

## 4. Start the typed consumer with runtime credentials only

The stopped original container is retained under a distinct name. The following uses the existing restricted login/config/key/member scope and the HAProxy writer at 127.0.0.1:5432. It opens no public port.

```bash
sudo bash <<'BASH'
set -euo pipefail
docker rename lmps-observation-consumer lmps-observation-consumer-before-typedv2-20261220T123804Z
docker run -d --name lmps-observation-consumer \
  --restart on-failure:3 --network host --read-only \
  --cap-drop ALL --security-opt no-new-privileges \
  --log-opt max-size=10m --log-opt max-file=3 \
  --env-file /home/admin/fraud_observation/runtime.env \
  --mount type=bind,src=/home/admin/fraud_observation/private,dst=/run/observer,readonly \
  lmps-observation:typedv2-20261220T123804Z \
  -observation-config /run/observer/intake.json \
  -observation-action run
BASH
```

## 5. Verify the new runtime

After the first processing/heartbeat cycle, run:

```bash
sudo docker run --rm --network host --read-only \
  --cap-drop ALL --security-opt no-new-privileges \
  --env-file /home/admin/fraud_observation/runtime.env \
  --mount type=bind,src=/home/admin/fraud_observation/private,dst=/run/observer,readonly \
  lmps-observation:typedv2-20261220T123804Z \
  -observation-config /run/observer/intake.json \
  -observation-action check
```

Expected: CHECKS_PASSED, runtime.intakeReady=true, identityVersion=2, runtimeIdentityVersion=2, identityGuardsEnabled=true, sourceGuardsEnabled=true and matching base/typed/producer hashes. productionReady/scoringEnabled remain false. The initial WORKER_NOT_READY result is expected until a fresh v2 READY heartbeat; retained v1 READY alone never passes this check. Do not equate accepted/retried cumulative counters with unique transactions or a complete queue audit.

Then obtain a bounded recent receipt/typed-metadata/ACK/digest/decimal/null-identity audit plus original ESlip API/source readiness/checkpoint continuity. Do not print source accounts, QR payloads, full Docker/Compose configuration, private environments or keys. The current release provides no automatic historical repair/replay or fraud scoring activation.

## Failure handling

- If migration fails, inspect the actual private ledger before choosing the next action. A transaction failure before commit rolls back private schema changes; an uncertain commit must be resolved, not guessed. Preserve all data, source events and the stopped original container.
- Once migration 2 has committed, old actor/accept/insert paths are fenced. Do not drop metadata, restore a stale database or change checksums/guards to restart an old consumer. Leave ESlip sync running, stop a failed new observer and repair forward from the retained ledger/evidence.
- The source queue can grow while the observation consumer is stopped; capacity, retention and recovery budgets remain operator responsibilities. Existing archive behavior does not automatically cover fraud_ingest/fraud_core. Scope expiry remains explicit and is not an unattended permanent activation.
