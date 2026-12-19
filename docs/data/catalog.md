# Frozen synthetic datasets

BH15 adds optional adjacent `baseline` metadata to newly built rows, preserving the original effective decision for [isolated comparison](comparison.md). It is excluded from the nine scoring inputs. Existing frozen partitions remain unchanged; missing baseline metadata remains explicitly unavailable. The closed component contains no account/recipient fields or later financial state.

CR13 connects the durable CR12 outcome snapshot to the existing bundle and chronological split engines. `apps/fraud-ai/catalog.py` publishes an immutable, signed dataset in `outcome_store`; migration `009_frozen_datasets.sql` adds its catalog and partition permissions. No model is trained or activated. Real member data, reporting-delay distributions, independent cases and validator acceptance remain pending.

The builder uses a READER principal and the same literal-loopback PostgreSQL connection and bounded snapshot as [durable outcomes](outcomes.md#cr12--durable-outcome-intake). Capture is one MVCC statement under the outcome watermark barrier. A later report cannot change a frozen cutoff. Train labels must be known by validation start, validation labels by test start and test labels by freeze. Periods are half-open and have positive feedback gaps. Existing transitive reported-case overlap purging applies. UNKNOWN, withdrawn and unresolved conflicting outcomes remain excluded; none become legitimate examples.

Each selected row carries the features already retained in its immutable Go decision. The ordered inputs are `amountLak`, `medianLak`, `attempts5m`, `attempts1m`, `attempts10m`, `attempts1h`, `attempts24h`, `distinctRecipients5m`, `attemptAmount5mLak`. Monetary values are decimal strings, preserving integer precision. Decision time, occurrence time, member/service/currency, original feature/model/policy versions, optional signed-policy digest and outcome provenance accompany the vector. Action, score, financial state, reasons, case closure and later profiles are not model inputs. Missing/incompatible evidence fails the build; legacy rows are not backfilled. Serving snapshot parity does not establish an approved real feature contract or network independence.

An operator explicitly provisions separate login-bound principals. No migration creates active principals or grants a runtime identity another role:

| Principal mode | Sole group | Dataset payload access |
|---|---|---|
| READER | `lmps_outcomes_reader` | Build and inspect TRAIN, VALIDATION, TEST and AUDIT; trusted data preparation authority |
| TRAINER | `lmps_datasets_trainer` | TRAIN and VALIDATION only |
| EVALUATOR | `lmps_datasets_evaluator` | TEST only |

All use distinct `lmps_outcomes_*` logins with finite principal expiry and synthetic member scope. Trainers/evaluators have no outcome report, raw transaction or principal-table privileges. Membership escalation, disabled/expired principals and scope changes fail closed. SQL row policies require the complete original dataset member scope and enforce dataset expiry even for direct SQL. A trusted builder necessarily sees source labels; assigning it to model selection would defeat the separation. Actual appointments and independent validation remain approval gates.

The public manifest contains schedules, scope, versions, feature order and SHA-256/length descriptors for four partitions. It contains no test labels, case groups or label-coverage distribution. AUDIT retains the captured source projection, existing bundle/quality metadata and split/purge provenance and is restricted to builders. TRAIN/VALIDATION/TEST contain only their own labeled feature rows. Empty partitions remain empty; the software never fabricates cohorts or performance results.

Canonical manifest bytes determine the dataset version and receive an Ed25519 signature through the existing `tools/sign` implementation. Keep signing keys outside Git and retain the expected version and trusted public key independently of database contents. Read requires both, validates the signature and selected partition digest, and rechecks authorization after signature verification before output. This authenticates the local builder; it does not protect against a compromised builder/signing authority. Uses remain `TESTS` and `SYNTHETIC_REPLAY`.

Example schedule file (replace the illustrative periods with an explicitly chosen synthetic interval):

```json
{
  "train_start": "2026-12-01T00:00:00Z",
  "train_end": "2026-12-05T00:00:00Z",
  "validation_start": "2026-12-06T00:00:00Z",
  "validation_end": "2026-12-10T00:00:00Z",
  "test_start": "2026-12-11T00:00:00Z",
  "test_end": "2026-12-17T00:00:00Z",
  "frozen_at": "2026-12-18T00:00:00Z",
  "expires_at": "2026-12-20T00:00:00Z"
}
```

```sh
# Set the separately provisioned READER URL through the local secret mechanism.
python apps/fraud-ai/catalog.py build --build-id SIM-DATASET-1 --schedule artifacts/schedule.json --key artifacts/dataset.key --public artifacts/dataset.pub
# Retain the returned version independently. Use TRAINER or EVALUATOR credentials below.
python apps/fraud-ai/catalog.py read --version RETAINED_SHA256 --part TRAIN --public artifacts/dataset.pub
python apps/fraud-ai/catalog.py read --database-env LMPS_OUTCOMES_EVALUATOR_DATABASE_URL --version RETAINED_SHA256 --part TEST --public artifacts/dataset.pub
```

Build returns `{"mode":"SYNTHETIC","build_id":"SIM-DATASET-1","version":"<64 lowercase hex characters>"}` after commit. A build ID binds issuer, original principal identity, schedule, expiry and trusted public-key hash. An exact retry returns the original valid receipt, including after lost acknowledgment; changed inputs require a new build ID. Publication of the manifest and all four partitions is atomic. Deferred completeness and creating-transaction checks deny partial publication and later append; immutable history denies updates/deletes and runtime roles cannot truncate it. Expired builds cannot be reused to publish a replacement under the same ID.

Read returns `version`, signed `manifest`, selected `part` and `data`. Wrong version/key, changed content, unavailable/expired scope and forbidden partitions produce no payload. Error output is a nonzero exit and one sanitized JSON `code`; it never prints SQL, passwords or key bytes. Catalog errors include `INVALID_DATASET_REQUEST`, `INVALID_DATASET_SCHEDULE`, `INVALID_DATASET_BUILD_ID`, `INVALID_DATASET_KEY`, `DATASET_BUILD_CONFLICT`, `DATASET_FEATURE_EVIDENCE_UNAVAILABLE`, `DATASET_PART_LIMIT`, `DATASET_SIGNATURE_INVALID`, `DATASET_VERSION_MISMATCH`, `DATASET_CONTENT_INVALID`, `DATASET_ACCESS_DENIED`, `DATASET_BUSY`, `DATASET_UNAVAILABLE` and the shared outcome authorization/snapshot errors. A missing, forbidden or expired version has the same access-denied response.

The existing 10,000-row per-collection snapshot and database deadlines apply; each canonical partition is capped at 64 MiB and schedule/key files at 16 KiB. Signature commands run outside the database transaction with a 30-second process deadline. A packaged `bin/sign` is used when present; source development falls back to `go run ./tools/sign`. Contended work can return BUSY under the one-second database lock budget; callers retry the same ID and schedule. These are conservative synthetic operating limits, not an approved capacity, reporting maturity or production SLO.
