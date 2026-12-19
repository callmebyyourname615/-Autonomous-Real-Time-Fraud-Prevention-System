# Frozen synthetic candidate evaluation

BH14 evaluates one externally chosen signed rules catalog against an immutable signed dataset partition using the same Go worker evaluator as serving. It performs no training, threshold search or selection. VALIDATION requires a dedicated TRAINER; LOCKED_TEST requires a dedicated EVALUATOR and reads only TEST. READER, INGEST, runtime and financial identities cannot run this job. Existing SQL role/partition restrictions remain authoritative; the result is synthetic descriptive evidence, never real model quality or permission to enforce. Actual preregistration, independent appointments and one-time real locked-test assessment remain pending.

Run `python artifacts/complete-signed-release/apps/fraud-ai/evaluation.py run --request artifacts/evaluation-request.json --output artifacts/evaluation-result`. Supply only the dedicated URL via `--database-env LMPS_OUTCOMES_EVALUATOR_DATABASE_URL` (default) or the corresponding TRAINER variable. Credentials never belong in request JSON or output. The request is a closed object with these fields:

```json
{
  "schemaVersion": "synthetic-rule-evaluation-v1",
  "runId": "SIM-EVALUATION-1",
  "purpose": "LOCKED_TEST",
  "releaseBundle": "artifacts/complete-signed-release",
  "releasePublicKey": "artifacts/external-trust/release.pub",
  "releaseManifestSha256": "REPLACE_WITH_RETAINED_RELEASE_MANIFEST_SHA256",
  "datasetVersion": "REPLACE_WITH_RETAINED_DATASET_SHA256",
  "datasetPublicKey": "artifacts/external-trust/dataset.pub",
  "candidate": "artifacts/candidate/rules.json",
  "candidateSignature": "artifacts/candidate/rules.sig",
  "candidatePublicKey": "artifacts/external-trust/rules.pub",
  "resultPrivateKey": "artifacts/external-trust/result.key",
  "resultPublicKey": "artifacts/external-trust/result.pub",
  "expiresAt": "2026-12-19T18:00:00Z"
}
```

Replace all illustrative paths, witnesses and dates explicitly. The complete signed release must declare synthetic-rule-evaluation-v1. Run creation requires the actual packaged module; source copies cannot claim the signed producer. Outputs and signature staging stay under the calling workspace artifacts directory, outside the immutable application bundle. Release verification pins the actual packaged worker and source commit/dirty status. The candidate is copied into private staging, verified by the packaged Go scorer and retained with its exact signature and public-key bytes. Embedded candidate trust is anchored by the independently retained external result key and manifest witness; it does not establish managed signing or actual Risk approval. Empty partitions submit an explicit empty array for artifact verification and report insufficient data without fabricated observations. Missing context stays unavailable; the original nine feature positions remain unchanged.

Inputs are capped at 10,000 frozen rows and 256 rows/1 MiB per Go call. A 120-second scoring/publication budget, 30-second maximum child deadline, existing SQL deadlines and a 16 MiB result limit apply. The Go child receives only fixed OS path/temp variables and LMPS_ENV=local; it receives no database, payment, connector, outbox or signing-key credentials. It cannot mutate payments. Source scope is reauthorized before reading and again after scoring/signing; the immutable signed partition is reread before publication. Revoked/rebound/expired principals and expired datasets/candidates fail without a completed result. Jobs in one output parent serialize using the existing process-released operation lock.

result.json retains ordered synthetic request IDs, cohorts, original feature clocks, verified labels, decimal LAK amounts and candidate status/score/known score/wouldAction. It excludes account/receiver identifiers and raw reports/signatures/credentials. Outcomes and financial/case states are never scoring inputs. Repeating identical frozen data/candidate/runtime produces identical result bytes and resultSha256; manifest publication clocks and signatures are separate provenance. The report records exact dataset partition/public-key hashes, candidate identity, packaged worker hash and source commit/dirty flag.

Metrics use candidate BLOCK as positive; MONITOR is counted as non-blocking. Confusion counts and LAK values, coverage, precision, recall and value recall are reported globally and by member/service/currency/UTC month. Ratios retain exact integer numerator/denominator strings and floor basis points; a zero denominator yields null and UNDEFINED_DENOMINATOR. Metrics are conditional on available inputs, with explicit unavailable fraud/legitimate counts. Empty, missing-input or fewer-than-20-per-class cohorts show INSUFFICIENT_DATA; this descriptive minimum is not statistical sufficiency or an approval threshold. Even larger synthetic cohorts remain SYNTHETIC_DESCRIPTIVE_ONLY. Scores are not probabilities; real prevalence, calibration, independent-case uncertainty/intervals, PR-AUC, reporting maturity and unseen production segments are not established by this runner.

Publication reuses bounded reads, closed JSON, private fsynced files, external Ed25519 signing and no-overwrite hard-link publication with the signature last. Existing destinations are refused; caught failures remove only owned links. A crash may leave a partial destination; partial inventory never verifies, and it must be preserved for explicit recovery. No release pointer or live routing changes. Keep the returned manifestSha256 and result public key independently. Verify offline with `python apps/fraud-ai/evaluation.py verify --output artifacts/evaluation-result --public artifacts/external-trust/result.pub --expected-manifest-sha256 RETAINED_SHA256`. Verification checks complete inventory, external signature/witness, all payload/candidate proofs, expiry, closed prediction fields and recomputed metrics/cohorts. Offline proof authenticates the past local publisher, not present database authorization or real source truth.

Failures return one sanitized JSON code and nonzero exit, including INVALID_EVALUATION_PURPOSE, OUTCOME_ACCESS_DENIED, EVALUATION_OUTPUT_EXISTS, EVALUATION_FEATURE_UNAVAILABLE, EVALUATION_SCORER_REJECTED, EVALUATION_ROW_LIMIT, EVALUATION_INPUT_LIMIT, EVALUATION_OUTPUT_LIMIT, EVALUATION_RESULT_LIMIT, EVALUATION_DEADLINE, EVALUATION_AUTHORIZATION_CHANGED, EVALUATION_WITNESS_MISMATCH, EXTERNAL_EVALUATION_TRUST_REQUIRED, CANDIDATE_RULE_RELEASE_REQUIRED and shared dataset/core operation errors. Other malformed/dependency failures return EVALUATION_UNAVAILABLE. Every actual P06/CR17 review gate remains open.
