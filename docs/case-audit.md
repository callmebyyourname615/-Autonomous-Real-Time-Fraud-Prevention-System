# Signed synthetic case-history exports

P08.01.3 now has a local audit-export fixture. It reuses the existing Ed25519 `tools/sign` command and `scripts/release.py` signature helper; no cryptographic dependency or administrative HTTP endpoint is added. It cannot publish staff messages, modify payments, promote labels/models or enable enforcement.

## Source identity and scope

`case_lab.export_case(case_id)` derives its synthetic actor/member/role/expiry from the authenticated database login. It obtains the same scoped snapshot as `read_case`, then rechecks that the binding has not changed or expired. Missing/expired actors fail with `42501 ACCESS_DENIED`; missing or other-member cases fail with `P0002 NOT_FOUND`. The existing read-capable fixture roles can export their member's cases. Actual operator export permissions and SSO/delegation remain pending.

The envelope contains exactly `exportedBy`, `authorizationExpiresAt` and `case`. The case includes its current revision and complete before/after history. The signing process trusts this already authenticated source envelope; the local file-signing command is not an identity provider. Do not expose it to client-supplied actor objects or arbitrary user uploads.

## Export and witness

`scripts/case_audit.py` creates a new bundle under ignored `artifacts/`, without overwriting existing exports. It contains:

| File | Binding |
|---|---|
| `audit.json` | Strict synthetic envelope and complete case history |
| `manifest.json` | Schema/mode/test-use, member, case ID, revision, creation/expiry and payload SHA-256 |
| `manifest.sig` | Detached Ed25519 signature using an externally supplied local test key |

Creation returns the SHA-256 of the exact manifest bytes. Retain this expected digest separately from the mutable bundle and database. Verification requires that retained digest, an independently trusted public key and the expected member/case scope. A correctly signed older export cannot substitute for the retained version. Replacing the digest along with the export would remove that protection; the fixture does not supply independent managed custody or WORM storage.

The artifact cannot outlive its source authorization, and verification accepts `createdAt <= now < expiresAt`. Creation rejects already-expired source authorization. Offline verification does not discover a later revocation before the recorded expiry; an online revocation policy remains pending. The verifier checks hashes/signature, explicit scope/test-use, sequential complete history, before/after continuity, agreement with the current snapshot, valid synthetic identifiers/clocks and a 50-reference maximum. It rejects unknown/raw fields, duplicate JSON fields, nonfinite numbers, future events, unexpected files, embedded trust keys and symlinked bundle files. Payloads are limited to 1 MiB, manifests to 64 KiB and detached signatures to 512 bytes.

These checks preserve and validate the recorded snapshot. They do not independently re-prove every historical actor's role, the truth of evidence, or an administrator's behavior before the first trusted witness. Revision order is authoritative; database wall-clock timestamps need not be monotonically increasing.

## Local commands

Use only an envelope from the authorized synthetic fixture and a separately generated local test key:

```sh
python -m scripts.case_audit create --bundle artifacts/case-export --key artifacts/audit-test.key --member SIM-BANK-A --case-id SIM-CASE-1 --input artifacts/authorized-envelope.json --expires-at FUTURE_UTC_TIMESTAMP
python -m scripts.case_audit verify --bundle artifacts/case-export --key artifacts/audit-test.pub --member SIM-BANK-A --case-id SIM-CASE-1 --expected-manifest-sha256 RETAINED_SHA256_FROM_TRUSTED_WITNESS
```

Replace the timestamp with UTC milliseconds, such as `2026-12-17T23:30:00.000Z`, within the envelope's authorization. The retained digest must come from the trusted creation/witness process, not be recomputed from an untrusted replacement. CLI validation/signing failures return a nonzero exit status and no successful witness. An incomplete directory after a signer failure is not a valid export.

## Verification and remaining gates

```sh
python -m unittest discover -s tests -p test_case_audit.py -v
```

Seven tests passed with actual generated keys/signatures: round trip/no overwrite, changed bytes/wrong key/scope, correctly signed older-history substitution, expiry boundaries, raw/invalid/incomplete/reordered/future history, re-signed raw fields/duplicate manifests and missing-signer/file/trust limits. Ruff initially rejected multi-statement test lines; formatting was corrected and Ruff passed. The native cases scenario also passed authorized database export/sign/verify, expired/unbound/cross-member denial and unchanged stored history. The main backend runner automatically discovers these seven tests.

P08.01.3 remains open for real operator identity, durable permission-change audit, managed signing and anchor custody, WORM/retention/legal holds and Security/Operations acceptance. A local test signature is not production approval. See [case storage](case-storage.md) for database grants and [release signing](releases.md) for the reused tool.
