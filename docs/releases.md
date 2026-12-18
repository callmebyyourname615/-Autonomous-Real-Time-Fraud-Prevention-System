# Signed synthetic backend releases

`scripts/release.py create` rebuilds the gateway, worker, API JavaScript, synthetic features and baseline data directly into a new bundle directory. It never copies existing `bin/`, API `dist/` or replay outputs. This excludes stale JavaScript left by removed source files. The shared backend builder supports an output directory; its normal development commands retain their existing behavior. No frontend is built or modified.

New manifests use schema version 2. They record the Git commit and dirty status, SHA-256 per file, npm's CycloneDX SBOM, Go binary inventories and CycloneDX inventories derived from each binary's actual build metadata. The bundle includes the package lock and API package metadata. Verification checks both Go binaries' embedded VCS revision/modified status against the manifest, their exact module/standard-library/hash inventories, and the API component and direct locked runtime dependencies in npm's SBOM. Missing required artifacts are rejected even when the shortened manifest has a valid signature. Feature, model, policy and synthetic mode bindings must match the supported versions.

Supply `--expected-commit` with a full 40-character lowercase SHA for exact clean-source evidence. Creation rejects dirty source, a different HEAD or an invalid SHA before making the bundle; it also refuses to sign if the source commit/clean status changes during the build. Verification rejects dirty, stale or legacy bundles against this expectation. Always check that the selected commit passed hosted CI separately: this flag does not query CI or authenticate a reviewer.

Schema-1 bundles remain readable for historical synthetic verification/rollback. They lack the new rebuild guarantees and cannot pass `--expected-commit`, even if they claim the expected commit and `dirty: false`. Without the flag, dirty development builds remain explicitly labeled and verifiable as synthetic evidence.

Key generation uses Ed25519 PKCS#8 private-key PEM and PKIX public-key PEM, so standard tooling and secret scanners recognize the key files. Detached signatures are base64. Keys are created with restrictive file permissions and never overwritten.

Use a separate local test key outside the release bundle:

```sh
# Install the locked dependencies and select the pinned runtimes first.
# The tracked source tree must be clean. Replace VERIFIED_COMMIT_SHA below
# with the exact delivered commit whose hosted checks passed.
git status --short
go run ./tools/sign --mode keygen --key artifacts/release-test.key --public artifacts/release-test.pub
python scripts/release.py create --bundle artifacts/releases/demo-1 --key artifacts/release-test.key --expected-commit VERIFIED_COMMIT_SHA
python scripts/release.py verify --bundle artifacts/releases/demo-1 --key artifacts/release-test.pub --expected-commit VERIFIED_COMMIT_SHA
python -c "from pathlib import Path; from scripts.release import digest; print(digest(Path('artifacts/releases/demo-1/manifest.json')))"
```

Create the ignored `artifacts/` parent if needed before key generation. Retain the displayed manifest digest and trusted public key outside the bundle, independently of any candidate replacement. Never put the private signing key inside the bundle or Git. A failed build can leave an unsigned candidate for inspection; use a new output path on retry. Existing bundles are never overwritten. A readiness report can bind this retained digest and the current authoritative Plan; it still returns NO_GO.

The manifest's detached Ed25519 signature is verified using an externally supplied trusted key. Verification rejects changed files, extra files, path escapes, embedded trust keys and unsupported feature/model/policy/mode bindings. The trusted local builder/signing process supplies the API/model provenance; this is not an independent source-to-binary reproducibility proof or protection against a compromised signer. These bundles inventory the synthetic backend outputs and are not self-contained production runtime packages.

The optional `activate` command, including `--expected-commit`, verifies first and atomically replaces only the ignored `artifacts/active-release.json` simulation pointer. It cannot route a payment, deploy a process, modify a database or enable enforcement. Re-activating a previously verified bundle demonstrates local pointer rollback. The running applications do not consume this pointer. No activation is needed for artifact verification.

`tests/test_release.py` covers real rebuild/signature/SBOM production, stale JavaScript exclusion, signed stale revision/dirty claims, incomplete inventories, changed Go/API SBOMs, legacy/dirty/wrong-commit denial, source-change refusal, artifact tampering, incompatible bindings, embedded trust, path traversal, failed-pointer preservation and data-preserving local rollback. `tools/sign/main_test.go` checks changed manifest bytes, a different trust key, malformed signatures and key overwrite refusal. These drills are local engineering evidence; P02.03.3 still requires actual UAT promotion and rollback with the receiving team.

Before a production release, obtain named approvers, a protected build, a managed signing identity, immutable artifact storage, complete runtime packaging, validated model evidence and UAT deployment/rollback results. Synthetic keys and this local pointer are not production release authority.
