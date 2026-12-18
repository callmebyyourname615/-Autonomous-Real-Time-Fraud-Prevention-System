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

The optional `activate` command verifies first and atomically replaces only the ignored `artifacts/active-release.json` simulation pointer. Both `verify` and `activate` accept `--expected-manifest-sha256` to require the caller's independently retained exact manifest digest, alongside the optional clean `--expected-commit` binding. A valid signature or matching source label alone does not identify the intended binary/configuration bundle. Verification detects a manifest changing during inspection. Activation records the verified digest and writes through an exclusive private temporary file, flushes/fsyncs it, then replaces the pointer and cleans only its own stage on failure. See the [rollback rehearsal](release-rollback.md) for failure cases and limits.

The pointer cannot route a payment, deploy a process, modify a database or enable enforcement. Re-activating a previously verified bundle demonstrates local pointer rollback. The running applications do not consume this pointer. No activation is needed for artifact verification.

`tests/test_release.py` covers real rebuild/signature/SBOM production, stale JavaScript exclusion, signed stale revision/dirty claims, incomplete inventories, changed Go/API SBOMs, legacy/dirty/wrong-commit denial, source-change refusal, artifact tampering, incompatible bindings, embedded trust, path traversal, failed-pointer preservation and data-preserving local rollback. `tools/sign/main_test.go` checks changed manifest bytes, a different trust key, malformed signatures and key overwrite refusal. These drills are local engineering evidence; P02.03.3 still requires actual UAT promotion and rollback with the receiving team.

## Verified synthetic evidence, 18 December 2026

Source `549bc9e9acf7276bb3bee1b0463a9134218963d9` passed [run 50210234917](https://github.com/callmebyyourname615/-Autonomous-Real-Time-Fraud-Prevention-System/actions/runs/50210234917), with [Windows job 154852648820](https://github.com/callmebyyourname615/-Autonomous-Real-Time-Fraud-Prevention-System/actions/runs/50210234917/job/154852648820) and [Ubuntu job 154852649164](https://github.com/callmebyyourname615/-Autonomous-Real-Time-Fraud-Prevention-System/actions/runs/50210234917/job/154852649164) both SUCCESS. The run completed at 02:36:14 UTC. Both jobs passed the backend build/checks, six Node tests, 26 AI tests, 33 auxiliary tests, replay/mTLS smoke and advisory/secret scans. Windows recorded one POSIX-only unit skip. Linux also passed Go race checks and all nine native PostgreSQL scenarios; those steps remain Linux-only.

After that run succeeded, a clean Windows checkout rebuilt and verified `artifacts/release-provenance-20261218-o10zl2nf/release` with `--expected-commit 549bc9e9acf7276bb3bee1b0463a9134218963d9`. Its schema-2 manifest has `dirty: false`, and both binaries embed that exact VCS revision with `vcs.modified=false`. External disposable trust and the retained manifest digest are in the parent evidence directory, outside the bundle. No pointer activation or deployment was performed.

Retained manifest SHA-256: `79428153256a2599858e806d57406a942bbb79aa156d3a2909390144dbee8d9f`.

| Signed artifact | SHA-256 |
|---|---|
| api-sbom.json | b32e57818ef49edb2dbf144ab695cfd552b910aba4654eff80c70ac41b661003 |
| apps/fraud-api/dist/cases.js | 8338e0118f3302ac820f5ccbb21541adf97fa5e963a61dc864a0e7aa31c3bf97 |
| apps/fraud-api/dist/main.js | 8c0426c7bc37b15dd81e0c6d95b918e8e5044226d7baa7c584f4bab6842f5fb9 |
| apps/fraud-api/package.json | 708b178bbf65700caf1aab74013bb79e5427affd513f1704efc8e46cc40d629b |
| artifacts/features.json | b140ae9d1b35c146fcaa93f0da5ce8e3a04b8c71a97c24844fd311ee0714e19e |
| artifacts/replay.json | d4a2fb983d38f5d37646e4aa93953987c548748af97f6ead7172d21ca0744966 |
| bin/gateway.exe | 35921b597ef1ec04a68320f72101b829181caa40702d38255ce9c7aaf69e9688 |
| bin/worker.exe | 96220b1cadb1c9a2c42d9d0394f1ca30346d337c1429f7967bb0ed539338d62c |
| gateway-sbom.json | 980cba3bd54b1598a965d2df68867c3a2eba1ac235c4149816c180cbd5d1454b |
| go-build.txt | 88bc5ed2638dfce64a13af8d338c57f352c769d492d0236410fa4c7989bfa6bd |
| package-lock.json | 689cf8cc79e6f279bbe12fb9f6b01ea6803df6baf7c6df35077e880173f2a4ef |
| worker-sbom.json | 91a836c811cdd2c4c7f05c4c5dbfc2b724916ce598091a697326f8fee3128693 |

The API SBOM contains 96 component entries; each Go binary's SBOM contains its actual standard-library component and no additional modules. These counts describe this fixture, not the other Go tools/database runtime. The manifest binds synthetic-5m-v1 features, synthetic-median-v1 model and synthetic-points-v1 policy. SBOM timestamps/serial numbers and the text inventory's absolute output paths can differ on rebuild; no byte-for-byte reproducibility or independent production build attestation is claimed. The bundle and test keys stay ignored, while this record retains reviewable source, CI and digest references. Earlier dirty schema-1 bundles are historical snapshots only.

P02.03.2 remains open for managed signing, accepted real model/schema bindings and deployment approval. Before a production release, obtain named approvers, a protected build, a managed signing identity, immutable artifact storage, complete runtime packaging, validated model evidence and UAT deployment/rollback results. Synthetic keys and this local pointer are not production release authority.
