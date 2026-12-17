# Signed synthetic backend releases

`scripts/release.py` packages the built gateway, worker, API JavaScript, synthetic features and baseline data. It records the Git commit and dirty status, SHA-256 per file, npm's CycloneDX SBOM, Go binary inventories and CycloneDX inventories from each Go binary's actual build metadata. Feature, model and policy versions are bound in the manifest. A dirty tree is explicitly recorded and cannot stand in for an approved release digest.

Key generation uses Ed25519 PKCS#8 private-key PEM and PKIX public-key PEM, so standard tooling and secret scanners recognize the key files. Detached signatures are base64. Keys are created with restrictive file permissions and never overwritten.

Use a separate local test key outside the release bundle:

```sh
python scripts/dev.py build
go run ./tools/sign --mode keygen --key artifacts/release-test.key --public artifacts/release-test.pub
python scripts/release.py create --bundle artifacts/releases/demo-1 --key artifacts/release-test.key
python scripts/release.py verify --bundle artifacts/releases/demo-1 --key artifacts/release-test.pub
python scripts/release.py activate --bundle artifacts/releases/demo-1 --key artifacts/release-test.pub
```

The manifest's detached Ed25519 signature is verified using an externally supplied trusted key. Verification rejects changed files, extra files, path escapes, embedded trust keys and unsupported feature/model/policy/mode bindings. Activation atomically replaces only the ignored `artifacts/active-release.json` simulation pointer. It cannot route a payment, deploy a process, modify a database or enable enforcement. Re-activating a previously verified bundle demonstrates local pointer rollback. The running applications do not consume this pointer.

`tests/test_release.py` covers artifact tampering, incompatible versions, embedded trust, path traversal, SBOM production, failed-promotion preservation and data-preserving local rollback. `tools/sign/main_test.go` checks changed manifest bytes, a different trust key, malformed signatures and key overwrite refusal. These drills are local engineering evidence; P02.03.3 still requires actual UAT promotion and rollback with the receiving team.

Before a production release, obtain named approvers, a protected build, a managed signing identity, immutable artifact storage, complete runtime packaging, validated model evidence and UAT deployment/rollback results. Synthetic keys and this local pointer are not production release authority.
