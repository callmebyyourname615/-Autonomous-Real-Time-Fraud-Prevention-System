# Synthetic exact-bundle rollback rehearsal - P02.03.3

The release helper selects a signed bundle through an ignored simulation pointer. The gateway, worker and API do not read that pointer. P02.03.3 engineering preparation adds exact manifest pinning and failure-safe pointer publication; actual UAT promotion, service/configuration deployment and receiving-team acceptance remain pending.

## Exact target and verification

Retain each candidate's manifest SHA-256 independently of its directory, with an external trusted public key. Supply `--expected-manifest-sha256` for verification and any synthetic pointer switch. A source commit can have multiple signed bundles with different configuration files, packaging metadata or build outputs, so source pinning alone is insufficient. The optional `--expected-commit` additionally requires a schema-2 clean build from that exact source. Historical schema-1 bundles support digest pinning but cannot satisfy the clean-source requirement.

```sh
python scripts/release.py verify --bundle artifacts/releases/candidate-a --key artifacts/release-test.pub --expected-commit VERIFIED_COMMIT_SHA --expected-manifest-sha256 RETAINED_MANIFEST_SHA256
# Optional isolated simulation only; running applications do not consume this pointer.
python scripts/release.py activate --bundle artifacts/releases/candidate-a --key artifacts/release-test.pub --expected-commit VERIFIED_COMMIT_SHA --expected-manifest-sha256 RETAINED_MANIFEST_SHA256
```

The manifest digest must be exactly 64 lowercase hexadecimal characters. A wrong or malformed digest, signature failure, unsupported binding, artifact change or manifest change during inspection fails before pointer publication. The pointer's `manifest_sha256` is the value actually verified. Callers that omit the new argument retain their previous signature/artifact checks; use the retained digest whenever selecting an exact rollback target. Readiness reporting already requires an independently retained digest and remains NO_GO.

## Rehearsal and faults

`tests/test_release.py` generates separate disposable keys outside its bundles and uses the real Ed25519 signer/verifier. Its rollback rehearsal creates two signed fixture bundles with the same synthetic source label but different binary markers and JSON configuration files, both explicitly disabling enforcement. It selects A, selects B, adds a new synthetic request while retaining UNKNOWN, denies substituting A for B's retained digest without changing the pointer, then selects the exact A digest. The selected binary/configuration bytes match A and the newer data remains byte-for-byte unchanged. These are fixture markers, not two previously deployed service versions or an application configuration schema.

Publication uses a newly allocated private temporary file in the pointer directory. It flushes and fsyncs the file before a same-directory atomic replacement. A failure closes and removes only that attempt's stage. It never opens or truncates the former shared `active-release.tmp` path.

| Injected failure | Existing pointer | Initially absent pointer |
|---|---|---|
| Partial JSON write | Original bytes retained | Remains absent |
| File fsync | Original bytes retained | Remains absent |
| Atomic replace | Original bytes retained | Remains absent |

All six cases assert owned-stage cleanup and preservation of unrelated staging files. Another test verifies a genuine signature, swaps the manifest before its contents are read and requires rejection; malformed retained digests are also denied. Existing tests continue to cover artifact tampering, model/feature/policy bindings, clean-source/SBOM provenance, embedded trust, traversal, stale JavaScript exclusion and historical rollback.

Six additional cases terminate actual owned Python child processes after a partial write, after a complete fsynced stage and after atomic publication, each with an existing or absent pointer. Before publication, the prior pointer remains unchanged or absent; after publication, the complete pointer selects the exact retained manifest. New UNKNOWN data survives every kill and fresh digest-pinned retries succeed. Injection exists only in the child test program, with no production crash flags or hooks.

An abruptly terminated child cannot run its cleanup block. The parent reads its checkpoint receipt, verifies the staging path belongs directly to the expected directory, checks its unique prefix and rejects symlinks before removing only that child's orphan. A partial stage must fail JSON parsing; a synced stage and a published pointer must contain the complete expected receipt. Unrelated stages remain unchanged. This is not a general orphan-repair or broad directory-cleanup operation.

Run `python scripts/dev.py test` with the pinned runtimes and installed locked dependencies. This discovers the release tests, builds the backend independently of the frontend and runs replay/strict mTLS smoke. The separate native PostgreSQL `upgrade` and `process` scenarios retain their existing compiled old-schema compatibility and process-loss/new-data checks; see [database upgrades](database-upgrades.md) and [process recovery](process-recovery.md). They are complementary database fixtures, not evidence that this pointer deploys a service.

## Verified checkpoint, 18 December 2026

Source `b3f5708aa654be7d3279aea5044cc10943c0c044` includes implementation commit `df14d06` and the process-loss extension. Its exact [run 50215012925](https://github.com/callmebyyourname615/-Autonomous-Real-Time-Fraud-Prevention-System/actions/runs/50215012925) completed SUCCESS at 03:13:20 UTC.

| Hosted evidence | Verified scope |
|---|---|
| [Windows job 154868517213](https://github.com/callmebyyourname615/-Autonomous-Real-Time-Fraud-Prevention-System/actions/runs/50215012925/job/154868517213) | Backend build/Go checks, six Node tests, 26 AI tests, 37 auxiliary tests, replay/strict mTLS and security/advisory checks passed. One POSIX-only unit skipped; Linux-only race/native steps were not executed. |
| [Ubuntu job 154868517558](https://github.com/callmebyyourname615/-Autonomous-Real-Time-Fraud-Prevention-System/actions/runs/50215012925/job/154868517558) | The same applicable checks, all 37 auxiliary tests, Go race and all nine native PostgreSQL scenarios passed. |

Both logs confirm six owned pointer-child kills, exact-digest retries and preservation of newer UNKNOWN data. Local full backend checks passed before the process-loss extension, followed by all 11 focused release tests and the final 37-test auxiliary run (one POSIX-only Windows skip). Ruff, npm audit, secret-scanner canary/source/history and Go advisory checks passed. The initial regression reproduced missing retained-witness support and the former shared staging file remaining after replacement failure; no permission relaxation, skipped failing check or retry workaround was added.

The previously retained clean bundle described in [release evidence](releases.md) still verifies with both its original `549bc9e` source pin and manifest digest. It remains an artifact of that original source; it is not relabeled as this helper/test update. Pointer switches occur only inside disposable tests, which restore the prior pointer. Actual service/configuration deployment remains unperformed. A documentation-only checkpoint records these results; its delivery SHA and hosted result are reported in chat without recursively changing the evidence.

## Acceptance limits

The commands assume a trusted local filesystem and serial operator use. Artifacts must be reverified against the retained digest by any future consumer; a pointer does not make its target immutable. Concurrent publishers use atomic replacement with the last successful writer winning; no fleet coordination or compare-and-swap approval workflow is provided. File fsync, caught I/O errors and owned process terminations do not establish host/power-loss durability, directory persistence or immutable storage custody.

No real promotion, service restart, configuration application, database downgrade or new payment route is implemented. Actual UAT environments, deployment/configuration contracts, managed signing, compatible previous released services, operator/deployer/approver identities and named launch/stop authority remain blocked pending owner assignments and accepted evidence. Keep P02.03.3 and phase acceptance open. Production routing and enforcement remain disabled; the frontend remains with the project owner.
