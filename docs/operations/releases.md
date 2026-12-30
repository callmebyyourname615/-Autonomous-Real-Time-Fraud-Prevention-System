# Release, rollback and readiness

<a id="releases"></a>

## Signed synthetic backend releases

`scripts/release.py create` rebuilds the gateway, worker, API JavaScript, synthetic features and baseline data directly into a new bundle directory. It never copies existing `bin/`, API `dist/` or replay outputs. This excludes stale JavaScript left by removed source files. The shared backend builder supports an output directory; its normal development commands retain their existing behavior. No frontend is built or modified.

Use an isolated normal clone with a `.git` directory for these commands and the full `scripts/dev.py test` suite. Review on 30 December 2026 reproduced pinned Go 1.26.12 omitting `vcs`, `vcs.revision` and `vcs.modified` in a linked worktree with a `.git` file. Identical source at the same clean commit in a normal repository embedded all three correctly. Keep the module/revision/dirty checks enabled and retain failed evidence when correcting the checkout setup. The [Core-only existing-installation packet](../../deploy/core-alerts/OPERATE.md) records its exact exported source through its own artifact manifest.

New manifests use schema version 3, retaining schema-2 provenance checks and adding the [complete local core inventory](local-core.md). The new inventory includes the compiled signer, signed API dependency archive, pinned Python runtime packages/SBOM, outcome/catalog sources, verified migrations and operator tools. Core feature/schema bindings are explicit and operator mode stays OFF. They record the Git commit and dirty status, SHA-256 per file, npm's CycloneDX SBOM, Go binary inventories and CycloneDX inventories derived from each binary's actual build metadata. The bundle includes the package lock and API package metadata. Verification compares each required binary's embedded VCS revision/modified status with the manifest, validates its module/standard-library/hash inventory, and checks API components and direct locked dependencies against npm's SBOM. Schema 3 requires gateway, worker and signer binaries; schema 2 requires both application binaries. Missing required artifacts are rejected even when the shortened manifest has a valid signature. Feature, model, policy and synthetic mode bindings must match the supported versions.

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

The optional `activate` command verifies first and atomically replaces only the ignored `artifacts/active-release.json` simulation pointer. Both `verify` and `activate` accept `--expected-manifest-sha256` to require the caller's independently retained exact manifest digest, alongside the optional clean `--expected-commit` binding. A valid signature or matching source label alone does not identify the intended binary/configuration bundle. Verification detects a manifest changing during inspection. Activation records the verified digest and writes through an exclusive private temporary file, flushes/fsyncs it, then replaces the pointer and cleans only its own stage on failure. See the [rollback rehearsal](releases.md#release-rollback) for failure cases and limits.

The pointer cannot route a payment, deploy a process, modify a database or enable enforcement. Re-activating a previously verified bundle demonstrates local pointer rollback. The running applications do not consume this pointer. No activation is needed for artifact verification.

`tests/unit/test_release.py` covers real rebuild/signature/SBOM production, stale JavaScript exclusion, signed stale revision/dirty claims, incomplete inventories, changed Go/API SBOMs, legacy/dirty/wrong-commit denial, source-change refusal, artifact tampering, incompatible bindings, embedded trust, path traversal, failed-pointer preservation and data-preserving local rollback. `tools/sign/main_test.go` checks changed manifest bytes, a different trust key, malformed signatures and key overwrite refusal. These drills are local engineering evidence; P02.03.3 still requires actual UAT promotion and rollback with the receiving team.

### Verified synthetic evidence, 18 December 2026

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

<a id="release-rollback"></a>

## Synthetic exact-bundle rollback rehearsal - P02.03.3

The release helper selects a signed bundle through an ignored simulation pointer. The gateway, worker and API do not read that pointer. P02.03.3 engineering preparation adds exact manifest pinning and failure-safe pointer publication; actual UAT promotion, service/configuration deployment and receiving-team acceptance remain pending.

### Exact target and verification

Retain each candidate's manifest SHA-256 independently of its directory, with an external trusted public key. Supply `--expected-manifest-sha256` for verification and any synthetic pointer switch. A source commit can have multiple signed bundles with different configuration files, packaging metadata or build outputs, so source pinning alone is insufficient. The optional `--expected-commit` additionally requires a schema-2 or schema-3 clean build from that exact source. Historical schema-1 bundles support digest pinning but cannot satisfy the clean-source requirement.

```sh
python scripts/release.py verify --bundle artifacts/releases/candidate-a --key artifacts/release-test.pub --expected-commit VERIFIED_COMMIT_SHA --expected-manifest-sha256 RETAINED_MANIFEST_SHA256
# Optional isolated simulation only; running applications do not consume this pointer.
python scripts/release.py activate --bundle artifacts/releases/candidate-a --key artifacts/release-test.pub --expected-commit VERIFIED_COMMIT_SHA --expected-manifest-sha256 RETAINED_MANIFEST_SHA256
```

The manifest digest must be exactly 64 lowercase hexadecimal characters. A wrong or malformed digest, signature failure, unsupported binding, artifact change or manifest change during inspection fails before pointer publication. The pointer's `manifest_sha256` is the value actually verified. Callers that omit the new argument retain their previous signature/artifact checks; use the retained digest whenever selecting an exact rollback target. Readiness reporting already requires an independently retained digest and remains NO_GO.

### Rehearsal and faults

`tests/unit/test_release.py` generates separate disposable keys outside its bundles and uses the real Ed25519 signer/verifier. Its rollback rehearsal creates two signed fixture bundles with the same synthetic source label but different binary markers and JSON configuration files, both explicitly disabling enforcement. It selects A, selects B, adds a new synthetic request while retaining UNKNOWN, denies substituting A for B's retained digest without changing the pointer, then selects the exact A digest. The selected binary/configuration bytes match A and the newer data remains byte-for-byte unchanged. These are fixture markers, not two previously deployed service versions or an application configuration schema.

Publication uses a newly allocated private temporary file in the pointer directory. It flushes and fsyncs the file before a same-directory atomic replacement. A failure closes and removes only that attempt's stage. It never opens or truncates the former shared `active-release.tmp` path.

| Injected failure | Existing pointer | Initially absent pointer |
|---|---|---|
| Partial JSON write | Original bytes retained | Remains absent |
| File fsync | Original bytes retained | Remains absent |
| Atomic replace | Original bytes retained | Remains absent |

All six cases assert owned-stage cleanup and preservation of unrelated staging files. Another test verifies a genuine signature, swaps the manifest before its contents are read and requires rejection; malformed retained digests are also denied. Existing tests continue to cover artifact tampering, model/feature/policy bindings, clean-source/SBOM provenance, embedded trust, traversal, stale JavaScript exclusion and historical rollback.

Six additional cases terminate actual owned Python child processes after a partial write, after a complete fsynced stage and after atomic publication, each with an existing or absent pointer. Before publication, the prior pointer remains unchanged or absent; after publication, the complete pointer selects the exact retained manifest. New UNKNOWN data survives every kill and fresh digest-pinned retries succeed. Injection exists only in the child test program, with no production crash flags or hooks.

An abruptly terminated child cannot run its cleanup block. The parent reads its checkpoint receipt, verifies the staging path belongs directly to the expected directory, checks its unique prefix and rejects symlinks before removing only that child's orphan. A partial stage must fail JSON parsing; a synced stage and a published pointer must contain the complete expected receipt. Unrelated stages remain unchanged. This is not a general orphan-repair or broad directory-cleanup operation.

Run `python scripts/dev.py test` with the pinned runtimes and installed locked dependencies. This discovers the release tests, builds the backend independently of the frontend and runs replay/strict mTLS smoke. The separate native PostgreSQL `upgrade` and `process` scenarios retain their existing compiled old-schema compatibility and process-loss/new-data checks; see [database upgrades](../database/operations.md#database-upgrades) and [process recovery](recovery.md#process-recovery). They are complementary database fixtures, not evidence that this pointer deploys a service.

### Verified checkpoint, 18 December 2026

Source `b3f5708aa654be7d3279aea5044cc10943c0c044` includes implementation commit `df14d06` and the process-loss extension. Its exact [run 50215012925](https://github.com/callmebyyourname615/-Autonomous-Real-Time-Fraud-Prevention-System/actions/runs/50215012925) completed SUCCESS at 03:13:20 UTC.

| Hosted evidence | Verified scope |
|---|---|
| [Windows job 154868517213](https://github.com/callmebyyourname615/-Autonomous-Real-Time-Fraud-Prevention-System/actions/runs/50215012925/job/154868517213) | Backend build/Go checks, six Node tests, 26 AI tests, 37 auxiliary tests, replay/strict mTLS and security/advisory checks passed. One POSIX-only unit skipped; Linux-only race/native steps were not executed. |
| [Ubuntu job 154868517558](https://github.com/callmebyyourname615/-Autonomous-Real-Time-Fraud-Prevention-System/actions/runs/50215012925/job/154868517558) | The same applicable checks, all 37 auxiliary tests, Go race and all nine native PostgreSQL scenarios passed. |

Both logs confirm six owned pointer-child kills, exact-digest retries and preservation of newer UNKNOWN data. Local full backend checks passed before the process-loss extension, followed by all 11 focused release tests and the final 37-test auxiliary run (one POSIX-only Windows skip). Ruff, npm audit, secret-scanner canary/source/history and Go advisory checks passed. The initial regression reproduced missing retained-witness support and the former shared staging file remaining after replacement failure; no permission relaxation, skipped failing check or retry workaround was added.

The previously retained clean bundle described in [release evidence](releases.md#releases) still verifies with both its original `549bc9e` source pin and manifest digest. It remains an artifact of that original source; it is not relabeled as this helper/test update. Pointer switches occur only inside disposable tests, which restore the prior pointer. Actual service/configuration deployment remains unperformed. A documentation-only checkpoint records these results; its delivery SHA and hosted result are reported in chat without recursively changing the evidence.

### Acceptance limits

The commands assume a trusted local filesystem and serial operator use. Artifacts must be reverified against the retained digest by any future consumer; a pointer does not make its target immutable. Concurrent publishers use atomic replacement with the last successful writer winning; no fleet coordination or compare-and-swap approval workflow is provided. File fsync, caught I/O errors and owned process terminations do not establish host/power-loss durability, directory persistence or immutable storage custody.

No real promotion, service restart, configuration application, database downgrade or new payment route is implemented. Actual UAT environments, deployment/configuration contracts, managed signing, compatible previous released services, operator/deployer/approver identities and named launch/stop authority remain blocked pending owner assignments and accepted evidence. Keep P02.03.3 and phase acceptance open. Production routing and enforcement remain disabled; the frontend remains with the project owner.

<a id="readiness"></a>

## Synthetic release and Plan gap report

`scripts/readiness.py` supports P09.05.1 preparation. It verifies a signed local release using the existing release verifier and an independently retained exact release-manifest SHA-256. It then records the current Plan/acceptance-file digests, phase/task completion claims, invalid claims and unverified member-UAT requirements.

The report always has `decision: NO_GO`, `enforcementEnabled: false` and `approvalVerification: NOT_IMPLEMENTED`. There is no GO, deployment, route or mode-change operation. A report command's zero exit status means the report was created/verified successfully; it does not mean permission to launch. Local fixture passes, release signatures and checked boxes cannot replace actual member/Switch/Security/Risk/SRE acceptance.

### Inputs and bindings

- Signed release bundle and external trusted public key, verified by `scripts/release.py`.
- Expected release-manifest digest retained by the trusted caller, rather than derived from an untrusted substitute.
- A trusted Plan directory containing README, HANDOFF, ACCEPTANCE and P00-P11 Markdown. The report hashes exact source bytes, including line endings.
- The existing T01-T12 register. All tests remain `NOT_VERIFIED` for member UAT; synthetic traces do not automatically mark them passed.

The reader checks phase order, nonempty/unique task/subphase IDs and hierarchy. A marked subphase/phase lacking completed children or a HANDOFF completion-evidence row is reported as an invalid claim. This does not authenticate an approver's authority or replace `Plan/progress.py`; both tools are useful for their stated scope. The report records dirty/unattested release source and open tasks/phases as additional blockers. Even an apparently complete checklist cannot remove the synthetic-release/unverified-approval blocks.

The report is a derived local gap snapshot, not a signed approval record or trusted timestamp receipt. Verification recomputes it against the supplied release and current Plan, rejecting changed sources, forged GO/enforcement flags, altered UAT claims and unexpected fields/types. Duplicate JSON fields and oversized report files are rejected. `createdAt` is UTC metadata supplied by the local creation process, not independent evidence of test execution time. Appending to HANDOFF or changing ACCEPTANCE intentionally makes an older report stale.

### Commands

```sh
python -m scripts.readiness create --bundle artifacts/releases/example --public-key artifacts/release-test.pub --expected-release-sha256 RETAINED_RELEASE_MANIFEST_SHA256 --plan Plan --report artifacts/readiness-example.json
python -m scripts.readiness verify --bundle artifacts/releases/example --public-key artifacts/release-test.pub --expected-release-sha256 RETAINED_RELEASE_MANIFEST_SHA256 --plan Plan --report artifacts/readiness-example.json
```

Creation writes a new file under ignored artifacts and refuses overwrite. Verification reads at most 1 MiB. The caller supplies trusted release/Plan locations; no public endpoint accepts these paths. No frontend, database state, approval checkbox, live route or enforcement setting is changed.

### Verification and remaining work

Three tests passed: valid report/mandatory NO-GO, forged GO/UAT/enforcement type claims, stale Plan/acceptance sources, wrong target/changed release, and false completed or duplicate task registers. They use actual generated signatures for minimal synthetic release fixtures. The main backend test runner discovers them.

P09.05.1 remains open. Real member formats/routes and UAT, approved model/performance/fallback/recovery thresholds, managed release provenance, named reviewers/duty/stop-restart authority and a signed release-specific decision remain pending. The script cannot turn local evidence into those approvals. P10 remains blocked; real rollout is outside this report.

<a id="release-blockers"></a>

## Release blockers and local defect retests

P09.03.3 preparation: this register separates known missing release prerequisites from corrected local defects. The identifiers below are internal document references, not externally filed tickets. All named representatives, reviewers and launch/stop authorities remain pending. No role assignment or risk acceptance is implied by a proposed owner.

### Open release gaps

Each row is a launch blocker with status OPEN. No critical production defect is inferred merely because an environment or approval is absent.

| ID | Known gap / current evidence | Proposed owner; named assignee | Evidence required to clear |
|---|---|---|---|
| G01 | P00 authority, reviewers, launch/stop and member representation remain unassigned by owner instruction. | Product/Switch/Risk/Security/SRE; pending | Named accountable representatives and explicit scoped authority/acceptance records. |
| G02 | P01 real protocol, sender binding, signing/routing, inquiry/reversal/settlement and background-route reconciliation are unagreed. Signed JSON mocks are isolated. | Switch + members; pending | Accepted actual schemas/signed bytes/state sources and complete route coverage, then release-bound UAT. |
| G03 | Operator SSO/MFA, delegated backend identity, actual case/evidence/export roles and privileged maker/approver workflows are absent. | IAM/Security + Operations; pending | Verified identity contract and server-side scope/revocation/self-approval denial on the actual API. |
| G04 | Approved real history, verified outcomes, source completeness and independent/mature evaluation cohorts are absent. | Data + member liaison; pending | Authorized provenance, mappings, quality/coverage/label evidence and accepted frozen evaluation data. |
| G05 | Production features/segments, model/rule combination, thresholds/costs, calibration and independent validation are unapproved. | ML + Fraud Risk; pending | Validated candidate/policy with cohort uncertainty and false-block/detection criteria accepted for the exact versions. |
| G06 | Actual Redis/model/HSM runtimes, stage budgets, fleet controls and member-specific dependency fallbacks are unvalidated. | Backend/SRE/Switch; pending | Deployment-specific failure/expiry/fallback/stop/restart drills preserving required controls and in-flight requests. |
| G07 | Real peak/payload mix, latency/soak targets, NTP, RTO/RPO, managed encryption/production PITR, replicas and former-primary fencing are unverified. Local named-point recovery from an authenticated encrypted synthetic bundle, disposable key separation, interrupted publication/process loss and native missing/corrupt required-WAL failures are independently tested; host/power-loss durability is unverified. | SRE + DBA; pending | Approved targets and measured load/recovery results in the target environment; simulation timings alone do not clear this. |
| G08 | Managed signing/secrets, independently protected witness storage, WORM/legal holds and retention are absent. Local test keys/plaintext logical dumps do not provide these controls. | Security + Data/Compliance; pending | Managed identities/custody, retention/hold policy and witnessed audit/export/backup acceptance. |
| G09 | Actual staff channels, authenticated investigation links, acknowledgment/escalation SLAs and operational receiving team are undefined. | Operations + SRE; pending | Approved delivery/on-call flow with outage, duplicate, escalation and staff UAT evidence. |
| G10 | Hosted CI/protected-branch acceptance, actual deployment packaging/promotion and rollback have not been verified in this session. Working tree is dirty; local artifact-pointer rollback cannot deploy. | Repository/release administrators; pending | Protected build and complete immutable target runtime package with managed signing and target UAT promotion/rollback. |
| G11 | T01-T12 member UAT, approved criteria, duty roster and signed release-specific GO remain missing. | Switch/member/Risk/Security/SRE reviewers; pending | Required gates closed with accepted evidence, exact release bindings and signed scoped GO before P10. |

### Corrected local defects / test issues

These engineering retests do not constitute Security or production acceptance. Proposed technical owners are Backend/QA; named receiving owners remain pending.

| ID | Severity/scope | Correction and retest | Status |
|---|---|---|---|
| D01 | Decision integrity in the synthetic scorer: float rounding could change 79/MONITOR to 80/BLOCK near int64 limits. | Exact capped wide-integer arithmetic; threshold regression and 5,009 independent big-integer pairs in packages/detection/synthetic_test.go. | FIXED_LOCAL; acceptance pending |
| D02 | Availability in the isolated mock: body reading could wait before authentication without its own deadline. | 8192-byte/two-second bound, fail-closed deadline control; real TLS slow/oversize no-side-effect checks in packages/sandbox/integration_test.go. | FIXED_LOCAL; hosting/member budgets pending |
| D03 | Validation error in the case fixture: null registry produced TypeError rather than the bounded domain error. | Registry shape/unknown-field checks; six Node case tests including null/raw fields and unchanged stored state. | FIXED_LOCAL; actual API/identity pending |
| D04 | Restore-test representation mismatch: explicit versus implicit equivalent default owner ACLs. This was not an observed privilege escalation. | Effective table ACL comparison uses acldefault; owner/function/default comparisons and independent-login denial/future-object tests all pass. | TEST_CORRECTED |

See [verification](../evidence/verification-2026-12-17.md#verification-2026-12-17), [UAT coverage](../development/guide.md#uat-coverage), [case recovery](../database/cases.md#case-recovery) and [readiness](releases.md#readiness) for scope and reproduction. Keep P09.03.3 open until actual defect ownership, target-environment retests and pilot access review are accepted.

## Durable dispatch capability

Current schema-3 builds declare `core_capabilities: ["synthetic-durable-dispatch-v1"]` and include migrations 010/011 plus the dispatch API and operation guides as one complete signed inventory extension. Missing, partial, duplicate or unsupported capability declarations are refused. Older schema-3 bundles without the extension remain verifiable for historical evidence; this does not make them valid rollback targets for a controlled database. The [owned operator](local-core.md#dispatch-control) checks both its witnessed profile and actual owned database before starting a runtime. New control-enabled roots require a control-aware release; restored roots remain read-only and cannot issue control commands. Software signatures and this capability do not supply production approval.
