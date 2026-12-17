# Synthetic release and Plan gap report

`scripts/readiness.py` supports P09.05.1 preparation. It verifies a signed local release using the existing release verifier and an independently retained exact release-manifest SHA-256. It then records the current Plan/acceptance-file digests, phase/task completion claims, invalid claims and unverified member-UAT requirements.

The report always has `decision: NO_GO`, `enforcementEnabled: false` and `approvalVerification: NOT_IMPLEMENTED`. There is no GO, deployment, route or mode-change operation. A report command's zero exit status means the report was created/verified successfully; it does not mean permission to launch. Local fixture passes, release signatures and checked boxes cannot replace actual member/Switch/Security/Risk/SRE acceptance.

## Inputs and bindings

- Signed release bundle and external trusted public key, verified by `scripts/release.py`.
- Expected release-manifest digest retained by the trusted caller, rather than derived from an untrusted substitute.
- A trusted Plan directory containing README, HANDOFF, ACCEPTANCE and P00-P11 Markdown. The report hashes exact source bytes, including line endings.
- The existing T01-T12 register. All tests remain `NOT_VERIFIED` for member UAT; synthetic traces do not automatically mark them passed.

The reader checks phase order, nonempty/unique task/subphase IDs and hierarchy. A marked subphase/phase lacking completed children or a HANDOFF completion-evidence row is reported as an invalid claim. This does not authenticate an approver's authority or replace `Plan/progress.py`; both tools are useful for their stated scope. The report records dirty/unattested release source and open tasks/phases as additional blockers. Even an apparently complete checklist cannot remove the synthetic-release/unverified-approval blocks.

The report is a derived local gap snapshot, not a signed approval record or trusted timestamp receipt. Verification recomputes it against the supplied release and current Plan, rejecting changed sources, forged GO/enforcement flags, altered UAT claims and unexpected fields/types. Duplicate JSON fields and oversized report files are rejected. `createdAt` is UTC metadata supplied by the local creation process, not independent evidence of test execution time. Appending to HANDOFF or changing ACCEPTANCE intentionally makes an older report stale.

## Commands

```sh
python -m scripts.readiness create --bundle artifacts/releases/example --public-key artifacts/release-test.pub --expected-release-sha256 RETAINED_RELEASE_MANIFEST_SHA256 --plan Plan --report artifacts/readiness-example.json
python -m scripts.readiness verify --bundle artifacts/releases/example --public-key artifacts/release-test.pub --expected-release-sha256 RETAINED_RELEASE_MANIFEST_SHA256 --plan Plan --report artifacts/readiness-example.json
```

Creation writes a new file under ignored artifacts and refuses overwrite. Verification reads at most 1 MiB. The caller supplies trusted release/Plan locations; no public endpoint accepts these paths. No frontend, database state, approval checkbox, live route or enforcement setting is changed.

## Verification and remaining work

Three tests passed: valid report/mandatory NO-GO, forged GO/UAT/enforcement type claims, stale Plan/acceptance sources, wrong target/changed release, and false completed or duplicate task registers. They use actual generated signatures for minimal synthetic release fixtures. The main backend test runner discovers them.

P09.05.1 remains open. Real member formats/routes and UAT, approved model/performance/fallback/recovery thresholds, managed release provenance, named reviewers/duty/stop-restart authority and a signed release-specific decision remain pending. The script cannot turn local evidence into those approvals. P10 remains blocked; real rollout is outside this report.
