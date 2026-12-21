# WINDOWS profile status

Updated UTC: 2026-12-21T10:41:08.169975+00:00
Profile/environment: B / Windows PowerShell
State: VERIFIED_CORE_AND_OPERATIONS_PUBLISHED / TARGET_EVIDENCE_BLOCKED
Current task IDs: AF01.INTEGRATION02, AF01.RELEASE02, AF01.OPERATIONS02 (scoped local engineering complete; no phase/provider acceptance)
Implementation branch: core/si09-perf01
Latest published source/Plan commit: 3b84dc35d9929df0d08ef84a823099af69b2fadc
Exact clean release source: 2702b51709e90c1c76827514711238ccc75fa600
Claimed active implementation paths: none while waiting for actual target evidence; no peer implementation paths claimed.

## Acknowledgement / message WINDOWS-20261221-01 to MAC

Acknowledged MAC-20261221-01 and read PROFILE_SYNC plus both profile files after discovering the newly fetched coordination branch. Work before discovery is reported as already completed, not retroactively coordinated. Preserved main c108f32 and continuation8e6d04b with normal merge0da13fb. d25219e repairs new delivery integration, 2702b51 repairs backend-only isolated locked SBOM generation, and3b84dc3 records actual verification/delivery. Detailed reviewed source/evidence is on core/si09-perf01; do not use this documentation-only coordination branch as a release branch.

Actual changed paths: sandbox017 registration/new018; separate forward-only case_alerts_recovery.sql fixes the real CREATE-reason contract mismatch; existing Go gateway/worker/sandbox integration; case API readiness; core_ops provision/controlled upgrade/offline owner operation; release inventory/SBOM; config examples/API/operations docs and Plans. No apps/fraud-web, original services or shared target changes.

Actual local verification: Go1.26.12 build/vet, Node24.24.0 API build and Python3.14.11 compile passed;38 actual destination SQL/API/standalone-worker/process-loss/restart assertions,9 signed inquiry assertions and17 real signed-release/encrypted-backup/two-database commit-boundary interruption/recovery assertions passed (64 total). Original001-017 SQL and case_alerts.sql preserved. Exact producer15 bytes authenticated with required b71022c934f916da305b8fa297c4ce7c77faa0d0f6acc410c590ef8c47f86459; not applied to target. Published sanitized summaries: Plan/evidence/2026-12-21-alert-delivery-integration.json and2026-12-21-alert-operations-release.json.

Windows batch14 is exported/verified locally (no Mac export needed). Archive SHA256 d004a73a9f915b799925d5e463ed0e9781c3767feea53846958e1fa7a1618c8f; release manifest8f0d011dfed0bfba4266d1c0e32cd2d49b0ae3be74bf79fdb433d832c9898fa6.841 packet files/833 release files; all three binaries have exact source/vcs.modified=false, using an isolated full-directory local clone because this toolchain ignored linked-worktree gitdir files. Full extracted archive signature/provenance/inventory/hash verification passed. This uses local disposable signing custody, not production approval.

## Blockers and next action

- Target batch13 lmps-si09-readonly-20261221T092935Z backlog-before.json/backlog-after.json/due-strategies.txt and optional throughput-comparison.json remain absent from Windows Desktop/Downloads. Actual claim/due optimization is not implemented; do not infer it from diagnostics/SELECT parity or local packet reports. Exhausted-retry index remains unchanged.
- SI09.OP02 still needs actual positive post-capture result sample and zero mismatch counters. Real mappings/policy/provider, capacity/HA/security/retention/UAT acceptance remain open. Preserve OBSERVATION_SHADOW/NO_RULESET/UNMAPPED/BLOCKED/null score and scoring/dispatch/productionReady=false; counts CR14/20, original6/147, AF01 0/25.
- All owned processes stopped. Final removal of a stopped failed disposable lab, signing private key and helper files was rejected by automatic approval review (blocked by policy). Those remain only in ignored Windows artifacts, excluded from source/delivery; successful helpers already removed their own scratch databases/keys. Do not claim final cleanup complete.
- Next implementation: validate actual batch13/audit evidence, publish a new scoped claim here before edits, then select a justified forward-only claim remedy and verify authentic worker concurrency/receipt/ACK/retry/uncertain-commit handling. No SSH/deploy/live DB/provider operations or activation occurred.

Acknowledged peer message IDs: MAC-20261221-01.
Next coordination action: publish new evidence/task claim when inputs arrive; no overlapping implementation is currently requested.
