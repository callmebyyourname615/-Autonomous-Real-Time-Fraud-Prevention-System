# Release blockers and local defect retests

P09.03.3 preparation: this register separates known missing release prerequisites from corrected local defects. The identifiers below are internal document references, not externally filed tickets. All named representatives, reviewers and launch/stop authorities remain pending. No role assignment or risk acceptance is implied by a proposed owner.

## Open release gaps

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

## Corrected local defects / test issues

These engineering retests do not constitute Security or production acceptance. Proposed technical owners are Backend/QA; named receiving owners remain pending.

| ID | Severity/scope | Correction and retest | Status |
|---|---|---|---|
| D01 | Decision integrity in the synthetic scorer: float rounding could change 79/MONITOR to 80/BLOCK near int64 limits. | Exact capped wide-integer arithmetic; threshold regression and 5,009 independent big-integer pairs in packages/detection/synthetic_test.go. | FIXED_LOCAL; acceptance pending |
| D02 | Availability in the isolated mock: body reading could wait before authentication without its own deadline. | 8192-byte/two-second bound, fail-closed deadline control; real TLS slow/oversize no-side-effect checks in packages/sandbox/integration_test.go. | FIXED_LOCAL; hosting/member budgets pending |
| D03 | Validation error in the case fixture: null registry produced TypeError rather than the bounded domain error. | Registry shape/unknown-field checks; six Node case tests including null/raw fields and unchanged stored state. | FIXED_LOCAL; actual API/identity pending |
| D04 | Restore-test representation mismatch: explicit versus implicit equivalent default owner ACLs. This was not an observed privilege escalation. | Effective table ACL comparison uses acldefault; owner/function/default comparisons and independent-login denial/future-object tests all pass. | TEST_CORRECTED |

See [verification](verification-2026-12-17.md), [UAT coverage](uat-coverage.md), [case recovery](case-recovery.md) and [readiness](readiness.md) for scope and reproduction. Keep P09.03.3 open until actual defect ownership, target-environment retests and pilot access review are accepted.
