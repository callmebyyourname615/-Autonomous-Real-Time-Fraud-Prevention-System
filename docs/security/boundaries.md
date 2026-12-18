# Security boundaries

<a id="security"></a>

## P02 trust boundaries and outstanding authority

All named Switch, Fraud/Risk, Data, ML, Security, SRE and member representatives, reviewers, and launch/stop authorities are pending. The owner confirmed this on 17 December 2026. Role names below describe required responsibilities, not appointed people. No production approval has been granted.

### Threat and mitigation register

| Threat | Local mitigation and evidence | Residual work / owner role |
|---|---|---|
| Member/service impersonation | TLS 1.3 client-chain verification plus certificate fingerprint allowlist; headers cannot establish identity. `packages/access/mtls_test.go`, `tests/smoke/mtls.py` | Actual member PKI, account binding, issuance and trust review: Security + Switch, unassigned |
| Cross-member or cross-role disclosure | Per-request member and permission checks; rotation/revocation apply to open TLS connections. Isolated PostgreSQL roles enforce column grants, fixed member views and trainer/analyst projections; tests use separate authenticated logins and deny financial/audit edits and escalation. | Actual tenant data, SSO/MFA, environment DB identities, generalized tenant provisioning and export controls: Security + Data, unassigned |
| Payment replay or conflicting identities | Deployed services have no payment submission route. | Signed payment identity and authoritative outcomes: Switch + members, unassigned; continue only with mocks |
| Sensitive request/credential logs | Generated opaque IDs; JSON field allowlist; query strings/headers/body excluded. TLS server diagnostics discard peer-controlled certificate text. | Verify all future connectors, persistence and incident tools: Security + Operations, unassigned |
| Incorrect model/rule or label | Synthetic mode only; scores are not probabilities; no fraud labels inferred. Release verification binds feature/model/policy versions. | Verified labels, independent validation and maker/approver workflow: Risk + ML, unassigned |
| Artifact or dependency tampering | Lockfile, runtime versions, digest-pinned actions/container images, SHA-256 artifact manifests, external trusted Ed25519 key, SBOM and advisory/secret checks. | Protected branches, approved signing service, artifact storage, provenance and promotion: Platform + Security, unassigned |
| Stale/revoked/expired credentials | Ephemeral CI keys, rejected expired certificates, per-request revocation, old/new identity tests and no TLS-to-HTTP fallback. | Managed secrets, alert thresholds, scheduled renewal and environment identities: Security + SRE, unassigned |
| Dependency or database outage | API returns sanitized 503; readiness differs from liveness; temporary cluster tests stop and remove their own data only. | Approved fallbacks, RTO/RPO, failover and restoration exercises: SRE + Switch, unassigned |
| Accidental real-data/payment access | Fixed loopback endpoints, synthetic identifiers, no POST /transfer, local/CI environment guard and internal storage network. | Host egress policy and independent UAT/shadow/production networks must be provisioned and reviewed: Platform + Security, unassigned |

### Identities and key handling

The intended production identities remain separate: LMPS read-only extraction, fraud database writer, trainer, analyst, deployer, approver and signing service. Actual privileges cannot be granted until those owners and environments exist. Never reuse the temporary CA or artifact-signing key as a payment signing key.

The synthetic database role matrix, ownership, denied operations and remaining trust assumptions are documented in [database access](../database/operations.md#database-access). The writer and notification tests use restricted logins; the fixture administrator alone injects failures and performs simulated review. These roles do not grant actual LMPS access or production approval.

`tools/testpki` generates fresh test keys in an empty ignored artifacts directory. Keys are not committed. The integration suite generates and deletes its own temporary fixtures. Test certificates last eight hours; the test CA lasts one day. The signing helper creates new files and refuses to overwrite an existing private key. Unix permissions are restricted; Windows secret protection additionally needs an approved ACL/secret store before UAT.

Real reports, customer records, case evidence, LMPS binaries, credentials and database dumps stay out of Git and both Plan folders. The secret scanner tests a synthetic canary, scans current tracked/unignored source and Git history, and redacts findings. This cannot replace managed secrets or review.

### Clock and operational evidence

Gateway logs and mock decision JSON use UTC; signed fixture payloads preserve their explicit offsets. The disposable PostgreSQL cluster and Compose configuration explicitly set UTC session/log display. New mock decisions derive a stable Asia/Vientiane decision date. Unit and database tests inject clock jumps and verify freshness boundaries, no additional dispatch, and timezone-independent storage/conversion. See [time handling](../architecture/time.md#time).

A read-only Windows time-service query on 17 December 2026 reported synchronization with `time.windows.com`. No host clock settings were changed. The actual clock-skew budget, environment NTP configuration, financial business-date contract, expiry/offset alert ownership and operational clock-skew drills remain pending under P02.04.3.

Revisit pending owners at the next handoff, with follow-up on 18 December 2026. Keep P00.01.1, P02.01.1, environment/security acceptance and all release approvals unchecked until authorized evidence exists.
