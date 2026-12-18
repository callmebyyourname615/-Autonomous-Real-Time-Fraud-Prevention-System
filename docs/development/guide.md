# Development and verification guide

<a id="development"></a>

## P02 development foundation

### Recommended delivery order

1. P02: make synthetic builds and checks reproducible before adding payment logic.
2. P01: agree on identity, signatures, rejection and reconciliation with the Switch team; prove the flow against a mock core.
3. P03: implement durable request reservations, decisions and outbox events against that contract.
4. P04–P05: ingest approved history and compute reproducible features. Synthetic fixtures can proceed earlier.
5. P06–P09: validate models, assemble the gateway and dashboard, then perform member UAT and release review.
6. P10–P11: approved rollout and operational handover.

P00 ownership, permissions, member data requests and business thresholds proceed alongside local P02 work. Real contracts remain prerequisites for a production schema and payment forwarding.

### Review of the starting repository

The starting application was an in-memory replay. Local services now include optional service mTLS and observability. The gateway's explicit [synthetic core mode](../api/core.md#core-runtime) now runs the existing database-backed signed payment handler on HTTPS loopback port 18081 without Node or replay artifacts. Default gateway mode remains read-only replay. There is no real payment handler, approved member protocol or trained fraud model. Sandbox migrations are not the production schema.

The original Makefile required Unix shell commands, and the smoke test assumed a Unix executable name. The Go directive requested an unavailable `go1.22` download on this machine. The machine's system Node 20 also differed from the documented Node 24. The runner now uses Python's standard library, an explicit Windows executable suffix and the runtime versions in `.nvmrc` and `go.mod`.

### Local verification

```sh
npm ci
python scripts/dev.py test
```

The test command builds deterministic replay artifacts, gateway/worker binaries with trimmed paths and CGO disabled, and the backend API only. It runs formatting checks, Go tests/vet, the [synthetic case domain tests](../api/cases.md#cases), Python tests, release-signature/SBOM/rollback checks, plaintext and mTLS HTTP smoke tests and the plan checker. Smoke tests verify gateway unavailability, rejected payment routes and all 74 synthetic replay decisions: 61 ALLOW, 10 MONITOR, 3 BLOCK. Test processes exit afterward. Runtime/build failures produce a nonzero exit status.

`python scripts/dev.py run` builds and starts the two loopback services. Ctrl+C stops them. Ports 13000 and 18080 must be free. Runtime installers are outside the repository; generated artifacts, binaries and dependencies remain ignored by Git.

On the current Windows workstation, Node 24 is available as a separate portable installation. Select it in each new PowerShell session before running npm or the sandbox:

```powershell
$env:PATH = "$env:LOCALAPPDATA\LMPS-Secure\tools\node-v24.24.0-win-x64;$env:PATH"
python scripts/dev.py test
```

Other machines can use nvm or an official Node installer. `.npmrc` rejects unsupported Node versions during dependency installation; the runner checks the exact version from `.nvmrc` before building.

### Automated checks

`.github/workflows/checks.yml` runs the same command on Linux and Windows. It also runs Go's race detector on Linux and checks npm dependencies for high/critical advisories. Actions use commit digests and read-only repository permissions. `npm ci` consumes the committed dependency lockfile.

Additional checks are:

```sh
python -m pip install -r requirements-dev.txt
python -m ruff check scripts tests apps/fraud-ai
go install golang.org/x/vuln/cmd/govulncheck@v1.11.0
go install -ldflags "-X github.com/zricethezav/gitleaks/v8/version.Version=8.30.1" github.com/zricethezav/gitleaks/v8@v8.30.1
python scripts/security.py
npm audit --audit-level=high
python -m tests.integration.migrations --pg-bin /path/to/postgresql/bin --race
```

Put the installed Go tools on PATH. Gitleaks 8.30.1 checks a synthetic detection canary, current source and full Git history. The source snapshot respects ignored credentials/artifacts. A fully redacted working-tree diagnostic report is retained at ignored `artifacts/gitleaks-working-tree.json`; investigate failures without printing detected values. Govulncheck uses the selected Go toolchain's executable, including when an older Go launcher performs automatic toolchain selection. The migration command creates, authenticates to, stops and removes only its own temporary cluster; it does not accept an existing database URL. A C compiler is needed for `--race`.

On this workstation PostgreSQL 18.7 and LLVM-MinGW are installed under `%LOCALAPPDATA%\LMPS-Secure\tools`. For the migration race tests, prepend `llvm-mingw-20261215-ucrt-x86_64\bin` to PATH, set `CGO_ENABLED=1` and `CC=clang`, and use `postgresql-18.7\pgsql\bin` as `--pg-bin`. Current compatibility checks use the pinned Python 3.14.11 runtime under python-3.14.11; earlier checks used Python 3.11.4. The previous Python 3.11.18 pin was unavailable on hosted Windows. See [hosted CI evidence](guide.md#hosted-ci) and [earlier local verification](../evidence/verification-2026-12-17.md#verification-2026-12-17).

Local checks alone do not demonstrate hosted success. Actual run 50204100698 passed Ubuntu and Windows for source 150cccc; see [exact job results and platform scope](guide.md#hosted-ci). Repository permissions, required reviewers and branch protection still need a repository administrator.

### Open P02 requirements

- P02.01.1: name reviewers and configure repository permissions and branch protection.
- P02.01.3: provision separate CI/UAT/shadow/production identities and enforce network egress isolation. Loopback listeners alone are not an egress firewall.
- P02.02: approve the drafted threat register, actual environment identities, DB/tenant roles, managed secrets and renewal/alert ownership. Service mTLS, denial, rotation, expiry and per-request revocation have local test evidence. [Synthetic database roles](../database/operations.md#database-access) also have independent-login writer/publisher/sink tests, member-filtered readers, safe projections and privilege/escalation denial tests; actual provisioning and acceptance stay open.
- P02.03.1: engineering checks are implemented and passed locally; hosted Ubuntu/Windows run 50204100698 passed after the documented runtime/bootstrap/fixture corrections; see [hosted CI evidence](guide.md#hosted-ci). Protected-branch/reviewer acceptance remains pending.
- P02.03.2–3: signed manifests/SBOM/binding checks and local rollback tooling exist. Actual deployment integration, managed signing, approved artifact promotion and UAT rollback remain open.
- P02.04: HTTP and mock-core stage histograms/errors, queue gauges, readiness and private logs have local evidence. UTC configuration, Asia/Vientiane mock decision dates and deterministic clock-jump tests are described in [time handling](../architecture/time.md#time). Actual operational export wiring, trace-to-database review, environment NTP/offset monitoring and approved clock-skew limits remain open.

No P02 subphase is complete until its acceptance criteria and reviewer evidence are recorded in `Plan/HANDOFF.md`.

### P03 synthetic schema work

The [schema ERD and dictionary](../architecture/data-model.md#database-schema) describe the six implemented sandbox tables, ownership, permissions, migration order and production gaps. P03.01.1–3 remain open pending the real P01 identity/currency/tokenization contract and full migration/acceptance requirements. Use the existing disposable-cluster harness to verify the prototype; never point these fixture migrations at a shared or production database.

The native harness runs nine fresh-cluster scenarios in sequence: clean install, populated upgrade, actual child-process recovery, partition evaluation, query measurement, logical restore, [bounded mock admission/core-circuit recovery](../operations/recovery.md#failure-handling), [durable synthetic case storage](../database/cases.md#case-storage) and [physical/WAL named-point recovery](../operations/recovery.md#pitr-drill). PostgreSQL bin must include `pg_dump` and `pg_restore` for restore, plus `pg_basebackup`, `pg_verifybackup` and `pg_waldump` for PITR. The cases and pitr scenarios require the pinned Node version on PATH. The cases scenario also needs installed npm dependencies; it builds the API and compares the existing TypeScript case domain against SQL behavior. PITR uses the test-only authenticated encrypted-bundle helper before native recovery. Query, restore and PITR reports are retained under ignored `artifacts/`; temporary clusters, dumps and archives are removed. SQL/planner/native-backup/restart assertions do not become Go race tests merely because `--race` is selected.

<a id="hosted-ci"></a>

## Hosted sandbox CI verification

P02.03.1 engineering checks are now verified against successful GitHub Actions runs for the exact source below. Local tests do not establish hosted success, and a green sandbox workflow does not grant production approval. The owner retains the frontend. This work changes test infrastructure and the Python pin only.

### Initial observed failure

Source commit: `8bf6fc36903e87e26ea77fc700236df323c8fb47`.

| Evidence | Observed result |
|---|---|
| [Run 50096173028](https://github.com/callmebyyourname615/-Autonomous-Real-Time-Fraud-Prevention-System/actions/runs/50096173028) | Completed with failure; both jobs inspected through the API. |
| [Windows job 154455408358](https://github.com/callmebyyourname615/-Autonomous-Real-Time-Fraud-Prevention-System/actions/runs/50096173028/job/154455408358) | setup-python could not find Python 3.11.18 x64 for Windows 2025. Later checks were skipped, not passed. |
| [Ubuntu job 154455409088](https://github.com/callmebyyourname615/-Autonomous-Real-Time-Fraud-Prevention-System/actions/runs/50096173028/job/154455409088) | Setup, lint, backend/unit tests, Go race detector, npm advisories and secret/Go advisory checks passed. Native migrations failed during pg_ctl startup. The original server log was lost during fixture cleanup, so its specific server error is unknown. |

Public run/job metadata was available. Logs required authenticated access, supplied through the existing Git credential helper in process memory. No connector installation, token/scope change or repository-permission change was needed. Raw logs and metadata stay under ignored artifacts; credentials and signed log redirect URLs are not printed or persisted. Official run/job links above are the review references.

### Corrections verified in hosted CI

`.python-version` now pins Python 3.14.11, verified as a stable release with Windows x64 and Linux x64 binaries in the [setup-python manifest](https://raw.githubusercontent.com/actions/python-versions/main/versions-manifest.json). It is a maintained [Python 3.14 release](https://www.python.org/downloads/release/python-31411/). Local validation uses an isolated runtime under `%LOCALAPPDATA%/LMPS-Secure/tools/python-3.14.11`; the official embeddable archive's SHA-256 was checked before extraction. Existing system Python installation and global PATH were not changed. Node 24.24.0, Go 1.26.12 and dependency/security-tool pins are retained.

Every newly initialized test cluster now sets `unix_socket_directories=''` in its owned configuration. Copies and restarts inherit it; all clients still use literal loopback TCP and fresh SCRAM credentials. Assertions check the empty socket setting on source, case restart and recovered target. Vendor socket directories can differ at build time; PostgreSQL documents that an [empty setting disables Unix sockets](https://www.postgresql.org/docs/18/runtime-config-connection.html#GUC-UNIX-SOCKET-DIRECTORIES). This removes a dependency on system-owned socket directories. Because the original hosted server log is unavailable, its precise startup cause is not claimed as proven.

The startup failure path prints at most the last 8 KiB of its owned synthetic server log before cleanup, then propagates the failed process result. A diagnostic test injects a startup failure, verifies bounded tail output and confirms owned data removal. This is test-startup output, not a production logging mechanism.

Python 3.14.11's strict mTLS smoke uncovered a separate test-certificate defect: issued leaves lacked Authority Key Identifiers. The regression test first reproduced missing issuer bindings for all five generated identities. The fixture now parses the generated CA certificate before issuing leaves, retaining the actual generated Subject Key Identifier for their authority binding. The test checks key identifiers and issuer signatures, and strict mTLS/rotation/denial/expiry smoke passes. [Go's certificate API](https://pkg.go.dev/crypto/x509#CreateCertificate) describes these identifier relationships; [Python's default SSL context](https://docs.python.org/3.14/library/ssl.html#ssl.create_default_context) enables strict validation. No certificate-verification flag, authentication check or production trust configuration was weakened.

Safe [tar data filtering](https://docs.python.org/3.14/library/tarfile.html#tarfile.data_filter) does not preserve directory permission modes. Recovered data directories now explicitly receive owner-only mode 0700 after the owned-root check, with a POSIX assertion and measured before/after mode output. PostgreSQL requires [private data-directory permissions](https://www.postgresql.org/docs/18/creating-cluster.html). A POSIX-only regression starts with mode 0755, verifies private recovery without changing the source, and retains archive-only WAL exclusion. Windows explicitly skips this mode-bit assertion test. Source and positive-recovery startup failures share the bounded log helper; safe extraction and ownership checks are unchanged. The successful run below measured the decrypted recovery root at 0755 before normalization to 0700; both negative recovery roots remained 0700. Native recovery then passed.

### Verification status

Candidate `80879575285528af9bfc1f67038c1696dc73cc46` is pushed. [Run 50202881940](https://github.com/callmebyyourname615/-Autonomous-Real-Time-Fraud-Prevention-System/actions/runs/50202881940) is being inspected: Windows job `154828233000`, Ubuntu job `154828233279`. Windows completed successfully. Ubuntu passed its first eight native scenarios and then failed starting the decrypted PITR target; the overall run failed. Its specific recovery server error was lost before this second diagnostic correction.

Verified source: `150cccc536f5be73ef239a91591f84e5e56169b9`.

| Hosted evidence | Terminal result and scope |
|---|---|
| [Run 50204100698](https://github.com/callmebyyourname615/-Autonomous-Real-Time-Fraud-Prevention-System/actions/runs/50204100698) | SUCCESS; exact source SHA matched in the API. Created 2026-12-18 01:47:41 UTC, completed 01:50:58 UTC. |
| [Ubuntu job 154832253419](https://github.com/callmebyyourname615/-Autonomous-Real-Time-Fraud-Prevention-System/actions/runs/50204100698/job/154832253419) | SUCCESS: setup, lint, backend build/Go tests/vet, six Node cases, 26 AI and 30 auxiliary Python tests, plaintext/strict mTLS smoke, Go race, npm advisories, pinned security tools, secret/Go advisory checks and all nine native PostgreSQL scenarios. |
| [Windows job 154832253586](https://github.com/callmebyyourname615/-Autonomous-Real-Time-Fraud-Prevention-System/actions/runs/50204100698/job/154832253586) | SUCCESS: applicable setup/lint/build/backend/unit/smoke/npm/security checks. 26 AI tests and 30 auxiliary tests were reported; exactly one POSIX permission unit was skipped. Go race and native PostgreSQL steps are Linux-only and were not executed in this job. |

Observed runtime versions in both logs: Node 24.24.0, Go 1.26.12 and CPython 3.14.11. Linux native PostgreSQL reports 18.7, Ubuntu package 18.7-1.pgdg26.04+5, compiled with GCC 15.2.0. Configured security/lint pins remain Ruff 0.17.7, Gitleaks 8.30.1 and govulncheck 1.11.0. Linux log shows exactly nine scenario starts followed by successful recovery completion; the POSIX unit and recovered directory measurements both confirm 0755 to 0700 normalization. Local raw logs/metadata are retained under ignored artifacts/ci-150cccc; the stable official links above are the review references.

The historical local Windows WinError 5 scratch-file anomaly did not recur in these successful hosted jobs; its exact original cause remains unconfirmed. No WAL retry loop, skip, permission exclusion or checksum/path guard relaxation was introduced. A subsequent documentation-only commit records this evidence; its delivery SHA and hosted result are reported in the chat rather than recursively editing this evidence after every documentation commit. The workflow retains two OS jobs; Go race and native PostgreSQL steps run on Linux, while Windows runs its applicable build/test/advisory checks. A platform-conditional skip is not proof that the skipped check ran there.

All named reviewers and production environment/launch-stop authorities remain pending. P02 subphase/phase acceptance, managed secrets/signing, target deployment, production recovery and actual member UAT remain open. Live routing and enforcement stay disabled.

<a id="uat-coverage"></a>

## T01-T12 local evidence and member-UAT gaps

P09.01.1 preparation only. Every row remains NOT_VERIFIED for actual member UAT. The local tests below use synthetic data, generated keys and isolated loopback services/databases. They are engineering evidence for their narrow behavior, not accepted actual member formats, money movement or production targets.

| Test | Existing local evidence | Required actual evidence / gap |
|---|---|---|
| T01 - protocol/authentication | Strict signed mock JSON, original-byte forwarding, signature/member/conflict rejection in packages/sandbox/integration_test.go and payment_test.go. | Approved JSON/ISO/other formats, canonicalization, account/member binding, actual keys/routing and target-release member traces. |
| T02 - concurrent/midnight retry | 100 retries across two mock instances, one decision/receipt, midnight identity reuse and independent-member keys. | Real deployment replicas, approved retry identity/time rules and Switch/member debit-credit evidence. |
| T03 - changed/reused identity | Fingerprint conflict and member-separated reuse tests in TestMockPaymentIntegrity. | Actual reference reuse/settlement contract and approved inquiry/error behavior. |
| T04 - crash/unknown/late outcome | Four actual child kills/restarts, no speculative resend, post-dispatch UNKNOWN, explicit late outcomes, blocked outcome persistence and database restart. | Authoritative Switch reconciliation/reversal sources, host/network/database failover and assigned UNKNOWN ownership. |
| T05 - block/signer outage/status | Persisted BLOCKED despite signer outage; no core receipt; signed retry after signer recovery. | Approved bank rejection/status inquiry/confirm/reversal behavior and actual signing service. |
| T06 - point-in-time features | Exact fixture windows/dedup, 5,000-event compaction, time-zone/clock boundaries and intake/split receipt-cutoff tests. | Approved event mapping, real late/reordered histories, serving freshness and online/offline parity snapshots. |
| T07 - model/segment/policy | Exact synthetic amount/frequency score and action-boundary regression; decisions never become verified labels. | Validated real model, merchant/personal/unknown segments, rule/model evidence policy and approved missing-data behavior. |
| T08 - dependency failures | Admission/core circuit, isolated DB-login outage, blocked decision/outcome writes, signer failure and bounded outbox retry/quarantine. | Actual Redis/model/HSM/queue topology, incompatible/expired candidate handling and approved member-specific fallbacks. |
| T09 - authorization | Service mTLS scope/revocation, DB member/role denial, case binding expiry/spoof/restore checks and signed export scope/expiry/witness tests. | Actual operator SSO/MFA, evidence/export permissions, self-approval prohibition and accepted durable audit. |
| T10 - load/soak | Concurrent retry/account fixtures, bounded admission and 12,000-row query/index/buffer/WAL measurements. | Approved real peak/mix/latency/error budgets; sustained, spike and eight-hour soak; CPU/pools/Redis/WAL/consumer-lag evidence. No accepted TPS claim. |
| T11 - recovery/rollback | Logical payment/case restore, authenticated encrypted synthetic bundle recovery with separately held disposable keys, interrupted write/sync/publication and owned-process-loss tests, physical base-backup verification/tamper denial, archive-only named-point WAL recovery paused read-only, native missing/corrupt required-WAL terminal failure without promotion, post-point loss boundary, own-database restart and signed local artifact-pointer rollback. | Managed encrypted storage/backups and key custody, production WAL/PITR/other recovery targets, HA/fencing, cache rebuild and target-deployment rollback against approved RTO/RPO. |
| T12 - shadow/canary/stop | Read-only synthetic replay; member-scoped mock pause/drain/resume preserves READY and uncertainty. | Authorized passive mirror, signed fleet scope/modes, live canary exposure limits, actual stop/restart/notification procedure and signed GO. |

Primary commands are `python scripts/dev.py test` and `python -m tests.integration.migrations --pg-bin /path/to/postgresql/bin --race`, with runtime requirements in [development](guide.md#development). The Node case suite has six tests; Python tests include outcome/model-preparation and actual-signature fixtures. SQL/psql/restore assertions are not Go race-detector coverage. Hosted/target-environment validation remains separate.

The [readiness reporter](../operations/releases.md#readiness) deliberately leaves all twelve UAT statuses NOT_VERIFIED. The [release blocker register](../operations/releases.md#release-blockers) identifies proposed owners and clearing evidence. Actual UAT must bind execution time, release/version/fixture digests, environment, expected/actual result, redacted traces, reviewer authority and retest references as required by Plan/ACCEPTANCE.md. No local document may authorize P10.
