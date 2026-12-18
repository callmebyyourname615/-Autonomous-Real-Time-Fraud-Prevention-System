# P02 development foundation

## Recommended delivery order

1. P02: make synthetic builds and checks reproducible before adding payment logic.
2. P01: agree on identity, signatures, rejection and reconciliation with the Switch team; prove the flow against a mock core.
3. P03: implement durable request reservations, decisions and outbox events against that contract.
4. P04–P05: ingest approved history and compute reproducible features. Synthetic fixtures can proceed earlier.
5. P06–P09: validate models, assemble the gateway and dashboard, then perform member UAT and release review.
6. P10–P11: approved rollout and operational handover.

P00 ownership, permissions, member data requests and business thresholds proceed alongside local P02 work. Real contracts remain prerequisites for a production schema and payment forwarding.

## Review of the starting repository

The starting application was an in-memory replay. Local services now include optional service mTLS and observability. A separate database-backed mock payment handler exercises durability and signed requests. The deployed gateway still serves read-only replay; it has no real payment handler, approved member protocol or trained fraud model. Sandbox migrations are not the production schema.

The original Makefile required Unix shell commands, and the smoke test assumed a Unix executable name. The Go directive requested an unavailable `go1.22` download on this machine. The machine's system Node 20 also differed from the documented Node 24. The runner now uses Python's standard library, an explicit Windows executable suffix and the runtime versions in `.nvmrc` and `go.mod`.

## Local verification

```sh
npm ci
python scripts/dev.py test
```

The test command builds deterministic replay artifacts, gateway/worker binaries with trimmed paths and CGO disabled, and the backend API only. It runs formatting checks, Go tests/vet, the [synthetic case domain tests](cases.md), Python tests, release-signature/SBOM/rollback checks, plaintext and mTLS HTTP smoke tests and the plan checker. Smoke tests verify gateway unavailability, rejected payment routes and all 74 synthetic replay decisions: 61 ALLOW, 10 MONITOR, 3 BLOCK. Test processes exit afterward. Runtime/build failures produce a nonzero exit status.

`python scripts/dev.py run` builds and starts the two loopback services. Ctrl+C stops them. Ports 13000 and 18080 must be free. Runtime installers are outside the repository; generated artifacts, binaries and dependencies remain ignored by Git.

On the current Windows workstation, Node 24 is available as a separate portable installation. Select it in each new PowerShell session before running npm or the sandbox:

```powershell
$env:PATH = "$env:LOCALAPPDATA\LMPS-Secure\tools\node-v24.24.0-win-x64;$env:PATH"
python scripts/dev.py test
```

Other machines can use nvm or an official Node installer. `.npmrc` rejects unsupported Node versions during dependency installation; the runner checks the exact version from `.nvmrc` before building.

## Automated checks

`.github/workflows/checks.yml` runs the same command on Linux and Windows. It also runs Go's race detector on Linux and checks npm dependencies for high/critical advisories. Actions use commit digests and read-only repository permissions. `npm ci` consumes the committed dependency lockfile.

Additional checks are:

```sh
python -m pip install -r requirements-dev.txt
python -m ruff check scripts tests apps/fraud-ai
go install golang.org/x/vuln/cmd/govulncheck@v1.11.0
go install -ldflags "-X github.com/zricethezav/gitleaks/v8/version.Version=8.30.1" github.com/zricethezav/gitleaks/v8@v8.30.1
python scripts/security.py
npm audit --audit-level=high
python tests/migrations.py --pg-bin /path/to/postgresql/bin --race
```

Put the installed Go tools on PATH. Gitleaks 8.30.1 checks a synthetic detection canary, current source and full Git history. The source snapshot respects ignored credentials/artifacts. A fully redacted working-tree diagnostic report is retained at ignored `artifacts/gitleaks-working-tree.json`; investigate failures without printing detected values. Govulncheck uses the selected Go toolchain's executable, including when an older Go launcher performs automatic toolchain selection. The migration command creates, authenticates to, stops and removes only its own temporary cluster; it does not accept an existing database URL. A C compiler is needed for `--race`.

On this workstation PostgreSQL 18.7 and LLVM-MinGW are installed under `%LOCALAPPDATA%\LMPS-Secure\tools`. For the migration race tests, prepend `llvm-mingw-20261215-ucrt-x86_64\bin` to PATH, set `CGO_ENABLED=1` and `CC=clang`, and use `postgresql-18.7\pgsql\bin` as `--pg-bin`. Current compatibility checks use the pinned Python 3.14.11 runtime under python-3.14.11; earlier checks used Python 3.11.4. The previous Python 3.11.18 pin was unavailable on hosted Windows. See [hosted CI evidence](hosted-ci.md) and [earlier local verification](verification-2026-12-17.md).

Local checks alone do not demonstrate hosted success. Actual run 50204100698 passed Ubuntu and Windows for source 150cccc; see [exact job results and platform scope](hosted-ci.md). Repository permissions, required reviewers and branch protection still need a repository administrator.

## Open P02 requirements

- P02.01.1: name reviewers and configure repository permissions and branch protection.
- P02.01.3: provision separate CI/UAT/shadow/production identities and enforce network egress isolation. Loopback listeners alone are not an egress firewall.
- P02.02: approve the drafted threat register, actual environment identities, DB/tenant roles, managed secrets and renewal/alert ownership. Service mTLS, denial, rotation, expiry and per-request revocation have local test evidence. [Synthetic database roles](database-access.md) also have independent-login writer/publisher/sink tests, member-filtered readers, safe projections and privilege/escalation denial tests; actual provisioning and acceptance stay open.
- P02.03.1: engineering checks are implemented and passed locally; hosted Ubuntu/Windows run 50204100698 passed after the documented runtime/bootstrap/fixture corrections; see [hosted CI evidence](hosted-ci.md). Protected-branch/reviewer acceptance remains pending.
- P02.03.2–3: signed manifests/SBOM/binding checks and local rollback tooling exist. Actual deployment integration, managed signing, approved artifact promotion and UAT rollback remain open.
- P02.04: HTTP and mock-core stage histograms/errors, queue gauges, readiness and private logs have local evidence. UTC configuration, Asia/Vientiane mock decision dates and deterministic clock-jump tests are described in [time handling](time.md). Actual operational export wiring, trace-to-database review, environment NTP/offset monitoring and approved clock-skew limits remain open.

No P02 subphase is complete until its acceptance criteria and reviewer evidence are recorded in `Plan/HANDOFF.md`.

## P03 synthetic schema work

The [schema ERD and dictionary](database-schema.md) describe the six implemented sandbox tables, ownership, permissions, migration order and production gaps. P03.01.1–3 remain open pending the real P01 identity/currency/tokenization contract and full migration/acceptance requirements. Use the existing disposable-cluster harness to verify the prototype; never point these fixture migrations at a shared or production database.

The native harness runs nine fresh-cluster scenarios in sequence: clean install, populated upgrade, actual child-process recovery, partition evaluation, query measurement, logical restore, [bounded mock admission/core-circuit recovery](failure-handling.md), [durable synthetic case storage](case-storage.md) and [physical/WAL named-point recovery](pitr-drill.md). PostgreSQL bin must include `pg_dump` and `pg_restore` for restore, plus `pg_basebackup`, `pg_verifybackup` and `pg_waldump` for PITR. The cases and pitr scenarios require the pinned Node version on PATH. The cases scenario also needs installed npm dependencies; it builds the API and compares the existing TypeScript case domain against SQL behavior. PITR uses the test-only authenticated encrypted-bundle helper before native recovery. Query, restore and PITR reports are retained under ignored `artifacts/`; temporary clusters, dumps and archives are removed. SQL/planner/native-backup/restart assertions do not become Go race tests merely because `--race` is selected.
