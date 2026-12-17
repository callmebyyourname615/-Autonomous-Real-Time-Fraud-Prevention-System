# Local verification — 17 December 2026

Scope: synthetic backend only, working tree based on commit `8cbef4e448672ecda364b583272f5122c01a0d23`. Changes are local and the tree is dirty; no approved production release is asserted. Frontend tracked files remain unchanged by this work. No named acceptance reviewer or launch authority is appointed.

## Runtime and test evidence

| Check | Observed result |
|---|---|
| Backend build and Go format/tests/vet | Passed with Node 24.24.0, Go 1.26.12 and local Python 3.11.4; gateway/worker/API build independently of frontend assets |
| Python tests | Baseline determinism, ten synthetic outcome-intake scenarios, real signing, tamper/binding/path checks, SBOM generation and safe local pointer rollback passed |
| Plaintext backend smoke | 74 unique rows: 61 ALLOW, 10 MONITOR, 3 BLOCK; payment routes 404; unavailable upstream/restricted upstream 503; readiness/liveness and metrics checked |
| mTLS backend smoke | API-to-gateway replay unchanged; old/new allowed identities work; unknown/missing/expired identities rejected; no plaintext fallback; expiry warning emitted |
| Go authorization tests | Cross-member/permission denial, header spoof rejection, and revocation on an already reused TLS connection passed |
| Go privacy/concurrency tests | Opaque IDs, fixed log fields, no query/header sentinel in logs/metrics, bounded labels and 100 concurrent counter updates passed |
| Mock core stage/queue metrics | Authentication, transaction, dispatch claim/dispatch, outcome and signing histograms/errors captured; pending/quarantined/UNKNOWN gauges checked with no account/request labels |
| Go race detector | All regular packages passed on Windows with LLVM-MinGW clang 23.1.8; database integration also passed with `-race` |
| PostgreSQL 18.7 native migration harness | New password-protected disposable cluster; clean schema install, invalid/duplicate row constraints, failed-upgrade rollback and cleanup passed |
| P03.01.1 schema documentation | Read-only SQL/document comparison verified six tables and all 40 column names/types/nullability/defaults, four views, four ERD foreign-key relationships, all four normalized-source migration checksums and local document links. [ERD/dictionary/ownership](database-schema.md). This step changes documentation only; runtime/database tests were not rerun for it. |
| P02.02.2 synthetic database access | Eight NOLOGIN groups; separately authenticated restricted writer/publisher/sink/migrator/readers; signed flow and notification recovery passed without administrator runtime access. SQLSTATE 42501 checks denied decision/payload/fingerprint edits, event update/delete, raw request access by readers, cross-member views, spoofed-claim bypass, DDL/TEMP/role escalation and access to future tables/functions; exact reader projection columns checked. [Scope and residual trust](database-access.md) |
| P02.04.3 local clock handling | Explicit UTC database/session/log configuration; named Asia/Vientiane decision dates; midnight/year/leap-day and equivalent-offset tests; exact two-minute freshness boundaries and one-nanosecond expiry; forward/backward signed-request clock jumps had no extra records or dispatches; Go/PostgreSQL parity passed in three session zones with the race detector |
| Signed database mock flow | 100 retries across two instances produced one decision/dispatch; preserved signed bytes; payload conflict, rejected signatures/duplicate JSON, distinct member scopes, BLOCK despite signer failure, no UNKNOWN/stalled resends, later confirmed outcome, outbox rollback and midnight identity reuse passed |
| Account feature ordering | 20 concurrent distinct intents produced exactly attempts 1–20 and 20 mock dispatches |
| Durable consistency | 27 mock requests, 27 effective decisions and 54 append-only events with 54 matching outbox rows |
| Mock notification worker | Two workers delivered 54 unique receipts; delivery-before-ack crash, lease exclusion/recovery, five-attempt quarantine, sanitized errors and audited replay preserved every payment state |
| Synthetic outcome intake | Exact matching, missing/ambiguous rejection, UNKNOWN separation, receipt-time cutoff, revisions/withdrawal, cross-reporter conflicts, reused references and multi-transaction case grouping passed |
| Group A replay signals | Exact 1m/5m/10m/1h/24h attempts, distinct recipients and exact attempted-value totals; all cutoffs/one-second expiry, equivalent-instant retry deduplication, overflow rejection and 5,000-event multi-day compaction tests passed |
| Secret checks | Gitleaks 8.30.1 canary detected; current source and both existing Git commits had zero findings with redacted output |
| Go advisory check | Govulncheck 1.11.0: no vulnerabilities found, including the pinned pgx 5.13.0 dependency |
| npm advisory check | Zero vulnerabilities reported |
| Plan consistency / diff | Both progress checkers and `git diff --check` pass; individual task completion does not close a subphase |

Primary commands:

```sh
python scripts/dev.py test
python -m ruff check scripts tests apps/fraud-ai
go test -race ./...
python tests/migrations.py --pg-bin /path/to/postgresql/bin --race
python scripts/security.py
npm audit --audit-level=high
python Plan/progress.py
```

On Windows, use the portable Node and LLVM-MinGW paths described in `development.md`; the database test used `%LOCALAPPDATA%\LMPS-Secure\tools\postgresql-18.7\pgsql\bin`. Temporary fixtures and clusters are stopped and cleaned by the harness. Existing PostgreSQL services are not used or stopped.

## Unverified / blocked

- Hosted Linux/Windows GitHub Actions have not run; Python 3.11.18 is pinned for CI but local tests used Python 3.11.4.
- Docker Compose is not installed here, so the digest-pinned/internal-network container configuration was not started.
- Environment NTP configuration, offset monitoring, approved clock-skew limits and the financial business-date contract remain pending. Injected clock tests do not prove node/database synchronization or wall-clock-safe attempt-window/lease behavior during actual clock steps. See [time handling](time.md); P02.04.3 stays unchecked.
- Model quality, peak TPS, p95/p99 targets, production RTO/RPO, real member formats and signing/routing authority are unverified.
- Local signature/pointer drills do not constitute managed signing, a complete deployment package, UAT promotion/rollback or release approval.
- All named representatives and launch/stop authorities remain pending by the owner's instruction. Production access, live routing, account freezes and enforcement are not authorized.
- P02.02.2 database roles cover a fresh synthetic cluster only. Actual LMPS readers, environment credentials/TLS, generalized tenant provisioning and deployer/approver enforcement are not provisioned or accepted. Fixture administration still performs fault injection and simulated review; publisher retry columns remain mutable under its granted SQL privileges.

P02.01.2, P02.03.1, P02.04.1, P02.04.2, the isolated mock deliverable P01.04.1 and the exact fixture windows in P05.02.1 have engineering evidence. All subphase/phase DONE gates remain unchecked. The mock servers share one test process; physical process/node loss is not validated. P03 prototype tests do not close production P03 tasks before the real P01 contract is approved. P04 real imports and P07 production publisher integration/acceptance remain open.
