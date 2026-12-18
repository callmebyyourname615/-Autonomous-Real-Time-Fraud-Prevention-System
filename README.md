# LMPS Secure

Autonomous Real-Time Fraud Prevention System · Local simulation

The default local services replay 74 synthetic transfers across six fictional senders. They support optional service mTLS, readiness, metrics and signed release tooling. Explicit synthetic core mode now runs database-backed signed mock payment decisions, safe retries and uncertain-outcome handling against a pinned local TLS core, independently of Node and the frontend. Core mode also runs the durable local notification sink, authenticated metrics, member inquiry and signed reconciliation. Live routing and production enforcement are disabled. Core mode now retains shared runtime feature/evidence snapshots, defaults to OFF without an explicit signed policy, and provides scoped unresolved-state reporting. Scores are not trained fraud probabilities.

## Find your way around

Start with the [documentation map](docs/README.md), [test catalogue](tests/README.md), [CR01–CR11 review](docs/evidence/core-review-2026-12-18.md) or [current phase handoff](Plan/HANDOFF.md).

```text
apps/          Executable applications: gateway, worker, API, AI and owner-managed web
packages/      Shared Go domains: access, contracts, detection, features, sandbox core
internal/      Private test certificate support
database/      Ordered checksum-pinned migrations, experiments and synthetic seeds
infra/         Local infrastructure and explicit runtime configuration examples
scripts/       Stable build, release, audit, readiness and security entry points
tests/         unit / integration / contracts / smoke / support / fixtures
tools/         Go command-line signing and test certificate utilities
docs/          Topic guides: architecture / api / data / database / runtime / operations
               development / security / evidence
Plan/          Original phase IDs, acceptance gates, roadmap and handoff
artifacts/     Ignored generated outputs, private identities and verification logs
bin/           Ignored built executables
```

Applications own process startup and transport. Shared Go behavior stays in packages; test-only helpers stay in internal or tests. Go and AI unit tests remain beside the code they exercise. Dependencies remain pinned in the existing manifests.

## Run the sandbox

For the durable payment flow without Node or the frontend, use the [synthetic core runtime](docs/api/core.md#core-runtime): `go run ./apps/fraud-gateway -core-config artifacts/core/core.json`. It exposes signed `POST /sandbox/transfers` on loopback HTTPS port 18081 and uses PostgreSQL plus a pinned local mock core. Follow the guide to provision its disposable database, identities and configuration first.

Use the Node.js version in `.nvmrc` (24.24.0), Go 1.26.12 and Python 3.14.11 from `.python-version`. With nvm installed, run `nvm use` from this directory. Go can download the toolchain declared in `go.mod` when automatic toolchain selection is enabled. Install `requirements-ai.txt` for durable outcome/catalog commands and complete release packaging. See [owned local core operations](docs/operations/local-core.md).

```sh
npm ci
python scripts/dev.py test
python scripts/dev.py run
```

On macOS/Linux, use `python3` if `python` is unavailable. Make is optional: `make test` and `make run` call the same runner. With `python` on PATH, `npm test` and `npm run dev` also work. Run commands from the repository root.

Check `http://127.0.0.1:13000/api/replay` for 61 allowed, 10 monitored and 3 blocked simulations. See [the API contract](docs/api/replay.md#api) for request/response examples, authentication and errors. Press Ctrl+C to stop before running tests again. Services use loopback ports 13000 and 18080; the runner stops child processes on interruption.

The project owner develops `apps/fraud-web/`. Backend build/test/run commands build only the gateway, worker and API and do not require frontend assets. The existing full workspace `npm run build` remains available for the owner.

| Component | Responsibility |
|---|---|
| [fraud-ai](apps/fraud-ai) | Python statistical baseline and synthetic replay generation |
| [fraud-worker](apps/fraud-worker) | Go batch deduplication and exact five-window features |
| [fraud-gateway](apps/fraud-gateway) | Go simulated decisions, GET /healthz and GET /v1/replay on loopback port 18080 |
| [fraud-api](apps/fraud-api) | NestJS replay API and optional authenticated durable case service on loopback port 13000 |
| [fraud-web](apps/fraud-web) | React and TypeScript dashboard with search, filters and decision details |
| [infra](infra) | Optional PostgreSQL and Redis containers for isolated development |
| [sandbox core](packages/sandbox) | Signed mock payment handler and durable request/outbox invariants; explicit synthetic core runtime and test harness |

## Optional storage

The local replay runs without Docker. With Docker Compose available, set POSTGRES_PASSWORD to a fresh local sandbox secret in your shell, then run the following commands from the repository root.

```sh
docker compose -f infra/compose.yaml up -d
docker compose -f infra/compose.yaml ps
docker compose -f infra/compose.yaml down
```

PostgreSQL applies sandbox migrations only on first creation of the database volume. Both images use fixed versions and digests, and their network is internal. Ports 15432 and 16379 bind to loopback. The Redis sandbox has no authentication and must contain only disposable synthetic values on a trusted local machine. These containers are separate from the replay. Never reuse an existing database for migration tests; the [test harness](tests/integration/migrations.py) creates its own temporary cluster.

## Maintenance commands

| Task | Command |
|---|---|
| Build / run / complete backend regression | python scripts/dev.py build / run / test |
| Check secrets and Go advisories | python scripts/security.py |
| Create, verify and rehearse a signed local release | python scripts/release.py --help |
| Sign and verify retained case audit evidence | python -m scripts.case_audit --help |
| Bind a release to current Plan gaps | python -m scripts.readiness --help |
| Run the complete native database/process matrix | python -m tests.integration.migrations --pg-bin /path/to/postgresql/bin --race |
| Inspect acceptance progress | python Plan/progress.py |

The five scripts remain named entry points rather than new wrapper layers; [release procedures](docs/operations/releases.md) and [case evidence procedures](docs/database/cases.md) explain their inputs.

## Continue development

Read the [implementation plan](Plan/README.md), [handoff log](Plan/HANDOFF.md) and [architecture decision](docs/architecture/overview.md#architecture). Run `python3 Plan/progress.py` from this directory. Keep documentation in English. Never commit production credentials, bank reports, customer records, database dumps or LMPS binaries.

See [the development guide](docs/development/guide.md#development) for phase priorities, checks and remaining P02 requirements. Use the Ponytail skill before implementation, as recorded in [AGENTS.md](AGENTS.md).

The authoritative checklist is `C:\Users\Advice\Desktop\Plan`; the repository Plan copy records local engineering progress; the external Windows copy is unavailable from this Mac. Owners and launch/stop authorities remain pending. Read [security boundaries](docs/security/boundaries.md#security), [release tooling](docs/operations/releases.md#releases) and [the mock payment contract](docs/runtime/payments.md#mock-payments) before extending the core.

The optional [durable case runtime](docs/api/cases.md#case-runtime) connects the existing Nest backend to its isolated SQL domain using separate signed actor identities. It does not create another frontend or connect cases to payment dispatch.
