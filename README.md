# LMPS Secure

Autonomous Real-Time Fraud Prevention System · Local simulation

The deployed local services replay 74 synthetic transfers across six fictional senders. They support optional service mTLS, readiness, metrics and signed release tooling. A separate database-backed test harness proves signed mock payment decisions, safe retries and uncertain-outcome handling against a pinned local TLS core. Live routing and production enforcement are disabled. Scores are not trained fraud probabilities.

## Run the sandbox

Use the Node.js version in `.nvmrc` (24.24.0), Go 1.26.12 and Python 3.11 or newer. CI selects Python 3.11.18 from `.python-version`. With nvm installed, run `nvm use` from this directory. Go can download the toolchain declared in `go.mod` when automatic toolchain selection is enabled.

```sh
npm ci
python scripts/dev.py test
python scripts/dev.py run
```

On macOS/Linux, use `python3` if `python` is unavailable. Make is optional: `make test` and `make run` call the same runner. With `python` on PATH, `npm test` and `npm run dev` also work. Run commands from the repository root.

Check `http://127.0.0.1:13000/api/replay` for 61 allowed, 10 monitored and 3 blocked simulations. See [the API contract](docs/api.md) for request/response examples, authentication and errors. Press Ctrl+C to stop before running tests again. Services use loopback ports 13000 and 18080; the runner stops child processes on interruption.

The project owner develops `apps/fraud-web/`. Backend build/test/run commands build only the gateway, worker and API and do not require frontend assets. The existing full workspace `npm run build` remains available for the owner.

| Component | Responsibility |
|---|---|
| [fraud-ai](apps/fraud-ai) | Python statistical baseline and synthetic replay generation |
| [fraud-worker](apps/fraud-worker) | Go batch deduplication and five-minute features |
| [fraud-gateway](apps/fraud-gateway) | Go simulated decisions, GET /healthz and GET /v1/replay on loopback port 18080 |
| [fraud-api](apps/fraud-api) | NestJS GET /api/replay and static web assets on loopback port 13000 |
| [fraud-web](apps/fraud-web) | React and TypeScript dashboard with search, filters and decision details |
| [infra](infra) | Optional PostgreSQL and Redis containers for isolated development |
| [sandbox proof](packages/sandbox) | Signed mock payment handler and durable request/outbox invariants; available only to the test harness |

## Optional storage

The local replay runs without Docker. With Docker Compose available, set POSTGRES_PASSWORD to a fresh local sandbox secret in your shell, then run the following commands from the repository root.

```sh
docker compose -f infra/compose.yaml up -d
docker compose -f infra/compose.yaml ps
docker compose -f infra/compose.yaml down
```

PostgreSQL applies sandbox migrations only on first creation of the database volume. Both images use fixed versions and digests, and their network is internal. Ports 15432 and 16379 bind to loopback. The Redis sandbox has no authentication and must contain only disposable synthetic values on a trusted local machine. These containers are separate from the replay. Never reuse an existing database for migration tests; the [test harness](tests/migrations.py) creates its own temporary cluster.

## Continue development

Read the [implementation plan](Plan/README.md), [handoff log](Plan/HANDOFF.md) and [architecture decision](docs/architecture.md). Run `python3 Plan/progress.py` from this directory. Keep documentation in English. Never commit production credentials, bank reports, customer records, database dumps or LMPS binaries.

See [the development guide](docs/development.md) for phase priorities, checks and remaining P02 requirements. Use the Ponytail skill before implementation, as recorded in [AGENTS.md](AGENTS.md).

The authoritative checklist is `C:\Users\Advice\Desktop\Plan`; the repository Plan copy retains matching engineering progress. Owners and launch/stop authorities remain pending. Read [security boundaries](docs/security.md), [release tooling](docs/releases.md) and [the mock payment contract](docs/mock-payments.md) before extending the core.
