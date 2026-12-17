# LMPS Secure

Autonomous Real-Time Fraud Prevention System · Local simulation

This first implementation replays 74 synthetic transfers across six fictional senders. It uses a historical median and a sample scoring policy. It cannot authenticate, forward or block a real payment. The scores are not trained fraud probabilities.

## Run the sandbox

Use Node.js 24 with npm, Go 1.22 or newer, Python 3.10 or newer and Make. With nvm installed, run `nvm use` from this directory to select the version in `.nvmrc`.

```sh
npm ci
make test
make run
```

Open [the transaction monitor](http://127.0.0.1:13000). Select **Replay batch**, filter by decision or search for `SIM-1074`. Select the reference to inspect the median, attempt count and point breakdown. Expect 61 allowed, 10 monitored and 3 blocked simulations. Press Ctrl+C to stop before running tests again. Both commands use local ports 13000 and 18080.

| Component | Responsibility |
|---|---|
| [fraud-ai](apps/fraud-ai) | Python statistical baseline and synthetic replay generation |
| [fraud-worker](apps/fraud-worker) | Go batch deduplication and five-minute features |
| [fraud-gateway](apps/fraud-gateway) | Go simulated decisions, GET /healthz and GET /v1/replay on loopback port 18080 |
| [fraud-api](apps/fraud-api) | NestJS GET /api/replay and static web assets on loopback port 13000 |
| [fraud-web](apps/fraud-web) | React and TypeScript dashboard with search, filters and decision details |
| [infra](infra) | Optional PostgreSQL and Redis containers for isolated development |

## Optional storage

The local replay runs without Docker. With Docker Compose available, set POSTGRES_PASSWORD to a fresh local sandbox secret in your shell, then run the following commands from the repository root.

```sh
docker compose -f infra/compose.yaml up -d
docker compose -f infra/compose.yaml ps
docker compose -f infra/compose.yaml down
```

PostgreSQL initializes [the sandbox schema](database/migrations/001_shadow.sql) only on first creation of the database volume. Ports 15432 and 16379 bind to loopback. The Redis sandbox has no authentication and must contain only disposable synthetic values on a trusted local machine. These containers are separate from the replay.

## Continue development

Read the [implementation plan](Plan/README.md), [handoff log](Plan/HANDOFF.md) and [architecture decision](docs/architecture.md). Run `python3 Plan/progress.py` from this directory. Keep documentation in English. Never commit production credentials, bank reports, customer records, database dumps or LMPS binaries.
