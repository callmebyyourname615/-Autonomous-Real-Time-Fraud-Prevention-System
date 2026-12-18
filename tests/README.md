# Backend test catalogue

Run commands from the repository root with the Node/Go/Python versions pinned in .nvmrc, go.mod and .python-version. Database checks create and remove their own password-protected loopback clusters; they never accept an existing database URI.

| Location | Responsibility | Entry point |
|---|---|---|
| unit/ | Python release, readiness, signed case audit, migration manifest, encrypted backup and WAL failure checks | python -m unittest discover -s tests/unit -t . |
| integration/ | Actual PostgreSQL, Go gateway/publisher, Nest case service, crash/recovery and restore scenarios | python -m tests.integration.migrations --pg-bin /path/to/postgresql/bin --race |
| contracts/ | Node case domain and shared SQL/reference vectors | node --test tests/contracts/cases.cjs |
| smoke/ | Real-process replay HTTP and strict service mTLS | python -m tests.smoke.replay; python -m tests.smoke.mtls |
| support/ | Shared migration validation, owned WAL transfer and authenticated backup helpers | Imported by the tests; WAL helper also has an owned-fixture CLI |
| fixtures/ | Fixed old-schema Go binary used unchanged during upgrade and rollback | Built by the integration harness |
| apps/fraud-ai/test_*.py | Python AI/intake/dataset/split unit checks, beside their application modules | python -m unittest discover -s apps/fraud-ai |
| Go *_test.go beside source | Package and runtime checks, including race detection | go test -race ./... |

## Main regression

```sh
python scripts/dev.py test
go test -race ./...
python -m ruff check scripts tests apps/fraud-ai
```

The backend runner builds the gateway, worker and existing Nest backend, then checks formatting, Go tests/vet, Node contracts, AI/Python unit tests, actual replay HTTP, strict mTLS and Plan progress. It does not require frontend assets.

## Database and process matrix

| Scenario | Boundary exercised |
|---|---|
| clean | Fresh verified SQL, invalid/duplicate constraints, atomic rollback, scoped grants and original payment/outbox races |
| upgrade | Populated migration sequence, injected upgrade failure, fixed schema-002 binary compatibility and rollback |
| process | Actual child kills before/after decision commit, dispatch claim and receipt-before-outcome |
| partitions | Exact daily ranges, registries, late outcomes and partition pruning |
| queries | Bounded query/index/buffer/WAL measurements |
| restore | Checksum-gated logical restore, exact data/ACL retention and uncertain outcome preservation |
| failures | Admission saturation, signer/DB/lock/deadline/circuit failures and uncertain non-resend |
| cases | Shared TypeScript/SQL vectors, scopes, revision races, identity expiry/rebinding, restart, signed audit and restore |
| pitr | Authenticated encrypted physical backup and WAL replay; wrong/missing/tampered inputs and safe publication failures |
| core | Signed runtime requests, metrics, inquiry/reconciliation, OFF/SHADOW/ENFORCE, evidence, expiry-through-lock and recovery |
| case-runtime | Actual HTTPS Nest lifecycle, authorization, contention, dependency failure and restart |
| linkage | Actual outbox-to-case flow, concurrent deduplication, signature provenance, atomic failure, quarantine and ACK-loss crash |

Run one scenario without changing the harness:

```sh
python -c 'from pathlib import Path; from tests.integration.migrations import check_migrations; check_migrations(Path("/path/to/postgresql/bin"), race=True, scenario="linkage")'
```

A plain go test skips database-tagged checks unless their harness owns a disposable database. It is not a replacement for this native matrix. Read each skip in context: the matrix activates the relevant integration gates. Windows skips POSIX-only permission checks and the workflow runs native/race scenarios on Linux. Local evidence must identify its actual PostgreSQL/tool versions; it cannot certify another host, live member contract or financial integration.
