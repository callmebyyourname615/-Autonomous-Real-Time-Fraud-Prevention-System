# Hosted sandbox CI verification

P02.03.1 is being verified against actual GitHub Actions runs. Local tests do not establish hosted success, and a green sandbox workflow does not grant production approval. The owner retains the frontend. This work changes test infrastructure and the Python pin only.

## Initial observed failure

Source commit: `8bf6fc36903e87e26ea77fc700236df323c8fb47`.

| Evidence | Observed result |
|---|---|
| [Run 50096173028](https://github.com/callmebyyourname615/-Autonomous-Real-Time-Fraud-Prevention-System/actions/runs/50096173028) | Completed with failure; both jobs inspected through the API. |
| [Windows job 154455408358](https://github.com/callmebyyourname615/-Autonomous-Real-Time-Fraud-Prevention-System/actions/runs/50096173028/job/154455408358) | setup-python could not find Python 3.11.18 x64 for Windows 2025. Later checks were skipped, not passed. |
| [Ubuntu job 154455409088](https://github.com/callmebyyourname615/-Autonomous-Real-Time-Fraud-Prevention-System/actions/runs/50096173028/job/154455409088) | Setup, lint, backend/unit tests, Go race detector, npm advisories and secret/Go advisory checks passed. Native migrations failed during pg_ctl startup. The original server log was lost during fixture cleanup, so its specific server error is unknown. |

Public run/job metadata was available. Logs required authenticated access, supplied through the existing Git credential helper in process memory. No connector installation, token/scope change or repository-permission change was needed. Raw logs and metadata stay under ignored artifacts; credentials and signed log redirect URLs are not printed or persisted. Official run/job links above are the review references.

## Corrections under validation

`.python-version` now pins Python 3.14.11, verified as a stable release with Windows x64 and Linux x64 binaries in the [setup-python manifest](https://raw.githubusercontent.com/actions/python-versions/main/versions-manifest.json). It is a maintained [Python 3.14 release](https://www.python.org/downloads/release/python-31411/). Local validation uses an isolated runtime under `%LOCALAPPDATA%/LMPS-Secure/tools/python-3.14.11`; the official embeddable archive's SHA-256 was checked before extraction. Existing system Python installation and global PATH were not changed. Node 24.24.0, Go 1.26.12 and dependency/security-tool pins are retained.

Every newly initialized test cluster now sets `unix_socket_directories=''` in its owned configuration. Copies and restarts inherit it; all clients still use literal loopback TCP and fresh SCRAM credentials. Assertions check the empty socket setting on source, case restart and recovered target. Vendor socket directories can differ at build time; PostgreSQL documents that an [empty setting disables Unix sockets](https://www.postgresql.org/docs/18/runtime-config-connection.html#GUC-UNIX-SOCKET-DIRECTORIES). This removes a dependency on system-owned socket directories. Because the original hosted server log is unavailable, its precise startup cause is not claimed as proven.

The startup failure path prints at most the last 8 KiB of its owned synthetic server log before cleanup, then propagates the failed process result. A diagnostic test injects a startup failure, verifies bounded tail output and confirms owned data removal. This is test-startup output, not a production logging mechanism.

Python 3.14.11's strict mTLS smoke uncovered a separate test-certificate defect: issued leaves lacked Authority Key Identifiers. The regression test first reproduced missing issuer bindings for all five generated identities. The fixture now parses the generated CA certificate before issuing leaves, retaining the actual generated Subject Key Identifier for their authority binding. The test checks key identifiers and issuer signatures, and strict mTLS/rotation/denial/expiry smoke passes. [Go's certificate API](https://pkg.go.dev/crypto/x509#CreateCertificate) describes these identifier relationships; [Python's default SSL context](https://docs.python.org/3.14/library/ssl.html#ssl.create_default_context) enables strict validation. No certificate-verification flag, authentication check or production trust configuration was weakened.

Safe [tar data filtering](https://docs.python.org/3.14/library/tarfile.html#tarfile.data_filter) does not preserve directory permission modes. Recovered data directories now explicitly receive owner-only mode 0700 after the owned-root check, with a POSIX assertion and measured before/after mode output. PostgreSQL requires [private data-directory permissions](https://www.postgresql.org/docs/18/creating-cluster.html). A POSIX-only regression starts with mode 0755, verifies private recovery without changing the source, and retains archive-only WAL exclusion. Windows explicitly skips this mode-bit assertion test. Source and positive-recovery startup failures share the bounded log helper; safe extraction and ownership checks are unchanged. This is being verified against a new exact hosted run.

## Verification status

Candidate `80879575285528af9bfc1f67038c1696dc73cc46` is pushed. [Run 50202881940](https://github.com/callmebyyourname615/-Autonomous-Real-Time-Fraud-Prevention-System/actions/runs/50202881940) is being inspected: Windows job `154828233000`, Ubuntu job `154828233279`. Windows completed successfully. Ubuntu passed its first eight native scenarios and then failed starting the decrypted PITR target; the overall run failed. Its specific recovery server error was lost before this second diagnostic correction.

The candidate must be pushed and its exact run/job results recorded here before hosted verification can be called successful. The workflow retains two OS jobs; Go race and native PostgreSQL steps run on Linux, while Windows runs its applicable build/test/advisory checks. A platform-conditional skip is not proof that the skipped check ran there.

All named reviewers and production environment/launch-stop authorities remain pending. P02 subphase/phase acceptance, managed secrets/signing, target deployment, production recovery and actual member UAT remain open. Live routing and enforcement stay disabled.
