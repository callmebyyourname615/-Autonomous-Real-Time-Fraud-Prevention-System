"""Operate an owned, loopback-only synthetic core; never adopt an existing database."""

import argparse
import base64
import contextlib
import hashlib
import http.client
import json
import os
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from time import monotonic, sleep
from urllib.parse import urlsplit, urlunsplit

import psycopg
from psycopg import sql

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts import case_audit, release  # noqa: E402
from scripts.migrations import verified_sources  # noqa: E402

ARTIFACTS = ROOT / "artifacts"
SUFFIX = ".exe" if os.name == "nt" else ""
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


class OperationError(Exception):
    pass


def execute(command, *, env=None, timeout=60, capture=True):
    result = subprocess.run(
        list(map(str, command)),
        cwd=ROOT,
        env=env,
        stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
        stderr=subprocess.PIPE if capture else subprocess.DEVNULL,
        timeout=timeout,
        creationflags=NO_WINDOW,
    )
    if result.returncode:
        raise OperationError("CORE_TOOL_FAILED")
    return result.stdout or b""


def owned(root, new=False):
    root = Path(root).absolute()
    if (
        not root.resolve().is_relative_to(ARTIFACTS.resolve())
        or root.resolve() == ARTIFACTS.resolve()
        or not re.fullmatch("core-[A-Za-z0-9_-]+", root.name)
    ):
        raise OperationError("INVALID_CORE_ROOT")
    for path in [root, *root.parents]:
        if path.is_symlink() or path.is_junction():
            raise OperationError("INVALID_CORE_ROOT")
        if path == ARTIFACTS:
            break
    if new:
        root.mkdir(mode=0o700, parents=False, exist_ok=False)
    elif not root.is_dir():
        raise OperationError("INVALID_CORE_ROOT")
    return root.resolve()


def write_new(path, data):
    with path.open("xb") as output:
        path.chmod(0o600)
        output.write(data)
        output.flush()
        os.fsync(output.fileno())


@contextlib.contextmanager
def operation(root):
    path = root / ".operation.lock"
    if path.is_symlink():
        raise OperationError("INVALID_CORE_ROOT")
    with path.open("a+b") as handle:
        path.chmod(0o600)
        if path.stat().st_size == 0:
            handle.write(b"0")
            handle.flush()
        handle.seek(0)
        try:
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as error:
            raise OperationError("CORE_OPERATION_BUSY") from error
        try:
            yield
        finally:
            handle.seek(0)
            if os.name == "nt":
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(handle, fcntl.LOCK_UN)


def port():
    with socket.create_server(("127.0.0.1", 0)) as probe:
        return probe.getsockname()[1]


def profile(root, maintenance=False):
    if ((root / ".rotation.json").exists() or (root / ".rotation.json").is_symlink()) and not maintenance:
        raise OperationError("CORE_ROTATION_PENDING")
    if ((root / ".upgrade.json").exists() or (root / ".upgrade.json").is_symlink()) and not maintenance:
        raise OperationError("CORE_UPGRADE_PENDING")
    check_directories(root)
    path = root / "private" / "profile.json"
    if path.is_symlink() or path.stat().st_size > 1048576:
        raise OperationError("INVALID_CORE_PROFILE")
    value = json.loads(path.read_bytes())
    if (
        value.get("mode") != "SYNTHETIC"
        or value.get("schema_version") != 1
        or not re.fullmatch("[0-9a-f]{32}", value.get("instance_id", ""))
        or type(value.get("port")) is not int
        or not 1 <= value["port"] <= 65535
        or not re.fullmatch("[0-9]{1,20}", value.get("system_identifier", ""))
        or type(value.get("dispatch_control_required", False)) is not bool
        or type(value.get("worker_required", False)) is not bool
        or type(value.get("migration_tracking", False)) is not bool
        or type(value.get("health_required", False)) is not bool
    ):
        raise OperationError("INVALID_CORE_PROFILE")
    for name, url in value["environment"].items():
        endpoint=urlsplit(url)
        if (not re.fullmatch(r"LMPS_(SANDBOX|CASE|OUTCOMES)_[A-Z0-9_]*DATABASE_URL",name)
                or endpoint.scheme not in ("postgresql","postgres") or endpoint.hostname!="127.0.0.1"
                or endpoint.port!=value["port"] or endpoint.path not in ("/fraud_sandbox","/fraud_cases")
                or not endpoint.username or not endpoint.password or endpoint.query!="sslmode=disable" or endpoint.fragment):
            raise OperationError("INVALID_CORE_PROFILE")
    return value


def check_directories(root):
    for name in ("data","private"):
        path=root/name
        if not path.is_dir() or path.is_symlink() or path.is_junction() or path.resolve().parent!=root:
            raise OperationError("INVALID_CORE_ROOT")


def configuration_witness(root):
    return configuration_digest(root / "private")


def configuration_digest(directory):
    files = {}
    if directory.is_symlink() or directory.is_junction():
        raise OperationError("INVALID_CORE_CONFIGURATION")
    for path in sorted(directory.iterdir()):
        if path.is_symlink() or path.is_junction() or not path.is_file():
            raise OperationError("INVALID_CORE_CONFIGURATION")
        files[path.name] = release.digest(path)
    return hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()


def pg_tools(directory):
    directory = Path(directory).resolve(strict=True)
    for name in (
        "initdb",
        "pg_ctl",
        "pg_basebackup",
        "pg_verifybackup",
        "pg_controldata",
        "psql",
    ):
        if not (directory / (name + SUFFIX)).is_file():
            raise OperationError("MISSING_POSTGRESQL_TOOL")
    if (
        not execute([directory / ("pg_ctl" + SUFFIX), "--version"])
        .decode()
        .startswith("pg_ctl (PostgreSQL) 18.")
    ):
        raise OperationError("UNSUPPORTED_POSTGRESQL_VERSION")
    return directory


def admin(value, database="postgres"):
    return psycopg.connect(
        host="127.0.0.1",
        hostaddr="127.0.0.1",
        port=value["port"],
        dbname=database,
        user="lmps_local_admin",
        password=value["admin_password"],
        sslmode="disable",
        connect_timeout=3,
        autocommit=True,
        options="-c timezone=UTC -c statement_timeout=10000 -c lock_timeout=1000",
    )


@contextlib.contextmanager
def database(root, value, readonly=False):
    check_directories(root)
    if value.get("restored") and not readonly:
        raise OperationError("RESTORED_CORE_IS_READ_ONLY")
    tools = pg_tools(value["pg_bin"])
    status = subprocess.run(
        [str(tools / ("pg_ctl" + SUFFIX)), "-D", str(root / "data"), "status"],
        capture_output=True,
        creationflags=NO_WINDOW,
    )
    if status.returncode != 3:
        raise OperationError("CORE_DATABASE_ALREADY_RUNNING")
    options = f"-h 127.0.0.1 -p {value['port']} -c timezone=UTC -c log_timezone=UTC"
    if readonly:
        options += " -c default_transaction_read_only=on"
    execute(
        [
            tools / ("pg_ctl" + SUFFIX),
            "-D",
            root / "data",
            "-l",
            root / "postgres.log",
            "-o",
            options,
            "-w",
            "start",
        ],
        capture=False,
    )
    try:
        with admin(value) as connection:
            identity = connection.execute(
                "SELECT system_identifier::text FROM pg_control_system()"
            ).fetchone()[0]
            directory = connection.execute("SHOW data_directory").fetchone()[0]
            if (
                identity != value["system_identifier"]
                or Path(directory).resolve() != (root / "data").resolve()
            ):
                raise OperationError("CORE_DATABASE_IDENTITY_MISMATCH")
        yield tools
    finally:
        execute(
            [
                tools / ("pg_ctl" + SUFFIX),
                "-D",
                root / "data",
                "-m",
                "fast",
                "-w",
                "stop",
            ],
            capture=False,
        )


def openssl(*arguments):
    return execute(["openssl", *arguments], timeout=30)


def rsa(private, name, certificate=False):
    openssl(
        "genpkey",
        "-algorithm",
        "RSA",
        "-pkeyopt",
        "rsa_keygen_bits:2048",
        "-out",
        private / (name + ".key"),
    )
    (private / (name + ".key")).chmod(0o600)
    openssl(
        "pkey",
        "-in",
        private / (name + ".key"),
        "-pubout",
        "-out",
        private / (name + ".pub"),
    )
    if certificate:
        openssl(
            "req",
            "-x509",
            "-key",
            private / (name + ".key"),
            "-days",
            "1",
            "-subj",
            "/CN=SIM-" + name.upper(),
            "-addext",
            "subjectAltName=IP:127.0.0.1",
            "-out",
            private / (name + ".crt"),
        )


def install_case_alerts(connection, source_root):
    sources = {name: (source_root/'database/experiments'/name).read_text(encoding='utf-8')
               for name in ('case_alerts.sql', 'case_alerts_recovery.sql')}
    target = [(name, hashlib.sha256(source.encode()).hexdigest()) for name, source in sources.items()]
    with connection.transaction():
        connection.execute('SELECT pg_advisory_xact_lock(524316,4)')
        ledger = connection.execute("SELECT to_regclass('local_maintenance.migrations') IS NOT NULL").fetchone()[0]
        installed = connection.execute("SELECT to_regclass('case_lab.alert_receipts') IS NOT NULL").fetchone()[0]
        if ledger:
            rows = connection.execute('SELECT file,sha256 FROM local_maintenance.migrations ORDER BY file').fetchall()
            if not rows or rows != target[:len(rows)] or not installed:
                raise OperationError('CASE_ALERT_MIGRATION_HISTORY_MISMATCH')
        elif installed:
            raise OperationError('CASE_ALERT_MIGRATION_BASELINE_REQUIRED')
        else:
            rows = []
            connection.execute("CREATE SCHEMA local_maintenance AUTHORIZATION lmps_local_admin; REVOKE ALL ON SCHEMA local_maintenance FROM PUBLIC; CREATE TABLE local_maintenance.migrations(file text PRIMARY KEY,sha256 text NOT NULL CHECK(sha256 ~ '^[0-9a-f]{64}$'),applied_at timestamptz NOT NULL DEFAULT clock_timestamp())")
        for name, digest in target[len(rows):]:
            source = sources[name]
            if source.count('BEGIN;') != 1 or source.count('COMMIT;') != 1 or not source.rstrip().endswith('COMMIT;'):
                raise OperationError('UNSUPPORTED_CASE_ALERT_MIGRATION')
            connection.execute(source.split('BEGIN;', 1)[0] + source.split('BEGIN;', 1)[1].rsplit('COMMIT;', 1)[0], prepare=False)
            connection.execute('RESET ROLE')
            connection.execute('INSERT INTO local_maintenance.migrations(file,sha256) VALUES(%s,%s)', (name, digest))


def provision(root, pg_bin, mock_url, mock_certificate):
    endpoint = urlsplit(mock_url)
    if (
        endpoint.scheme != "https"
        or endpoint.hostname != "127.0.0.1"
        or not endpoint.port
        or endpoint.username
        or endpoint.password
        or endpoint.query
        or endpoint.fragment
        or endpoint.path not in ("", "/")
    ):
        raise OperationError("INVALID_SYNTHETIC_CORE_ENDPOINT")
    if (
        mock_certificate.is_symlink()
        or not mock_certificate.is_file()
        or mock_certificate.stat().st_size > 16384
    ):
        raise OperationError("INVALID_SYNTHETIC_CORE_CERTIFICATE")
    sources = verified_sources(ROOT / "database/migrations")
    tools = pg_tools(pg_bin)
    root = owned(root, new=True)
    with operation(root):
        private = root / "private"
        private.mkdir(mode=0o700)
        password = secrets.token_hex(32)
        write_new(private / "bootstrap.password", password.encode())
        execute(
            [
                tools / ("initdb" + SUFFIX),
                "-D",
                root / "data",
                "-U",
                "lmps_local_admin",
                "--auth=scram-sha-256",
                "--pwfile",
                private / "bootstrap.password",
                "--encoding=UTF8",
                "--no-locale",
            ]
        )
        (private / "bootstrap.password").unlink()
        with (root / "data/postgresql.auto.conf").open("a", encoding="utf-8") as output:
            output.write(
                "\nunix_socket_directories=''\nlisten_addresses='127.0.0.1'\ntimezone='UTC'\nlog_timezone='UTC'\n"
            )
        value = {
            "schema_version": 1,
            "mode": "SYNTHETIC",
            "instance_id": secrets.token_hex(16),
            "port": port(),
            "pg_bin": str(tools),
            "admin_password": password,
            "environment": {},
            "restored": False,
            "dispatch_control_required": True,
            "worker_required": True,
            "migration_tracking": True,
            "health_required": True,
        }
        # Read the identifier offline before a server can accept a connection.
        value["system_identifier"] = re.search(
            r"Database system identifier:\s+(\d+)",
            execute([tools / ("pg_controldata" + SUFFIX), root / "data"]).decode(),
        ).group(1)
        with database(root, value):
            with admin(value) as connection:
                connection.execute("CREATE DATABASE fraud_sandbox")
                connection.execute("CREATE DATABASE fraud_cases")
            with admin(value, "fraud_sandbox") as connection:
                for source in sources.values():
                    connection.execute(source, prepare=False)
                with connection.transaction():
                    connection.execute("CREATE SCHEMA local_maintenance AUTHORIZATION lmps_local_admin; REVOKE ALL ON SCHEMA local_maintenance FROM PUBLIC; CREATE TABLE local_maintenance.migrations(file text PRIMARY KEY,sha256 text NOT NULL CHECK(sha256 ~ '^[0-9a-f]{64}$'),applied_at timestamptz NOT NULL DEFAULT clock_timestamp())")
                    for name, source in sources.items():
                        connection.execute("INSERT INTO local_maintenance.migrations(file,sha256) VALUES(%s,%s)",
                                           (name, hashlib.sha256(source.encode()).hexdigest()))
            with admin(value, "fraud_cases") as connection:
                connection.execute(
                    (ROOT / "database/experiments/cases.sql").read_text(), prepare=False
                )
                install_case_alerts(connection, ROOT)
            for name, group, variable in [
                ("lmps_core", "lmps_sandbox_writer", "LMPS_SANDBOX_DATABASE_URL"),
                (
                    "lmps_publisher",
                    "lmps_sandbox_publisher",
                    "LMPS_SANDBOX_PUBLISHER_DATABASE_URL",
                ),
                ("lmps_sink", "lmps_sandbox_sink", "LMPS_SANDBOX_SINK_DATABASE_URL"),
                ("lmps_analytics", "lmps_analytics_client", "LMPS_SANDBOX_ANALYTICS_DATABASE_URL"),
                (
                    "lmps_reconciler",
                    "lmps_sandbox_reconciler",
                    "LMPS_SANDBOX_RECONCILER_DATABASE_URL",
                ),
            ]:
                login(value, name, group, variable, "fraud_sandbox")
            with admin(value, "fraud_sandbox") as connection:
                connection.execute(
                    "INSERT INTO sandbox.analytics_principals(login,members,expires_at) VALUES(%s,%s,clock_timestamp()+interval '1 day')",
                    ("lmps_analytics", ["SIM-BANK-A", "SIM-BANK-B"]),
                )
            for name, mode, group, members in [
                ("report_a", "INGEST", "lmps_outcomes_ingest", ["SIM-BANK-A"]),
                ("report_b", "INGEST", "lmps_outcomes_ingest", ["SIM-BANK-B"]),
                (
                    "builder",
                    "READER",
                    "lmps_outcomes_reader",
                    ["SIM-BANK-A", "SIM-BANK-B"],
                ),
                (
                    "trainer",
                    "TRAINER",
                    "lmps_datasets_trainer",
                    ["SIM-BANK-A", "SIM-BANK-B"],
                ),
                (
                    "evaluator",
                    "EVALUATOR",
                    "lmps_datasets_evaluator",
                    ["SIM-BANK-A", "SIM-BANK-B"],
                ),
            ]:
                user = "lmps_outcomes_" + name
                login(
                    value,
                    user,
                    group,
                    "LMPS_OUTCOMES_" + name.upper() + "_DATABASE_URL",
                    "fraud_sandbox",
                )
                with admin(value, "fraud_sandbox") as connection:
                    connection.execute(
                        "INSERT INTO outcome_store.principals VALUES(%s,%s,%s,%s,clock_timestamp()+interval '1 day',true)",
                        (user, "SIM-" + name.upper(), mode, members),
                    )
            config = json.loads((ROOT / "infra/core.example.json").read_bytes())
            for name in (
                "gateway",
                "worker",
                "case",
                "member",
                "other",
                "response",
                "operator",
                "reconciler",
                "notice_a",
                "notice_b",
                "analyst_a",
                "analyst_b",
            ):
                rsa(private, name, name in ("gateway", "case", "worker"))
            case_config = {
                "mode": "SYNTHETIC",
                "psql": str(tools / ("psql" + SUFFIX)),
                "certificate": "case.crt",
                "privateKey": "case.key",
                "actors": {},
                "noticeActors": {},
            }
            for suffix, member in [("a", "SIM-BANK-A"), ("b", "SIM-BANK-B")]:
                for kind, group, role in [
                    ("analyst", "lmps_case_client", "supervisor"),
                    ("notice", "lmps_case_consumer", "analyst"),
                ]:
                    name = kind + "_" + suffix
                    user = "lmps_case_" + name
                    variable = "LMPS_CASE_" + name.upper() + "_DATABASE_URL"
                    subject = "SIM-" + name.upper().replace("_", "-")
                    login(value, user, group, variable, "fraud_cases")
                    with admin(value, "fraud_cases") as connection:
                        connection.execute(
                            "INSERT INTO case_lab.actors VALUES(%s,%s,%s,%s,clock_timestamp()+interval '1 day')",
                            (user, subject, member, role),
                        )
                    case_config["actors" if kind == "analyst" else "noticeActors"][
                        subject
                    ] = {"publicKey": name + ".pub", "databaseEnv": variable}
            config["members"]["SIM-BANK-B"] = "other.pub"
            config["dispatchOperators"] = {}
            for suffix, member in [("a", "SIM-BANK-A"), ("b", "SIM-BANK-B")]:
                for action in ("stop", "resume"):
                    name = "dispatch_" + action + "_" + suffix
                    variable = "LMPS_SANDBOX_DISPATCH_" + action.upper() + "_" + suffix.upper() + "_DATABASE_URL"
                    subject = "SIM-DISPATCH-" + action.upper() + "-" + suffix.upper()
                    user = "lmps_" + name
                    rsa(private, name)
                    login(value, user, "lmps_dispatch_client", variable, "fraud_sandbox")
                    with admin(value, "fraud_sandbox") as connection:
                        connection.execute(
                            "INSERT INTO dispatch_control.principals VALUES(%s,%s,%s,%s,clock_timestamp()+interval '1 day',true)",
                            (user, subject, [member], ["PAUSE" if action == "stop" else "RESUME", "READ"]),
                        )
                    config["dispatchOperators"][subject] = {"publicKey": name + ".pub", "databaseEnv": variable}
            config["coreURL"] = mock_url
            config["caseNotifications"] = {
                "url": "https://127.0.0.1:13000",
                "certificate": "case.crt",
                "members": {
                    member: {
                        "actor": "SIM-NOTICE-" + suffix.upper(),
                        "privateKey": "notice_" + suffix + ".key",
                    }
                    for suffix, member in [("a", "SIM-BANK-A"), ("b", "SIM-BANK-B")]
                },
            }
            write_new(private / "core.crt", mock_certificate.read_bytes())
            worker_config = {"mode": "SYNTHETIC", "certificate": "worker.crt", "privateKey": "worker.key",
                             "operators": config["operators"],
                             "caseNotifications": config.pop("caseNotifications"),
                             "forbiddenKeys": [path.name for path in sorted(private.glob("*.pub"))
                                               if not path.name.startswith("notice_")]}
            worker_config['score100Alerts'] = False
            worker_config['behaviorAnalysis'] = False
            worker_config['behaviorMembers'] = sorted(config['members'])
            config["externalOutbox"] = True
            config['score100Alerts'] = False
            config['activityCounters'] = False
            config['behaviorAnalysis'] = False
            write_new(private / "worker.json", json.dumps(worker_config, indent=2).encode())
            write_new(private / "core.json", json.dumps(config, indent=2).encode())
            write_new(
                private / "cases.json", json.dumps(case_config, indent=2).encode()
            )
            # No mode policy is provisioned: the runtime defaults to OFF.
            write_new(private / "profile.json", json.dumps(value, indent=2).encode())
    return {
        "mode": "SYNTHETIC",
        "root": str(root),
        "port": value["port"],
        "policy_mode": "OFF",
        "configuration_sha256": configuration_witness(root),
    }


def login(value, name, group, variable, database_name):
    password = secrets.token_hex(24)
    with admin(value) as connection:
        connection.execute(
            sql.SQL(
                "CREATE ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD {} IN ROLE {}"
            ).format(sql.Identifier(name), sql.Literal(password), sql.Identifier(group))
        )
    value["environment"][variable] = (
        f"postgresql://{name}:{password}@127.0.0.1:{value['port']}/{database_name}?sslmode=disable"
    )


def stop(process):
    if process.poll() is None:
        if process.stdin is not None:
            try:
                process.stdin.close()
            except OSError:
                pass
            try:
                process.wait(timeout=12)
                return
            except subprocess.TimeoutExpired:
                pass
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def healthy(root):
    listeners = [
        (13000, "case", "/api/readyz"),
        (18081, "gateway", "/readyz"),
    ]
    if json.loads((root / "private/core.json").read_bytes()).get("externalOutbox", False):
        listeners.append((18082, "worker", "/readyz"))
    for listener, name, path in listeners:
        context = ssl.create_default_context(
            cafile=str(root / "private" / (name + ".crt"))
        )
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        connection = http.client.HTTPSConnection(
            "127.0.0.1", listener, context=context, timeout=5
        )
        try:
            connection.request("GET", path)
            response = connection.getresponse()
            response.read(4096)
            if response.status != 204:
                return False
        except (OSError, http.client.HTTPException):
            return False
        finally:
            connection.close()
    return True


@contextlib.contextmanager
def runtime(root, bundle):
    with tempfile.TemporaryDirectory(prefix="runtime-", dir=root) as directory:
        stage = Path(directory)
        with zipfile.ZipFile(bundle / "api-runtime.zip") as archive:
            entries = archive.infolist()
            if (
                len(entries) > 10000
                or sum(item.file_size for item in entries) > 256 * 1024 * 1024
            ):
                raise OperationError("CORE_RUNTIME_LIMIT")
            names = set()
            for item in entries:
                path = Path(item.filename)
                if (
                    item.is_dir()
                    or path.is_absolute()
                    or ".." in path.parts
                    or not path.parts
                    or path.parts[0] != "node_modules"
                    or "\\" in item.filename
                    or ":" in item.filename
                    or path.as_posix() != item.filename
                    or item.filename in names
                    or (item.external_attr >> 16) & 0o170000 not in (0, 0o100000)
                ):
                    raise OperationError("UNSAFE_CORE_RUNTIME_ENTRY")
                names.add(item.filename)
            archive.extractall(stage)
        shutil.copytree(bundle / "apps/fraud-api", stage / "apps/fraud-api")
        yield stage


def run(root, bundle, public, witness, configuration_sha256):
    root = owned(root)
    value = profile(root)
    if (
        not re.fullmatch("[0-9a-f]{64}", configuration_sha256 or "")
        or configuration_witness(root) != configuration_sha256
    ):
        raise OperationError("CORE_CONFIGURATION_WITNESS_MISMATCH")
    manifest = release.verify(bundle, public, expected_manifest_sha256=witness)
    if manifest["schema_version"] != 3:
        raise OperationError("COMPLETE_CORE_RELEASE_REQUIRED")
    if value["restored"]:
        raise OperationError("RESTORED_CORE_IS_READ_ONLY")
    monitored = release.HEALTH_CAPABILITY in manifest.get("core_capabilities", [])
    if value.get("health_required", False) and not monitored:
        raise OperationError("OWNED_HEALTH_RELEASE_REQUIRED")
    if value.get("dispatch_control_required", False) and release.DISPATCH_CAPABILITY not in manifest.get("core_capabilities", []):
        raise OperationError("DURABLE_DISPATCH_RELEASE_REQUIRED")
    config = json.loads((root / "private/core.json").read_bytes())
    capabilities = manifest.get('core_capabilities', [])
    activity_counters = config.get('activityCounters', False)
    behavior_analysis = config.get('behaviorAnalysis', False)
    if type(activity_counters) is not bool or type(behavior_analysis) is not bool:
        raise OperationError('INVALID_BEHAVIOR_CONFIGURATION')
    if activity_counters and release.COUNTER_CAPABILITY not in capabilities:
        raise OperationError('DURABLE_COUNTER_RELEASE_REQUIRED')
    if behavior_analysis and (not activity_counters or not config.get('externalOutbox', False)
                              or release.BEHAVIOR_CAPABILITY not in capabilities or release.ANALYTICS_OPS_CAPABILITY not in capabilities):
        raise OperationError('BEHAVIOR_COUNTER_AND_WORKER_RELEASE_REQUIRED')
    if behavior_analysis and not value['environment'].get('LMPS_SANDBOX_ANALYTICS_DATABASE_URL'):
        raise OperationError('DESIGNATED_ANALYTICS_LOGIN_REQUIRED')
    score100_alerts = config.get('score100Alerts', False)
    if type(score100_alerts) is not bool:
        raise OperationError('INVALID_SCORE100_ALERT_CONFIGURATION')
    if score100_alerts and (release.ALERT_CAPABILITY not in manifest.get('core_capabilities', [])
                            or not all(config.get(name) for name in ('ruleCatalog', 'ruleSignature', 'ruleKey'))):
        raise OperationError('SCORE100_ALERT_RELEASE_AND_RULES_REQUIRED')
    if any(config.get(name) for name in ('ruleCatalog', 'ruleSignature', 'ruleKey')):
        if release.RULE_CAPABILITY not in manifest.get('core_capabilities', []):
            raise OperationError('CANDIDATE_RULE_RELEASE_REQUIRED')
        if any(not isinstance(config.get(name), str) or not re.fullmatch('[a-z0-9_.-]{1,100}', config[name])
               or config[name] in ('.', '..') for name in ('ruleCatalog', 'ruleSignature', 'ruleKey')):
            raise OperationError('INVALID_CANDIDATE_RULE_CONFIGURATION')
    if config.get('riskContext', False) and release.ACTIVITY_CAPABILITY not in manifest.get('core_capabilities', []):
        raise OperationError('ACCOUNT_ACTIVITY_RELEASE_REQUIRED')
    if any(config.get(name) for name in ("profileCatalog", "profileSignature", "profileKey")):
        if release.PROFILE_CAPABILITY not in manifest.get("core_capabilities", []):
            raise OperationError("PROFILE_RELEASE_REQUIRED")
        if any(not isinstance(config.get(name), str) or not re.fullmatch('[a-z0-9_.-]{1,100}', config[name])
               or config[name] in ('.', '..') for name in ("profileCatalog", "profileSignature", "profileKey")):
            raise OperationError("INVALID_PROFILE_CONFIGURATION")
    external_outbox = config.get("externalOutbox", False)
    alert_deliveries = config.get('alertDeliveries', False)
    if (type(alert_deliveries) is not bool or (alert_deliveries and
            (not score100_alerts or not external_outbox or not {
                'database/migrations/018_alert_delivery_recovery.sql',
                'database/experiments/case_alerts.sql',
                'database/experiments/case_alerts_recovery.sql'} <= set(manifest['files'])))):
        raise OperationError('ALERT_DELIVERY_RELEASE_AND_EXTERNAL_WORKER_REQUIRED')
    if external_outbox:
        worker_config = case_audit.decode(case_audit.read(root / 'private/worker.json', 1048576))
        if (type(worker_config.get('alertDeliveries', False)) is not bool
                or worker_config.get('alertDeliveries', False) != alert_deliveries):
            raise OperationError('ALERT_DELIVERY_WORKER_CONFIGURATION_MISMATCH')
        if alert_deliveries:
            cases = case_audit.decode(case_audit.read(root/'private/cases.json', 1048576))
            if (cases.get('alertNotices') is not True
                    or worker_config.get('alertDeliveryMembers') != sorted(config['members'])
                    or set(worker_config.get('caseNotifications', {}).get('members', {})) != set(config['members'])):
                raise OperationError('ALERT_DELIVERY_CASE_AND_REGISTERED_SCOPE_REQUIRED')
        if (type(worker_config.get('score100Alerts', False)) is not bool
                or worker_config.get('score100Alerts', False) != score100_alerts):
            raise OperationError('SCORE100_ALERT_WORKER_CONFIGURATION_MISMATCH')
        if (type(worker_config.get('behaviorAnalysis', False)) is not bool
                or worker_config.get('behaviorAnalysis', False) != behavior_analysis):
            raise OperationError('BEHAVIOR_WORKER_CONFIGURATION_MISMATCH')
        if behavior_analysis and (not isinstance(worker_config.get('behaviorMembers'), list)
                                  or worker_config['behaviorMembers'] != sorted(config['members'])):
            raise OperationError('BEHAVIOR_WORKER_REGISTERED_MEMBER_SCOPE_REQUIRED')
    if type(external_outbox) is not bool or (value.get("worker_required", False) and not external_outbox):
        raise OperationError("INDEPENDENT_OUTBOX_REQUIRED")
    if external_outbox and release.WORKER_CAPABILITY not in manifest.get("core_capabilities", []):
        raise OperationError("INDEPENDENT_OUTBOX_RELEASE_REQUIRED")
    if any(config.get(name) for name in ("policy", "policySignature", "policyKey")):
        raise OperationError("CORE_POLICY_MUST_REMAIN_OFF")
    expected = "v" + (bundle / ".nvmrc").read_text().strip()
    if execute(["node", "--version"]).decode().strip() != expected:
        raise OperationError("PINNED_NODE_REQUIRED")
    for listener in ((13000, 18081, 18082) if external_outbox else (13000, 18081)):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", listener))
    with operation(root), runtime(root, bundle) as staged, database(root, value):
        with admin(value, "fraud_sandbox") as connection:
            controlled = connection.execute("SELECT to_regnamespace('dispatch_control') IS NOT NULL").fetchone()[0]
        if controlled and release.DISPATCH_CAPABILITY not in manifest.get("core_capabilities", []):
            raise OperationError("DURABLE_DISPATCH_RELEASE_REQUIRED")
        with admin(value, "fraud_sandbox") as connection:
            profiled = connection.execute("SELECT EXISTS(SELECT 1 FROM sandbox.mock_requests WHERE (decision->'evidence') ? 'profile')").fetchone()[0]
        if profiled and release.PROFILE_CAPABILITY not in manifest.get("core_capabilities", []):
            raise OperationError("PROFILE_RELEASE_REQUIRED")
        with admin(value, "fraud_sandbox") as connection:
            enriched = connection.execute("SELECT EXISTS(SELECT 1 FROM sandbox.mock_requests WHERE (decision->'evidence') ? 'riskContext')").fetchone()[0]
        if enriched and release.ACTIVITY_CAPABILITY not in manifest.get('core_capabilities', []):
            raise OperationError('ACCOUNT_ACTIVITY_RELEASE_REQUIRED')
        with admin(value, 'fraud_sandbox') as connection:
            evaluated = connection.execute("SELECT EXISTS(SELECT 1 FROM sandbox.mock_requests WHERE (decision->'evidence') ? 'candidate')").fetchone()[0]
        if evaluated and release.RULE_CAPABILITY not in manifest.get('core_capabilities', []):
            raise OperationError('CANDIDATE_RULE_RELEASE_REQUIRED')
        with admin(value, 'fraud_sandbox') as connection:
            alert_schema = connection.execute("SELECT to_regclass('sandbox.score100_alerts') IS NOT NULL").fetchone()[0]
            retained_alerts = alert_schema and connection.execute('SELECT EXISTS(SELECT 1 FROM sandbox.score100_alerts)').fetchone()[0]
        if retained_alerts and (not score100_alerts or release.ALERT_CAPABILITY not in manifest.get('core_capabilities', [])):
            raise OperationError('RETAINED_SCORE100_ALERT_RELEASE_REQUIRED')
        with admin(value, 'fraud_sandbox') as connection:
            counters, analyzed = connection.execute("SELECT EXISTS(SELECT 1 FROM sandbox.mock_requests WHERE (decision->'evidence') ? 'counterVersion'), EXISTS(SELECT 1 FROM sandbox.mock_requests WHERE (decision->'evidence') ? 'behavior')").fetchone()
        if counters and release.COUNTER_CAPABILITY not in capabilities:
            raise OperationError('RETAINED_COUNTER_RELEASE_REQUIRED')
        if analyzed and release.BEHAVIOR_CAPABILITY not in capabilities:
            raise OperationError('RETAINED_BEHAVIOR_RELEASE_REQUIRED')
        with admin(value, 'fraud_sandbox') as connection:
            analyzed_v2 = connection.execute("SELECT EXISTS(SELECT 1 FROM sandbox.mock_requests WHERE decision->'evidence'->'behavior'->>'schemaVersion'='synthetic-behavior-context-v2')").fetchone()[0]
        if analyzed_v2 and release.ANALYTICS_OPS_CAPABILITY not in capabilities:
            raise OperationError('RETAINED_BEHAVIOR_V2_RELEASE_REQUIRED')
        environment = {
            key: val
            for key, val in os.environ.items()
            if key.upper() in ("PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "LANG")
        }
        environment["LMPS_ENV"] = "local"
        case_environment = {**environment, "LMPS_CASE_CONFIG": str(root / "private/cases.json"),
                            **{name: url for name, url in value["environment"].items() if name.startswith("LMPS_CASE_")}}
        gateway_variables = {"LMPS_SANDBOX_DATABASE_URL", "LMPS_SANDBOX_PUBLISHER_DATABASE_URL",
                             "LMPS_SANDBOX_SINK_DATABASE_URL", "LMPS_SANDBOX_RECONCILER_DATABASE_URL"}
        worker_variables = {"LMPS_SANDBOX_PUBLISHER_DATABASE_URL", "LMPS_SANDBOX_SINK_DATABASE_URL"}
        if behavior_analysis:
            worker_variables.add('LMPS_SANDBOX_ANALYTICS_DATABASE_URL')
        if external_outbox:
            gateway_variables -= worker_variables
        worker_environment = {**environment, **{name: url for name, url in value["environment"].items()
                                               if name in worker_variables}}
        gateway_environment = {**environment, **{name: url for name, url in value["environment"].items()
                               if name in gateway_variables or name.startswith("LMPS_SANDBOX_DISPATCH_")}}
        processes = []
        with (root / "runtime.log").open("ab") as log:
            try:
                commands = [
                    (["node", str(staged / "apps/fraud-api/dist/main.js")], case_environment),
                    ([
                        str(bundle / "bin" / ("gateway" + SUFFIX)),
                        "-core-config",
                        str(root / "private/core.json"),
                    ], gateway_environment),
                ]
                if external_outbox:
                    commands.append(([str(bundle / "bin" / ("worker" + SUFFIX)), "-outbox-config",
                                      str(root / "private/worker.json")], worker_environment))
                for command, child_environment in commands:
                    supervised = monitored and ("-core-config" in command or "-outbox-config" in command)
                    if supervised:
                        command.append("-supervised-stdin")
                    processes.append(
                        subprocess.Popen(
                            command,
                            cwd=bundle,
                            env=child_environment,
                            stdout=log,
                            stderr=log,
                            creationflags=NO_WINDOW,
                            stdin=subprocess.PIPE if supervised else None,
                        )
                    )
                print(
                    json.dumps(
                        {"mode": "SYNTHETIC", "state": "STARTING", "policy_mode": "OFF"}
                    ),
                    flush=True,
                )
                deadline = monotonic() + 30
                while not healthy(root):
                    if monotonic() > deadline or any(
                        process.poll() is not None for process in processes
                    ):
                        raise OperationError("CORE_STARTUP_UNAVAILABLE")
                    sleep(0.2)
                print(
                    json.dumps(
                        {"mode": "SYNTHETIC", "state": "READY", "policy_mode": "OFF"}
                    ),
                    flush=True,
                )
                next_probe, failures = monotonic(), 0
                while all(process.poll() is None for process in processes):
                    if monitored and monotonic() >= next_probe:
                        if configuration_witness(root) != configuration_sha256:
                            raise OperationError("CORE_CONFIGURATION_WITNESS_MISMATCH")
                        if healthy(root):
                            if failures:
                                print(json.dumps({"mode": "SYNTHETIC", "state": "READY", "policy_mode": "OFF"}), flush=True)
                            failures = 0
                        else:
                            failures += 1
                            print(json.dumps({"mode": "SYNTHETIC", "state": "DEGRADED", "failed_probes": failures, "policy_mode": "OFF"}), flush=True)
                            if failures >= 3:
                                raise OperationError("CORE_RUNTIME_UNAVAILABLE")
                        next_probe = monotonic() + 5
                    sleep(0.2)
                raise OperationError("CORE_PROCESS_EXITED")
            finally:
                for process in reversed(processes):
                    stop(process)


def dispatch(root, configuration_sha256, actor, member, action, *, operation_id=None,
             expected_revision=None, reason=None, after_revision=0, through_revision=None, _evidence=False):
    root = owned(root)
    value = profile(root)
    if (not re.fullmatch('[0-9a-f]{64}', configuration_sha256 or '')
            or configuration_witness(root) != configuration_sha256):
        raise OperationError('CORE_CONFIGURATION_WITNESS_MISMATCH')
    if value.get('restored'):
        raise OperationError('RESTORED_CORE_IS_READ_ONLY')
    if (not re.fullmatch('SIM-[A-Z0-9_-]{1,60}', actor or '')
            or not re.fullmatch('SIM-[A-Z0-9_-]{1,60}', member or '') or action not in ('PAUSE', 'RESUME', 'STATUS')):
        raise OperationError('CORE_CONTROL_INVALID')
    config = case_audit.decode((root / 'private/core.json').read_bytes())
    identities = config.get('dispatchOperators', {})
    identity = identities.get(actor) if isinstance(identities, dict) else None
    if (not isinstance(identity, dict) or set(identity) != {'publicKey', 'databaseEnv'}
            or not isinstance(identity['publicKey'], str)
            or not re.fullmatch(r'dispatch_[a-z0-9_]{1,60}[.]pub', identity['publicKey'])):
        raise OperationError('CORE_CONTROL_IDENTITY_INVALID')
    body = {'actor': actor, 'member': member, 'service': 'SIM-TRANSFER',
            'requestedAt': datetime.now(timezone.utc).isoformat()}
    if action == 'STATUS':
        if (operation_id is not None or expected_revision is not None or reason is not None
                or type(after_revision) is not int or not 0 <= after_revision < 2**63
                or (through_revision is not None and (type(through_revision) is not int
                    or not after_revision <= through_revision < 2**63))):
            raise OperationError('CORE_CONTROL_INVALID')
        body.update(afterRevision=after_revision, throughRevision=through_revision)
        endpoint = '/sandbox/dispatch/status'
    else:
        if (not re.fullmatch('SIM-[A-Z0-9_-]{1,60}', operation_id or '')
                or not re.fullmatch('SIM-[A-Z0-9_-]{1,60}', reason or '')
                or type(expected_revision) is not int or not 0 <= expected_revision < 2**63
                or after_revision != 0 or through_revision is not None):
            raise OperationError('CORE_CONTROL_INVALID')
        body.update(operationId=operation_id, command=action, expectedRevision=expected_revision, reason=reason)
        endpoint = '/sandbox/dispatch/command'
    raw = json.dumps(body, separators=(',', ':'), allow_nan=False).encode()
    context = ssl.create_default_context(cafile=str(root / 'private/gateway.crt'))
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    connection = http.client.HTTPSConnection('127.0.0.1', 18081, context=context, timeout=5)
    # The supervisor owns the operation lock; this command only reads its witnessed identities.
    with tempfile.TemporaryDirectory(prefix='dispatch-', dir=root) as directory:
        stage = Path(directory)
        if stage.resolve().parent != root:
            raise OperationError('INVALID_CORE_ROOT')
        request_file, response_file = stage / 'request.json', stage / 'response.json'
        write_new(request_file, raw)
        key = root / 'private' / Path(identity['publicKey']).with_suffix('.key')
        signed = execute(['openssl', 'dgst', '-sha256', '-sign', key, '-sigopt', 'rsa_padding_mode:pss',
                          '-sigopt', 'rsa_pss_saltlen:digest', request_file], timeout=30)
        try:
            connection.request('POST', endpoint, raw, {'Content-Type': 'application/json',
                               'X-SIM-Signature': base64.b64encode(signed).decode()})
            response = connection.getresponse()
            data = response.read(131073)
            if len(data) > 131072:
                raise OperationError('CORE_CONTROL_RESPONSE_LIMIT')
            if response.status != 200:
                try:
                    error = case_audit.decode(data)
                except ValueError:
                    error = None
                code = error.get('code') if isinstance(error, dict) else None
                raise OperationError(code if code in ('DISPATCH_INVALID', 'DISPATCH_SIGNATURE_REQUIRED',
                    'DISPATCH_ACCESS_DENIED', 'DISPATCH_CONFLICT', 'DISPATCH_UNAVAILABLE') else 'CORE_CONTROL_UNAVAILABLE')
            encoded = response.getheader('X-SIM-Signature', '')
            if len(encoded) > 1400:
                raise OperationError('CORE_CONTROL_SIGNATURE_INVALID')
            try:
                signature = base64.b64decode(encoded, validate=True)
            except (ValueError, TypeError):
                raise OperationError('CORE_CONTROL_SIGNATURE_INVALID') from None
        finally:
            connection.close()
        write_new(response_file, data)
        signature_file = stage / 'response.sig'
        write_new(signature_file, signature)
        try:
            execute(['openssl', 'dgst', '-sha256', '-verify', root / 'private/response.pub',
                     '-signature', signature_file, '-sigopt', 'rsa_padding_mode:pss',
                     '-sigopt', 'rsa_pss_saltlen:digest', response_file], timeout=30)
        except OperationError:
            raise OperationError('CORE_CONTROL_SIGNATURE_INVALID') from None
        result = case_audit.decode(data)
        if (not isinstance(result, dict) or result.get('mode') != 'SYNTHETIC'
                or result.get('requestSha256') != hashlib.sha256(raw).hexdigest()
                or not isinstance(result.get('control'), dict)
                or result['control'].get('member') != member or result['control'].get('service') != 'SIM-TRANSFER'
                or type(result['control'].get('revision')) is not int or result['control']['revision'] < 0
                or type(result['control'].get('paused')) is not bool):
            raise OperationError('CORE_CONTROL_RESPONSE_BINDING_INVALID')
        if action != 'STATUS':
            receipt = result.get('receipt')
            if (not isinstance(receipt, dict) or any(type(receipt.get(name)) is not type(body[name])
                    or receipt[name] != body[name] for name in ('actor', 'member', 'service', 'operationId',
                                                             'command', 'expectedRevision', 'reason'))
                    or type(receipt.get('revision')) is not int or receipt['revision'] != expected_revision + 1
                    or result['control']['revision'] < receipt['revision']
                    or (result['control']['revision'] == receipt['revision']
                        and result['control']['paused'] != (action == 'PAUSE'))):
                raise OperationError('CORE_CONTROL_RESPONSE_BINDING_INVALID')
        elif (type(result.get('historyThroughRevision')) is not int
              or not after_revision <= result['historyThroughRevision'] <= result['control']['revision']
              or (through_revision is not None and result['historyThroughRevision'] != through_revision)
              or type(result.get('nextRevision')) is not int
              or not after_revision <= result['nextRevision'] <= result['historyThroughRevision']):
            raise OperationError('CORE_CONTROL_RESPONSE_BINDING_INVALID')
        if configuration_witness(root) != configuration_sha256:
            raise OperationError('CORE_CONFIGURATION_WITNESS_MISMATCH')
        if _evidence:
            return result, {'request': base64.b64encode(raw).decode(), 'requestSignature': base64.b64encode(signed).decode(),
                            'response': base64.b64encode(data).decode(), 'responseSignature': base64.b64encode(signature).decode()}
        return result


def upgrade(root, bundle, public, release_witness, expected_configuration, output=None, key=None, *, recover=False, abort=False):
    """Apply a signed forward-only target and its private ledger in one transaction."""
    root = owned(root)
    if ((root / ".rotation.json").exists() or (root / ".rotation.json").is_symlink()):
        raise OperationError("CORE_ROTATION_PENDING")
    if not re.fullmatch("[0-9a-f]{64}", expected_configuration or ""):
        raise OperationError("CORE_CONFIGURATION_WITNESS_MISMATCH")
    manifest = release.verify(bundle, public, expected_manifest_sha256=release_witness)
    if manifest['schema_version'] != 3:
        raise OperationError("COMPLETE_CORE_RELEASE_REQUIRED")
    if recover and abort:
        raise OperationError("INVALID_CORE_UPGRADE")
    sources = verified_sources(bundle / "database/migrations")
    target = [[name, hashlib.sha256(source.encode()).hexdigest()] for name, source in sources.items()]
    if len(target) > 100 or sum(len(source.encode()) for source in sources.values()) > 8 * 1024 * 1024:
        raise OperationError("CORE_UPGRADE_LIMIT")
    journal = root / ".upgrade.json"
    def ledger(connection):
        if not connection.execute("SELECT to_regclass('local_maintenance.migrations') IS NOT NULL").fetchone()[0]:
            raise OperationError("CORE_MIGRATION_BASELINE_REQUIRED")
        rows = [list(row) for row in connection.execute("SELECT file,sha256 FROM local_maintenance.migrations ORDER BY file")]
        if not rows or rows != target[:len(rows)]:
            raise OperationError("CORE_MIGRATION_HISTORY_MISMATCH")
        return rows
    def quiet(connection):
        if connection.execute("SELECT count(*) FROM pg_stat_activity WHERE backend_type='client backend' AND pid<>pg_backend_pid()").fetchone()[0]:
            raise OperationError("CORE_DATABASE_HAS_ACTIVE_CLIENTS")
    with operation(root):
        value = profile(root, maintenance=recover or abort)
        if value["restored"]:
            raise OperationError("RESTORED_CORE_IS_READ_ONLY")
        if not value.get("migration_tracking", False):
            raise OperationError("CORE_MIGRATION_BASELINE_REQUIRED")
        if configuration_witness(root) != expected_configuration:
            raise OperationError("CORE_CONFIGURATION_WITNESS_MISMATCH")
        config = case_audit.decode(case_audit.read(root / "private/core.json", 1048576))
        if any(config.get(name) for name in ("policy", "policySignature", "policyKey")):
            raise OperationError("CORE_POLICY_MUST_REMAIN_OFF")
        if recover or abort:
            packet = case_audit.decode(case_audit.read(journal, 65536))
            if (set(packet) != {"schemaVersion", "configuration", "release", "baseline", "backup", "backupSha256"}
                    or type(packet['schemaVersion']) is not int or packet['schemaVersion'] != 1
                    or packet['configuration'] != expected_configuration or packet['release'] != release_witness
                    or not isinstance(packet['baseline'], list) or not packet['baseline']
                    or packet['baseline'] != target[:len(packet['baseline'])]
                    or not re.fullmatch('[0-9a-f]{64}', packet['backupSha256'])):
                raise OperationError("INVALID_CORE_UPGRADE")
            backup_file = Path(packet['backup'])
            if (backup_file.is_symlink() or not backup_file.resolve().is_relative_to(ARTIFACTS.resolve())
                    or backup_file.resolve().is_relative_to(root) or release.digest(backup_file) != packet['backupSha256']):
                raise OperationError("BACKUP_WITNESS_MISMATCH")
        else:
            with database(root, value), admin(value, "fraud_sandbox") as connection:
                quiet(connection)
                baseline = ledger(connection)
            if baseline == target:
                if '017_alert_delivery.sql' in sources:
                    with database(root, value, readonly=True), admin(value, 'fraud_cases') as connection:
                        expected_case = [(name, hashlib.sha256((bundle/'database/experiments'/name).read_text(encoding='utf-8').encode()).hexdigest())
                                         for name in ('case_alerts.sql', 'case_alerts_recovery.sql')]
                        if (not connection.execute("SELECT to_regclass('local_maintenance.migrations') IS NOT NULL AND to_regclass('case_lab.alert_receipts') IS NOT NULL").fetchone()[0]
                                or connection.execute('SELECT file,sha256 FROM local_maintenance.migrations ORDER BY file').fetchall() != expected_case):
                            raise OperationError('CASE_ALERT_MIGRATION_BASELINE_REQUIRED')
                return {"mode": "SYNTHETIC", "state": "UP_TO_DATE", "release_sha256": release_witness, "policy_mode": "OFF"}
            if output is None or key is None or output.resolve().is_relative_to(root):
                raise OperationError("CORE_UPGRADE_BACKUP_REQUIRED")
            # Only reviewed checksum-bound BEGIN/COMMIT migration files are supported, never arbitrary SQL input.
            for name, _ in target[len(baseline):]:
                source = sources[name]
                if (source.count("BEGIN;") != 1 or source.count("COMMIT;") != 1
                        or not source.rstrip().endswith("COMMIT;")
                        or re.search(r"(?im)^\s*(?:COMMIT|ROLLBACK|START\s+TRANSACTION)\b", source.split("BEGIN;", 1)[1].rsplit("COMMIT;", 1)[0])
                        or re.search(r"local_maintenance\s*[.]\s*migrations", source, re.I)):
                    raise OperationError("UNSUPPORTED_CORE_MIGRATION")
            saved = backup(root, output, key, _locked=True)
            packet = {"schemaVersion": 1, "configuration": expected_configuration, "release": release_witness,
                      "baseline": baseline, "backup": str((output / 'backup.encrypted').resolve()), "backupSha256": saved['sha256']}
            write_new(journal, case_audit.encode(packet))
        with database(root, value), admin(value, "fraud_sandbox") as connection:
            quiet(connection)
            with connection.transaction():
                connection.execute("SELECT pg_advisory_xact_lock(524316,1)")
                current = ledger(connection)
                if abort:
                    if current != packet['baseline']:
                        raise OperationError("CORE_UPGRADE_ALREADY_COMMITTED")
                elif current != target:
                    if current != packet['baseline']:
                        raise OperationError("CORE_MIGRATION_HISTORY_MISMATCH")
                    for name, digest in target[len(current):]:
                        source = sources[name]
                        connection.execute(source.split("BEGIN;", 1)[0] + source.split("BEGIN;", 1)[1].rsplit("COMMIT;", 1)[0], prepare=False)
                        connection.execute("RESET ROLE")
                        connection.execute("INSERT INTO local_maintenance.migrations(file,sha256) VALUES(%s,%s)", (name, digest))
                    if ledger(connection) != target:
                        raise OperationError("CORE_MIGRATION_HISTORY_MISMATCH")
        if not abort and '017_alert_delivery.sql' in sources:
            with database(root, value), admin(value, 'fraud_cases') as connection:
                quiet(connection)
                install_case_alerts(connection, bundle)
        release.verify(bundle, public, expected_manifest_sha256=release_witness)
        if configuration_witness(root) != expected_configuration:
            raise OperationError("CORE_CONFIGURATION_WITNESS_MISMATCH")
        journal.unlink()
    return {"mode": "SYNTHETIC", "state": "ABORTED" if abort else "UPGRADED", "release_sha256": release_witness,
            "backup_sha256": packet['backupSha256'], "backup": packet['backup'], "policy_mode": "OFF"}


def rotate(root, expected_configuration, recover=False, *, analytics=None):
    """Explicit offline replacement; a retained journal fences incomplete publication."""
    root = owned(root)
    if ((root / ".upgrade.json").exists() or (root / ".upgrade.json").is_symlink()):
        raise OperationError("CORE_UPGRADE_PENDING")
    if not re.fullmatch("[0-9a-f]{64}", expected_configuration or ""):
        raise OperationError("CORE_CONFIGURATION_WITNESS_MISMATCH")
    journal = root / ".rotation.json"
    analytics_requested = analytics is not None
    if analytics is not None and not recover:
        validate_analytics_intent(analytics)
        now = datetime.now(timezone.utc)
        if not now < datetime.fromisoformat(analytics['expiresAt']) <= now+timedelta(days=1):
            raise OperationError('ANALYTICS_FINITE_FUTURE_EXPIRY_REQUIRED')
    with operation(root):
        if recover:
            packet = case_audit.decode(case_audit.read(journal, 65536))
            if (set(packet) not in ({"schemaVersion", "old", "new", "token"}, {"schemaVersion", "old", "new", "token", "analytics"}) or packet["schemaVersion"] != 1
                    or packet["old"] != expected_configuration
                    or not re.fullmatch("[0-9a-f]{64}", packet["new"])
                    or not re.fullmatch("[0-9a-f]{16}", packet["token"])):
                raise OperationError("INVALID_CORE_ROTATION")
            analytics = packet.get('analytics')
            if analytics_requested and analytics is None:
                raise OperationError('INVALID_ANALYTICS_CONFIGURATION')
            if analytics is not None:
                validate_analytics_intent(analytics)
        else:
            value = profile(root)
            if value["restored"]:
                raise OperationError("RESTORED_CORE_IS_READ_ONLY")
            if configuration_witness(root) != expected_configuration:
                raise OperationError("CORE_CONFIGURATION_WITNESS_MISMATCH")
            core_config = case_audit.decode(case_audit.read(root / "private/core.json", 1048576))
            if any(core_config.get(name) for name in ("policy", "policySignature", "policyKey")):
                raise OperationError("CORE_POLICY_MUST_REMAIN_OFF")
            # Fail before replacing any key if another owner already runs the cluster.
            with database(root, value), admin(value, 'fraud_sandbox' if analytics is not None else 'postgres') as connection:
                if connection.execute("SELECT count(*) FROM pg_stat_activity WHERE backend_type='client backend' AND pid<>pg_backend_pid()").fetchone()[0]:
                    raise OperationError("CORE_DATABASE_HAS_ACTIVE_CLIENTS")
                if analytics is not None:
                    if not connection.execute("SELECT to_regclass('sandbox.analytics_configuration_audit') IS NOT NULL").fetchone()[0]:
                        raise OperationError('ANALYTICS_OPERATIONS_MIGRATION_REQUIRED')
                    if connection.execute('SELECT EXISTS(SELECT 1 FROM sandbox.analytics_configuration_audit WHERE operation_id=%s)', (analytics['operationId'],)).fetchone()[0]:
                        raise OperationError('ANALYTICS_CONFIGURATION_OPERATION_ALREADY_RECORDED')
            token = secrets.token_hex(8)
            stage = root / ("rotation-" + token)
            shutil.copytree(root / "private", stage)
            stage.chmod(0o700)
            try:
                keys = [] if analytics is not None else list(stage.glob("*.key"))
                if analytics is None and not 1 <= len(keys) <= 64:
                    raise OperationError("INVALID_CORE_ROTATION")
                for key in keys:
                    if not re.fullmatch("[a-z0-9_]{1,80}[.]key", key.name) or not key.with_suffix(".pub").is_file():
                        raise OperationError("INVALID_CORE_ROTATION")
                    rsa(stage, key.stem, key.with_suffix(".crt").is_file())
                updated = json.loads((stage / "profile.json").read_bytes())
                if analytics is not None:
                    validate_analytics_intent(analytics)
                    core = case_audit.decode(case_audit.read(stage/'core.json', 1048576))
                    if not set(analytics['members']) <= set(core['members']):
                        raise OperationError('ANALYTICS_MEMBER_SCOPE_INVALID')
                    updated['environment']['LMPS_SANDBOX_ANALYTICS_DATABASE_URL'] = (
                        f"postgresql://lmps_analytics:{secrets.token_hex(24)}@127.0.0.1:{updated['port']}/fraud_sandbox?sslmode=disable")
                    worker = case_audit.decode(case_audit.read(stage/'worker.json', 1048576))
                    worker['behaviorMembers'] = analytics['members']
                    (stage/'worker.json').write_bytes(case_audit.encode(worker))
                for name, url in ([] if analytics is not None else updated["environment"].items()):
                    endpoint = urlsplit(url)
                    if not re.fullmatch("lmps_[a-z0-9_]{1,60}", endpoint.username or "") or endpoint.username == "lmps_local_admin":
                        raise OperationError("INVALID_CORE_ROTATION")
                    updated["environment"][name] = urlunsplit(endpoint._replace(
                        netloc=endpoint.username + ":" + secrets.token_hex(24) + "@127.0.0.1:" + str(updated["port"])))
                (stage / "profile.json").write_bytes(case_audit.encode(updated))
                for item in stage.iterdir():
                    item.chmod(0o600)
                    with item.open("r+b") as handle:
                        os.fsync(handle.fileno())
                if configuration_witness(root) != expected_configuration:
                    raise OperationError("CORE_CONFIGURATION_WITNESS_MISMATCH")
                packet = {"schemaVersion": 1, "old": expected_configuration,
                          "new": configuration_digest(stage), "token": token}
                if analytics is not None:
                    packet['analytics'] = analytics
                write_new(journal, case_audit.encode(packet))
            except BaseException:
                # Before the journal exists the database and authoritative private tree are unchanged.
                if not journal.exists() and stage.resolve().parent == root:
                    shutil.rmtree(stage)
                raise
        stage = root / ("rotation-" + packet["token"])
        previous = root / ("rotation-previous-" + packet["token"])
        private = root / "private"
        for candidate in (stage, previous, private):
            if candidate.is_symlink() or candidate.is_junction() or candidate.resolve().parent != root:
                raise OperationError("INVALID_CORE_ROTATION")
        if not private.exists():
            if not previous.is_dir() or configuration_digest(previous) != packet["old"]:
                raise OperationError("INVALID_CORE_ROTATION")
            previous.rename(private)
        current = configuration_digest(private)
        if current not in (packet["old"], packet["new"]):
            raise OperationError("INVALID_CORE_ROTATION")
        source = stage if current == packet["old"] else private
        if configuration_digest(source) != packet["new"]:
            raise OperationError("INVALID_CORE_ROTATION")
        value = profile(root, maintenance=True)
        if value["restored"]:
            raise OperationError("RESTORED_CORE_IS_READ_ONLY")
        updated = case_audit.decode(case_audit.read(source / "profile.json", 1048576))
        expected_variables = set(value['environment']) | ({'LMPS_SANDBOX_ANALYTICS_DATABASE_URL'} if analytics is not None else set())
        if (updated["system_identifier"] != value["system_identifier"] or updated["port"] != value["port"]
                or updated["instance_id"] != value["instance_id"] or set(updated["environment"]) != expected_variables):
            raise OperationError("INVALID_CORE_ROTATION")
        with database(root, value), admin(value, 'fraud_sandbox' if analytics is not None else 'postgres') as connection:
            if connection.execute("SELECT count(*) FROM pg_stat_activity WHERE backend_type='client backend' AND pid<>pg_backend_pid()").fetchone()[0]:
                raise OperationError("CORE_DATABASE_HAS_ACTIVE_CLIENTS")
            with connection.transaction():
                if analytics is not None:
                    apply_analytics_configuration(connection, updated, packet)
                for name, url in ([] if analytics is not None else updated["environment"].items()):
                    endpoint = urlsplit(url)
                    original = urlsplit(value["environment"][name])
                    if (endpoint._replace(netloc=original.netloc) != original or endpoint.username != original.username
                            or not re.fullmatch("[0-9a-f]{48}", endpoint.password or "")
                            or endpoint.username == "lmps_local_admin"
                            or not re.fullmatch("lmps_[a-z0-9_]{1,60}", endpoint.username or "")):
                        raise OperationError("INVALID_CORE_ROTATION")
                    role = connection.execute("SELECT NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls) FROM pg_roles WHERE rolname=%s", (endpoint.username,)).fetchone()
                    if role != (True,):
                        raise OperationError("INVALID_CORE_ROTATION")
                    connection.execute(sql.SQL("ALTER ROLE {} PASSWORD {}").format(sql.Identifier(endpoint.username), sql.Literal(endpoint.password)))
            if analytics is not None:
                with psycopg.connect(updated['environment']['LMPS_SANDBOX_ANALYTICS_DATABASE_URL'], connect_timeout=3,
                                     options='-c timezone=UTC -c statement_timeout=3000 -c lock_timeout=1000') as check:
                    permitted = check.execute("""SELECT current_user='lmps_analytics' AND session_user=current_user
                        AND pg_has_role(current_user,'lmps_analytics_client','USAGE')
                        AND NOT(rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)
                        AND NOT EXISTS(SELECT 1 FROM pg_roles r WHERE r.rolname NOT IN('lmps_analytics','lmps_analytics_client')
                          AND pg_has_role(current_user,r.oid,'MEMBER')) FROM pg_roles WHERE rolname=current_user""").fetchone()
                    if permitted != (True,):
                        raise OperationError('ANALYTICS_CONFIGURATION_UNAVAILABLE')
                    if datetime.fromisoformat(analytics['expiresAt']) > datetime.now(timezone.utc):
                        if check.execute('SELECT sandbox.analytics_actor()').fetchone() != (analytics['members'],):
                            raise OperationError('ANALYTICS_CONFIGURATION_UNAVAILABLE')
        # Both publication gaps are recoverable; every ordinary operation rejects the pending journal.
        if current == packet["old"]:
            if previous.exists():
                raise OperationError("INVALID_CORE_ROTATION")
            private.rename(previous)
            stage.rename(private)
        if configuration_witness(root) != packet["new"]:
            raise OperationError("INVALID_CORE_ROTATION")
        for candidate in (previous, stage):
            if candidate.exists():
                if candidate.resolve().parent != root or candidate.is_symlink() or candidate.is_junction():
                    raise OperationError("INVALID_CORE_ROTATION")
                shutil.rmtree(candidate)
        journal.unlink()
    result = {"mode": "SYNTHETIC", "state": "ANALYTICS_CONFIGURED" if analytics is not None else "ROTATED", "old_configuration_sha256": packet["old"],
              "configuration_sha256": packet["new"], "policy_mode": "OFF"}
    if analytics is not None:
        result.update(analyticsMembers=analytics['members'], analyticsExpiresAt=analytics['expiresAt'])
    return result


def validate_analytics_intent(intent):
    if (not isinstance(intent, dict) or set(intent) != {'members', 'expiresAt', 'operationId'}
            or not isinstance(intent['members'], list) or not 1 <= len(intent['members']) <= 100
            or any(not isinstance(m, str) or not re.fullmatch('SIM-[A-Z0-9_-]{1,60}', m) for m in intent['members'])
            or intent['members'] != sorted(set(intent['members']))
            or not isinstance(intent['operationId'], str) or not re.fullmatch('SIM-[A-Z0-9_-]{1,60}', intent['operationId'])
            or not isinstance(intent['expiresAt'], str)):
        raise OperationError('INVALID_ANALYTICS_CONFIGURATION')
    expires = datetime.fromisoformat(intent['expiresAt'])
    if expires.tzinfo is None:
        raise OperationError('INVALID_ANALYTICS_CONFIGURATION')


def apply_analytics_configuration(connection, updated, packet):
    intent = packet['analytics']
    validate_analytics_intent(intent)
    endpoint = urlsplit(updated['environment']['LMPS_SANDBOX_ANALYTICS_DATABASE_URL'])
    if (endpoint.scheme != 'postgresql' or endpoint.hostname != '127.0.0.1' or endpoint.port != updated['port']
            or endpoint.username != 'lmps_analytics' or endpoint.path != '/fraud_sandbox'
            or endpoint.query != 'sslmode=disable' or endpoint.fragment or not re.fullmatch('[0-9a-f]{48}', endpoint.password or '')):
        raise OperationError('INVALID_ANALYTICS_CONFIGURATION')
    if not connection.execute("SELECT to_regclass('sandbox.analytics_configuration_audit') IS NOT NULL").fetchone()[0]:
        raise OperationError('ANALYTICS_OPERATIONS_MIGRATION_REQUIRED')
    connection.execute('SELECT pg_advisory_xact_lock(524316,2)')
    previous = connection.execute('SELECT old_configuration,new_configuration,members,expires_at FROM sandbox.analytics_configuration_audit WHERE operation_id=%s',
                                  (intent['operationId'],)).fetchone()
    expected = (packet['old'], packet['new'], intent['members'], datetime.fromisoformat(intent['expiresAt']))
    if previous is not None and previous != expected:
        raise OperationError('ANALYTICS_CONFIGURATION_CONFLICT')
    now = connection.execute('SELECT clock_timestamp()').fetchone()[0]
    if previous is None and not now < expected[3] <= now+timedelta(days=1):
        raise OperationError('ANALYTICS_FINITE_FUTURE_EXPIRY_REQUIRED')
    role = connection.execute("SELECT NOT(rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls),rolcanlogin FROM pg_roles WHERE rolname='lmps_analytics'").fetchone()
    extra = connection.execute("SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname NOT IN('lmps_analytics','lmps_analytics_client') AND pg_has_role('lmps_analytics',oid,'MEMBER'))").fetchone()[0] if role else False
    if role is not None and (role != (True, True) or extra):
        raise OperationError('ANALYTICS_DESIGNATED_ROLE_INVALID')
    if previous is None:
        if role is None:
            connection.execute('CREATE ROLE lmps_analytics LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS')
        connection.execute('GRANT lmps_analytics_client TO lmps_analytics')
        connection.execute(sql.SQL('ALTER ROLE lmps_analytics PASSWORD {}').format(sql.Literal(endpoint.password)))
        connection.execute('INSERT INTO sandbox.analytics_principals(login,members,expires_at,enabled) VALUES(%s,%s,%s,true) ON CONFLICT(login) DO UPDATE SET members=EXCLUDED.members,expires_at=EXCLUDED.expires_at,enabled=true',
                           ('lmps_analytics', intent['members'], expected[3]))
        connection.execute('INSERT INTO sandbox.analytics_configuration_audit(operation_id,old_configuration,new_configuration,members,expires_at) VALUES(%s,%s,%s,%s,%s)',
                           (intent['operationId'], *expected))
    principal = connection.execute("SELECT members,expires_at,enabled FROM sandbox.analytics_principals WHERE login='lmps_analytics' FOR SHARE").fetchone()
    if principal != (intent['members'], expected[3], True):
        raise OperationError('ANALYTICS_CONFIGURATION_REVOKED_OR_CHANGED')


def abort_analytics_configuration(root, expected_configuration):
    root = owned(root)
    if not re.fullmatch('[0-9a-f]{64}', expected_configuration or ''):
        raise OperationError('CORE_CONFIGURATION_WITNESS_MISMATCH')
    if (root/'.upgrade.json').exists() or (root/'.upgrade.json').is_symlink():
        raise OperationError('CORE_UPGRADE_PENDING')
    with operation(root):
        journal = root/'.rotation.json'
        packet = case_audit.decode(case_audit.read(journal, 65536))
        if (set(packet) != {'schemaVersion', 'old', 'new', 'token', 'analytics'} or packet['schemaVersion'] != 1
                or packet['old'] != expected_configuration or not re.fullmatch('[0-9a-f]{64}', packet['new'])
                or not re.fullmatch('[0-9a-f]{16}', packet['token'])):
            raise OperationError('INVALID_ANALYTICS_CONFIGURATION')
        validate_analytics_intent(packet['analytics'])
        value = profile(root, maintenance=True)
        if value['restored'] or configuration_witness(root) != packet['old']:
            raise OperationError('ANALYTICS_CONFIGURATION_ABORT_DENIED')
        stage = root/('rotation-'+packet['token'])
        if (stage.is_symlink() or stage.is_junction() or stage.resolve().parent != root
                or (stage.exists() and configuration_digest(stage) != packet['new'])):
            raise OperationError('INVALID_ANALYTICS_CONFIGURATION')
        with database(root, value), admin(value, 'fraud_sandbox') as connection:
            if connection.execute("SELECT count(*) FROM pg_stat_activity WHERE backend_type='client backend' AND pid<>pg_backend_pid()").fetchone()[0]:
                raise OperationError('CORE_DATABASE_HAS_ACTIVE_CLIENTS')
            if connection.execute('SELECT EXISTS(SELECT 1 FROM sandbox.analytics_configuration_audit WHERE operation_id=%s)',
                                   (packet['analytics']['operationId'],)).fetchone()[0]:
                raise OperationError('ANALYTICS_CONFIGURATION_ALREADY_COMMITTED')
        if stage.exists():
            shutil.rmtree(stage)
        journal.unlink()
    return {'mode': 'SYNTHETIC', 'state': 'ANALYTICS_CONFIGURATION_ABORTED', 'configuration_sha256': expected_configuration}


def analysis_jobs(root, expected_configuration, member, sender, action, *, operation_id=None, expected_revision=None, reason=None):
    root = owned(root)
    if (not re.fullmatch('[0-9a-f]{64}', expected_configuration or '')
            or not re.fullmatch('SIM-[A-Z0-9_-]{1,60}', member or '')
            or (sender is not None and not re.fullmatch('SIM-[A-Z0-9_-]{1,60}', sender))
            or action not in ('STATUS', 'REQUEUE')):
        raise OperationError('INVALID_ANALYSIS_OPERATION')
    if action == 'REQUEUE' and (sender is None or not re.fullmatch('SIM-[A-Z0-9_-]{1,60}', operation_id or '')
            or type(expected_revision) is not int or not 0 <= expected_revision < 9223372036854775807
            or not re.fullmatch('SIM-[A-Z0-9_-]{1,60}', reason or '')):
        raise OperationError('ANALYSIS_REVIEW_ID_REVISION_AND_REASON_REQUIRED')
    with operation(root):
        value = profile(root)
        if value['restored']:
            raise OperationError('RESTORED_CORE_IS_READ_ONLY')
        if configuration_witness(root) != expected_configuration:
            raise OperationError('CORE_CONFIGURATION_WITNESS_MISMATCH')
        core = case_audit.decode(case_audit.read(root/'private/core.json', 1048576))
        if member not in core['members']:
            raise OperationError('ANALYSIS_MEMBER_SCOPE_DENIED')
        if any(core.get(name) for name in ('policy', 'policySignature', 'policyKey')):
            raise OperationError('CORE_POLICY_MUST_REMAIN_OFF')
        with database(root, value, readonly=action == 'STATUS'), admin(value, 'fraud_sandbox') as connection:
            if connection.execute("SELECT count(*) FROM pg_stat_activity WHERE backend_type='client backend' AND pid<>pg_backend_pid()").fetchone()[0]:
                raise OperationError('CORE_DATABASE_HAS_ACTIVE_CLIENTS')
            if not connection.execute("SELECT to_regclass('sandbox.analysis_reviews') IS NOT NULL").fetchone()[0]:
                raise OperationError('ANALYTICS_OPERATIONS_MIGRATION_REQUIRED')
            if action == 'REQUEUE':
                receipt = connection.execute('SELECT sandbox.review_analysis_job(%s,%s,%s,%s,%s,%s)',
                    (member, sender, 'LAK', operation_id, expected_revision, reason)).fetchone()[0]
                return {'mode': 'SYNTHETIC', 'receipt': receipt, 'paymentDispatch': False}
            rows = connection.execute("""SELECT jsonb_build_object('member',q.member,'sender',q.sender,'currency',q.currency,
                'generation',q.generation,'completedGeneration',q.completed_generation,'controlRevision',q.control_revision,
                'attempts',q.attempts,'nextAt',q.next_at,'leaseUntil',q.lease_until,'lastActivity',q.last_activity,
                'state',CASE WHEN q.generation=q.completed_generation THEN 'IDLE' WHEN q.lease_until>clock_timestamp() THEN 'LEASED'
                  WHEN q.attempts=5 THEN 'QUARANTINED' ELSE 'QUEUED' END) FROM sandbox.analysis_jobs q
                WHERE q.member=%s AND (%s::text IS NULL OR q.sender=%s) ORDER BY q.sender,q.currency LIMIT 51""",
                (member, sender, sender)).fetchall()
            return {'mode': 'SYNTHETIC', 'member': member, 'items': [row[0] for row in rows[:50]],
                    'truncated': len(rows) > 50, 'limit': 50, 'paymentDispatch': False}


def alert_delivery_operation(root, expected_configuration, operation_id, intent_file):
    root = owned(root)
    if (not re.fullmatch('[0-9a-f]{64}', expected_configuration or '')
            or not re.fullmatch('SIM-[A-Z0-9_-]{1,60}', operation_id or '') or intent_file is None):
        raise OperationError('INVALID_ALERT_DELIVERY_OPERATION')
    intent = case_audit.decode(case_audit.read(intent_file, 16384))
    if not isinstance(intent, dict):
        raise OperationError('INVALID_ALERT_DELIVERY_OPERATION')
    with operation(root):
        value = profile(root)
        if value['restored']:
            raise OperationError('RESTORED_CORE_IS_READ_ONLY')
        if configuration_witness(root) != expected_configuration:
            raise OperationError('CORE_CONFIGURATION_WITNESS_MISMATCH')
        core = case_audit.decode(case_audit.read(root/'private/core.json', 1048576))
        if any(core.get(name) for name in ('policy', 'policySignature', 'policyKey')):
            raise OperationError('CORE_POLICY_MUST_REMAIN_OFF')
        members = intent.get('members') if intent.get('action') == 'SCOPE' else [intent.get('member')]
        if not isinstance(members, list) or not members or any(not isinstance(m, str) or m not in core['members'] for m in members):
            raise OperationError('ALERT_DELIVERY_MEMBER_SCOPE_DENIED')
        with database(root, value), admin(value, 'fraud_sandbox') as connection:
            if connection.execute("SELECT count(*) FROM pg_stat_activity WHERE backend_type='client backend' AND pid<>pg_backend_pid()").fetchone()[0]:
                raise OperationError('CORE_DATABASE_HAS_ACTIVE_CLIENTS')
            if connection.execute('SELECT sandbox.alert_delivery_version()').fetchone()[0] != 'synthetic-alert-delivery-v2':
                raise OperationError('ALERT_DELIVERY_RECOVERY_MIGRATION_REQUIRED')
            receipt = connection.execute('SELECT sandbox.alert_delivery_operation(%s,%s::jsonb)',
                                         (operation_id, json.dumps(intent))).fetchone()[0]
            return {'mode': 'SYNTHETIC', 'receipt': receipt, 'paymentDispatch': False}


def backup(root, output, key, *, _locked=False):
    root = owned(root)
    value = profile(root)
    if value["restored"]:
        raise OperationError("RESTORED_CORE_IS_READ_ONLY")
    if not output.resolve().is_relative_to(ARTIFACTS.resolve()):
        raise OperationError("INVALID_BACKUP_DESTINATION")
    if key.resolve().is_relative_to(root) or key.resolve().is_relative_to(
        output.resolve()
    ):
        raise OperationError("BACKUP_KEY_MUST_BE_EXTERNAL")
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    with (
        contextlib.nullcontext() if _locked else operation(root),
        tempfile.TemporaryDirectory(prefix="core-backup-", dir=ARTIFACTS) as directory,
    ):
        stage = Path(directory)
        with database(root, value) as tools:
            with admin(value) as connection:
                if connection.execute(
                    "SELECT count(*) FROM pg_stat_activity WHERE backend_type='client backend' AND pid<>pg_backend_pid()"
                ).fetchone()[0]:
                    raise OperationError("CORE_DATABASE_HAS_ACTIVE_CLIENTS")
            env = {
                name: val
                for name, val in os.environ.items()
                if not name.startswith("PG")
            }
            env.update(
                PGHOST="127.0.0.1",
                PGPORT=str(value["port"]),
                PGUSER="lmps_local_admin",
                PGPASSWORD=value["admin_password"],
                PGSSLMODE="disable",
                PGCONNECT_TIMEOUT="3",
            )
            execute(
                [
                    tools / ("pg_basebackup" + SUFFIX),
                    "--pgdata",
                    stage / "base",
                    "--format=plain",
                    "--wal-method=stream",
                    "--checkpoint=fast",
                    "--manifest-checksums=SHA256",
                    "--no-password",
                ],
                env=env,
                timeout=120,
            )
            execute([tools / ("pg_verifybackup" + SUFFIX), stage / "base"], timeout=60)
        shutil.copytree(root / "private", stage / "private")
        archive = stage / "backup.tar.gz"
        with tarfile.open(archive, "x:gz") as target:
            for name in ("base", "private"):
                for path in (stage / name).rglob("*"):
                    if path.is_symlink() or path.is_junction():
                        raise OperationError("UNSAFE_CORE_BACKUP_ENTRY")
                target.add(stage / name, arcname=name)
        execute(
            [
                "node",
                ROOT / "scripts/backup_crypto.cjs",
                "encrypt",
                key,
                archive,
                output / "backup.encrypted",
            ]
        )
        witness = release.digest(output / "backup.encrypted")
        write_new(
            output / "receipt.json",
            json.dumps(
                {
                    "mode": "SYNTHETIC",
                    "sha256": witness,
                    "system_identifier": value["system_identifier"],
                    "format": "core-physical-aes256gcm-v1",
                    "backup_scope": "FULL_CLUSTER_AND_LOCAL_IDENTITIES",
                }
            ).encode(),
        )
    return {"mode": "SYNTHETIC", "sha256": witness, "output": str(output)}


def restore(root, encrypted, key, witness, pg_bin):
    if (
        not re.fullmatch("[0-9a-f]{64}", witness or "")
        or release.digest(encrypted) != witness
    ):
        raise OperationError("BACKUP_WITNESS_MISMATCH")
    tools = pg_tools(pg_bin)
    with tempfile.TemporaryDirectory(
        prefix="core-restore-", dir=ARTIFACTS
    ) as directory:
        stage = Path(directory)
        archive = stage / "backup.tar.gz"
        execute(
            [
                "node",
                ROOT / "scripts/backup_crypto.cjs",
                "decrypt",
                key,
                encrypted,
                archive,
            ]
        )
        with tarfile.open(archive, "r:gz") as source:
            members = source.getmembers()
            names = set()
            if (
                len(members) > 10000
                or sum(item.size for item in members) > 512 * 1024 * 1024
            ):
                raise OperationError("CORE_BACKUP_LIMIT")
            for item in members:
                path = Path(item.name)
                if (
                    not (item.isdir() or item.isfile())
                    or path.is_absolute()
                    or ".." in path.parts
                    or not path.parts
                    or path.parts[0] not in ("base", "private")
                    or "\\" in item.name
                    or ":" in item.name
                    or path.as_posix() != item.name
                    or item.name in names
                ):
                    raise OperationError("UNSAFE_CORE_BACKUP_ENTRY")
                names.add(item.name)
            if (
                not {"base", "private", "private/profile.json", "base/backup_manifest"}
                <= names
            ):
                raise OperationError("INCOMPLETE_CORE_BACKUP")
            source.extractall(stage / "checked", filter="data")
        checked = stage / "checked"
        (checked / "base").chmod(0o700)
        execute([tools / ("pg_verifybackup" + SUFFIX), checked / "base"], timeout=60)
        root = owned(root, new=True)
        shutil.copytree(checked / "base", root / "data")
        (root / "data").chmod(0o700)
        shutil.copytree(checked / "private", root / "private")
        (root / "private").chmod(0o700)
        value = profile(root)
        value.update(
            instance_id=secrets.token_hex(16),
            port=port(),
            pg_bin=str(tools),
            restored=True,
            restored_from=witness,
        )
        # Standby recovery keeps writes disabled even if a client changes its session defaults.
        write_new(root / "data/standby.signal", b"")
        with (root / "data/postgresql.auto.conf").open("a", encoding="utf-8") as target:
            target.write(
                "\nprimary_conninfo=''\nrestore_command=''\nhot_standby=on\narchive_mode=off\n"
            )
        for name, url in value["environment"].items():
            endpoint = urlsplit(url)
            value["environment"][name] = urlunsplit(
                endpoint._replace(
                    netloc=endpoint.netloc.rsplit("@", 1)[0]
                    + "@127.0.0.1:"
                    + str(value["port"])
                )
            )
        # Only a newly created, authenticated restore destination is rewritten.
        with (root / "private/profile.json").open("w", encoding="utf-8") as target:
            json.dump(value, target, indent=2)
        with operation(root), database(root, value, readonly=True):
            with admin(value) as connection:
                if (
                    connection.execute("SHOW default_transaction_read_only").fetchone()[
                        0
                    ]
                    != "on"
                    or not connection.execute("SELECT pg_is_in_recovery()").fetchone()[
                        0
                    ]
                ):
                    raise OperationError("RESTORE_NOT_READ_ONLY")
    return {
        "mode": "SYNTHETIC",
        "root": str(root),
        "read_only": True,
        "restored_from": witness,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "command", choices=("provision", "run", "backup", "restore", "inspect", "dispatch", "rotate", "upgrade", "analytics-configure", "analysis-jobs", "alert-delivery")
    )
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--pg-bin", type=Path)
    parser.add_argument("--mock-url")
    parser.add_argument("--mock-certificate", type=Path)
    parser.add_argument("--bundle", type=Path)
    parser.add_argument("--public", type=Path)
    parser.add_argument("--key", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--encrypted", type=Path)
    parser.add_argument("--sha256")
    parser.add_argument("--configuration-sha256")
    parser.add_argument("--actor")
    parser.add_argument("--member")
    parser.add_argument("--intent", type=Path)
    parser.add_argument('--analytics-members', nargs='+')
    parser.add_argument('--expires-at')
    parser.add_argument('--account')
    parser.add_argument('--analysis-action', choices=('STATUS', 'REQUEUE'), default='STATUS')
    parser.add_argument("--action", choices=("PAUSE", "RESUME", "STATUS"))
    parser.add_argument("--operation-id")
    parser.add_argument("--expected-revision", type=int)
    parser.add_argument("--reason")
    parser.add_argument("--abort", action="store_true", help="Clear a pending upgrade only after verifying its entire original baseline remains unchanged")
    parser.add_argument("--recover", action="store_true", help="Resume the retained pending rotation using its original configuration witness")
    parser.add_argument("--after-revision", type=int, default=0)
    parser.add_argument("--through-revision", type=int)
    args = parser.parse_args()
    if os.environ.get("LMPS_ENV", "local") not in ("local", "ci"):
        parser.error("Synthetic operations require a local/ci environment")
    try:
        ARTIFACTS.mkdir(exist_ok=True)
        if args.command == "provision":
            result = provision(
                args.root, args.pg_bin, args.mock_url, args.mock_certificate
            )
        elif args.command == "run":
            if not re.fullmatch("[0-9a-f]{64}", args.sha256 or ""):
                raise OperationError("RETAINED_RELEASE_WITNESS_REQUIRED")
            result = run(
                args.root,
                args.bundle,
                args.public,
                args.sha256,
                args.configuration_sha256,
            )
        elif args.command == "dispatch":
            result = dispatch(args.root, args.configuration_sha256, args.actor, args.member, args.action,
                              operation_id=args.operation_id, expected_revision=args.expected_revision,
                              reason=args.reason, after_revision=args.after_revision, through_revision=args.through_revision)
        elif args.command == "upgrade":
            result = upgrade(args.root, args.bundle, args.public, args.sha256, args.configuration_sha256,
                             args.output, args.key, recover=args.recover, abort=args.abort)
        elif args.command == "rotate":
            result = rotate(args.root, args.configuration_sha256, args.recover)
        elif args.command == 'analytics-configure':
            if args.recover and args.abort:
                raise OperationError('INVALID_ANALYTICS_CONFIGURATION')
            if args.abort:
                result = abort_analytics_configuration(args.root, args.configuration_sha256)
            else:
                intent = {} if args.recover else {'members': sorted(args.analytics_members) if args.analytics_members else None,
                                                  'expiresAt': args.expires_at, 'operationId': args.operation_id}
                result = rotate(args.root, args.configuration_sha256, args.recover, analytics=intent)
        elif args.command == 'analysis-jobs':
            result = analysis_jobs(args.root, args.configuration_sha256, args.member, args.account, args.analysis_action,
                                   operation_id=args.operation_id, expected_revision=args.expected_revision, reason=args.reason)
        elif args.command == 'alert-delivery':
            result = alert_delivery_operation(args.root, args.configuration_sha256, args.operation_id, args.intent)
        elif args.command == "backup":
            result = backup(args.root, args.output, args.key)
        elif args.command == "restore":
            result = restore(
                args.root, args.encrypted, args.key, args.sha256, args.pg_bin
            )
        else:
            root = owned(args.root)
            value = profile(root)
            with (
                operation(root),
                database(root, value, readonly=True),
                admin(value) as connection,
            ):
                result = {
                    "mode": "SYNTHETIC",
                    "system_identifier": value["system_identifier"],
                    "databases": [
                        row[0]
                        for row in connection.execute(
                            "SELECT datname FROM pg_database WHERE datname IN ('fraud_sandbox','fraud_cases') ORDER BY datname"
                        )
                    ],
                }
        print(json.dumps(result, sort_keys=True))
    except KeyboardInterrupt:
        return 130
    except (
        OperationError,
        psycopg.Error,
        OSError,
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        RuntimeError,
        subprocess.CalledProcessError,
        subprocess.TimeoutExpired,
        tarfile.TarError,
        zipfile.BadZipFile,
    ):
        error = sys.exception()
        print(
            json.dumps(
                {
                    "code": str(error)
                    if isinstance(error, OperationError)
                    else "CORE_OPERATION_FAILED"
                }
            ),
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
