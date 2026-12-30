"""Test migrations in a fresh disposable PostgreSQL cluster, never an existing DB."""
import argparse
import hashlib
import json
import os
import secrets
import shutil
import socket
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import quote

from tests.integration.case_runtime import check_case_runtime
from tests.integration.case_storage import check_cases
from tests.integration.core_runtime import check_core_runtime
from tests.integration.partitions import check_partitions
from tests.integration.pitr import check_pitr, prepare_pitr, startup_log
from tests.integration.query_plans import check_query_plans
from tests.integration.restore import check_restore
from tests.support.migration_manifest import verified_sources

ROOT = Path(__file__).resolve().parents[2]


def check_migrations(pg_bin, race=False, scenario="clean"):
    if scenario not in ("clean", "upgrade", "process", "partitions", "queries", "restore", "failures", "cases", "pitr", "core", "case-runtime", "linkage"):
        raise ValueError("Unknown isolated database scenario")
    migrations = verified_sources(ROOT / "database/migrations")
    print("Database scenario:", scenario, flush=True)
    suffix = ".exe" if os.name == "nt" else ""
    tools = {name: str(pg_bin / (name + suffix))
             for name in ("initdb", "pg_ctl", "psql")}
    for tool in tools.values():
        if not Path(tool).is_file():
            raise RuntimeError(f"Missing PostgreSQL binary: {tool}")
    (ROOT / "artifacts").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="migration-", dir=ROOT / "artifacts") as directory:
        temporary = Path(directory)
        data = temporary / "data"
        password = secrets.token_urlsafe(32)
        password_file = temporary / "password"
        password_file.write_text(password, encoding="utf-8")
        password_file.chmod(0o600)
        # Never inherit a connection override from an existing database setup.
        env = {key: value for key, value in os.environ.items() if not key.startswith("PG")}
        env.update(PGPASSWORD=password, PGHOST="127.0.0.1", PGUSER="lmps_test",
                   PGDATABASE="postgres", PGCONNECT_TIMEOUT="5")
        subprocess.run([tools["initdb"], "-D", str(data), "-U", "lmps_test",
                        "--auth=scram-sha-256", f"--pwfile={password_file}",
                        "--encoding=UTF8", "--no-locale"], check=True, stdout=subprocess.DEVNULL)
        # Vendor builds may default to a system socket directory unavailable to this user.
        with (data / "postgresql.auto.conf").open("a", encoding="utf-8") as output:
            output.write("\nunix_socket_directories=''\n")
        if scenario == "pitr":
            prepare_pitr(temporary, data, pg_bin)
        with socket.create_server(("127.0.0.1", 0)) as probe:
            port = probe.getsockname()[1]
        env["PGPORT"] = str(port)
        started = False
        try:
            try:
                subprocess.run([tools["pg_ctl"], "-D", str(data), "-l", str(temporary / "server.log"),
                                "-o", f"-h 127.0.0.1 -p {port} -c timezone=UTC -c log_timezone=UTC", "-w", "start"],
                               check=True, stdout=subprocess.DEVNULL)
            except subprocess.CalledProcessError:
                startup_log(temporary / "server.log")
                raise
            started = True

            def sql(source, fail=False, database=None):
                result = subprocess.run([tools["psql"], "-X", "-q", "-v", "ON_ERROR_STOP=1", "-At"],
                                        input=source, text=True, capture_output=True,
                                        env=env if database is None else {**env, "PGDATABASE": database})
                if (result.returncode != 0) != fail:
                    raise AssertionError("Unexpected migration SQL result: " + result.stderr)
                return result.stdout.strip()

            print("Migration test:", sql("SELECT version();"))
            assert sql("SHOW timezone;") == "UTC"
            assert sql("SHOW log_timezone;") == "UTC"
            assert sql("SHOW unix_socket_directories;") == ""
            env.update(LMPS_ISOLATED_TESTS="1", LMPS_TEST_CLUSTER_ID=sql("SELECT system_identifier FROM pg_control_system();"),
                       LMPS_TEST_DATABASE_URL=f"postgresql://lmps_test:{quote(password, safe='')}@127.0.0.1:{port}/postgres?sslmode=disable")
            if scenario == "upgrade":
                check_upgrade(sql, env, temporary, migrations, race)
                return
            if scenario in ("core","linkage"):
                check_core_runtime(sql, env, temporary, migrations, pg_bin, race, linkage=scenario=="linkage")
                return
            for source in migrations.values():
                sql(source)
            if scenario == "case-runtime":
                check_case_runtime(sql, env, temporary, pg_bin)
                return
            if scenario == "partitions":
                check_partitions(sql)
                return
            if scenario == "queries":
                check_query_plans(sql)
                return
            if scenario == "restore":
                check_restore(sql, env, temporary, pg_bin)
                return
            if scenario == "pitr":
                check_pitr(sql, env, temporary, pg_bin)
                return
            if scenario == "cases":
                def restart():
                    nonlocal started
                    subprocess.run([tools["pg_ctl"], "-D", str(data), "-m", "fast", "-w", "stop"],
                                   check=True, stdout=subprocess.DEVNULL)
                    started = False
                    subprocess.run([tools["pg_ctl"], "-D", str(data), "-l", str(temporary / "server.log"),
                                    "-o", f"-h 127.0.0.1 -p {port} -c timezone=UTC -c log_timezone=UTC", "-w", "start"],
                                   check=True, stdout=subprocess.DEVNULL)
                    started = True
                    assert sql("SELECT system_identifier FROM pg_control_system();") == env["LMPS_TEST_CLUSTER_ID"]
                    assert sql("SHOW unix_socket_directories;") == ""

                check_cases(sql, env, tools["psql"], restart, temporary, pg_bin)
                return
            if scenario == "failures":
                command = ["go", "test", "-tags=integration", "-count=1", "-v", "-run", "^TestMockFailureHandling$"]
                if race:
                    command.append("-race")
                subprocess.run([*command, "./packages/sandbox"], cwd=ROOT,
                               env={**env, "LMPS_FAILURE_FIXTURE": "1"}, check=True)
                return
            if scenario == "process":
                command = ["go", "test", "-tags=integration", "-count=1", "-v", "-run", "^TestProcessCrashRecovery$"]
                if race:
                    command.append("-race")
                subprocess.run([*command, "./packages/sandbox"], cwd=ROOT,
                               env={**env, "LMPS_PROCESS_FIXTURE": "1"}, check=True)
                return
            insert = "INSERT INTO sandbox.replay_decisions VALUES "
            sql(insert + "('SIM-BATCH', 'SIM-1', now(), 10, 80, 'BLOCK');")
            for values in (
                "('SIM-BATCH', 'SIM-1', now(), 10, 80, 'BLOCK')",
                "('SIM-BATCH', 'REAL-1', now(), 10, 80, 'BLOCK')",
                "('SIM-BATCH', 'SIM-2', now(), 0, 80, 'BLOCK')",
                "('SIM-BATCH', 'SIM-2', now(), 10, 101, 'BLOCK')",
                "('SIM-BATCH', 'SIM-2', now(), 10, 80, 'INVALID')",
            ):
                sql(insert + values + ";", fail=True)
            assert sql("SELECT count(*) FROM sandbox.replay_decisions;") == "1"
            # A failed upgrade must roll back its earlier schema changes.
            sql("BEGIN; CREATE TABLE sandbox.failed_upgrade(id int); SELECT 1/0; COMMIT;", fail=True)
            assert sql("SELECT to_regclass('sandbox.failed_upgrade') IS NULL;") == "t"
            assert sql("SELECT count(*) FROM sandbox.replay_decisions;") == "1"
            print("Fresh install, duplicate/invalid constraints and failed-upgrade rollback passed")
            command = ["go", "test", "-tags=integration", "-count=1", "-v"]
            if race:
                command.append("-race")
            subprocess.run([*command, "./packages/sandbox"], cwd=ROOT, env=env, check=True)
        finally:
            if started or (data / "postmaster.pid").exists():
                subprocess.run([tools["pg_ctl"], "-D", str(data), "-m", "immediate", "-w", "stop"],
                               check=True, stdout=subprocess.DEVNULL)


def check_upgrade(sql, env, temporary, migrations, race):
    if list(migrations) != [
        "001_shadow.sql", "002_mock_requests.sql", "003_mock_outbox.sql", "004_mock_access.sql",
        "005_mock_reconciliation.sql", "006_recovery_index.sql", "007_case_notice_context.sql",
        "008_verified_outcomes.sql", "009_frozen_datasets.sql", "010_dispatch_control.sql",
        "011_dispatch_status.sql", "012_account_activity.sql", "013_score100_alerts.sql",
        "014_activity_counters.sql", "015_behavior_analysis.sql", "016_analysis_operations.sql",
        "017_alert_delivery.sql", "018_alert_delivery_recovery.sql",
    ]:
        raise AssertionError("Review the compatibility sequence when adding a migration")
    binary = temporary / ("schema002.exe" if os.name == "nt" else "schema002")
    subprocess.run(["go", "build", "-trimpath", "-o", str(binary), "./tests/fixtures/schema002"],
                   cwd=ROOT, env={**env, "CGO_ENABLED": "0"}, check=True)
    digest = hashlib.sha256(binary.read_bytes()).hexdigest()

    def legacy(mode, expected):
        assert hashlib.sha256(binary.read_bytes()).hexdigest() == digest
        result = subprocess.run([str(binary), mode], cwd=ROOT, env=env,
                                check=True, text=True, capture_output=True, timeout=30)
        assert json.loads(result.stdout) == {"requests": expected}

    def snapshot(full=False):
        outbox = "to_jsonb(o)" if full else "jsonb_build_object('event_id',o.event_id,'published_at',o.published_at,'attempts',o.attempts)"
        return sql("SELECT jsonb_build_object('requests',"
                   "(SELECT jsonb_agg(to_jsonb(r) ORDER BY request_id) FROM sandbox.mock_requests r),"
                   "'events',(SELECT jsonb_agg(to_jsonb(e) ORDER BY event_id) FROM sandbox.mock_events e),"
                   f"'outbox',(SELECT jsonb_agg({outbox} ORDER BY event_id) FROM sandbox.mock_outbox o));")

    for source in list(migrations.values())[:2]:
        sql(source)
    legacy("seed", 2)
    original = snapshot()
    for name, source in list(migrations.items())[2:]:
        if source.count("COMMIT;") != 1:
            raise AssertionError("Expected one explicit migration transaction")
        sql(source.replace("COMMIT;", "SELECT 1/0; COMMIT;"), fail=True)
        assert snapshot() == original
        if name.startswith("003"):
            assert sql("SELECT to_regclass('sandbox.mock_notifications') IS NULL;") == "t"
            assert sql("SELECT count(*) FROM information_schema.columns WHERE table_schema='sandbox' "
                       "AND table_name='mock_outbox' AND column_name='lease_owner';") == "0"
        elif name.startswith("004"):
            assert sql("SELECT count(*) FROM pg_roles WHERE rolname LIKE 'lmps_sandbox_%';") == "0"
        elif name.startswith("005"):
            assert sql("SELECT to_regclass('sandbox.mock_reconciliations') IS NULL;") == "t"
            assert sql("SELECT count(*) FROM pg_roles WHERE rolname='lmps_sandbox_reconciler';") == "0"
        elif name.startswith("006"):
            assert sql("SELECT to_regclass('sandbox.mock_recovery') IS NULL;") == "t"
        elif name.startswith("007"):
            assert sql("SELECT to_regclass('sandbox.case_notice_context') IS NULL;") == "t"
        elif name.startswith("008"):
            assert sql("SELECT to_regnamespace('outcome_store') IS NULL;") == "t"
        else:
            rollback_sentinel = {
                "009_frozen_datasets.sql": "SELECT to_regclass('outcome_store.dataset_builds') IS NULL;",
                "010_dispatch_control.sql": "SELECT to_regnamespace('dispatch_control') IS NULL;",
                "011_dispatch_status.sql": "SELECT to_regprocedure('dispatch_control.status(text,text,text,bigint,bigint,timestamp with time zone)') IS NULL;",
                "012_account_activity.sql": "SELECT to_regprocedure('sandbox.serialize_account_activity()') IS NULL;",
                "013_score100_alerts.sql": "SELECT to_regclass('sandbox.score100_alerts') IS NULL;",
                "014_activity_counters.sql": "SELECT to_regclass('sandbox.account_attempts') IS NULL;",
                "015_behavior_analysis.sql": "SELECT to_regclass('sandbox.successful_flows') IS NULL;",
                "016_analysis_operations.sql": "SELECT to_regclass('sandbox.analysis_publications') IS NULL;",
                "017_alert_delivery.sql": "SELECT to_regclass('sandbox.alert_deliveries') IS NULL;",
                "018_alert_delivery_recovery.sql": "SELECT to_regprocedure('sandbox.alert_delivery_version()') IS NULL;",
            }
            assert sql(rollback_sentinel[name]) == "t"
        sql(source)
        assert snapshot() == original
    assert sql("SELECT count(*) FROM sandbox.mock_outbox WHERE next_attempt_at IS NOT NULL "
               "AND lease_owner IS NULL AND lease_expires_at IS NULL AND attempts=0;") == "2"
    legacy("seed", 2)
    assert snapshot() == original
    legacy("append", 3)
    command = ["go", "test", "-tags=integration", "-count=1", "-v", "-run", "^TestSchemaUpgradeCompatibility$"]
    if race:
        command.append("-race")
    subprocess.run([*command, "./packages/sandbox"], cwd=ROOT,
                   env={**env, "LMPS_UPGRADE_FIXTURE": "1"}, check=True)
    newer = snapshot(full=True)
    legacy("read", 4)
    legacy("seed", 4)
    legacy("append", 4)
    assert snapshot(full=True) == newer
    for invalid in (
        "UPDATE sandbox.mock_requests SET state='READY' WHERE action='BLOCK'",
        "UPDATE sandbox.mock_requests SET fingerprint='invalid'",
        "UPDATE sandbox.mock_requests SET currency='USD'",
        "UPDATE sandbox.mock_requests SET payload=''::bytea",
        "UPDATE sandbox.mock_requests SET signature='short'::bytea",
        "UPDATE sandbox.mock_outbox SET attempts=-1",
        "UPDATE sandbox.mock_outbox SET lease_owner='SIM-UNPAIRED'",
        "INSERT INTO sandbox.mock_events VALUES('SIM-MISSING','SIM-NO-REQUEST','OUTCOME','UNKNOWN',now())",
        "INSERT INTO sandbox.mock_notifications(consumer,event_id) VALUES('SIM-OPS','SIM-NO-EVENT')",
        "INSERT INTO sandbox.mock_requests SELECT request_id||'-DUP',member,service,idempotency_key,"
        "fingerprint,sender,currency,observed_at,payload,signature,action,state,decision FROM sandbox.mock_requests LIMIT 1",
    ):
        sql("BEGIN; " + invalid + "; ROLLBACK;", fail=True)
        assert snapshot(full=True) == newer
    assert sql("SELECT count(*) FROM sandbox.mock_requests;") == "4"
    assert sql("SELECT count(*) FROM sandbox.mock_events;") == "4"
    assert sql("SELECT count(*) FROM sandbox.mock_outbox;") == "4"
    print("Schema-002 compiled fixture SHA-256:", digest)
    print("Populated upgrades, injected migration failures, current-store compatibility, "
          "unchanged-binary rollback and ten invalid-data constraints passed (4 decisions/events/outbox rows retained)")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    default = shutil.which("initdb")
    parser.add_argument("--pg-bin", type=Path, default=Path(default).parent if default else None)
    parser.add_argument("--race", action="store_true", help="Use the Go race detector for the mock flow")
    args = parser.parse_args()
    if args.pg_bin is None:
        parser.error("Pass --pg-bin pointing to PostgreSQL's bin directory")
    for scenario in ("clean", "upgrade", "process", "partitions", "queries", "restore", "failures", "cases", "pitr", "core", "case-runtime", "linkage"):
        check_migrations(args.pg_bin.resolve(), args.race, scenario)
