"""Test migrations in a fresh disposable PostgreSQL cluster, never an existing DB."""
import argparse
import os
import secrets
import shutil
import socket
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]


def check_migrations(pg_bin, race=False):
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
        with socket.create_server(("127.0.0.1", 0)) as probe:
            port = probe.getsockname()[1]
        env["PGPORT"] = str(port)
        started = False
        try:
            subprocess.run([tools["pg_ctl"], "-D", str(data), "-l", str(temporary / "server.log"),
                            "-o", f"-h 127.0.0.1 -p {port} -c timezone=UTC -c log_timezone=UTC", "-w", "start"],
                           check=True, stdout=subprocess.DEVNULL)
            started = True

            def sql(source, fail=False):
                result = subprocess.run([tools["psql"], "-X", "-v", "ON_ERROR_STOP=1", "-At"],
                                        input=source, text=True, capture_output=True, env=env)
                if (result.returncode != 0) != fail:
                    raise AssertionError("Unexpected migration SQL result: " + result.stderr)
                return result.stdout.strip()

            print("Migration test:", sql("SELECT version();"))
            assert sql("SHOW timezone;") == "UTC"
            assert sql("SHOW log_timezone;") == "UTC"
            migrations = sorted((ROOT / "database/migrations").glob("*.sql"))
            if not migrations:
                raise RuntimeError("No migrations found")
            for migration in migrations:
                sql(migration.read_text(encoding="utf-8"))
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
            env.update(LMPS_ISOLATED_TESTS="1", LMPS_TEST_CLUSTER_ID=sql("SELECT system_identifier FROM pg_control_system();"),
                       LMPS_TEST_DATABASE_URL=f"postgresql://lmps_test:{quote(password, safe='')}@127.0.0.1:{port}/postgres?sslmode=disable")
            command = ["go", "test", "-tags=integration", "-count=1", "-v"]
            if race:
                command.append("-race")
            subprocess.run([*command, "./packages/sandbox"], cwd=ROOT, env=env, check=True)
        finally:
            if started or (data / "postmaster.pid").exists():
                subprocess.run([tools["pg_ctl"], "-D", str(data), "-m", "immediate", "-w", "stop"],
                               check=True, stdout=subprocess.DEVNULL)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    default = shutil.which("initdb")
    parser.add_argument("--pg-bin", type=Path, default=Path(default).parent if default else None)
    parser.add_argument("--race", action="store_true", help="Use the Go race detector for the mock flow")
    args = parser.parse_args()
    if args.pg_bin is None:
        parser.error("Pass --pg-bin pointing to PostgreSQL's bin directory")
    check_migrations(args.pg_bin.resolve(), args.race)
