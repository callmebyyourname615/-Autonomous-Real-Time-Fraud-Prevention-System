"""Physical backup and archive-only named-point recovery in owned loopback clusters."""
import hashlib
import json
import os
import re
import secrets
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
from pathlib import Path
from time import monotonic, sleep

from tests.support.backup_encryption import encrypted_copy
from tests.support.wal_transfer import ROOT, WAL_NAME, digest, owned_root


def callback(mode, root):
    args = [Path(sys.executable).as_posix(), (ROOT / "tests/support/wal_transfer.py").as_posix(), mode, root.as_posix()]
    if os.name == "nt":
        # shortcut: conservative Windows shell paths; upgrade to a managed callback for other paths.
        if any(re.search(r"[^A-Za-z0-9_./:\\-]", argument) for argument in args):
            raise ValueError("Windows PITR fixture requires plain local callback paths")
        return subprocess.list2cmdline([*args, "%p", "%f"])
    return shlex.join([*args, "%p", "%f"])


def setting(value):
    return "'" + value.replace("\\", "\\\\").replace("'", "''") + "'"


def startup_log(log):
    if log.is_file():
        with log.open("rb") as incoming:
            incoming.seek(max(0, log.stat().st_size - 8192))
            print("Owned PostgreSQL startup log:\n" + incoming.read(8192).decode("utf-8", errors="replace"), flush=True)


def prepare_pitr(root, data, pg_bin):
    suffix = ".exe" if os.name == "nt" else ""
    for name in ("pg_basebackup", "pg_verifybackup", "pg_waldump"):
        if not (pg_bin / (name + suffix)).is_file():
            raise RuntimeError("Missing PITR tool: " + name)
    (root / ".pitr-owner").write_text(secrets.token_hex(16), encoding="ascii")
    for name in ("archive", "wal-digests", "restored-wal"):
        (root / name).mkdir(mode=0o700)
    owned_root(root)
    with (data / "postgresql.auto.conf").open("a", encoding="utf-8") as output:
        output.write("\narchive_mode='on'\nwal_level='replica'\narchive_command=" + setting(callback("archive", root)) + "\n")


def recovery_copy(base, root):
    recovered = root / "recovered"
    # Force archive-only replay instead of using the streamed backup's bundled WAL.
    shutil.copytree(base, recovered, ignore=lambda directory, names: [name for name in names
                    if Path(directory) == base / "pg_wal" and WAL_NAME.fullmatch(name)])
    owned_root(root)
    previous_mode = recovered.stat().st_mode & 0o777
    recovered.chmod(0o700)
    if os.name != "nt":
        assert recovered.stat().st_mode & 0o777 == 0o700, "Recovery data directory must be private"
        print(f"Owned recovery directory permissions: {previous_mode:04o} -> 0700", flush=True)
    with (recovered / "postgresql.auto.conf").open("a", encoding="utf-8") as output:
        output.write("\narchive_mode='off'\nrestore_command=" + setting(callback("restore", root)) +
                     "\nrecovery_target_name='SIM-PITR-CHECKPOINT'\nrecovery_target_action='pause'\n")
    (recovered / "recovery.signal").touch(exist_ok=False)
    assert not (recovered / "standby.signal").exists()
    return recovered


def check_recovery_failure(base, source, point_wal, env, pg_bin, tools, fault):
    assert fault in ("missing", "corrupt")
    with tempfile.TemporaryDirectory(prefix="migration-pitr-" + fault + "-", dir=ROOT / "artifacts") as directory:
        root = Path(directory)
        shutil.copytree(base, root / "data")  # Unstarted physical copy establishes fixture ownership.
        prepare_pitr(root, root / "data", pg_bin)
        for name in ("archive", "wal-digests"):
            shutil.copytree(source / name, root / name, dirs_exist_ok=True)
        damaged = root / "archive" / point_wal
        if fault == "missing":
            damaged.unlink()
            diagnostic = "Synthetic WAL unavailable: " + point_wal
        else:
            with damaged.open("r+b") as output:
                original = output.read(1)
                output.seek(0)
                output.write(bytes([original[0] ^ 1]))
            diagnostic = "Synthetic WAL callback refused [" + point_wal + "]: Archived WAL checksum mismatch"
        recovered = recovery_copy(base, root)
        with socket.create_server(("127.0.0.1", 0)) as probe:
            port = probe.getsockname()[1]
        assert str(port) != env["PGPORT"]
        target_env = {**env, "PGPORT": str(port), "PGCONNECT_TIMEOUT": "2"}
        log = root / "recovery.log"
        start = monotonic()
        try:
            result = subprocess.run([tools["pg_ctl"], "-D", str(recovered), "-l", str(log), "-o",
                                     f"-h 127.0.0.1 -p {port} -c lc_messages=C -c timezone=UTC -c log_timezone=UTC",
                                     "-t", "20", "-w", "start"], env=env, capture_output=True, timeout=30)
            deadline = monotonic() + 20
            while True:
                status = subprocess.run([tools["pg_ctl"], "-D", str(recovered), "status"],
                                        env=env, capture_output=True, timeout=10)
                if status.returncode == 3:
                    break
                assert status.returncode == 0 and monotonic() < deadline, "Failed recovery did not terminate"
                sleep(0.05)
            text = log.read_text(encoding="utf-8", errors="replace")
            assert diagnostic in text, "Required WAL fault was not observed: " + fault
            fatal = "FATAL:  recovery ended before configured recovery target was reached"
            assert fatal in text, "Recovery did not fail specifically before its target: " + fault
            for forbidden in ("recovery stopping at restore point", "recovery has paused", "archive recovery complete",
                              "selected new timeline", "received promote request", "database system is ready to accept connections"):
                assert forbidden not in text, "Failed recovery reached a target or writable state: " + forbidden
            connection = subprocess.run([tools["psql"], "-X", "-q", "-At", "-c", "SELECT pg_is_in_recovery();"],
                                        env=target_env, capture_output=True, timeout=5)
            assert connection.returncode != 0, "Failed recovery still accepted SQL"
            assert not (root / "restored-wal" / (point_wal + ".sha256")).exists()
            evidence = {"fault": fault, "required_wal": point_wal, "callback_diagnostic": diagnostic,
                        "terminal_diagnostic": fatal, "target_reached": False, "promoted": False,
                        "pg_ctl_start_returncode": result.returncode,
                        "read_only_readiness_announced": "ready to accept read-only connections" in text,
                        "sql_after_shutdown": "UNAVAILABLE", "process_stopped": True,
                        "failure_seconds": monotonic() - start}
        finally:
            if (recovered / "postmaster.pid").exists():
                owned_root(root)
                subprocess.run([tools["pg_ctl"], "-D", str(recovered), "-m", "immediate", "-w", "stop"],
                               env=env, check=True, stdout=subprocess.DEVNULL, timeout=30)
    assert not root.exists(), "Owned failed-recovery directory was not removed"
    return {**evidence, "temporary_data_removed": True}


def check_pitr(sql, env, temporary, pg_bin):
    root = owned_root(temporary)
    suffix = ".exe" if os.name == "nt" else ""
    tools = {name: str(pg_bin / (name + suffix)) for name in ("pg_basebackup", "pg_verifybackup", "pg_ctl", "psql")}
    assert sql("SHOW archive_mode;") == "on"
    assert Path(sql("SHOW data_directory;")).resolve() == root / "data"
    base, recovered = root / "base", root / "recovered"
    subprocess.run([tools["pg_basebackup"], "--pgdata", str(base), "--checkpoint=fast", "--wal-method=stream",
                    "--manifest-checksums=SHA256", "--label=SIM-PITR", "--no-password"],
                   env=env, check=True, capture_output=True, timeout=60)
    manifest_bytes = (base / "backup_manifest").read_bytes()
    manifest = json.loads(manifest_bytes)
    assert all(item["Checksum-Algorithm"] == "SHA256" for item in manifest["Files"])
    witness = hashlib.sha256(manifest_bytes).hexdigest()
    (root / "retained-base-manifest.sha256").write_text(witness, encoding="ascii")
    subprocess.run([tools["pg_verifybackup"], "--exit-on-error", "--quiet", str(base)],
                   env=env, check=True, capture_output=True, timeout=30)
    relation = sql("SELECT pg_relation_filepath('sandbox.mock_requests');")
    if not re.fullmatch(r"base/\d+/\d+", relation):
        raise AssertionError("Unexpected synthetic relation path")
    damaged = root / "damaged-base"
    shutil.copytree(base, damaged)
    with (damaged / relation).open("ab") as output:
        output.write(b"SIM-TAMPER")
    bad = subprocess.run([tools["pg_verifybackup"], "--exit-on-error", "--quiet", str(damaged)],
                         env=env, capture_output=True, timeout=30)
    assert bad.returncode != 0 and re.search(rb"checksum|size", bad.stderr, re.I), "Changed data file was not rejected for integrity"

    def seed(label, state):
        action, initial = ("BLOCK", "BLOCKED") if state == "BLOCKED" else ("ALLOW", "READY")
        member = "SIM-BANK-B" if state == "BLOCKED" else "SIM-BANK-A"
        sql(f"""BEGIN;
            INSERT INTO sandbox.mock_requests VALUES('SIM-PITR-{label}','{member}','SIM-TRANSFER',
                'SIM-PITR-{label}',encode(sha256(convert_to('{label}','UTF8')),'hex'),'SIM-SENDER','LAK',
                clock_timestamp(),convert_to(jsonb_build_object('mode','SYNTHETIC','member','{member}',
                    'service','SIM-TRANSFER','sender','SIM-SENDER','currency','LAK',
                    'receiver','SIM-RECIPIENT','amountLak',100)::text,'UTF8'),decode(repeat('53',128),'hex'),
                '{action}','{state}',jsonb_build_object('requestId','SIM-PITR-{label}','mode','SYNTHETIC',
                    'state','{initial}','action','{action}'));
            INSERT INTO sandbox.mock_events(event_id,request_id,kind,state)
                VALUES('SIM-PITR-{label}:decision','SIM-PITR-{label}','DECISION','{initial}');
            INSERT INTO sandbox.mock_events(event_id,request_id,kind,state)
                SELECT 'SIM-PITR-{label}:outcome','SIM-PITR-{label}','OUTCOME','{state}' WHERE '{action}'<>'BLOCK';
            INSERT INTO sandbox.mock_outbox(event_id) SELECT event_id FROM sandbox.mock_events
                WHERE request_id='SIM-PITR-{label}'; COMMIT;""")

    seed("UNKNOWN", "UNKNOWN")
    seed("BLOCK", "BLOCKED")
    sql("""INSERT INTO sandbox.mock_notification_reviews VALUES('SIM-PITR-REVIEW',
        'SIM-PITR-UNKNOWN:decision','SIM-REVIEWER','Synthetic recovery evidence',clock_timestamp());
        INSERT INTO sandbox.mock_notifications(consumer,event_id)
            VALUES('SIM-OPS','SIM-PITR-BLOCK:decision');""")
    tables = ("replay_decisions", "mock_requests", "mock_events", "mock_outbox", "mock_notifications", "mock_notification_reviews", "mock_reconciliations")
    snapshots = "SELECT jsonb_build_object(" + ",".join(
        f"'{table}',(SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM sandbox.{table} r)"
        for table in tables) + ");"
    before = sql(snapshots)
    restore_lsn = sql("SELECT pg_create_restore_point('SIM-PITR-CHECKPOINT');")
    assert re.fullmatch(r"[0-9A-F]+/[0-9A-F]+", restore_lsn)
    point_wal = sql(f"SELECT pg_walfile_name('{restore_lsn}'::pg_lsn);")
    seed("LATE", "SUCCESS")
    after_lsn = sql("SELECT pg_current_wal_lsn();")
    sql("SELECT pg_switch_wal();")
    deadline = monotonic() + 30
    while not (root / "wal-digests" / (point_wal + ".sha256")).is_file():
        if monotonic() > deadline:
            raise AssertionError("Restore-point WAL was not archived within the synthetic budget")
        sleep(0.05)
    decoded, encryption = encrypted_copy(root)
    subprocess.run([tools["pg_verifybackup"], "--exit-on-error", "--quiet", str(decoded / "base")],
                   env=env, check=True, capture_output=True, timeout=30)
    assert digest(decoded / "base/backup_manifest") == witness
    with tempfile.TemporaryDirectory(prefix="migration-pitr-encrypted-", dir=ROOT / "artifacts") as directory:
        recovery_root = Path(directory)
        shutil.copytree(decoded / "base", recovery_root / "data")
        prepare_pitr(recovery_root, recovery_root / "data", pg_bin)
        for name in ("archive", "wal-digests"):
            shutil.copytree(decoded / name, recovery_root / name, dirs_exist_ok=True)
        recovered = recovery_copy(decoded / "base", recovery_root)
        assert hashlib.sha256((base / "backup_manifest").read_bytes()).hexdigest() == witness
        with socket.create_server(("127.0.0.1", 0)) as probe:
            port = probe.getsockname()[1]
        assert str(port) != env["PGPORT"]
        target_env = {**env, "PGPORT": str(port)}

        def target(source, state=None):
            result = subprocess.run([tools["psql"], "-X", "-q", "-At", "-v", "ON_ERROR_STOP=1", "-v", "VERBOSITY=verbose"],
                                    input=source, env=target_env, text=True, capture_output=True, timeout=10)
            if state:
                assert result.returncode != 0 and state + ":" in result.stderr, result.stderr
            elif result.returncode:
                raise AssertionError("Recovered fixture SQL failed: " + result.stderr)
            return result.stdout.strip()

        started = False
        start = monotonic()
        try:
            try:
                subprocess.run([tools["pg_ctl"], "-D", str(recovered), "-l", str(recovery_root / "recovery.log"),
                                "-o", f"-h 127.0.0.1 -p {port} -c timezone=UTC -c log_timezone=UTC", "-t", "30", "-w", "start"],
                               env=env, check=True, stdout=subprocess.DEVNULL, timeout=40)
            except subprocess.CalledProcessError:
                startup_log(recovery_root / "recovery.log")
                raise
            started = True
            assert Path(target("SHOW data_directory;")).resolve() == recovered
            assert target("SELECT system_identifier FROM pg_control_system();") == env["LMPS_TEST_CLUSTER_ID"]
            deadline = monotonic() + 30
            while target("SELECT pg_get_wal_replay_pause_state();") != "paused":
                if monotonic() > deadline:
                    raise AssertionError("Recovery did not pause at the named restore point")
                sleep(0.05)
            elapsed = monotonic() - start
            assert target("SELECT pg_is_in_recovery();") == "t"
            assert target("SHOW archive_mode;") == "off"
            assert target("SHOW primary_conninfo;") == ""
            assert target("SHOW listen_addresses;") == "127.0.0.1"
            assert target("SHOW unix_socket_directories;") == ""
            assert target("SHOW recovery_target_name;") == "SIM-PITR-CHECKPOINT"
            assert target(f"SELECT pg_last_wal_replay_lsn()>='{restore_lsn}'::pg_lsn "
                          f"AND pg_last_wal_replay_lsn()<'{after_lsn}'::pg_lsn;") == "t"
            assert target(snapshots) == before
            assert target("SELECT count(*) FROM sandbox.mock_requests;") == "2"
            assert target("SELECT count(*) FROM sandbox.mock_requests WHERE request_id='SIM-PITR-LATE';") == "0"
            assert sql("SELECT count(*) FROM sandbox.mock_requests;") == "3"
            assert target("SELECT state FROM sandbox.mock_requests WHERE request_id='SIM-PITR-UNKNOWN';") == "UNKNOWN"
            target("INSERT INTO sandbox.replay_decisions VALUES('SIM-DENIED','SIM-DENIED',now(),1,0,'ALLOW');", "25006")
            assert target("SET ROLE lmps_sandbox_member_a; SELECT count(*) FROM sandbox.member_a_decisions;") == "1"
            target("SET ROLE lmps_sandbox_member_a; SELECT payload FROM sandbox.mock_requests;", "42501")
            receipts = [path.name.removesuffix(".sha256") for path in (recovery_root / "restored-wal").glob("*.sha256")]
            assert point_wal in receipts, "Recovery did not use archived restore-point WAL"
            report = {"mode": "SYNTHETIC", "restore_point": "SIM-PITR-CHECKPOINT", "restore_lsn": restore_lsn,
                      "base_manifest_sha256": witness, "archived_wal_used": sorted(receipts),
                      "recovered_requests": 2, "recovered_events": 3, "recovered_outbox": 3,
                      "post_point_request_absent": True, "in_recovery": True, "replay_paused": True,
                      "write_denied": True, "tampered_backup_denied": True, "recovery_seconds": elapsed,
                      "encryption_tested": True, "encrypted_backup": encryption, "ha_fencing_tested": False}
        finally:
            if started or (recovered / "postmaster.pid").exists():
                owned_root(recovery_root)
                subprocess.run([tools["pg_ctl"], "-D", str(recovered), "-m", "immediate", "-w", "stop"],
                               env=env, check=True, stdout=subprocess.DEVNULL, timeout=30)
    assert not recovery_root.exists(), "Owned decrypted recovery root was not removed"
    encryption["decrypted_recovery_root_removed"] = True
    original_archive = {path.name: digest(path) for path in (root / "archive").iterdir()}
    source_snapshot = sql(snapshots)
    failures = [check_recovery_failure(base, root, point_wal, env, pg_bin, tools, fault)
                for fault in ("missing", "corrupt")]
    assert {path.name: digest(path) for path in (root / "archive").iterdir()} == original_archive
    assert hashlib.sha256((base / "backup_manifest").read_bytes()).hexdigest() == witness
    subprocess.run([tools["pg_verifybackup"], "--exit-on-error", "--quiet", str(base)],
                   env=env, check=True, capture_output=True, timeout=30)
    assert sql(snapshots) == source_snapshot
    report.update({"native_failure_drills": failures, "source_and_base_unchanged": True})
    (ROOT / "artifacts/pitr-report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print("Encrypted physical/WAL PITR passed: authenticated bundle/key separation, base/tamper rejection, named-point archive replay, "
          "2 requests/3 events/outbox retained, UNKNOWN/audit retained, late request absent, paused read-only target; "
          "missing/corrupt required WAL failed before target without promotion; owned failure copies removed")
