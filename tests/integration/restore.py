"""Logical backup/restore drill in a new database of the disposable test cluster."""
import hashlib
import json
import os
import subprocess
from pathlib import Path
from time import monotonic


def verify_backup(path, digest):
    if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
        raise ValueError("Synthetic backup checksum mismatch; restore refused")


def check_restore(sql, env, temporary, pg_bin):
    suffix = ".exe" if os.name == "nt" else ""
    tools = {name: pg_bin / (name + suffix) for name in ("pg_dump", "pg_restore")}
    for tool in tools.values():
        if not tool.is_file():
            raise RuntimeError(f"Missing PostgreSQL backup binary: {tool}")
    sql("""BEGIN;
        INSERT INTO sandbox.mock_requests
        SELECT 'SIM-RESTORE-'||label,
            CASE WHEN label='UNKNOWN' THEN 'SIM-BANK-B' ELSE 'SIM-BANK-A' END,
            'SIM-TRANSFER','SIM-RESTORE-'||label,
            encode(sha256(convert_to(label,'UTF8')),'hex'),'SIM-SENDER','LAK',clock_timestamp(),
            convert_to(jsonb_build_object('mode','SYNTHETIC','reference','SIM-RESTORE-'||label,
                'member',CASE WHEN label='UNKNOWN' THEN 'SIM-BANK-B' ELSE 'SIM-BANK-A' END,
                'service','SIM-TRANSFER','sender','SIM-SENDER','currency','LAK',
                'receiver','SIM-RECIPIENT','amountLak',100)::text,'UTF8'),
            decode(repeat('53',128),'hex'),CASE WHEN label='BLOCK' THEN 'BLOCK' ELSE 'ALLOW' END,
            CASE WHEN label='BLOCK' THEN 'BLOCKED' WHEN label='UNKNOWN' THEN 'UNKNOWN' ELSE 'SUCCESS' END,
            jsonb_build_object('requestId','SIM-RESTORE-'||label,'mode','SYNTHETIC','state',
                CASE WHEN label='BLOCK' THEN 'BLOCKED' ELSE 'READY' END)
        FROM (VALUES('ALLOW'),('UNKNOWN'),('BLOCK')) fixture(label);
        INSERT INTO sandbox.mock_events(event_id,request_id,kind,state)
            SELECT request_id||':decision',request_id,'DECISION',CASE WHEN action='BLOCK' THEN 'BLOCKED' ELSE 'READY' END
            FROM sandbox.mock_requests;
        INSERT INTO sandbox.mock_events(event_id,request_id,kind,state)
            SELECT request_id||':outcome',request_id,'OUTCOME',state FROM sandbox.mock_requests WHERE action<>'BLOCK';
        INSERT INTO sandbox.mock_outbox(event_id,published_at)
            SELECT e.event_id,CASE WHEN r.state='SUCCESS' THEN clock_timestamp() ELSE NULL END
            FROM sandbox.mock_events e JOIN sandbox.mock_requests r USING(request_id);
        INSERT INTO sandbox.mock_notifications(consumer,event_id)
            SELECT 'SIM-OPS',event_id FROM sandbox.mock_outbox WHERE published_at IS NOT NULL;
        INSERT INTO sandbox.mock_notification_reviews(review_id,event_id,reviewer,reason)
            VALUES('SIM-REVIEW','SIM-RESTORE-UNKNOWN:decision','SIM-REVIEWER','Synthetic restore audit fixture');
        INSERT INTO sandbox.replay_decisions VALUES('SIM-RESTORE','SIM-REPLAY',now(),100,6,'ALLOW');
        COMMIT;""")
    tables = ("replay_decisions", "mock_requests", "mock_events", "mock_outbox",
              "mock_notifications", "mock_notification_reviews", "mock_reconciliations")
    snapshots = "SELECT jsonb_build_object(" + ",".join(
        f"'{table}',(SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM sandbox.{table} r)"
        for table in tables) + ");"
    owners = """SELECT jsonb_agg(jsonb_build_object('object',c.relname,'owner',pg_get_userbyid(c.relowner)) ORDER BY c.relname)
        FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname='sandbox' AND c.relkind IN ('r','v');"""
    defaults = """SELECT jsonb_agg(jsonb_build_object('role',pg_get_userbyid(d.defaclrole),
        'schema',COALESCE(n.nspname,''),'type',d.defaclobjtype,'acl',d.defaclacl::text)
        ORDER BY d.defaclobjtype,COALESCE(n.nspname,'')) FROM pg_default_acl d
        LEFT JOIN pg_namespace n ON n.oid=d.defaclnamespace
        WHERE pg_get_userbyid(d.defaclrole)='lmps_sandbox_migrator';"""
    original, original_owners, original_defaults = sql(snapshots), sql(owners), sql(defaults)
    dump = temporary / "synthetic.dump"
    subprocess.run([str(tools["pg_dump"]), "--format=custom", "--schema=sandbox", "--no-password",
                    "--file", str(dump)], env=env, check=True, capture_output=True)
    digest = hashlib.sha256(dump.read_bytes()).hexdigest()
    damaged = temporary / "damaged.dump"
    damaged.write_bytes(dump.read_bytes() + b"SIM-CHECKSUM-TAMPER")
    try:
        verify_backup(damaged, digest)
    except ValueError:
        pass
    else:
        raise AssertionError("A changed backup was accepted")
    sql("""BEGIN;
        INSERT INTO sandbox.mock_requests
            SELECT 'SIM-RESTORE-LATE',member,service,'SIM-RESTORE-LATE',
                encode(sha256(convert_to('SIM-RESTORE-LATE','UTF8')),'hex'),sender,currency,clock_timestamp(),
                convert_to(jsonb_build_object('mode','SYNTHETIC','reference','SIM-RESTORE-LATE',
                    'member',member,'service',service,'sender',sender,'currency',currency,
                    'receiver','SIM-RECIPIENT','amountLak',100)::text,'UTF8'),signature,action,'READY',
                decision||'{"requestId":"SIM-RESTORE-LATE","state":"READY"}'::jsonb
            FROM sandbox.mock_requests WHERE request_id='SIM-RESTORE-ALLOW';
        INSERT INTO sandbox.mock_events(event_id,request_id,kind,state)
            VALUES('SIM-RESTORE-LATE:decision','SIM-RESTORE-LATE','DECISION','READY');
        INSERT INTO sandbox.mock_outbox(event_id) VALUES('SIM-RESTORE-LATE:decision');
        COMMIT;""")
    # CREATE DATABASE fails rather than reusing/overwriting an existing target.
    sql("CREATE DATABASE lmps_restore;")
    verify_backup(dump, digest)
    start = monotonic()
    subprocess.run([str(tools["pg_restore"]), "--exit-on-error", "--no-password", "--dbname=lmps_restore", str(dump)],
                   env=env, check=True, capture_output=True)
    restore_seconds = monotonic() - start
    # A schema-only dump does not establish database-wide/default function privileges.
    sql("""REVOKE ALL ON DATABASE lmps_restore FROM PUBLIC;
        GRANT CONNECT ON DATABASE lmps_restore TO lmps_sandbox_migrator,lmps_sandbox_writer,
            lmps_sandbox_publisher,lmps_sandbox_sink,lmps_sandbox_trainer,lmps_sandbox_analyst,
            lmps_sandbox_member_a,lmps_sandbox_member_b,lmps_sandbox_reconciler;
        REVOKE CREATE ON SCHEMA public FROM PUBLIC;
        ALTER DEFAULT PRIVILEGES FOR ROLE lmps_sandbox_migrator REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;""",
        database="lmps_restore")
    assert sql(snapshots, database="lmps_restore") == original
    assert sql(owners, database="lmps_restore") == original_owners
    assert sql(defaults, database="lmps_restore") == original_defaults
    for role, view, expected in (("lmps_sandbox_member_a", "member_a_decisions", "2"),
                                 ("lmps_sandbox_member_b", "member_b_decisions", "1")):
        assert sql(f"SET ROLE {role}; SELECT count(*) FROM sandbox.{view};", database="lmps_restore") == expected
        sql(f"SET ROLE {role}; SELECT payload,signature FROM sandbox.mock_requests;", fail=True, database="lmps_restore")
    sql("SET ROLE lmps_sandbox_writer; UPDATE sandbox.mock_requests SET decision='{}';", fail=True, database="lmps_restore")
    assert sql("SELECT state FROM sandbox.mock_requests WHERE request_id='SIM-RESTORE-UNKNOWN';", database="lmps_restore") == "UNKNOWN"
    assert sql("SELECT count(*) FROM sandbox.mock_requests;") == "4"
    assert sql("SELECT count(*) FROM sandbox.mock_requests;", database="lmps_restore") == "3"
    assert sql("SELECT count(*) FROM sandbox.mock_events;", database="lmps_restore") == "5"
    assert sql("SELECT count(*) FROM sandbox.mock_outbox;", database="lmps_restore") == "5"
    report = {"mode": "SYNTHETIC", "backup_sha256": digest, "backup_bytes": dump.stat().st_size,
              "logical_restore_seconds": restore_seconds, "restored_requests": 3, "restored_events_and_outbox": 5,
              "restored_receipts": 2, "restored_reviews": 1,
              "post_backup_intents_not_restored": ["SIM-RESTORE-LATE"],
              "checked": ["tamper rejection", "all seven table snapshots", "ownership/default ACLs",
                          "member filters/raw access denial", "immutable decision denial", "UNKNOWN retained"],
              "limits": "Plaintext synthetic logical dump only; not encrypted storage, WAL/PITR, approved RTO/RPO or production recovery."}
    output = Path(__file__).resolve().parents[2] / "artifacts/restore-report.json"
    output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print("Logical restore passed: exact table snapshots, privileges, UNKNOWN and audit history preserved; "
          "one post-backup intent correctly absent. Report:", output)
