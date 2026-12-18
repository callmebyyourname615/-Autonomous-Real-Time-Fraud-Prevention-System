"""Logical case_lab restore into a fresh database of the disposable cluster."""
import hashlib
import json
import os
import subprocess
from time import monotonic

from tests.integration.restore import verify_backup


def check_case_restore(sql, env, temporary, pg_bin, query, deny):
    suffix = ".exe" if os.name == "nt" else ""
    tools = {name: pg_bin / (name + suffix) for name in ("pg_dump", "pg_restore")}
    for tool in tools.values():
        if not tool.is_file():
            raise RuntimeError(f"Missing PostgreSQL backup binary: {tool}")
    snapshots = "SELECT jsonb_build_object(" + ",".join(
        f"'{table}',(SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM case_lab.{table} r)"
        for table in ("actors", "evidence", "cases", "links", "events", "future_private", "notice_cases", "notice_receipts")) + ");"
    objects = """SELECT jsonb_build_object(
        'schema',(SELECT jsonb_build_object('owner',pg_get_userbyid(nspowner),'acl',nspacl::text)
            FROM pg_namespace WHERE nspname='case_lab'),
        'tables',(SELECT jsonb_agg(jsonb_build_object('name',c.relname,'owner',pg_get_userbyid(c.relowner),
            'acl',COALESCE(c.relacl,acldefault('r',c.relowner))::text) ORDER BY c.relname)
            FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
            WHERE n.nspname='case_lab' AND c.relkind='r'),
        'functions',(SELECT jsonb_agg(jsonb_build_object('name',p.proname,
            'args',pg_get_function_identity_arguments(p.oid),'owner',pg_get_userbyid(p.proowner),
            'acl',p.proacl::text,'definer',p.prosecdef,'config',p.proconfig,'volatility',p.provolatile)
            ORDER BY p.proname) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='case_lab'),
        'defaults',(SELECT jsonb_agg(jsonb_build_object('schema',COALESCE(n.nspname,''),
            'type',d.defaclobjtype,'acl',d.defaclacl::text) ORDER BY d.defaclobjtype,COALESCE(n.nspname,''))
            FROM pg_default_acl d LEFT JOIN pg_namespace n ON n.oid=d.defaclnamespace
            WHERE pg_get_userbyid(d.defaclrole)='lmps_case_owner'));"""
    original, original_objects = sql(snapshots), sql(objects)
    dump = temporary / "case-lab.dump"
    subprocess.run([str(tools["pg_dump"]), "--format=custom", "--schema=case_lab", "--no-password",
                    "--file", str(dump)], env=env, check=True, capture_output=True)
    digest = hashlib.sha256(dump.read_bytes()).hexdigest()
    damaged = temporary / "damaged-case-lab.dump"
    damaged.write_bytes(dump.read_bytes() + b"SIM-TAMPER")
    try:
        verify_backup(damaged, digest)
    except ValueError:
        pass
    else:
        raise AssertionError("Changed case dump was accepted")
    query("analyst", "SELECT case_lab.write_case('SIM-POST-BACKUP',0,'CREATE',ARRAY['SIM-REQUEST-1'],'SIM-REVIEW-REQUESTED');")
    sql("CREATE DATABASE lmps_case_restore;")
    verify_backup(dump, digest)
    start = monotonic()
    subprocess.run([str(tools["pg_restore"]), "--exit-on-error", "--no-password", "--dbname=lmps_case_restore", str(dump)],
                   env=env, check=True, capture_output=True)
    elapsed = monotonic() - start
    sql("""REVOKE ALL ON DATABASE lmps_case_restore FROM PUBLIC;
        GRANT CONNECT ON DATABASE lmps_case_restore TO lmps_case_client;
        REVOKE CREATE ON SCHEMA public FROM PUBLIC;
        ALTER DEFAULT PRIVILEGES FOR ROLE lmps_case_owner REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
        ALTER DEFAULT PRIVILEGES FOR ROLE lmps_case_owner IN SCHEMA case_lab REVOKE ALL ON TABLES FROM PUBLIC;""",
        database="lmps_case_restore")
    assert sql(snapshots, database="lmps_case_restore") == original
    expected_objects, actual_objects = json.loads(original_objects), json.loads(sql(objects, database="lmps_case_restore"))
    for part in expected_objects:
        if expected_objects[part] != actual_objects[part]:
            raise AssertionError(f"Restored case metadata mismatch in {part}: "
                                 f"{expected_objects[part]!r} != {actual_objects[part]!r}")
    for label, source, state in (
        ("other", "SELECT case_lab.read_case('SIM-RACE');", "P0002"),
        ("waiting", "SELECT case_lab.list_cases();", "42501"),
        ("unbound", "SELECT case_lab.export_case('SIM-CASE-1');", "42501"),
        ("analyst", "SELECT * FROM case_lab.events;", "42501"),
        ("analyst", "UPDATE case_lab.actors SET role='supervisor';", "42501"),
        ("analyst", "SELECT case_lab._snapshot('SIM-BANK-B','SIM-CASE-1');", "42501"),
        ("analyst", "CREATE TEMP TABLE spoof(id int);", "42501"),
        ("auditor", "SELECT case_lab.write_case('SIM-RACE',2,'ASSIGN',NULL,'SIM-ASSIGN');", "42501"),
    ):
        deny(label, source, state, database="lmps_case_restore")
    sql("SET ROLE lmps_case_owner; CREATE TABLE case_lab.restored_private(id int); "
        "CREATE FUNCTION case_lab.restored_private() RETURNS int LANGUAGE sql AS 'SELECT 1'; RESET ROLE;",
        database="lmps_case_restore")
    deny("analyst", "SELECT * FROM case_lab.restored_private;", "42501", database="lmps_case_restore")
    deny("analyst", "SELECT case_lab.restored_private();", "42501", database="lmps_case_restore")
    assert json.loads(query("other", "SELECT case_lab.read_case('SIM-CASE-1');", database="lmps_case_restore"))["member"] == "SIM-BANK-B"
    deny("analyst", "SELECT case_lab.read_case('SIM-POST-BACKUP');", "P0002", database="lmps_case_restore")
    assert sql("SELECT count(*) FROM case_lab.cases WHERE id='SIM-POST-BACKUP';") == "1"
    recovered = json.loads(query("auditor", "SELECT case_lab.export_case('SIM-CASE-1');", database="lmps_case_restore"))
    counts_sql = "SELECT jsonb_build_object('cases',(SELECT count(*) FROM case_lab.cases)," \
                 "'links',(SELECT count(*) FROM case_lab.links),'events',(SELECT count(*) FROM case_lab.events));"
    report = {"mode": "SYNTHETIC", "backup_sha256": digest, "restore_seconds": elapsed,
              "recovered": json.loads(sql(counts_sql, database="lmps_case_restore")),
              "source_after_backup": json.loads(sql(counts_sql)), "post_backup_case_absent": True,
              "encryption_tested": False, "wal_pitr_tested": False}
    assert report["recovered"] == {"cases": 5, "links": 57, "events": 24}
    assert report["source_after_backup"] == {"cases": 6, "links": 58, "events": 25}
    return report, recovered
