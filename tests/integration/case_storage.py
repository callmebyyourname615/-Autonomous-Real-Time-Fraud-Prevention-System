"""Disposable case_lab contract, privilege, concurrency and restart probes."""
import json
import os
import re
import secrets
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from threading import Barrier
from time import monotonic, sleep

from tests.integration.case_restore import check_case_restore

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from scripts import case_audit  # noqa: E402


def literal(value):
    if value is None:
        return "NULL"
    return "'" + str(value).replace("'", "''") + "'"


def array(ids):
    return "NULL::text[]" if ids is None else "ARRAY[" + ",".join(map(literal, ids)) + "]::text[]"


def check_cases(sql, env, psql, restart, temporary, pg_bin):
    sql((ROOT / "database/experiments/cases.sql").read_text(encoding="utf-8"))
    expected_node = "v" + (ROOT / ".nvmrc").read_text().strip()
    assert subprocess.check_output(["node", "--version"], text=True, env=env).strip() == expected_node
    subprocess.run(["npm.cmd" if os.name == "nt" else "npm", "run", "build:core"],
                   cwd=ROOT, env=env, check=True)
    actors = {
        "analyst": ("SIM-ANALYST-A", "SIM-BANK-A", "analyst"),
        "supervisor": ("SIM-SUPERVISOR-A", "SIM-BANK-A", "supervisor"),
        "stranger": ("SIM-OTHER-ANALYST", "SIM-BANK-A", "analyst"),
        "auditor": ("SIM-AUDITOR-A", "SIM-BANK-A", "auditor"),
        "other": ("SIM-ANALYST-B", "SIM-BANK-B", "analyst"),
        "expired": ("SIM-EXPIRED", "SIM-BANK-A", "analyst"),
        "waiting": ("SIM-WAITING", "SIM-BANK-A", "analyst"),
    }
    clients = {}
    for label, (subject, member, role) in actors.items():
        login, password = "sim_case_" + secrets.token_hex(8), secrets.token_urlsafe(32)
        sql(f"CREATE ROLE {login} LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE "
            f"NOREPLICATION NOBYPASSRLS PASSWORD {literal(password)}; "
            f"GRANT lmps_case_client TO {login}; "
            f"ALTER ROLE {login} SET statement_timeout='8s'; "
            f"ALTER ROLE {login} SET idle_in_transaction_session_timeout='15s'; "
            f"INSERT INTO case_lab.actors VALUES({literal(login)},{literal(subject)},{literal(member)},"
            f"{literal(role)},clock_timestamp()+interval '{'-1 second' if label == 'expired' else '10 minutes'}');")
        clients[label] = {**env, "PGUSER": login, "PGPASSWORD": password}
    unbound, password = "sim_case_" + secrets.token_hex(8), secrets.token_urlsafe(32)
    sql(f"CREATE ROLE {unbound} LOGIN PASSWORD {literal(password)}; GRANT lmps_case_client TO {unbound};")
    clients["unbound"] = {**env, "PGUSER": unbound, "PGPASSWORD": password}

    def run(label, source, database=None):
        return subprocess.run([psql, "-X", "-q", "-At", "-v", "ON_ERROR_STOP=1", "-v", "VERBOSITY=verbose"],
                              input=source, text=True, capture_output=True,
                              env=clients[label] if database is None else {**clients[label], "PGDATABASE": database}, timeout=12)

    def query(label, source, database=None):
        result = run(label, source, database)
        if result.returncode:
            raise AssertionError("Unexpected case fixture SQL failure: " + result.stderr)
        return result.stdout.strip()

    def deny(label, source, state, message=None, database=None):
        result = run(label, source, database)
        assert result.returncode != 0 and f"{state}:" in result.stderr, result.stderr
        if message:
            assert f"{state}:  {message}" in result.stderr or f"{state}: {message}" in result.stderr, result.stderr

    evidence = [
        {"id": "SIM-REQUEST-1", "member": "SIM-BANK-A", "kind": "REQUEST"},
        {"id": "SIM-REQUEST-2", "member": "SIM-BANK-A", "kind": "REQUEST"},
        {"id": "SIM-ACCOUNT-1", "member": "SIM-BANK-A", "kind": "ACCOUNT"},
        {"id": "SIM-ACCOUNT-2", "member": "SIM-BANK-A", "kind": "ACCOUNT"},
        {"id": "SIM-REQUEST-B", "member": "SIM-BANK-B", "kind": "REQUEST"},
    ]
    for entry in evidence:
        sql("INSERT INTO case_lab.evidence VALUES(" + ",".join(literal(entry[key]) for key in ("member", "id", "kind")) + ");")

    steps = [
        {"actor": "analyst", "method": "create", "id": "SIM-CASE-1", "ids": ["SIM-REQUEST-1", "SIM-ACCOUNT-1"]},
        {"actor": "other", "method": "get", "id": "SIM-CASE-1"},
        {"actor": "other", "method": "list"},
        {"actor": "other", "method": "create", "id": "SIM-CASE-1", "ids": ["SIM-REQUEST-1"]},
        {"actor": "other", "method": "create", "id": "SIM-CASE-1", "ids": ["SIM-REQUEST-B"]},
        {"actor": "analyst", "method": "create", "id": "SIM-CASE-1", "ids": ["SIM-MISSING"]},
        {"actor": "auditor", "method": "change", "id": "SIM-CASE-1", "revision": 1, "command": "ASSIGN", "reason": "SIM-ASSIGN"},
        {"actor": "analyst", "method": "change", "id": "SIM-CASE-1", "revision": 1, "command": "RESOLVE", "reason": "SIM-RESOLVE"},
        {"actor": "analyst", "method": "change", "id": "SIM-CASE-1", "revision": 1, "command": "ASSIGN", "reason": "SIM-SELF-ASSIGN"},
        {"actor": "stranger", "method": "change", "id": "SIM-CASE-1", "revision": 2, "command": "INVESTIGATE", "reason": "SIM-REVIEW"},
        {"actor": "analyst", "method": "change", "id": "SIM-CASE-1", "revision": 1, "command": "INVESTIGATE", "reason": "SIM-REVIEW"},
        {"actor": "analyst", "method": "change", "id": "SIM-CASE-1", "revision": 2, "command": "INVESTIGATE", "reason": "SIM-REVIEW-STARTED"},
        {"actor": "analyst", "method": "link", "id": "SIM-CASE-1", "revision": 3, "ids": ["SIM-REQUEST-2", "SIM-ACCOUNT-2"], "reason": "SIM-RELATED-EVIDENCE"},
        {"actor": "supervisor", "method": "link", "id": "SIM-CASE-1", "revision": 4, "ids": ["SIM-REQUEST-B"], "reason": "SIM-LINK"},
        {"actor": "supervisor", "method": "link", "id": "SIM-CASE-1", "revision": 4, "ids": ["SIM-REQUEST-1"], "reason": "SIM-LINK"},
        {"actor": "analyst", "method": "change", "id": "SIM-CASE-1", "revision": 4, "command": "RESOLVE", "reason": "SIM-REVIEW-COMPLETE"},
        {"actor": "supervisor", "method": "link", "id": "SIM-CASE-1", "revision": 5, "ids": ["SIM-REQUEST-2"], "reason": "SIM-LINK"},
        {"actor": "analyst", "method": "change", "id": "SIM-CASE-1", "revision": 5, "command": "REOPEN", "reason": "SIM-NEW-EVIDENCE"},
        {"actor": "supervisor", "method": "change", "id": "SIM-CASE-1", "revision": 5, "command": "REOPEN", "reason": "SIM-NEW-EVIDENCE"},
        {"actor": "supervisor", "method": "change", "id": "SIM-CASE-1", "revision": 6, "command": "ASSIGN", "reason": "SIM-SELF-ASSIGN"},
        {"actor": "auditor", "method": "get", "id": "SIM-CASE-1"},
        {"actor": "analyst", "method": "list"},
        {"actor": "expired", "method": "get", "id": "SIM-CASE-1"},
    ]
    now = 1797501600000
    reference = subprocess.run(["node", "tests/contracts/case_vectors.cjs"], cwd=ROOT, env=env,
                               input=json.dumps({"now": now, "evidence": evidence, "steps": steps,
                                   "actors": {key: {"subject": values[0], "member": values[1], "role": values[2],
                                       "expiresAt": now + (-1 if key == "expired" else 600000)} for key, values in actors.items()}}),
                               text=True, capture_output=True, check=True)
    expected = json.loads(reference.stdout)

    def statement(step):
        method, case_id = step["method"], literal(step.get("id"))
        if method == "get":
            return f"SELECT case_lab.read_case({case_id});"
        if method == "list":
            return "SELECT case_lab.list_cases();"
        revision = 0 if method == "create" else step["revision"]
        command = "CREATE" if method == "create" else "LINK" if method == "link" else step["command"]
        reason = "SIM-REVIEW-REQUESTED" if method == "create" else step["reason"]
        return f"SELECT case_lab.write_case({case_id},{revision},{literal(command)},{array(step.get('ids'))},{literal(reason)});"

    codes = {"ACCESS_DENIED": "42501", "NOT_FOUND": "P0002", "CONFLICT": "23505", "INVALID_INPUT": "22023",
             "INVALID_TRANSITION": "55000", "VERSION_CONFLICT": "40001"}
    for step, result in zip(steps, expected, strict=True):
        if "error" in result:
            deny(step["actor"], statement(step), codes[result["error"]], result["error"])
        else:
            actual = json.loads(query(step["actor"], statement(step)))
            for item in actual if isinstance(actual, list) else [actual]:
                for event in item["history"]:
                    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z", event.pop("at"))
            assert actual == result["value"], (step, actual, result)

    create = "SELECT case_lab.write_case('SIM-RACE',0,'CREATE',ARRAY['SIM-REQUEST-1'],'SIM-REVIEW-REQUESTED');"
    query("analyst", create)
    barrier = Barrier(2)

    def race(label):
        barrier.wait(timeout=5)
        return run(label, "SELECT case_lab.write_case('SIM-RACE',1,'ASSIGN',NULL,'SIM-RACE-ASSIGN');")

    with ThreadPoolExecutor(max_workers=2) as workers:
        results = list(workers.map(race, ("analyst", "supervisor")))
    assert sum(result.returncode == 0 for result in results) == 1
    assert sum("40001: VERSION_CONFLICT" in result.stderr or "40001:  VERSION_CONFLICT" in result.stderr for result in results) == 1
    race_case = json.loads(query("auditor", "SELECT case_lab.read_case('SIM-RACE');"))
    assert race_case["revision"] == len(race_case["history"]) == 2

    query("supervisor", "SELECT case_lab.write_case('SIM-SNAPSHOTS',0,'CREATE',ARRAY['SIM-REQUEST-1'],'SIM-REVIEW-REQUESTED');")
    commands = "".join(f"SELECT case_lab.write_case('SIM-SNAPSHOTS',{revision},{literal(command)},NULL,'SIM-STEP');"
                       for revision, command in enumerate(("ASSIGN", "INVESTIGATE", "RESOLVE", "REOPEN") * 3, 1))
    with ThreadPoolExecutor(max_workers=2) as workers:
        writing = workers.submit(query, "supervisor", commands)
        reading = workers.submit(query, "auditor", "SELECT case_lab.read_case('SIM-SNAPSHOTS');" * 100)
        written, reads = writing.result(), reading.result()
    assert len(written.splitlines()) == 12
    for line in reads.splitlines():
        item = json.loads(line)
        assert item["revision"] == len(item["history"])
        assert item["history"][-1]["after"] == {key: item[key] for key in ("state", "assignee", "evidenceIds")}

    # The combined set, not only each supplied batch, is bounded to fifty links.
    limit_ids = [f"SIM-LIMIT-{number}" for number in range(49)]
    for evidence_id in limit_ids:
        sql(f"INSERT INTO case_lab.evidence VALUES('SIM-BANK-A',{literal(evidence_id)},'ACCOUNT');")
    query("analyst", f"SELECT case_lab.write_case('SIM-LIMIT',0,'CREATE',{array(['SIM-REQUEST-1', *limit_ids])},'SIM-REVIEW-REQUESTED');")
    limit_case = query("auditor", "SELECT case_lab.read_case('SIM-LIMIT');")
    deny("supervisor", "SELECT case_lab.write_case('SIM-LIMIT',1,'LINK',ARRAY['SIM-REQUEST-2'],'SIM-EXTRA');", "22023", "INVALID_INPUT")
    assert query("auditor", "SELECT case_lab.read_case('SIM-LIMIT');") == limit_case

    # Only an authenticated login binding grants access; headers/GUCs/SET ROLE cannot replace it.
    for label in ("expired", "unbound"):
        deny(label, "SELECT case_lab.list_cases();", "42501", "ACCESS_DENIED")
    for isolation in ("REPEATABLE READ", "SERIALIZABLE", "READ UNCOMMITTED"):
        deny("analyst", f"BEGIN ISOLATION LEVEL {isolation}; SELECT case_lab.list_cases();", "42501", "ACCESS_DENIED")
    for source in (
        "SELECT * FROM case_lab.actors", "SELECT * FROM case_lab.cases", "SELECT * FROM case_lab.events",
        "SELECT * FROM case_lab.evidence", "SELECT * FROM case_lab.links",
        "UPDATE case_lab.events SET reason='SIM-TAMPER'", "DELETE FROM case_lab.events",
        "UPDATE case_lab.actors SET role='supervisor'", "INSERT INTO case_lab.evidence VALUES('SIM-BANK-A','SIM-X','REQUEST')",
        "SELECT case_lab._snapshot('SIM-BANK-B','SIM-CASE-1')", "SELECT case_lab._actor()",
        "SET ROLE lmps_case_owner", "CREATE TABLE case_lab.spoof(id int)", "CREATE TEMP TABLE spoof(id int)",
        "SELECT * FROM sandbox.mock_requests", "SELECT * FROM sandbox.mock_outbox",
    ):
        deny("analyst", source + ";", "42501")
    deny("other", "SET app.member='SIM-BANK-A'; SET ROLE lmps_case_client; SELECT case_lab.read_case('SIM-RACE');", "P0002", "NOT_FOUND")
    deny("analyst", f"SET SESSION AUTHORIZATION {clients['supervisor']['PGUSER']};", "42501")
    sql("SET ROLE lmps_case_owner; CREATE TABLE case_lab.future_private(id int); "
        "CREATE FUNCTION case_lab.future_private() RETURNS int LANGUAGE sql AS 'SELECT 1'; RESET ROLE;")
    deny("analyst", "SELECT * FROM case_lab.future_private;", "42501")
    deny("analyst", "SELECT case_lab.future_private();", "42501")

    snapshots = "SELECT jsonb_build_object(" + ",".join(
        f"'{table}',(SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM case_lab.{table} r)"
        for table in ("cases", "links", "events")) + ");"
    before = sql(snapshots)
    for ids in (None, [], [None], ["SIM-MISSING"], ["SIM-REQUEST-B"], ["SIM-ACCOUNT-1"], ["SIM-REQUEST-1"] * 51):
        deny("analyst", f"SELECT case_lab.write_case('SIM-BAD',0,'CREATE',{array(ids)},'SIM-REVIEW-REQUESTED');", "22023", "INVALID_INPUT")
        assert sql(snapshots) == before
    for case_id in ("not-synthetic", "SIM-BAD\n", "SIM-X'); SELECT 1; --"):
        deny("analyst", f"SELECT case_lab.write_case({literal(case_id)},0,'CREATE',ARRAY['SIM-REQUEST-1'],'SIM-REVIEW-REQUESTED');", "22023", "INVALID_INPUT")
    query("analyst", "BEGIN; SELECT case_lab.write_case('SIM-ROLLBACK',0,'CREATE',ARRAY['SIM-REQUEST-1'],'SIM-REVIEW-REQUESTED'); ROLLBACK;")
    assert sql(snapshots) == before
    sql("""CREATE FUNCTION case_lab.inject_failure() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN RAISE EXCEPTION 'SIM-INJECTED'; END $$;
        CREATE TRIGGER inject_failure BEFORE INSERT ON case_lab.events
        FOR EACH ROW EXECUTE FUNCTION case_lab.inject_failure();""")
    deny("analyst", "SELECT case_lab.write_case('SIM-FAIL',0,'CREATE',ARRAY['SIM-REQUEST-1'],'SIM-REVIEW-REQUESTED');", "P0001", "SIM-INJECTED")
    deny("supervisor", "SELECT case_lab.write_case('SIM-CASE-1',7,'INVESTIGATE',NULL,'SIM-REVIEW');", "P0001", "SIM-INJECTED")
    assert sql(snapshots) == before
    sql("DROP TRIGGER inject_failure ON case_lab.events; DROP FUNCTION case_lab.inject_failure();")

    # Hold a row lock on an existing case, then expire the waiting authenticated writer.
    blocker = subprocess.Popen([psql, "-X", "-q", "-At", "-v", "ON_ERROR_STOP=1"],
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
    try:
        blocker.stdin.write("BEGIN; SELECT id FROM case_lab.cases WHERE member='SIM-BANK-A' AND id='SIM-RACE' FOR UPDATE; SELECT 'SIM-LOCKED';\n")
        blocker.stdin.flush()
        assert blocker.stdout.readline().strip() == "SIM-RACE"
        assert blocker.stdout.readline().strip() == "SIM-LOCKED"
        with ThreadPoolExecutor(max_workers=1) as workers:
            pending = workers.submit(run, "waiting", "SELECT case_lab.write_case('SIM-RACE',2,'RESOLVE',NULL,'SIM-WAITING');")
            deadline = monotonic() + 5
            while sql(f"SELECT count(*) FROM pg_stat_activity WHERE usename={literal(clients['waiting']['PGUSER'])} AND wait_event_type='Lock';") != "1":
                if monotonic() > deadline:
                    raise AssertionError("Case writer did not reach the row-lock checkpoint")
                sleep(0.01)
            sql(f"UPDATE case_lab.actors SET expires_at=clock_timestamp() WHERE login={literal(clients['waiting']['PGUSER'])};")
            blocker.stdin.write("ROLLBACK;\n\\q\n")
            blocker.stdin.flush()
            result = pending.result(timeout=10)
            assert result.returncode != 0 and "42501:" in result.stderr and "ACCESS_DENIED" in result.stderr, result.stderr
        blocker.wait(timeout=5)
        assert blocker.returncode == 0
    finally:
        if blocker.poll() is None:
            blocker.kill()
            blocker.wait(timeout=5)
        for stream in (blocker.stdin, blocker.stdout, blocker.stderr):
            stream.close()
    assert sql(snapshots) == before

    # Verify persisted state with fresh authenticated connections after an actual database restart.
    restart()
    assert sql(snapshots) == before
    assert json.loads(query("auditor", "SELECT case_lab.read_case('SIM-RACE');")) == race_case
    deny("waiting", "SELECT case_lab.list_cases();", "42501", "ACCESS_DENIED")
    totals = json.loads(sql("SELECT jsonb_build_object('cases',(SELECT count(*) FROM case_lab.cases),"
                           "'links',(SELECT count(*) FROM case_lab.links),'events',(SELECT count(*) FROM case_lab.events));"))
    assert totals == {"cases": 5, "links": 57, "events": 24}, totals
    for label in ("expired", "waiting", "unbound"):
        deny(label, "SELECT case_lab.export_case('SIM-CASE-1');", "42501", "ACCESS_DENIED")
    deny("other", "SELECT case_lab.export_case('SIM-RACE');", "P0002", "NOT_FOUND")
    exported = json.loads(query("auditor", "SELECT case_lab.export_case('SIM-CASE-1');"))
    assert exported["exportedBy"] == "SIM-AUDITOR-A" and exported["case"]["member"] == "SIM-BANK-A"
    key, public = temporary / "audit.key", temporary / "audit.pub"
    subprocess.run(["go", "run", "./tools/sign", "--mode", "keygen", "--key", str(key), "--public", str(public)],
                   cwd=ROOT, env=env, check=True)
    created = case_audit.utc_now()
    expires = (datetime.now(timezone.utc) + timedelta(minutes=2)).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    bundle = temporary / "audit-export"
    retained = case_audit.create(bundle, key, exported, "SIM-BANK-A", "SIM-CASE-1", created, expires)
    # Witness is outside the bundle/database; this file is a fixture, not managed custody.
    (temporary / "retained-audit-digest.txt").write_text(retained, encoding="utf-8")
    assert case_audit.verify(bundle, public, retained, "SIM-BANK-A", "SIM-CASE-1", created) == exported
    assert sql(snapshots) == before
    report, recovered = check_case_restore(sql, env, temporary, pg_bin, query, deny)
    assert recovered == exported
    assert case_audit.verify(bundle, public, retained, "SIM-BANK-A", "SIM-CASE-1", case_audit.utc_now()) == recovered
    report["retained_audit_manifest_sha256"] = retained
    report["signed_export_verified"] = True
    (ROOT / "artifacts/case-restore-report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Durable cases passed: {len(steps)} TypeScript/SQL contract steps; independent-login revision race, "
          f"100 consistent concurrent reads, combined link cap, expiry after lock wait, "
          f"privilege/spoof/future-object denial, atomic rollback, restart, signed export and logical restore; recovered {totals}")
