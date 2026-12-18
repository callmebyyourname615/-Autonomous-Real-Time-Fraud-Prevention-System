"""Focused HTTPS test of the existing Nest backend using login-bound durable case functions."""
import base64
import http.client
import json
import os
import secrets
import socket
import ssl
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[2]


def check_case_runtime(sql, env, temporary, pg_bin):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 13000))
    sql("CREATE DATABASE fraud_cases;")

    def database(source, fail=False):
        return sql(source, fail=fail, database="fraud_cases")

    database((ROOT / "database/experiments/cases.sql").read_text())
    assert subprocess.check_output(["node", "--version"], env=env, text=True).strip() == "v" + (ROOT / ".nvmrc").read_text().strip()
    subprocess.run(["node", "node_modules/typescript/bin/tsc", "-p", "apps/fraud-api/tsconfig.json"],
                   cwd=ROOT, env=env, check=True)

    def openssl(*args, data=None):
        return subprocess.run(["openssl", *map(str, args)], input=data, check=True, capture_output=True).stdout

    actors = {"analyst": ("SIM-ANALYST-A", "SIM-BANK-A", "analyst"),
              "supervisor": ("SIM-SUPERVISOR-A", "SIM-BANK-A", "supervisor"),
              "auditor": ("SIM-AUDITOR-A", "SIM-BANK-A", "auditor"),
              "other": ("SIM-ANALYST-B", "SIM-BANK-B", "analyst")}
    runtime_env = {**env, "LMPS_ENV": "ci", "LMPS_CASE_CONFIG": str(temporary / "cases.json")}
    config = {"mode": "SYNTHETIC", "psql": str(pg_bin / ("psql.exe" if os.name == "nt" else "psql")),
              "certificate": "case.crt", "privateKey": "case.key", "actors": {}}
    for label, (subject, member, role) in actors.items():
        password, login = secrets.token_hex(24), "lmps_case_" + label
        database(f"CREATE ROLE {login} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS "
                 f"PASSWORD '{password}' IN ROLE lmps_case_client; "
                 f"INSERT INTO case_lab.actors VALUES('{login}','{subject}','{member}','{role}',clock_timestamp()+interval '10 minutes');")
        variable = f"LMPS_CASE_{label.upper()}_DATABASE_URL"
        runtime_env[variable] = f"postgresql://{login}:{quote(password)}@127.0.0.1:{env['PGPORT']}/fraud_cases?sslmode=disable"
        openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", temporary / f"{label}.key")
        openssl("pkey", "-in", temporary / f"{label}.key", "-pubout", "-out", temporary / f"{label}.pub")
        config["actors"][subject] = {"publicKey": f"{label}.pub", "databaseEnv": variable}
    openssl("req", "-x509", "-newkey", "rsa:2048", "-noenc", "-days", "1", "-subj", "/CN=SIM-CASES",
            "-addext", "subjectAltName=IP:127.0.0.1", "-keyout", temporary / "case.key", "-out", temporary / "case.crt")
    (temporary / "cases.json").write_text(json.dumps(config))
    database("INSERT INTO case_lab.evidence VALUES('SIM-BANK-A','SIM-REQUEST-A','REQUEST'),"
             "('SIM-BANK-A','SIM-ACCOUNT-A','ACCOUNT'),('SIM-BANK-B','SIM-REQUEST-B','REQUEST');")
    trust = ssl.create_default_context(cafile=str(temporary / "case.crt"))
    process = None
    log = (temporary / "case-runtime.log").open("wb")

    def command(operation, identity="analyst", **fields):
        return {"actor": actors[identity][0], "requestedAt": datetime.now(timezone.utc).isoformat(),
                "operation": operation, **fields}

    def request(body=None, identity="analyst", expected=200, signed=True):
        raw = body if isinstance(body, bytes) else json.dumps(body).encode() if body is not None else None
        headers = {"Content-Type": "application/json"}
        if raw is not None and signed:
            signature = openssl("dgst", "-sha256", "-sign", temporary / f"{identity}.key",
                                "-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:digest", data=raw)
            headers["X-SIM-Signature"] = base64.b64encode(signature).decode()
        connection = http.client.HTTPSConnection("127.0.0.1", 13000, context=trust, timeout=10)
        try:
            connection.request("POST" if raw is not None else "GET", "/api/sandbox/cases" if raw is not None else "/api/healthz",
                               body=raw, headers=headers)
            response = connection.getresponse()
            data = response.read()
            assert response.status == expected, (response.status, data)
            return json.loads(data) if data else None
        finally:
            connection.close()

    def start():
        nonlocal process
        process = subprocess.Popen(["node", "apps/fraud-api/dist/main.js"], cwd=ROOT, env=runtime_env, stdout=log, stderr=log)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            assert process.poll() is None, "Case API exited before startup"
            try:
                request(expected=204)
                return
            except (OSError, http.client.HTTPException):
                time.sleep(0.1)
        raise AssertionError("Case API did not start")

    def stop():
        nonlocal process
        if process is not None:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
                    raise
            process = None

    try:
        start()
        request(command("LIST"), signed=False, expected=401)
        request(command("LIST"), identity="other", expected=401)
        request(command("LIST", requestedAt="2000-01-01T00:00:00Z"), expected=400)
        request(command("LIST", role="supervisor"), expected=400)
        raw = json.dumps(command("LIST")).encode()
        request(raw.replace(b'{', b'{"actor":"SIM-OTHER",', 1), expected=400)
        request(b'x' * 9000, expected=413)
        database("GRANT pg_read_all_data TO lmps_case_analyst;")
        try:
            request(command("LIST"), expected=403)
        finally:
            database("REVOKE pg_read_all_data FROM lmps_case_analyst;")
        created = request(command("WRITE", id="SIM-HTTP-CASE", revision=0, command="CREATE",
                                  evidenceIds=["SIM-REQUEST-A"], reason="SIM-REVIEW-REQUESTED"))
        assert created["state"] == "OPEN" and created["revision"] == 1
        request(command("GET", "other", id="SIM-HTTP-CASE"), identity="other", expected=404)
        request(command("WRITE", "other", id="SIM-HTTP-CASE", revision=0, command="CREATE",
                        evidenceIds=["SIM-REQUEST-A"], reason="SIM-REVIEW-REQUESTED"), identity="other", expected=400)
        request(command("WRITE", "auditor", id="SIM-HTTP-CASE", revision=1, command="ASSIGN", reason="SIM-ASSIGN"),
                identity="auditor", expected=403)
        assign = command("WRITE", id="SIM-HTTP-CASE", revision=1, command="ASSIGN", reason="SIM-ASSIGN")

        def contend(_):
            try:
                return request(assign)["revision"]
            except AssertionError as error:
                assert error.args[0][0] == 409
                return None

        with ThreadPoolExecutor(max_workers=4) as workers:
            results = list(workers.map(contend, range(4)))
        assert results.count(2) == 1
        investigating = request(command("WRITE", id="SIM-HTTP-CASE", revision=2, command="INVESTIGATE", reason="SIM-REVIEW"))
        assert investigating["state"] == "INVESTIGATING"
        linked = request(command("WRITE", id="SIM-HTTP-CASE", revision=3, command="LINK",
                                 evidenceIds=["SIM-ACCOUNT-A"], reason="SIM-EVIDENCE"))
        assert len(linked["evidenceIds"]) == 2
        request(command("WRITE", id="SIM-HTTP-CASE", revision=4, command="RESOLVE", reason="SIM-RESOLVED"))
        request(command("WRITE", id="SIM-HTTP-CASE", revision=5, command="REOPEN", reason="SIM-REOPEN"), expected=409)
        reopened = request(command("WRITE", "supervisor", id="SIM-HTTP-CASE", revision=5, command="REOPEN", reason="SIM-REOPEN"),
                           identity="supervisor")
        assert reopened["state"] == "REOPENED" and reopened["assignee"] is None and len(reopened["history"]) == 6
        database("UPDATE case_lab.actors SET expires_at=clock_timestamp() WHERE login='lmps_case_auditor';")
        request(command("LIST", "auditor"), identity="auditor", expected=403)
        database("UPDATE case_lab.actors SET subject='SIM-REBOUND' WHERE login='lmps_case_analyst';")
        request(command("LIST"), expected=403)
        database("UPDATE case_lab.actors SET subject='SIM-ANALYST-A' WHERE login='lmps_case_analyst';")
        database("ALTER ROLE lmps_case_analyst NOLOGIN;")
        request(command("LIST"), expected=503)
        database("ALTER ROLE lmps_case_analyst LOGIN;")
        database("UPDATE case_lab.actors SET expires_at=clock_timestamp()+interval '10 minutes' WHERE login='lmps_case_auditor';")
        before = database("SELECT count(*) FROM case_lab.events;")
        stop()
        start()
        assert request(command("GET", id="SIM-HTTP-CASE")) == reopened
        assert database("SELECT count(*) FROM case_lab.events;") == before
        database("SET ROLE lmps_case_client; UPDATE sandbox.mock_requests SET state='READY';", fail=True)
        database("SET ROLE lmps_case_client; DELETE FROM case_lab.events;", fail=True)
        stop()
        log.flush()
        logs = (temporary / "case-runtime.log").read_text()
        assert "SIM-REQUEST-A" not in logs and "SIM-HTTP-CASE" not in logs
        print("CR10 HTTPS case runtime passed: signed identities, member/role/expiry/rebinding denials, revision race, "
              "full lifecycle/evidence/audit, sanitized database outage and restart retention (6 case events).", flush=True)
    finally:
        stop()
        log.close()
