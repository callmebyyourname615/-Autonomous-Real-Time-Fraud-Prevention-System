"""One real-process check of synthetic core roadmap steps 1–9; owns its disposable database."""
import base64
import concurrent.futures
import http.client
import http.server
import json
import os
import secrets
import socket
import ssl
import subprocess
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[2]


def check_core_runtime(sql, env, temporary, migrations, pg_bin, race=False, linkage=False):
    # Refuse to interfere with a service already using the fixed runtime port.
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 18081))
    sql("CREATE DATABASE fraud_sandbox;")

    def database(source, fail=False):
        return sql(source, fail=fail, database="fraud_sandbox")

    for source in migrations.values():
        database(source)
    runtime_env = {**env, "LMPS_ENV": "ci"}
    for user, role, variable in (
        ("lmps_core", "writer", "LMPS_SANDBOX_DATABASE_URL"),
        ("lmps_publisher", "publisher", "LMPS_SANDBOX_PUBLISHER_DATABASE_URL"),
        ("lmps_sink", "sink", "LMPS_SANDBOX_SINK_DATABASE_URL"),
        ("lmps_reconciler", "reconciler", "LMPS_SANDBOX_RECONCILER_DATABASE_URL"),
    ):
        password = secrets.token_hex(24)
        database(f"CREATE ROLE {user} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS "
                 f"PASSWORD '{password}' IN ROLE lmps_sandbox_{role};")
        runtime_env[variable] = f"postgresql://{user}:{quote(password)}@127.0.0.1:{env['PGPORT']}/fraud_sandbox?sslmode=disable"

    def openssl(*args, data=None):
        return subprocess.run(["openssl", *map(str, args)], input=data, capture_output=True, check=True).stdout

    for name in ("member", "other", "reconciler", "operator", "response", "gateway", "core"):
        openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", temporary / f"{name}.key")
        (temporary / f"{name}.key").chmod(0o600)
        openssl("pkey", "-in", temporary / f"{name}.key", "-pubout", "-out", temporary / f"{name}.pub")
    for name in ("gateway", "core"):
        openssl("req", "-x509", "-key", temporary / f"{name}.key", "-days", "1", "-subj", f"/CN=SIM-{name.upper()}",
                "-addext", "subjectAltName=IP:127.0.0.1", "-out", temporary / f"{name}.crt")

    case_process = None
    case_log = (temporary / "case-linkage.log").open("wb") if linkage else None
    if linkage:
        sql("CREATE DATABASE fraud_cases;")
        sql((ROOT / "database/experiments/cases.sql").read_text(), database="fraud_cases")
        assert subprocess.check_output(["node","--version"],env=env,text=True).strip()=="v"+(ROOT/".nvmrc").read_text().strip()
        subprocess.run(["node","node_modules/typescript/bin/tsc","-p","apps/fraud-api/tsconfig.json"],cwd=ROOT,env=env,check=True)
        case_config={"mode":"SYNTHETIC","psql":str(pg_bin/("psql.exe" if os.name=="nt" else "psql")),
                     "certificate":"case.crt","privateKey":"case.key","actors":{},"noticeActors":{}}
        for label,subject,member,group,role in [
            ("analyst_a","SIM-ANALYST-A","SIM-BANK-A","lmps_case_client","supervisor"),
            ("analyst_b","SIM-ANALYST-B","SIM-BANK-B","lmps_case_client","supervisor"),
            ("notice_a","SIM-NOTICE-A","SIM-BANK-A","lmps_case_consumer","analyst"),
            ("notice_b","SIM-NOTICE-B","SIM-BANK-B","lmps_case_consumer","analyst")]:
            password=secrets.token_hex(24)
            login="lmps_case_"+label
            sql(f"CREATE ROLE {login} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '{password}' IN ROLE {group}; "
                f"INSERT INTO case_lab.actors VALUES('{login}','{subject}','{member}','{role}',clock_timestamp()+interval '1 hour');",database="fraud_cases")
            variable="LMPS_CASE_"+label.upper()+"_DATABASE_URL"
            runtime_env[variable]=f"postgresql://{login}:{password}@127.0.0.1:{env['PGPORT']}/fraud_cases?sslmode=disable"
            openssl("genpkey","-algorithm","RSA","-pkeyopt","rsa_keygen_bits:2048","-out",temporary/f"{label}.key")
            openssl("pkey","-in",temporary/f"{label}.key","-pubout","-out",temporary/f"{label}.pub")
            case_config["noticeActors" if label.startswith("notice") else "actors"][subject]={"publicKey":f"{label}.pub","databaseEnv":variable}
        openssl("req","-x509","-newkey","rsa:2048","-noenc","-days","1","-subj","/CN=SIM-CASES","-addext",
                "subjectAltName=IP:127.0.0.1","-keyout",temporary/"case.key","-out",temporary/"case.crt")
        (temporary/"cases.json").write_text(json.dumps(case_config))
        runtime_env["LMPS_CASE_CONFIG"]=str(temporary/"cases.json")

    receipts = []

    class Mock(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            receipts.append(body)
            payment = json.loads(body)
            self.send_response(503 if payment["receiver"] == "SIM-UNCERTAIN" else 200)
            self.end_headers()
            self.wfile.write(b'{"status":"SUCCESS"}')

        def log_message(self, *_):
            pass

    core = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Mock)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_3
    tls.load_cert_chain(temporary / "core.crt", temporary / "core.key")
    core.socket = tls.wrap_socket(core.socket, server_side=True)
    thread = threading.Thread(target=core.serve_forever, daemon=True)
    thread.start()
    config = json.loads((ROOT / "infra/core.example.json").read_text())
    config["members"]["SIM-BANK-B"] = "other.pub"
    config["coreURL"] = f"https://127.0.0.1:{core.server_port}"
    openssl("genpkey", "-algorithm", "ED25519", "-out", temporary / "policy.key")
    openssl("pkey", "-in", temporary / "policy.key", "-pubout", "-out", temporary / "policy.pub")
    config.update(policy="policy.json", policySignature="policy.sig", policyKey="policy.pub")

    def write_policy(mode="ENFORCE", version="SIM-POLICY-ONE", lifetime=3600):
        instant = datetime.now(timezone.utc)
        policy = {"version": version, "rulesVersion": "synthetic-points-v1", "featureVersion": "synthetic-velocity-v1",
                  "modelVersion": "synthetic-median-v1", "issuedAt": (instant - timedelta(seconds=1)).isoformat(),
                  "expiresAt": (instant + timedelta(seconds=lifetime)).isoformat(),
                  "members": {member: {"service": "SIM-TRANSFER", "mode": mode} for member in config["members"]}}
        (temporary / "policy.json").write_text(json.dumps(policy))
        openssl("pkeyutl", "-sign", "-rawin", "-inkey", temporary / "policy.key", "-in", temporary / "policy.json",
                "-out", temporary / "policy.raw")
        (temporary / "policy.sig").write_bytes(base64.b64encode((temporary / "policy.raw").read_bytes()))

    write_policy()
    if linkage:
        config["caseNotifications"]={"url":"https://127.0.0.1:13000","certificate":"case.crt","members":{
            "SIM-BANK-A":{"actor":"SIM-NOTICE-A","privateKey":"notice_a.key"},
            "SIM-BANK-B":{"actor":"SIM-NOTICE-B","privateKey":"notice_b.key"}}}
    config_path = temporary / "core.json"
    config_path.write_text(json.dumps(config))
    binary = temporary / ("gateway.exe" if os.name == "nt" else "gateway")
    subprocess.run(["go", "build", *(["-race"] if race else []), "-o", str(binary), "./apps/fraud-gateway"],
                   cwd=ROOT, env=env, check=True)
    trust = ssl.create_default_context(cafile=str(temporary / "gateway.crt"))
    process = None
    log = (temporary / "gateway.log").open("wb")

    def now():
        return datetime.now(timezone.utc).isoformat()

    def sign(body, identity):
        return base64.b64encode(openssl("dgst", "-sha256", "-sign", temporary / f"{identity}.key",
                                      "-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:digest", data=body)).decode()

    def request(path, value=None, identity="member", expected=200, headers=None):
        body = value if isinstance(value, bytes) else json.dumps(value).encode() if value is not None else None
        outgoing = dict(headers or {})
        if body is not None:
            outgoing.update({"Content-Type": "application/json", "X-SIM-Signature": sign(body, identity)})
        connection = http.client.HTTPSConnection("127.0.0.1", 18081, context=trust, timeout=12)
        try:
            connection.request("POST" if body is not None else "GET", path, body=body, headers=outgoing)
            response = connection.getresponse()
            data = response.read()
            assert response.status == expected, (path, response.status, data)
            if response.getheader("X-SIM-Signature"):
                # Verify exact response bytes independently of the gateway implementation.
                signature_path = temporary / f"verify-{secrets.token_hex(8)}.sig"
                try:
                    signature_path.write_bytes(base64.b64decode(response.getheader("X-SIM-Signature")))
                    openssl("dgst", "-sha256", "-verify", temporary / "response.pub", "-signature", signature_path,
                            "-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:digest", data=data)
                finally:
                    signature_path.unlink(missing_ok=True)
            return json.loads(data) if response.getheader("Content-Type", "").startswith("application/json") else data.decode()
        finally:
            connection.close()

    def wait_for(check):
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if check():
                return
            time.sleep(0.1)
        raise AssertionError("Synthetic runtime did not reach the expected state")

    def start():
        nonlocal process
        process = subprocess.Popen([str(binary), "-core-config", str(config_path)], cwd=ROOT, env=runtime_env,
                                   stdout=log, stderr=log)

        def ready():
            assert process.poll() is None, "Gateway exited during startup; inspect its owned log"
            try:
                request("/readyz", expected=204)
                return True
            except (OSError, http.client.HTTPException):
                return False

        wait_for(ready)

    def stop():
        nonlocal process
        if process is not None:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
                    raise
            process = None

    def metrics(identity="operator", expected=200):
        timestamp = now()
        return request("/metrics", expected=expected, headers={"X-SIM-Actor": "SIM-OPERATOR",
                       "X-SIM-Requested-At": timestamp,
                       "X-SIM-Signature": sign(f"GET\n/metrics\nSIM-OPERATOR\n{timestamp}".encode(), identity)})

    def payment(key, **changes):
        return {"member": "SIM-BANK-A", "service": "SIM-TRANSFER", "idempotencyKey": key,
                "reference": key, "sender": "SIM-ALLOW", "receiver": "SIM-RECIPIENT",
                "amountLak": 100, "currency": "LAK", "requestedAt": now(), **changes}

    def inquiry(reference, **changes):
        instant = datetime.now(timezone.utc)
        return {"member": "SIM-BANK-A", "reference": reference,
                "from": (instant - timedelta(hours=1)).isoformat(),
                "until": (instant + timedelta(hours=1)).isoformat(), "requestedAt": now(), **changes}

    def counts():
        return database("SELECT (SELECT count(*) FROM sandbox.mock_events)||':'||"
                        "(SELECT count(*) FROM sandbox.mock_outbox)||':'||"
                        "(SELECT count(*) FROM sandbox.mock_reconciliations);")

    try:
        if linkage:
            case_process=subprocess.Popen(["node","apps/fraud-api/dist/main.js"],cwd=ROOT,env=runtime_env,stdout=case_log,stderr=case_log)
            deadline=time.monotonic()+15
            while time.monotonic()<deadline:
                assert case_process.poll() is None, "Case linkage process stopped at startup"
                try:
                    with socket.create_connection(("127.0.0.1",13000),timeout=.2):
                        break
                except OSError:
                    time.sleep(.05)
            else:
                raise AssertionError("Case linkage did not start")
        start()
        request("/transfer", b'{}', expected=404)
        request("/metrics", expected=401)
        metrics("member", expected=401)
        allowed = payment("SIM-RUNTIME-ALLOW")
        first = request("/sandbox/transfers", allowed)
        assert first["state"] == "SUCCESS"
        assert first["evidence"]["signals"]["attempts1m"] == first["attempts5m"] == 1
        assert first["evidence"]["signals"]["attemptAmount5mLak"] == "100"
        assert first["evidence"]["policySha256"] and first["policyMode"] == "ENFORCE"
        assert request("/sandbox/transfers", allowed) == first and len(receipts) == 1
        request("/sandbox/transfers", {**allowed, "amountLak": 101}, expected=409)
        request("/sandbox/transfers", payment("SIM-RUNTIME-PREPARE"))
        blocked = request("/sandbox/transfers", payment("SIM-RUNTIME-BLOCK", amountLak=10000))
        assert blocked["state"] == "BLOCKED" and len(receipts) == 2
        uncertain_payment = payment("SIM-RUNTIME-UNKNOWN", receiver="SIM-UNCERTAIN")
        uncertain = request("/sandbox/transfers", uncertain_payment, expected=202)
        assert uncertain["state"] == "UNKNOWN" and len(receipts) == 3
        other = request("/sandbox/transfers", payment("SIM-RUNTIME-OTHER", member="SIM-BANK-B",
                        reference=allowed["reference"]), identity="other")
        result = request("/sandbox/inquiry", inquiry(allowed["reference"]))
        assert [item["requestId"] for item in result["items"]] == [first["requestId"]]
        assert len(result["items"][0]["timeline"]) == 2 and result["truncated"] is False
        result = request("/sandbox/inquiry", inquiry(allowed["reference"], member="SIM-BANK-B"), identity="other")
        assert [item["requestId"] for item in result["items"]] == [other["requestId"]]
        request("/sandbox/inquiry", inquiry(allowed["reference"], member="SIM-BANK-B"), expected=401)
        request("/sandbox/inquiry", inquiry(allowed["reference"], until="2099-01-01T00:00:00Z"), expected=400)
        request("/sandbox/inquiry", inquiry(allowed["reference"], requestedAt="2000-01-01T00:00:00Z"), expected=400)
        valid_inquiry = json.dumps(inquiry(allowed["reference"])).encode()
        for bad in (valid_inquiry.replace(b'{', b'{"member":"SIM-BANK-B",', 1),
                    valid_inquiry[:-1] + b',"extra":true}', valid_inquiry + b' {}', b'x'*8193):
            request("/sandbox/inquiry", bad, expected=413 if len(bad) > 8192 else 400)
        proof = {"actor": "SIM-RECONCILER", "member": "SIM-BANK-A", "requestId": uncertain["requestId"],
                 "evidenceId": "SIM-RECEIPT-ONE", "state": "SUCCESS", "reportedAt": now(), "requestedAt": now()}
        request("/sandbox/reconcile", proof, expected=401)
        request("/sandbox/reconcile", {**proof, "member": "SIM-BANK-B"}, identity="reconciler", expected=403)
        request("/sandbox/reconcile", {**proof, "requestId": other["requestId"]}, identity="reconciler", expected=404)
        request("/sandbox/reconcile", {**proof, "requestId": blocked["requestId"]}, identity="reconciler", expected=409)
        request("/sandbox/reconcile", {**proof, "reportedAt": "2000-01-01T00:00:00Z"}, identity="reconciler", expected=409)
        before = counts()
        database("REVOKE INSERT ON sandbox.mock_reconciliations FROM lmps_sandbox_reconciler;")
        request("/sandbox/reconcile", proof, identity="reconciler", expected=503)
        assert counts() == before
        assert request("/sandbox/inquiry", inquiry(uncertain_payment["reference"]))["items"][0]["state"] == "UNKNOWN"
        database("GRANT INSERT ON sandbox.mock_reconciliations TO lmps_sandbox_reconciler;")
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as workers:
            outcomes = list(workers.map(lambda _: request("/sandbox/reconcile", proof, identity="reconciler"), range(8)))
        assert all(result["state"] == "SUCCESS" for result in outcomes)
        assert int(counts().split(":")[0]) == int(before.split(":")[0]) + 1
        request("/sandbox/reconcile", {**proof, "state": "FAILED"}, identity="reconciler", expected=409)
        request("/sandbox/reconcile", {**proof, "evidenceId": "SIM-OTHER-EVIDENCE"}, identity="reconciler", expected=409)
        result = request("/sandbox/inquiry", inquiry(uncertain_payment["reference"]))["items"][0]
        assert result["state"] == "SUCCESS" and [e["state"] for e in result["timeline"]] == ["READY", "UNKNOWN", "SUCCESS"]
        assert request("/sandbox/transfers", uncertain_payment)["state"] == "SUCCESS" and len(receipts) == 4
        assert database("SELECT count(*) FROM sandbox.mock_reconciliations WHERE octet_length(signature)=256;") == "1"
        database("SET ROLE lmps_sandbox_writer; SELECT payload FROM sandbox.mock_reconciliations;", fail=True)
        database("SET ROLE lmps_sandbox_reconciler; UPDATE sandbox.mock_reconciliations SET state='FAILED';", fail=True)
        database("SET ROLE lmps_sandbox_publisher; UPDATE sandbox.mock_requests SET state='READY';", fail=True)

        wait_for(lambda: database("SELECT count(*) FROM sandbox.mock_outbox WHERE published_at IS NULL;") == "0")
        assert database("SELECT count(*) FROM sandbox.mock_notifications;") == counts().split(":")[0]
        samples = metrics()
        for sample in ('stage="authentication"', 'stage="dispatch"', 'stage="outbox_delivery"',
                       'route="POST /sandbox/inquiry"', "lmps_mock_unknown_requests 0", "lmps_mock_outbox_oldest_seconds"):
            assert sample in samples, sample
        assert "SIM-BANK-A" not in samples and "SIM-RUNTIME-ALLOW" not in samples

        # An unavailable sink backs off independently of successful payments.
        database("REVOKE INSERT ON sandbox.mock_notifications FROM lmps_sandbox_sink;")
        request("/sandbox/transfers", payment("SIM-RUNTIME-SINK-OUTAGE"))
        wait_for(lambda: int(database("SELECT count(*) FROM sandbox.mock_outbox WHERE last_error_code='SIM_DELIVERY_UNAVAILABLE';")) > 0)
        assert "lmps_mock_outbox_pending 0\n" not in metrics()
        database("GRANT INSERT(consumer,event_id) ON sandbox.mock_notifications TO lmps_sandbox_sink;")
        database("UPDATE sandbox.mock_outbox SET next_attempt_at=clock_timestamp() WHERE published_at IS NULL;")
        wait_for(lambda: database("SELECT count(*) FROM sandbox.mock_outbox WHERE published_at IS NULL;") == "0")
        pending_payment = payment("SIM-RUNTIME-PENDING", receiver="SIM-UNCERTAIN")
        pending = request("/sandbox/transfers", pending_payment, expected=202)
        failed_payment = payment("SIM-RUNTIME-FAILED", receiver="SIM-UNCERTAIN")
        failed = request("/sandbox/transfers", failed_payment, expected=202)
        request("/sandbox/reconcile", {**proof, "requestId": failed["requestId"], "reportedAt": now(),
                "requestedAt": now()}, identity="reconciler", expected=409)
        failed_proof = {**proof, "requestId": failed["requestId"], "evidenceId": "SIM-RECEIPT-TWO",
                        "state": "FAILED", "reportedAt": now(), "requestedAt": now()}
        request("/sandbox/reconcile", failed_proof, identity="reconciler")
        assert request("/sandbox/transfers", failed_payment)["state"] == "FAILED"
        assert "lmps_mock_unknown_requests 1\n" in metrics()
        wait_for(lambda: database("SELECT count(*) FROM sandbox.mock_outbox WHERE published_at IS NULL;") == "0")
        stop()
        event = database("SELECT event_id FROM sandbox.mock_outbox ORDER BY event_id LIMIT 1;")
        database(f"UPDATE sandbox.mock_outbox SET published_at=NULL,lease_owner='SIM-OLD-WORKER',"
                 f"lease_expires_at=clock_timestamp()+interval '1 hour' WHERE event_id='{event}';")
        start()
        assert request("/sandbox/transfers", uncertain_payment)["state"] == "SUCCESS"
        assert request("/sandbox/transfers", pending_payment, expected=202)["requestId"] == pending["requestId"]
        assert request("/sandbox/transfers", failed_payment)["state"] == "FAILED"
        request("/sandbox/reconcile", {**proof, "requestedAt": now()}, identity="reconciler")
        assert database(f"SELECT published_at IS NULL FROM sandbox.mock_outbox WHERE event_id='{event}';") == "t"
        database(f"UPDATE sandbox.mock_outbox SET lease_expires_at=clock_timestamp()-interval '1 second' WHERE event_id='{event}';")
        wait_for(lambda: database("SELECT count(*) FROM sandbox.mock_outbox WHERE published_at IS NULL;") == "0")
        assert database("SELECT count(*) FROM sandbox.mock_notifications;") == counts().split(":")[0]
        assert len(receipts) == 7, "Reconciliation, notification recovery or payment retries dispatched again"
        for index in range(51):
            request("/sandbox/transfers", payment(f"SIM-BOUND-{index}", reference="SIM-BOUNDED-INQUIRY"))
        bounded = request("/sandbox/inquiry", inquiry("SIM-BOUNDED-INQUIRY"))
        assert len(bounded["items"]) == 50 and bounded["truncated"] is True
        wait_for(lambda: database("SELECT count(*) FROM sandbox.mock_outbox WHERE published_at IS NULL;") == "0")
        assert database("SELECT count(*) FROM sandbox.mock_notifications;") == counts().split(":")[0]
        # Runtime modes bind new decisions; retained decisions keep their original evidence on retry.
        stop()
        write_policy("SHADOW", "SIM-POLICY-SHADOW")
        start()
        shadow_payment = payment("SIM-SHADOW-HIGH", amountLak=10000)
        shadow = request("/sandbox/transfers", shadow_payment)
        assert shadow["action"] == "ALLOW" and shadow["wouldAction"] == "BLOCK" and shadow["state"] == "SUCCESS"
        assert shadow["evidence"]["amountPoints"] + shadow["evidence"]["frequencyPoints"] == shadow["score"]
        assert request("/sandbox/transfers", allowed)["evidence"] == first["evidence"]
        stop()
        write_policy("OFF", "SIM-POLICY-OFF")
        start()
        off = request("/sandbox/transfers", payment("SIM-OFF-HIGH", amountLak=10000))
        assert off["action"] == "ALLOW" and off["score"] == 0 and off["policyMode"] == "OFF"
        assert off["evidence"]["reasons"] == ["SIM-ENGINE-OFF"]
        assert request("/sandbox/transfers", shadow_payment) == shadow
        retained_receipts = len(receipts)
        assert request("/sandbox/transfers", payment("SIM-RUNTIME-BLOCK", amountLak=10000))["state"] == "BLOCKED"
        assert len(receipts) == retained_receipts
        recovery = {key: value for key, value in inquiry("SIM-IGNORED").items() if key != "reference"}
        recovery["actor"] = "SIM-RECONCILER"
        recovered = request("/sandbox/recovery", recovery, identity="reconciler")
        assert pending["requestId"] in [item["requestId"] for item in recovered["items"]]
        request("/sandbox/recovery", recovery, expected=401)
        request("/sandbox/recovery", {**recovery, "member": "SIM-BANK-B"}, identity="reconciler", expected=403)
        stop()
        write_policy("SHADOW", "SIM-POLICY-EXPIRING", lifetime=10)
        start()
        for index in range(3):
            assert request("/sandbox/transfers", payment(f"SIM-CIRCUIT-{index}", receiver="SIM-UNCERTAIN"), expected=202)["state"] == "UNKNOWN"
        ready_payment = payment("SIM-READY-EXPIRING")
        ready = request("/sandbox/transfers", ready_payment, expected=202)
        assert ready["state"] == "READY"
        before_expiry = len(receipts)
        stop()
        start()  # Reset the process circuit so READY reaches the conditional database claim.
        expires = datetime.fromisoformat(json.loads((temporary / "policy.json").read_text())["expiresAt"])
        time.sleep(max(0, (expires - datetime.now(timezone.utc)).total_seconds() - 2))
        blocker = subprocess.Popen([str(pg_bin / ("psql.exe" if os.name == "nt" else "psql")), "-X", "-q", "-At", "-v", "ON_ERROR_STOP=1"],
                                   env={**env, "PGDATABASE": "fraud_sandbox"}, stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            blocker.stdin.write(f"BEGIN; SELECT request_id FROM sandbox.mock_requests WHERE request_id='{ready['requestId']}' FOR UPDATE;\n")
            blocker.stdin.flush()
            assert blocker.stdout.readline().strip() == ready["requestId"]
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as workers:
                waiting = workers.submit(request, "/sandbox/transfers", ready_payment, expected=202)
                deadline = time.monotonic() + 1.5
                while database("SELECT count(*) FROM pg_stat_activity WHERE usename='lmps_core' AND wait_event_type='Lock';") == "0":
                    assert time.monotonic() < deadline, "Claim did not reach the policy-expiry lock checkpoint"
                    time.sleep(0.01)
                time.sleep(max(0, (expires - datetime.now(timezone.utc)).total_seconds()) + 0.05)
                blocker.stdin.write("ROLLBACK;\n\\q\n")
                blocker.stdin.flush()
                blocker.wait(timeout=5)
                assert waiting.result(timeout=8) == ready
        finally:
            if blocker.poll() is None:
                blocker.kill()
                blocker.wait(timeout=5)
            for stream in (blocker.stdin, blocker.stdout, blocker.stderr):
                stream.close()
        request("/readyz", expected=503)
        unchanged = counts()
        request("/sandbox/transfers", payment("SIM-EXPIRED-POLICY"), expected=503)
        assert counts() == unchanged
        assert request("/sandbox/transfers", shadow_payment) == shadow and len(receipts) == before_expiry
        assert request("/sandbox/transfers", ready_payment, expected=202) == ready
        assert len(receipts) == before_expiry
        stop()
        # An expired signed policy cannot be loaded again; omission explicitly defaults to OFF.
        denied = subprocess.run([str(binary), "-core-config", str(config_path)], cwd=ROOT, env=runtime_env,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
        assert denied.returncode != 0
        default_config = {key: value for key, value in config.items() if key not in ("policy", "policySignature", "policyKey")}
        config_path.write_text(json.dumps(default_config))
        for login in ("lmps_core", "lmps_publisher", "lmps_sink", "lmps_reconciler"):
            database(f"GRANT pg_read_all_data TO {login} WITH INHERIT FALSE;")
            try:
                denied = subprocess.run([str(binary), "-core-config", str(config_path)], cwd=ROOT, env=runtime_env,
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
                assert denied.returncode != 0, "Unexpected database capability accepted at startup"
            finally:
                database(f"REVOKE pg_read_all_data FROM {login};")
        start()
        default = request("/sandbox/transfers", payment("SIM-DEFAULT-OFF", amountLak=10000))
        assert default["policyMode"] == "OFF" and default["state"] == "SUCCESS"
        assert request("/sandbox/transfers", ready_payment, expected=202)["state"] == "READY"
        request("/sandbox/transfers", payment("SIM-NO-PROFILE", sender="SIM-UNCONFIGURED"), expected=503)
        # Missing current profile does not prevent an authenticated retry of an already retained decision.
        stop()
        del default_config["profiles"]["SIM-ALLOW"]
        config_path.write_text(json.dumps(default_config))
        start()
        assert request("/sandbox/transfers", allowed)["evidence"] == first["evidence"]
        assert request("/sandbox/transfers", pending_payment, expected=202)["state"] == "UNKNOWN"
        wait_for(lambda: database("SELECT count(*) FROM sandbox.mock_outbox WHERE published_at IS NULL;") == "0")
        if linkage:
            from tests.integration.case_linkage import check_case_linkage
            check_case_linkage(sql,env,runtime_env,temporary,pg_bin,trust,request,payment,openssl,sign,now,wait_for,
                               start,stop,lambda:process,receipts,default_config,config_path)
        final = counts()
        stop()
        log.flush()
        logs = (temporary / "gateway.log").read_text()
        assert "SIM-RUNTIME-ALLOW" not in logs and "SIM-RECEIPT-ONE" not in logs
        assert "DATA RACE" not in logs
        print("Core runtime steps 1-9 passed: signed mode/expiry/default/retry, feature/evidence retention, scoped recovery, separate-role outbox/recovery, authenticated private metrics, "
              "member inquiry, atomic signed reconciliation/retry/conflict/denials and restart non-resend.",
              "events:outbox:evidence=", final, "mock receipts=", len(receipts), flush=True)
    finally:
        stop()
        log.close()
        if case_process is not None:
            if case_process.poll() is None:
                case_process.terminate()
                try:
                    case_process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    case_process.kill()
                    case_process.wait(timeout=5)
            case_log.close()
        core.shutdown()
        core.server_close()
        thread.join(timeout=5)
