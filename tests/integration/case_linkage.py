"""CR11 trace checks against the actual gateway/publisher/Nest/SQL processes."""
import base64
import hashlib
import http.client
import json
import os
import ssl
import subprocess
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import unquote, urlsplit

from tests.integration.restore import verify_backup


def check_case_linkage(sql, env, runtime_env, temporary, pg_bin, trust, transfer, payment, openssl, sign, now, wait_for,
                       start, stop, process, receipts, config, config_path):
    def core(statement, fail=False):
        return sql(statement, fail=fail, database="fraud_sandbox")

    def cases(statement, fail=False):
        return sql(statement, fail=fail, database="fraud_cases")

    case_trust = ssl.create_default_context(cafile=str(temporary / "case.crt"))

    def case_request(body, identity="analyst_a", expected=200, notice=False):
        raw = json.dumps(body).encode()
        connection = http.client.HTTPSConnection("127.0.0.1", 13000, context=case_trust, timeout=10)
        try:
            connection.request("POST", "/api/sandbox/cases" + ("/notices" if notice else ""), raw,
                               {"Content-Type": "application/json", "X-SIM-Signature": sign(raw, identity)})
            response = connection.getresponse()
            data = response.read()
            assert response.status == expected, (response.status, data)
            return json.loads(data)
        finally:
            connection.close()

    def operator(operation, case_id=None, **extra):
        return {"actor": "SIM-ANALYST-A", "requestedAt": now(), "operation": operation,
                **({"id": case_id} if case_id else {}), **extra}

    def mapping(request_id):
        return cases(f"SELECT case_id FROM case_lab.notice_cases WHERE member='SIM-BANK-A' AND request_id='{request_id}';")

    def notice_for(request_id):
        return json.loads(cases(f"SELECT notice FROM case_lab.notice_receipts WHERE member='SIM-BANK-A' AND request_id='{request_id}' ORDER BY event_id LIMIT 1;"))

    def drain():
        wait_for(lambda: core("SELECT count(*) FROM sandbox.mock_outbox WHERE published_at IS NULL;") == "0")

    drain()
    # Earlier core traces include ALLOW/MONITOR/BLOCK/UNKNOWN/SHADOW/OFF and two members.
    assert core("SELECT count(*) FROM sandbox.mock_requests WHERE action='BLOCK' AND state<>'BLOCKED';") == "0"
    for intent in ("SIM-RUNTIME-ALLOW", "SIM-OFF-HIGH"):
        scoped_id = core(f"SELECT request_id FROM sandbox.mock_requests WHERE idempotency_key='{intent}';")
        assert scoped_id and mapping(scoped_id) == ""
    assert int(cases("SELECT count(*) FROM case_lab.notice_receipts;")) > 0
    expected = core("SELECT count(*) FROM sandbox.mock_events e JOIN sandbox.case_notice_context c USING(event_id) "
                    "WHERE (e.kind='DECISION' AND c.would_action IN ('MONITOR','BLOCK')) OR (e.kind='OUTCOME' AND e.state='UNKNOWN');")
    assert cases("SELECT count(*) FROM case_lab.notice_receipts;") == expected
    request_id = cases("SELECT request_id FROM case_lab.notice_cases WHERE member='SIM-BANK-A' ORDER BY request_id LIMIT 1;")
    case_id = mapping(request_id)
    snapshot = case_request(operator("GET", case_id))
    assert snapshot["evidenceIds"] == [request_id] and snapshot["revision"] == 1 and snapshot["notices"]
    case_request({**operator("GET", case_id), "actor": "SIM-ANALYST-B"}, "analyst_b", expected=404)
    notice = notice_for(request_id)
    envelope = {"actor": "SIM-NOTICE-A", "requestedAt": now(), **notice}
    case_request(envelope, "analyst_a", expected=401, notice=True)
    case_request({**envelope, "member": "SIM-BANK-B"}, "notice_a", expected=403, notice=True)
    case_request({**envelope, "actor": "SIM-NOTICE-B"}, "notice_b", expected=403, notice=True)
    case_request({**operator("LIST"), "actor": "SIM-NOTICE-A"}, "notice_a", expected=401)
    case_request({**envelope, "role": "supervisor"}, "notice_a", expected=400, notice=True)
    for login in ("lmps_case_analyst_a", "lmps_case_notice_a"):
        cases(f"GRANT pg_read_all_data TO {login} WITH INHERIT FALSE;")
        try:
            if login.endswith("notice_a"):
                case_request(envelope, "notice_a", expected=403, notice=True)
            else:
                case_request(operator("GET", case_id), expected=403)
        finally:
            cases(f"REVOKE pg_read_all_data FROM {login};")
    before = cases("SELECT count(*) FROM case_lab.notice_receipts;")
    with ThreadPoolExecutor(max_workers=4) as workers:
        results = list(workers.map(lambda _: case_request(envelope, "notice_a", notice=True), range(12)))
    assert all(result["caseId"] == case_id for result in results)
    assert cases("SELECT count(*) FROM case_lab.notice_receipts;") == before
    conflict = {**envelope, "knownAt": "2000-01-01T00:00:00Z"}
    case_request(conflict, "notice_a", expected=409, notice=True)
    assert case_request(operator("GET", case_id)) == snapshot

    # Closing a case is an operator workflow, never a financial outcome or a fraud label.
    ledger_before = core(f"SELECT row_to_json(r) FROM sandbox.mock_requests r WHERE request_id='{request_id}';")
    for revision, command in enumerate(("ASSIGN", "INVESTIGATE", "RESOLVE"), start=1):
        closed = case_request(operator("WRITE", case_id, revision=revision, command=command, reason="SIM-TRACE-REVIEW"))
    assert closed["state"] == "RESOLVED" and closed["revision"] == 4
    case_request(envelope, "notice_a", notice=True)
    assert case_request(operator("GET", case_id))["state"] == "RESOLVED"
    assert case_request(operator("GET", case_id))["revision"] == 4
    assert core(f"SELECT row_to_json(r) FROM sandbox.mock_requests r WHERE request_id='{request_id}';") == ledger_before

    # Stored exact signed bytes remain independently verifiable after duplicate delivery.
    proof = json.loads(cases(f"SELECT jsonb_build_object('payload',encode(payload,'base64'),'signature',encode(signature,'base64')) "
                             f"FROM case_lab.notice_receipts WHERE member='SIM-BANK-A' AND event_id='{notice['eventId']}';"))
    signature = temporary / "notice-verify.sig"
    signature.write_bytes(base64.b64decode(proof["signature"]))
    openssl("dgst", "-sha256", "-verify", temporary / "notice_a.pub", "-signature", signature,
            "-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:digest", data=base64.b64decode(proof["payload"]))

    # Restore the profile for new trace requests; the default policy remains OFF, so use UNKNOWN notices.
    stop()
    config["profiles"]["SIM-ALLOW"] = 100
    config_path.write_text(json.dumps(config))
    start()
    initial_receipts = len(receipts)
    # Force destination proof insertion to fail after the case, evidence and audit would have been written.
    cases("CREATE FUNCTION case_lab.trace_fail_receipt() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN "
          "IF NEW.member='SIM-BANK-A' THEN RAISE EXCEPTION 'SIM-TRACE-FAIL'; END IF; RETURN NEW; END $$; "
          "CREATE TRIGGER trace_fail_receipt BEFORE INSERT ON case_lab.notice_receipts FOR EACH ROW EXECUTE FUNCTION case_lab.trace_fail_receipt();")
    retry_started_at = core("SELECT clock_timestamp();")
    failed = transfer("/sandbox/transfers", payment("SIM-CASE-ATOMIC", receiver="SIM-UNCERTAIN"), expected=202)
    event_id = core(f"SELECT event_id FROM sandbox.mock_events WHERE request_id='{failed['requestId']}' AND kind='OUTCOME';")
    for attempt in range(1, 6):
        wait_for(lambda: int(core(f"SELECT attempts FROM sandbox.mock_outbox WHERE event_id='{event_id}';")) >= attempt and
                 core(f"SELECT lease_owner IS NULL FROM sandbox.mock_outbox WHERE event_id='{event_id}';") == "t")
        assert mapping(failed["requestId"]) == ""
        assert cases(f"SELECT count(*) FROM case_lab.evidence WHERE id='{failed['requestId']}';") == "0"
        if attempt < 5:
            # Assert the scheduled delay against its start, not the later client observation time.
            assert core(f"SELECT next_attempt_at>='{retry_started_at}'::timestamptz+interval '{1 << (attempt-1)} seconds' "
                        f"FROM sandbox.mock_outbox WHERE event_id='{event_id}';") == "t"
            accelerated = core(f"UPDATE sandbox.mock_outbox SET next_attempt_at=clock_timestamp() WHERE event_id='{event_id}' "
                               f"AND attempts={attempt} AND lease_owner IS NULL AND quarantined_at IS NULL RETURNING clock_timestamp();")
            if accelerated:
                retry_started_at = accelerated
    assert core(f"SELECT quarantined_at IS NOT NULL FROM sandbox.mock_outbox WHERE event_id='{event_id}';") == "t"
    assert len(receipts) == initial_receipts + 1
    assert core(f"SELECT state FROM sandbox.mock_requests WHERE request_id='{failed['requestId']}';") == "UNKNOWN"
    other = transfer("/sandbox/transfers", payment("SIM-CASE-OTHER", member="SIM-BANK-B", receiver="SIM-UNCERTAIN"),
                     identity="other", expected=202)
    other_mapping = f"SELECT case_id FROM case_lab.notice_cases WHERE member='SIM-BANK-B' AND request_id='{other['requestId']}';"
    wait_for(lambda: bool(cases(other_mapping)))
    other_case = cases(other_mapping)
    result = case_request({**operator("GET", other_case), "actor": "SIM-ANALYST-B"}, "analyst_b")
    assert result["member"] == "SIM-BANK-B" and result["evidenceIds"] == [other["requestId"]]
    case_request(operator("GET", other_case), expected=404)
    cases("DROP TRIGGER trace_fail_receipt ON case_lab.notice_receipts; DROP FUNCTION case_lab.trace_fail_receipt();")
    core(f"BEGIN; INSERT INTO sandbox.mock_notification_reviews(review_id,event_id,reviewer,reason) "
         f"VALUES('SIM-CASE-REVIEW','{event_id}','SIM-REVIEWER','Synthetic case store repaired after trace'); "
         f"UPDATE sandbox.mock_outbox SET attempts=0,next_attempt_at=clock_timestamp(),quarantined_at=NULL,"
         f"lease_owner=NULL,lease_expires_at=NULL WHERE event_id='{event_id}'; COMMIT;")
    drain()
    assert mapping(failed["requestId"])
    assert len(receipts) == initial_receipts + 2

    # An owned real gateway kill after destination commit but before source acknowledgment.
    psql = str(pg_bin / ("psql.exe" if os.name == "nt" else "psql"))
    lock = subprocess.Popen([psql, "-X", "-q", "-At", "-v", "ON_ERROR_STOP=1"],
                            env={**env, "PGDATABASE": "fraud_sandbox"}, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True)
    try:
        lock.stdin.write("SELECT pg_advisory_lock(711119); SELECT 'SIM-LOCKED';\n")
        lock.stdin.flush()
        while lock.stdout.readline().strip() != "SIM-LOCKED":
            assert lock.poll() is None
        core("CREATE FUNCTION sandbox.trace_ack_wait() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN "
             "IF NEW.published_at IS NOT NULL AND OLD.published_at IS NULL AND EXISTS "
             "(SELECT 1 FROM sandbox.mock_events WHERE event_id=NEW.event_id AND kind='OUTCOME' AND state='UNKNOWN') "
             "THEN PERFORM pg_advisory_xact_lock(711119); END IF; RETURN NEW; END $$; "
             "CREATE TRIGGER trace_ack_wait BEFORE UPDATE ON sandbox.mock_outbox FOR EACH ROW EXECUTE FUNCTION sandbox.trace_ack_wait();")
        crashed = transfer("/sandbox/transfers", payment("SIM-CASE-ACK-LOSS", receiver="SIM-UNCERTAIN"), expected=202)
        wait_for(lambda: bool(mapping(crashed["requestId"])))
        wait_for(lambda: int(core("SELECT count(*) FROM pg_stat_activity WHERE usename='lmps_publisher' AND wait_event_type='Lock';")) > 0)
        expected_case = mapping(crashed["requestId"])
        process().kill()
        process().wait(timeout=5)
        lock.stdin.write("SELECT pg_advisory_unlock(711119);\n\\q\n")
        lock.stdin.flush()
        lock.wait(timeout=5)
        core("DROP TRIGGER trace_ack_wait ON sandbox.mock_outbox; DROP FUNCTION sandbox.trace_ack_wait();")
        core("UPDATE sandbox.mock_outbox SET lease_expires_at=clock_timestamp()-interval '1 second' WHERE published_at IS NULL;")
        stop()
        start()
        drain()
        assert mapping(crashed["requestId"]) == expected_case
        assert cases(f"SELECT count(*) FROM case_lab.notice_receipts WHERE request_id='{crashed['requestId']}';") == "1"
        assert transfer("/sandbox/transfers", payment("SIM-CASE-ACK-LOSS", receiver="SIM-UNCERTAIN"), expected=202)["state"] == "UNKNOWN"
        assert len(receipts) == initial_receipts + 3
    finally:
        if lock.poll() is None:
            lock.kill()
            lock.wait(timeout=5)
        for stream in (lock.stdin, lock.stdout, lock.stderr):
            stream.close()

    # Consumer cannot take analyst powers or alter either ledger directly.
    endpoint = urlsplit(runtime_env["LMPS_CASE_NOTICE_A_DATABASE_URL"])
    consumer_env = {**env, "PGDATABASE": "fraud_cases", "PGUSER": "lmps_case_notice_a",
                    "PGPASSWORD": unquote(endpoint.password)}
    for statement in ("SELECT case_lab.run_case('SIM-NOTICE-A','LIST',NULL,NULL,NULL,NULL,NULL);",
                      "UPDATE case_lab.events SET reason='SIM-EDIT';", "DELETE FROM case_lab.notice_receipts;"):
        result = subprocess.run([psql, "-X", "-q", "-v", "ON_ERROR_STOP=1"], input=statement, text=True, capture_output=True,
                                env=consumer_env, timeout=5)
        assert result.returncode != 0
    assert cases("SELECT count(*) FROM case_lab.notice_receipts;") == core(
        "SELECT count(*) FROM sandbox.mock_events e JOIN sandbox.case_notice_context c USING(event_id) "
        "WHERE (e.kind='DECISION' AND c.would_action IN ('MONITOR','BLOCK')) OR (e.kind='OUTCOME' AND e.state='UNKNOWN');")

    # Restore populated notice/proof tables, then repeat the original delivery as the restricted consumer.
    snapshot_sql = "SELECT jsonb_build_object(" + ",".join(
        f"'{table}',(SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text) FROM case_lab.{table} r)"
        for table in ("actors", "evidence", "cases", "links", "events", "notice_cases", "notice_receipts")) + ");"
    retained = cases(snapshot_sql)
    financial_sql = "SELECT md5(jsonb_agg(to_jsonb(r) ORDER BY request_id)::text) FROM sandbox.mock_requests r;"
    financial = core(financial_sql)
    dump = temporary / "case-notices.dump"
    suffix = ".exe" if os.name == "nt" else ""
    subprocess.run([str(pg_bin / ("pg_dump" + suffix)), "--format=custom", "--schema=case_lab", "--no-password",
                    "--dbname=fraud_cases", "--file", str(dump)], env=env, check=True, capture_output=True)
    digest = hashlib.sha256(dump.read_bytes()).hexdigest()
    verify_backup(dump, digest)
    sql("CREATE DATABASE fraud_case_notice_restore;")
    subprocess.run([str(pg_bin / ("pg_restore" + suffix)), "--exit-on-error", "--no-password",
                    "--dbname=fraud_case_notice_restore", str(dump)], env=env, check=True, capture_output=True)
    sql("REVOKE ALL ON DATABASE fraud_case_notice_restore FROM PUBLIC; "
        "GRANT CONNECT ON DATABASE fraud_case_notice_restore TO lmps_case_client,lmps_case_consumer;",
        database="fraud_case_notice_restore")
    assert sql(snapshot_sql, database="fraud_case_notice_restore") == retained
    encoded = base64.b64encode(json.dumps(notice).encode()).decode()
    replay = (f"SELECT case_lab.consume_notice('SIM-NOTICE-A',convert_from(decode('{encoded}','base64'),'UTF8')::jsonb,"
              f"decode('{proof['payload']}','base64'),decode('{proof['signature']}','base64')); ")
    restored_ack = subprocess.run([psql, "-X", "-q", "-At", "-v", "ON_ERROR_STOP=1"], input=replay,
                                  text=True, capture_output=True, check=True, timeout=5,
                                  env={**consumer_env, "PGDATABASE": "fraud_case_notice_restore"})
    assert json.loads(restored_ack.stdout)["caseId"] == case_id
    assert sql(snapshot_sql, database="fraud_case_notice_restore") == retained
    assert core(financial_sql) == financial
    report = {"phase": "CR11", "mode": "SYNTHETIC", "status": "PASS",
              "checks": ["actual commit/outbox/signed pinned TLS/Nest/SQL/ACK path", "eligible action routing", "member/role/signature denial",
                         "12 concurrent duplicates", "conflicting replay", "stored signature verification", "case/evidence/audit/proof rollback",
                         "five bounded retries and quarantine", "reviewed replay", "real kill after case commit before source ACK",
                         "lease restart recovery", "resolved case replay preserves lifecycle and financial state", "no financial resend", "consumer privilege denials",
                         "predefined non-inheriting role denial", "member B delivery during member A destination failure",
                         "populated case/notice/signature restore and restricted-consumer deduplicated replay"],
              "case_backup_sha256": digest,
              "cases": int(cases("SELECT count(*) FROM case_lab.notice_cases;")),
              "case_receipts": int(cases("SELECT count(*) FROM case_lab.notice_receipts;"))}
    (temporary.parent / "cr11-trace-report.json").write_text(json.dumps(report, indent=2) + "\n")
    print("CR11 trace PASS:", report["cases"], "cases,", report["case_receipts"], "receipts; atomic rollback, quarantine, reviewed replay and real ACK-loss recovery preserve financial state.", flush=True)
