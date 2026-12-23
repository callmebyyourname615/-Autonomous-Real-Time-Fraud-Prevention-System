#!/usr/bin/env python3
"""Bounded private source export. Diagnostic TSV is NOT canonical Core admission or a fraud decision."""
import argparse
import csv
import datetime as dt
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import urllib.parse

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("sender_input", HERE / "sender-input.py")
private = importlib.util.module_from_spec(spec)
spec.loader.exec_module(private)
require = private.require
DAY_CAP = 10000
FILE_CAP = 32 * 1024 * 1024
TOTAL_CAP = 256 * 1024 * 1024
DAYS = 30
TRANSFER = ("id txtime requesttime reference originalreference frommember fromaccount tomember totype toaccount "
            "amount ccy fee result responsetime shouldrevert_code txtype qrtype fromchannel receipt "
            "isreconciled issettled settletime").split()
OUTBOX = ("event_id source_id source_txtime observed_at processed_at quarantined_at last_error_code attempts "
          "receipt_present receipt_accepted_at receipt_key_digest_agrees payload_json").split()
SCOPE = ["configuration", "snapshot_at_utc", "database_started_at_utc", "database_snapshot", "scope_expires_at_utc"]


def literal(value):
    require(isinstance(value, str) and "\0" not in value, "EXPORT_SQL_VALUE_INVALID")
    return "'" + value.replace("'", "''") + "'"


def connection_environment(uri, database):
    # Same explicit URI allowlist as sender-index.py; secrets never enter argv or generated SQL.
    parsed = urllib.parse.urlsplit(uri)
    require(parsed.scheme in ["postgres", "postgresql"] and parsed.hostname and parsed.username and not parsed.fragment,
            "EXPORT_EXISTING_DATABASE_URI_REQUIRED")
    result = {"PGHOST": parsed.hostname, "PGPORT": str(parsed.port or 5432),
              "PGUSER": urllib.parse.unquote(parsed.username, errors="strict"),
              "PGPASSWORD": urllib.parse.unquote(parsed.password or "", errors="strict"),
              "PGDATABASE": urllib.parse.unquote(parsed.path[1:], errors="strict")}
    allowed = {"sslmode": "PGSSLMODE", "sslrootcert": "PGSSLROOTCERT", "sslcert": "PGSSLCERT",
               "sslkey": "PGSSLKEY", "sslpassword": "PGSSLPASSWORD", "channel_binding": "PGCHANNELBINDING",
               "target_session_attrs": "PGTARGETSESSIONATTRS", "gssencmode": "PGGSSENCMODE"}
    for key, value in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True, strict_parsing=True):
        require(key in allowed and allowed[key] not in result, "EXPORT_URI_OPTION_INVALID")
        result[allowed[key]] = value
    require(result["PGDATABASE"] == database and all(not any(c in value for c in "\r\n\0") for value in result.values()),
            "EXPORT_DATABASE_OR_URI_VALUE_INVALID")
    return result


def settings(config_path, env_path, member, local_synthetic):
    config_data = private.private_read(config_path, 65536)
    c = private.decode(config_data)
    require(isinstance(c, dict) and set(c) == {"mode", "database", "consumer", "members", "expiresAt", "tokenContract", "keys"},
            "EXPORT_CONFIG_SHAPE_INVALID")
    require(c["tokenContract"] == "lmps-exact-member-account-v1" and isinstance(c["consumer"], str)
            and re.fullmatch(r"[a-z][a-z0-9_]{0,62}", c["consumer"]), "EXPORT_CONFIG_INVALID")
    members = c["members"]
    require(isinstance(members, list) and 1 <= len(members) <= 100
            and all(isinstance(m, str) and 0 < len(m.encode()) <= 1024 and not any(ord(ch) < 32 or ord(ch) == 127 or ch in "\u0085\u2028\u2029" for ch in m) for m in members)
            and len(set(members)) == len(members) and member in members, "EXPORT_MEMBER_SCOPE_INVALID")
    c["members"] = sorted(members)
    require(private.instant(c["expiresAt"]) > dt.datetime.now(dt.timezone.utc), "EXPORT_SCOPE_EXPIRED")
    require(isinstance(c["keys"], list) and 1 <= len(c["keys"]) <= 8, "EXPORT_KEYS_INVALID")
    fingerprints = {}
    for key in c["keys"]:
        require(isinstance(key, dict) and set(key) == {"version", "file"}
                and isinstance(key["version"], str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,31}", key["version"])
                and key["version"] not in fingerprints and isinstance(key["file"], str)
                and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}", key["file"]), "EXPORT_KEY_PATH_OR_VERSION_INVALID")
        data = private.private_read(Path(config_path).parent / key["file"], 32)
        require(len(data) == 32 and private.sha(data) not in fingerprints.values(), "EXPORT_KEY_LENGTH_OR_DUPLICATE_INVALID")
        fingerprints[key["version"]] = private.sha(data)
    raw_env = private.private_read(env_path, 65536).decode("utf-8")
    # Same exact-key extraction as the existing sender-index owner connection, without shell evaluation.
    matches = [line.split("=", 1)[1] for line in raw_env.splitlines() if line.startswith("LMPS_OBSERVATION_ADMIN_DATABASE_URL=")]
    require(len(matches) == 1 and matches[0] and not any(ch in matches[0] for ch in "\r\n\0"), "EXPORT_ADMIN_ENV_INVALID")
    connection = connection_environment(matches[0], c["database"])
    if local_synthetic:
        require(c["mode"] == "SYNTHETIC" and c["database"] == "fraud_observation_lab"
                and connection["PGHOST"] in ["127.0.0.1", "::1"]
                and all(m.startswith("SIM-") for m in members), "EXPORT_SYNTHETIC_LOOPBACK_REQUIRED")
    else:
        require(c["mode"] == "OBSERVATION_SHADOW" and c["database"] == "lapnet_eslip_db", "EXPORT_SHADOW_DATABASE_REQUIRED")
    return c, fingerprints, connection, private.sha(config_data)


def scope_query(c, fingerprints, digests):
    members = "ARRAY[" + ",".join(literal(m) for m in c["members"]) + "]::text[]"
    return f"""SELECT c.* FROM fraud_ingest.configurations c
 JOIN fraud_ingest.principals p ON p.configuration=c.id AND p.login=c.consumer
 WHERE p.enabled AND c.consumer={literal(c['consumer'])} AND c.members={members}
 AND c.mode={literal(c['mode'])} AND c.token_contract={literal(c['tokenContract'])}
 AND c.key_fingerprints={literal(json.dumps(fingerprints, sort_keys=True))}::jsonb
 AND c.expires_at={literal(c['expiresAt'])}::timestamptz AND c.expires_at>clock_timestamp()
 AND c.id ~ '^[0-9a-f]{{64}}$'
 AND NOT EXISTS(SELECT FROM jsonb_each_text(c.key_fingerprints) k LEFT JOIN fraud_ingest.token_versions v
 ON v.version=k.key WHERE v.fingerprint IS DISTINCT FROM k.value)
 AND current_database()={literal(c['database'])} AND current_user=session_user AND NOT pg_is_in_recovery()
 AND EXISTS(SELECT FROM pg_class WHERE oid='fraud_core.transfer_outbox'::regclass
 AND relowner=(SELECT oid FROM pg_roles WHERE rolname=current_user))
 AND (SELECT sha256 FROM fraud_core.schema_migrations WHERE version=15)={literal(digests['producer'])}
 AND (SELECT sha256 FROM fraud_ingest.schema_migrations WHERE version=1)={literal(digests['intake'])}
 AND (SELECT sha256 FROM fraud_ingest.schema_migrations WHERE version=2)={literal(digests['typed'])}"""


def day_sql(directory, c, fingerprints, digests, member, start, end):
    bound = scope_query(c, fingerprints, digests)
    approved = "ARRAY[" + ",".join(literal(m) for m in c["members"]) + "]::text[]"
    pair = f'frommember COLLATE "C"=ANY({approved}) AND tomember COLLATE "C"=ANY({approved})'
    incident = f"(frommember={literal(member)} OR tomember={literal(member)})"
    window = f"txtime>={literal(start.isoformat())}::timestamp AND txtime<{literal(end.isoformat())}::timestamp"
    source = f"SELECT {','.join(TRANSFER)} FROM public.transfer WHERE {pair} AND {incident} AND {window} ORDER BY txtime,id LIMIT {DAY_CAP + 1}"
    epair = f'(e.payload->>\'frommember\') COLLATE "C"=ANY({approved}) AND (e.payload->>\'tomember\') COLLATE "C"=ANY({approved})'
    eincident = f"(e.payload->>'frommember'={literal(member)} OR e.payload->>'tomember'={literal(member)})"
    ewindow = f"e.source_txtime>={literal(start.isoformat())}::timestamp AND e.source_txtime<{literal(end.isoformat())}::timestamp"
    revisions = f"""WITH selected AS MATERIALIZED (SELECT e.* FROM fraud_core.transfer_outbox e WHERE {epair}
 AND {eincident} AND {ewindow} ORDER BY e.source_txtime,e.source_id,e.event_id LIMIT {DAY_CAP + 1})
 SELECT e.event_id,e.source_id,e.source_txtime,e.observed_at,e.processed_at,e.quarantined_at,e.last_error_code,e.attempts,
 o.event_id IS NOT NULL AS receipt_present,o.accepted_at AS receipt_accepted_at,
 COALESCE(o.source_id=e.source_id AND o.source_txtime=e.source_txtime
 AND o.source_digest=sha256(convert_to(e.payload::text,'UTF8')),false) AS receipt_key_digest_agrees,
 e.payload::text AS payload_json FROM selected e LEFT JOIN fraud_ingest.observations o
 ON o.configuration=(SELECT id FROM ({bound}) b) AND o.event_id=e.event_id AND o.observed_at=e.observed_at
 ORDER BY e.source_txtime,e.source_id,e.event_id"""
    scopes = f"SELECT id AS configuration,transaction_timestamp()::text AS snapshot_at_utc,pg_postmaster_start_time()::text AS database_started_at_utc,pg_current_snapshot()::text AS database_snapshot,expires_at::text AS scope_expires_at_utc FROM ({bound}) b"
    sql = "\\set ON_ERROR_STOP on\n\\set QUIET on\nBEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;\n"
    sql += "SET LOCAL statement_timeout='5s'; SET LOCAL lock_timeout='1s'; SET LOCAL idle_in_transaction_session_timeout='10s'; SET LOCAL timezone='UTC'; SET LOCAL standard_conforming_strings=on;\n"
    sql += f"SELECT count(*)=1 AS authorised FROM ({bound}) b \\gset\n\\if :authorised\n\\else\nSELECT 1/0;\n\\endif\n"
    for name, query in [("scope", scopes), ("transfer", source), ("outbox", revisions)]:
        # psql's backslash-copy takes a single physical line and performs no variable interpolation.
        path = directory / (name + ".tsv.partial")
        require(not path.exists(), "EXPORT_OUTPUT_EXISTS")
        with path.open("xb"):
            pass
        sql += f"\\copy ({' '.join(query.splitlines())}) TO {literal(path.as_posix())} WITH (FORMAT csv, DELIMITER E'\\t', HEADER true, NULL '\\N', FORCE_QUOTE *)\n"
    sql += f"SELECT count(*)=1 AS still_authorised FROM ({bound}) b \\gset\n\\if :still_authorised\nROLLBACK;\n\\else\nSELECT 1/0;\n\\endif\n"
    return sql.encode("utf-8")


def digest_file(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(65536), b""):
            h.update(block)
    return h.hexdigest()


def verify_tsv(path, expected, member, members):
    csv.field_size_limit(FILE_CAP)
    count = 0
    with path.open(encoding="utf-8", newline="") as stream:
        reader = csv.reader(stream, delimiter="\t", strict=True)
        require(next(reader, None) == expected, "EXPORT_TSV_HEADER_INVALID")
        for row in reader:
            require(len(row) == len(expected) and count < DAY_CAP + 1, "EXPORT_TSV_BOUNDS_INVALID")
            value = dict(zip(expected, row))
            if expected == TRANSFER:
                require(value["frommember"] in members and value["tomember"] in members
                        and member in [value["frommember"], value["tomember"]], "EXPORT_TSV_SCOPE_INVALID")
            elif expected == OUTBOX:
                # Extract only: do NOT replace the canonical typed decoder with this JSON shape inspection.
                payload = private.decode(value["payload_json"])
                require(isinstance(payload, dict) and payload.get("frommember") in members and payload.get("tomember") in members
                        and member in [payload.get("frommember"), payload.get("tomember")], "EXPORT_TSV_SCOPE_INVALID")
            count += 1
    require(expected != SCOPE or count == 1, "EXPORT_REGISTERED_SCOPE_UNAVAILABLE")
    return count


def run_day(psql, directory, connection, sql, prior_bytes):
    private.publish(directory, "export.sql", sql)
    env = {"PATH": os.defpath, "LC_ALL": "C", "PGCLIENTENCODING": "UTF8", "PGCONNECT_TIMEOUT": "5", "PGAPPNAME": "lmps-readonly-tsv",
           "PGOPTIONS": "-c default_transaction_read_only=on -c statement_timeout=5000 -c lock_timeout=1000",
           "PGPASSFILE": str(directory / "no-password-file"), "PGSYSCONFDIR": str(directory), **connection}
    # Windows is only supported for the explicit loopback verification adapter, not an operator claim.
    if os.name == "nt":
        env["SystemRoot"] = os.environ["SystemRoot"]
    with (directory / "psql.stdout").open("xb") as out, (directory / "psql.stderr").open("xb") as err:
        process = subprocess.Popen([psql, "-X", "-w", "-q", "-v", "ON_ERROR_STOP=1", "-f", str(directory / "export.sql")],
                                   env=env, stdin=subprocess.DEVNULL, stdout=out, stderr=err)
        started = time.monotonic()
        try:
            while True:
                sizes = [p.stat().st_size for p in directory.iterdir() if p.is_file()]
                require(max(sizes, default=0) <= FILE_CAP and prior_bytes + sum(sizes) <= TOTAL_CAP, "EXPORT_BYTE_LIMIT")
                require(time.monotonic() - started <= 25, "EXPORT_DAY_TIMEOUT")
                if process.poll() is not None:
                    require(process.returncode == 0, "EXPORT_READ_OR_REGISTERED_SCOPE_FAILED")
                    break
                time.sleep(0.05)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default="/home/admin/fraud_observation")
    parser.add_argument("--member", required=True, help="One member already in the exact registered configuration")
    parser.add_argument("--end-date", help="Exclusive Laos calendar date; default today, 30 completed days")
    parser.add_argument("--local-synthetic", action="store_true", help="Existing synthetic config on literal loopback only")
    args = parser.parse_args()
    require(os.name == "posix", "EXPORT_POSIX_PRIVATE_FILES_REQUIRED")
    os.umask(0o077)
    root = Path(args.root)
    root_info = root.lstat()
    require(root.is_absolute() and stat.S_ISDIR(root_info.st_mode) and not root_info.st_mode & 0o077
            and re.fullmatch(r"/[A-Za-z0-9_./-]+", root.as_posix()), "EXPORT_PRIVATE_ABSOLUTE_ROOT_REQUIRED")
    # Validate the existing private parent too; never resolve away an input symlink.
    config = root / "private" / "intake.json"
    c, fingerprints, connection, config_sha = settings(config, root / "admin.env", args.member, args.local_synthetic)
    lao_today = dt.datetime.now(dt.timezone(dt.timedelta(hours=7))).date()
    end = dt.date.fromisoformat(args.end_date) if args.end_date else lao_today
    require(end <= lao_today and end >= lao_today - dt.timedelta(days=60), "EXPORT_DATE_INVALID")
    psql = shutil.which("psql", path=os.defpath)
    require(psql is not None, "EXPORT_EXISTING_PSQL_REQUIRED")
    digests = private.decode((HERE / "review-tsv-witnesses.json").read_bytes())
    require(set(digests) == {"producer", "intake", "typed"}
            and all(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) for value in digests.values())
            and digests["producer"] == private.PRODUCER, "EXPORT_PRODUCER_WITNESS_INVALID")
    # All generated data is new and private; existing config/key ownership/permissions are untouched.
    output = Path(tempfile.mkdtemp(prefix="review-tsv30.", dir=root))
    report = {"contract": "lmps-private-review-tsv-v1", "state": "RUNNING", "days": [], "configurationSha256": config_sha,
              "eventClock": "txtime and requesttime source wall UTC+7; txtime selects half-open windows",
              "startDateLao": str(end - dt.timedelta(days=DAYS)), "endDateLaoExclusive": str(end),
              "selection": "BOTH_MEMBERS_REGISTERED_AND_SELECTED_MEMBER_ON_EITHER_SIDE; SOURCE_TIME_PER_DAY_ASCENDING_PREFIX",
              "dailyRowCapPlusLookaheadPerTable": DAY_CAP + 1, "fileByteCap": FILE_CAP, "totalByteCap": TOTAL_CAP,
              "coverage": "UNVERIFIED_MIRROR_RETENTION_ARCHIVES_LATE_REVISIONS_AND_CANONICAL_ADMISSION",
              "crossDaySnapshot": "DIFFERENT_SNAPSHOT_PER_DAY; NOT_A_POINT_IN_TIME_30_DAY_SNAPSHOT",
              "amountBand": {"currency": "LAK", "ownerAnalyticalMinimum": "1000", "ownerAnalyticalMaximum": "200000000", "filterApplied": False, "sourceUnitApproval": "UNAVAILABLE"},
              "policy": "NONE", "financialOutcome": "UNKNOWN", "scoringEnabled": False, "dispatchEnabled": False, "blockingEnabled": False}
    private.publish(output, "request.json", private.json_bytes(report))
    print("PRIVATE_EXPORT_STARTED " + str(output), flush=True)
    try:
        for index in range(DAYS):
            # Reject private input drift before each new connection; do not renew or widen scope.
            current = settings(config, root / "admin.env", args.member, args.local_synthetic)
            require(current == (c, fingerprints, connection, config_sha), "EXPORT_PRIVATE_INPUT_DRIFT")
            date = end - dt.timedelta(days=DAYS - index)
            start = dt.datetime.combine(date, dt.time())
            if index == 0:
                start -= dt.timedelta(seconds=300)
            finish = dt.datetime.combine(date + dt.timedelta(days=1), dt.time())
            directory = output / str(date)
            directory.mkdir(mode=0o700)
            prior_bytes = sum(p.stat().st_size for p in output.rglob("*") if p.is_file())
            run_day(psql, directory, connection, day_sql(directory, c, fingerprints, digests, args.member, start, finish), prior_bytes)
            rows, hashes = {}, {}
            for name, header in [("scope", SCOPE), ("transfer", TRANSFER), ("outbox", OUTBOX)]:
                partial = directory / (name + ".tsv.partial")
                rows[name] = verify_tsv(partial, header, args.member, c["members"])
                final = directory / (name + ".tsv")
                with partial.open("r+b") as stream:
                    os.fsync(stream.fileno())
                os.link(partial, final)
                hashes[name + ".tsv"] = digest_file(final)
            day = {"dateLao": str(date), "sourceFromWallInclusive": start.isoformat(), "sourceToWallExclusive": finish.isoformat(),
                   "rows": rows, "truncated": any(rows[n] == DAY_CAP + 1 for n in ["transfer", "outbox"]), "sha256": hashes}
            private.publish(directory, "day.json", private.json_bytes(day))
            report["days"].append(day)
            print("DAY_VERIFIED " + str(date) + " truncated=" + str(day["truncated"]).lower(), flush=True)
        report["state"] = "EXPORTED_BOUNDED_SAMPLE" if any(d["truncated"] for d in report["days"]) else "EXPORTED_SELECTED_WINDOW_RETENTION_UNVERIFIED"
        private.publish(output, "manifest.json", private.json_bytes(report))
        print("PRIVATE_EXPORT_FINISHED " + report["state"] + " " + str(output))
    except BaseException:
        report["state"] = "FAILED_RETAIN_ALL_PARTIALS_NOT_ANALYSIS_READY"
        private.publish(output, "failure.json", private.json_bytes(report))
        print("PRIVATE_EXPORT_FAILED_RETAIN_EVIDENCE " + str(output), flush=True)
        raise


if __name__ == "__main__":
    try:
        main()
    except BaseException:
        print("READONLY_TSV_EXPORT_UNAVAILABLE_REVIEW_PRIVATE_EVIDENCE", file=sys.stderr)
        sys.exit(1)
