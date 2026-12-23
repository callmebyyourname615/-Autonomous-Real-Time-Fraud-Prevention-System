#!/usr/bin/env python3
"""Private bounded MariaDB TSV export; source extraction never admits rows to fraud evaluation."""
import argparse
import csv
import datetime as dt
import getpass
import importlib.util
import io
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
import warnings

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("review_pg", HERE / "export-review-tsv.py")
pg = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pg)
private = pg.private
require = private.require
TABLES = ["transfer", "transfer_hist", "inquiry", "inquiry_hist"]


def source_settings():
    # Reuse the approved endpoint metadata; the owner enters the database password separately.
    docker = shutil.which("docker", path=os.defpath)
    require(docker is not None, "MARIA_EXISTING_SYNC_TRANSPORT_REQUIRED")
    result = subprocess.run([docker, "exec", "eslip-sync-worker", "printenv", "SOURCE_DB_HOST", "SOURCE_DB_PORT",
                             "SOURCE_DB_USER", "SOURCE_DB_NAME"], capture_output=True, timeout=8)
    require(result.returncode == 0 and len(result.stdout) <= 65536, "MARIA_SOURCE_SETTINGS_UNAVAILABLE")
    values = result.stdout.decode("utf-8").splitlines()
    require(len(values) == 4 and all(values) and all(not any(ch in value for ch in "\r\n\0") for value in values),
            "MARIA_SOURCE_SETTINGS_INVALID")
    host, port, user, database = values
    require(database == "lmps" and re.fullmatch(r"[A-Za-z0-9_.:-]+", host) and port.isdecimal()
            and 1 <= int(port) <= 65535 and re.fullmatch(r"[A-Za-z0-9_.-]+", user), "MARIA_SOURCE_ENDPOINT_INVALID")
    return {"host": host, "port": port, "user": user, "database": database}


def source_login(endpoint):
    require(sys.stdin.isatty(), "MARIA_INTERACTIVE_TTY_REQUIRED")
    user = input("MariaDB user [" + endpoint["user"] + "]: ").strip() or endpoint["user"]
    require(re.fullmatch(r"[A-Za-z0-9_.-]+", user) is not None, "MARIA_SOURCE_USER_INVALID")
    # Abort instead of getpass's echoing fallback when a secure terminal is unavailable.
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        password = getpass.getpass("MariaDB password: ")
    require(password and not any(ch in password for ch in "\r\n\0"), "MARIA_PASSWORD_INPUT_INVALID")
    return dict(endpoint, user=user, password=password)


def failure_code(error):
    value = str(error)
    return value if re.fullmatch(r"(?:MARIA|EXPORT|SENDER_INPUT)_[A-Z0-9_]{1,100}", value) else "MARIA_READONLY_TSV_UNAVAILABLE_REVIEW_PRIVATE_EVIDENCE"


def sql_header():
    return ("SET SESSION max_statement_time=5; SET SESSION lock_wait_timeout=1; "
            "SET SESSION innodb_lock_wait_timeout=1; SET SESSION time_zone='+07:00'; "
            "SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ; "
            "START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY;\n")


def member_hex(value):
    return "0x" + value.encode("utf-8").hex()


def check_budget(root, additional_bytes=0):
    sizes = [p.stat().st_size for p in root.rglob("*") if p.is_file()]
    require(max(sizes, default=0) <= pg.FILE_CAP and sum(sizes) + additional_bytes <= pg.TOTAL_CAP, "MARIA_EXPORT_BYTE_LIMIT")


def select_sql(table, contract, members, member, start, end, max_rows=pg.DAY_CAP + 1):
    require(table in TABLES, "MARIA_TABLE_INVALID")
    require(type(max_rows) is int and 1 <= max_rows <= pg.DAY_CAP + 1, "MARIA_QUERY_ROW_LIMIT_INVALID")
    fields = list(contract["columns"])
    require(all(re.fullmatch(r"[a-z][a-z0-9_]{0,63}", name) for name in fields), "MARIA_COLUMN_INVALID")
    clock = contract["clock"]
    require(clock in ["txtime", "requesttime"], "MARIA_CLOCK_INVALID")
    pairs = ",".join(member_hex(m) for m in members)
    values = ",".join("'" + name + "',CAST(`" + name + "` AS CHAR CHARACTER SET utf8mb4)" for name in fields)
    return (f"SELECT JSON_OBJECT('source_table','{table}','values',JSON_OBJECT({values})) FROM `{table}` "
            f"WHERE `{clock}`>='{start.isoformat(sep=' ')}' AND `{clock}`<'{end.isoformat(sep=' ')}' "
            f"AND BINARY `frommember` IN ({pairs}) AND BINARY `tomember` IN ({pairs}) "
            f"AND (BINARY `frommember`={member_hex(member)} OR BINARY `tomember`={member_hex(member)}) "
            f"ORDER BY `{clock}`,`id`,`requesttime` LIMIT {max_rows}")


def run_source(client, source, directory, name, sql, total_root, headers=False):
    private.publish(directory, name + ".sql", sql.encode("utf-8"))
    partial = directory / (name + ".source.partial")
    env = {"PATH": os.defpath, "LC_ALL": "C", "MYSQL_PWD": source["password"], "MYSQL_HISTFILE": os.devnull}
    # Keep the existing client TLS defaults; never add skip-ssl or manufacture a CA/profile.
    if os.name == "nt":
        env["SystemRoot"] = os.environ["SystemRoot"]
    args = [client, "--protocol=TCP", "--connect-timeout=5", "--batch", "--raw", "--quick", "--binary-mode",
            "--skip-reconnect", "--skip-force", "--local-infile=0", "--init-command=SET SESSION max_statement_time=5", "--default-character-set=utf8mb4",
            "--host=" + source["host"], "--port=" + source["port"], "--user=" + source["user"],
            "--database=" + source["database"], "--column-names" if headers else "--skip-column-names"]
    with (directory / (name + ".sql")).open("rb") as inp, partial.open("xb") as out, (directory / (name + ".stderr")).open("xb") as err:
        process = subprocess.Popen(args, env=env, stdin=inp, stdout=out, stderr=err)
        started = time.monotonic()
        try:
            while True:
                check_budget(total_root)
                require(time.monotonic() - started <= 12, "MARIA_CLIENT_TIMEOUT")
                if process.poll() is not None:
                    require(process.returncode == 0, "MARIA_READ_ONLY_QUERY_FAILED")
                    break
                time.sleep(0.05)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)
    return partial


def registered_scope(psql, directory, c, fingerprints, connection, digests):
    directory.mkdir(mode=0o700)
    bound = pg.scope_query(c, fingerprints, digests)
    query = ("SELECT id AS configuration,transaction_timestamp()::text AS snapshot_at_utc,"
             "pg_postmaster_start_time()::text AS database_started_at_utc,pg_current_snapshot()::text AS database_snapshot,"
             "expires_at::text AS scope_expires_at_utc FROM (" + bound + ") b")
    output = directory / "scope.tsv.partial"
    with output.open("xb"):
        pass
    sql = ("\\set ON_ERROR_STOP on\nBEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;\n"
           "SET LOCAL statement_timeout='5s'; SET LOCAL lock_timeout='1s'; SET LOCAL standard_conforming_strings=on; SET LOCAL timezone='UTC';\n"
           f"\\copy ({' '.join(query.splitlines())}) TO {pg.literal(output.as_posix())} WITH (FORMAT csv, DELIMITER E'\\t', HEADER true, NULL '\\N', FORCE_QUOTE *)\nROLLBACK;\n")
    pg.run_day(psql, directory, connection, sql.encode(), 0)
    require(pg.verify_tsv(output, pg.SCOPE, "", []) == 1, "MARIA_REGISTERED_SCOPE_UNAVAILABLE")
    with output.open(encoding="utf-8", newline="") as stream:
        return dict(next(csv.DictReader(stream, delimiter="\t")))


def inspect_source(client, source, directory, contract, output):
    names = "'transfer','transfer_hist','inquiry','inquiry_hist'"
    sql = sql_header() + f"""SELECT JSON_OBJECT('kind','server','version',VERSION(),'database',DATABASE(),
 'sessionTimeZone',@@session.time_zone,'globalTimeZone',@@global.time_zone,'localNow',NOW(6),'utcNow',UTC_TIMESTAMP(6));
 SELECT JSON_OBJECT('kind','table','table',TABLE_NAME,'engine',ENGINE) FROM information_schema.TABLES
 WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ({names}) ORDER BY TABLE_NAME;
 SELECT JSON_OBJECT('kind','column','table',TABLE_NAME,'name',COLUMN_NAME,'type',COLUMN_TYPE,'charset',CHARACTER_SET_NAME)
 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ({names}) ORDER BY TABLE_NAME,ORDINAL_POSITION LIMIT 201;
 SELECT JSON_OBJECT('kind','index','table',TABLE_NAME,'name',INDEX_NAME,'column',COLUMN_NAME,'position',SEQ_IN_INDEX)
 FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ({names}) ORDER BY TABLE_NAME,INDEX_NAME,SEQ_IN_INDEX LIMIT 201;
 ROLLBACK;
"""
    path = run_source(client, source, directory, "schema", sql, output)
    tables, columns, indexes, server = {}, {}, {}, None
    lines = private.private_read(path, 256 * 1024).splitlines()
    require(len(lines) <= 410, "MARIA_SCHEMA_BOUNDS_INVALID")
    for line in lines:
        value = private.decode(line)
        kind = value.get("kind")
        if kind == "server":
            require(server is None and "MariaDB" in value["version"] and value["database"] == contract["database"], "MARIA_SOURCE_SERVER_INVALID")
            server = value
        elif kind == "table":
            tables[value["table"]] = value["engine"]
        elif kind == "column":
            columns.setdefault(value["table"], {})[value["name"]] = value
        elif kind == "index":
            indexes.setdefault(value["table"], {}).setdefault(value["name"], {})[int(value["position"])] = value["column"]
        else:
            require(False, "MARIA_SCHEMA_RESULT_INVALID")
    require(server is not None and set(tables) == set(TABLES), "MARIA_REQUIRED_TABLE_UNAVAILABLE")
    for table, expected in contract["tables"].items():
        require(tables.get(table) == "InnoDB", "MARIA_TRANSACTIONAL_SOURCE_REQUIRED")
        actual = columns.get(table, {})
        for name, type_name in expected["columns"].items():
            require(name in actual and actual[name]["type"].lower() == type_name.lower(), "MARIA_REVIEWED_COLUMN_CONTRACT_MISMATCH")
            if name in ["frommember", "fromaccount", "tomember"]:
                require(actual[name]["charset"] == "utf8mb4", "MARIA_IDENTITY_ENCODING_UNAVAILABLE")
        pk = indexes.get(table, {}).get("PRIMARY", {})
        require([pk[i] for i in sorted(pk)] == expected["primaryKey"], "MARIA_REVIEWED_PRIMARY_KEY_MISMATCH")
        require(any(fields.get(1) == expected["clock"] for fields in indexes[table].values()), "MARIA_EXISTING_CLOCK_ACCESS_PATH_REQUIRED")
    return server


def plan_review(client, source, directory, table, query, output):
    path = run_source(client, source, directory, table + ".plan", sql_header() + "EXPLAIN " + query + ";\nROLLBACK;\n", output, headers=True)
    with path.open(encoding="utf-8", newline="") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    require(1 <= len(rows) <= 8 and all(row.get("type") in ["range", "ref", "const", "system"]
            and row.get("key") not in [None, "NULL", ""] and row.get("rows", "").isdecimal()
            and int(row["rows"]) <= 100000 for row in rows), "MARIA_ACCESS_PLAN_REVIEW_REQUIRED")


def publish_table(path, directory, table, expected, members, member):
    columns = list(expected["columns"])
    output = io.StringIO(newline="")
    writer = csv.writer(output, delimiter="\t", lineterminator="\n", quoting=csv.QUOTE_ALL)
    writer.writerow(["source_table", *columns, "null_fields_json"])
    count, available = 0, {name: 0 for name in columns}
    with path.open("rb") as stream:
        for line in stream:
            require(len(line) <= 131072 and count < pg.DAY_CAP + 1, "MARIA_EXPORT_ROW_BOUNDS_INVALID")
            value = private.decode(line)
            require(set(value) == {"source_table", "values"} and value["source_table"] == table, "MARIA_EXPORT_ENVELOPE_INVALID")
            row = value["values"]
            require(isinstance(row, dict) and set(row) == set(columns) and all(v is None or isinstance(v, str) for v in row.values()), "MARIA_EXPORT_FIELD_SHAPE_INVALID")
            require(row["frommember"] in members and row["tomember"] in members
                    and member in [row["frommember"], row["tomember"]], "MARIA_EXPORT_MEMBER_SCOPE_INVALID")
            nulls = [name for name in columns if row[name] is None]
            writer.writerow([table, *["\\N" if row[name] is None else row[name] for name in columns], json.dumps(nulls, separators=(",", ":"))])
            for name in columns:
                available[name] += row[name] is not None and row[name] != ""
            count += 1
    encoded = output.getvalue().encode("utf-8")
    require(len(encoded) <= pg.FILE_CAP, "MARIA_TSV_BYTE_LIMIT")
    private.publish(directory, table + ".tsv", encoded)
    return {"rows": count, "truncated": count == pg.DAY_CAP + 1, "sha256": private.sha(encoded), "nonEmptyFields": available}


def collect_source_day(client, source, psql, directory, c, fingerprints, connection, digests, contract, member, start, finish, output):
    pending, snapshots = [(start, finish)], []
    counts, handles = {table: 0 for table in TABLES}, {}
    attempts = 0
    try:
        for table in TABLES:
            handles[table] = (directory / (table + ".ndjson.partial")).open("xb")
        while pending and any(count < pg.DAY_CAP + 1 for count in counts.values()):
            lower, upper = pending.pop()
            attempts += 1
            require(attempts <= 255, "MARIA_DAY_WINDOW_BUDGET_REVIEW_REQUIRED")
            window = directory / ("window-%03d" % attempts)
            window.mkdir(mode=0o700)
            active = [table for table in TABLES if counts[table] < pg.DAY_CAP + 1]
            queries = {table: select_sql(table, contract["tables"][table], c["members"],
                                        member, lower, upper, pg.DAY_CAP + 1 - counts[table]) for table in active}
            try:
                for table, query in queries.items():
                    plan_review(client, source, window, table, query, output)
            except ValueError as error:
                if str(error) != "MARIA_ACCESS_PLAN_REVIEW_REQUIRED":
                    raise
                seconds = int((upper - lower).total_seconds())
                require(seconds >= 2, "MARIA_ACCESS_PLAN_REVIEW_REQUIRED")
                middle = lower + dt.timedelta(seconds=seconds // 2)
                pending.extend([(middle, upper), (lower, middle)])
                continue
            registered_scope(psql, window / "scope-before", c, fingerprints, connection, digests)
            sql = sql_header() + "SELECT JSON_OBJECT('kind','source-snapshot','utcNow',UTC_TIMESTAMP(6),'localNow',NOW(6),'sessionTimeZone',@@session.time_zone);\n"
            sql += "\n".join(query + ";" for query in queries.values()) + "\nROLLBACK;\n"
            rows_file = run_source(client, source, window, "rows", sql, output)
            snapshot = None
            with rows_file.open("rb") as stream:
                for line in stream:
                    require(len(line) <= 131072, "MARIA_EXPORT_ROW_BOUNDS_INVALID")
                    value = private.decode(line)
                    if value.get("kind") == "source-snapshot":
                        require(snapshot is None and set(value) == {"kind", "utcNow", "localNow", "sessionTimeZone"}
                                and value["sessionTimeZone"] == "+07:00", "MARIA_SNAPSHOT_METADATA_INVALID")
                        snapshot = value
                        continue
                    table = value.get("source_table")
                    require(table in active and counts[table] < pg.DAY_CAP + 1, "MARIA_EXPORT_ROW_BOUNDS_INVALID")
                    row = value.get("values")
                    require(isinstance(row, dict) and set(row) == set(contract["tables"][table]["columns"])
                            and all(v is None or isinstance(v, str) for v in row.values()), "MARIA_EXPORT_FIELD_SHAPE_INVALID")
                    require(row["frommember"] in c["members"] and row["tomember"] in c["members"]
                            and member in [row["frommember"], row["tomember"]], "MARIA_EXPORT_MEMBER_SCOPE_INVALID")
                    try:
                        clock = dt.datetime.fromisoformat(row[contract["tables"][table]["clock"]])
                    except (ValueError, TypeError):
                        raise ValueError("MARIA_EXPORT_CLOCK_RANGE_INVALID") from None
                    require(clock.tzinfo is None and lower <= clock < upper, "MARIA_EXPORT_CLOCK_RANGE_INVALID")
                    handles[table].write(line)
                    counts[table] += 1
            require(snapshot is not None, "MARIA_SNAPSHOT_METADATA_UNAVAILABLE")
            for handle in handles.values():
                handle.flush()
                os.fsync(handle.fileno())
            check_budget(output)
            registered_scope(psql, window / "scope-after", c, fingerprints, connection, digests)
            evidence = {"fromWallInclusive": str(lower), "toWallExclusive": str(upper), "sourceSnapshot": snapshot,
                        "selectedTables": active, "cumulativeRows": dict(counts)}
            private.publish(window, "window.json", private.json_bytes(evidence))
            snapshots.append(evidence)
            print("MARIA_WINDOW_VERIFIED " + str(lower) + " -> " + str(upper), flush=True)
        return {"snapshots": snapshots, "planWindows": attempts, "remainingWindowsAtCap": len(pending),
                "perTableDailyCapReached": {table: counts[table] == pg.DAY_CAP + 1 for table in TABLES}}
    finally:
        for handle in handles.values():
            handle.close()


def safe_summary(report, contract):
    tables = {}
    for table in TABLES:
        columns = list(contract["tables"][table]["columns"])
        tables[table] = {"capturedRows": sum(d["tables"][table]["rows"] for d in report["days"]),
                         "emptyDates": [d["dateLao"] for d in report["days"] if not d["tables"][table]["rows"]],
                         "truncatedDates": [d["dateLao"] for d in report["days"] if d["tables"][table]["truncated"]],
                         "nonEmptyFields": {name: sum(d["tables"][table]["nonEmptyFields"][name] for d in report["days"]) for name in columns},
                         "columns": columns}
    return {"state": report["state"], "completedDays": len(report["days"]), "coverage": report["coverage"], "policy": "NONE",
            "tables": tables, "financialOutcome": "UNKNOWN", "sourceAmountUnitApproval": "UNAVAILABLE",
            "fraudAccuracy": "UNAVAILABLE_NO_LABELS", "receiverAccountMapping": "UNAVAILABLE",
            "scoringEnabled": False, "dispatchEnabled": False, "blockingEnabled": False, "productionReady": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default="/home/admin/fraud_observation")
    parser.add_argument("--member", required=True)
    parser.add_argument("--end-date", help="Exclusive UTC+7 date, default today; always30 completed days")
    parser.add_argument("--local-synthetic", action="store_true")
    args = parser.parse_args()
    require(os.name == "posix", "MARIA_POSIX_PRIVATE_FILES_REQUIRED")
    os.umask(0o077)
    root = Path(args.root)
    require(root.is_absolute() and stat.S_ISDIR(root.lstat().st_mode) and not root.lstat().st_mode & 0o077
            and re.fullmatch(r"/[A-Za-z0-9_./-]+", root.as_posix()), "MARIA_PRIVATE_ROOT_REQUIRED")
    c, fingerprints, connection, config_sha = pg.settings(root / "private/intake.json", root / "admin.env", args.member, args.local_synthetic)
    contract = private.decode((HERE / "review-mariadb-schema.json").read_bytes())
    require(contract["contract"] == "lmps-reviewed-mariadb-export-schema-v1" and contract["database"] == "lmps"
            and set(contract["tables"]) == set(TABLES), "MARIA_REVIEWED_SCHEMA_REQUIRED")
    digests = private.decode((HERE / "review-tsv-witnesses.json").read_bytes())
    require(digests.get("producer") == private.PRODUCER, "MARIA_CORE_SCHEMA_WITNESS_INVALID")
    today = dt.datetime.now(dt.timezone(dt.timedelta(hours=7))).date()
    end = dt.date.fromisoformat(args.end_date) if args.end_date else today
    require(today - dt.timedelta(days=60) <= end <= today, "MARIA_DATE_INVALID")
    psql, client = shutil.which("psql", path=os.defpath), shutil.which("mariadb", path=os.defpath) or shutil.which("mysql", path=os.defpath)
    require(psql is not None and client is not None, "MARIA_EXISTING_DATABASE_CLIENTS_REQUIRED")
    endpoint = source_settings()
    output = Path(tempfile.mkdtemp(prefix="mariadb-review30.", dir=root))
    report = {"contract": "lmps-private-mariadb-review-tsv-v1", "state": "RUNNING", "days": [], "selectedMember": args.member,
              "configurationFileSha256": config_sha, "sourceSchemaSha256": contract["ownerSchemaSha256"],
              "startDateLao": str(end - dt.timedelta(days=30)), "endDateLaoExclusive": str(end),
              "ownerReportedSourceAvailability": "OWNER_STATES_DATA_EXISTS_100_PERCENT; EXTRACTION_MEASURED_SEPARATELY",
              "coverage": "UNVERIFIED_RETENTION_ARCHIVES_LATE_UPDATES_AND_TRUNCATION; NO_CROSS_DATABASE_ATOMIC_SNAPSHOT",
              "sourceRowIdentity": "source_table+id+requesttime; txtime ALSO_RETAINED; NOT_ECONOMIC_ATTEMPT_IDENTITY",
              "clocks": "TRANSFER_txtime_UTC+7; INQUIRY_CAPTURE_requesttime_UTC+7; SOURCE_DATETIME_VALUES_UNCHANGED",
              "sourceHistory": "CURRENT_AND_HIST_SEPARATE; OVERLAP_AND_ARCHIVE_SEMANTICS_UNVERIFIED; NO_ROW_DEDUPLICATION",
              "sourceSnapshots": "ONE_CONSISTENT_SNAPSHOT_PER_ACCEPTED_TIME_SLICE; DIFFERENT_SLICES_NOT_ATOMIC",
              "adaptiveWindows": "BINARY_HALF_OPEN_CLOCK_SPLIT_ON_REJECTED_PLAN; MAX255_PLAN_WINDOWS_PER_DAY; MIN1SECOND",
              "authentication": "OWNER_INTERACTIVE_DATABASE_PASSWORD_ONCE; NO_SERVICE_PASSWORD_READ_OR_PERSISTED",
              "policy": "NONE", "sourceAmountUnitApproval": "UNAVAILABLE", "ownerAnalysisBandLAK": ["1000", "200000000"],
              "amountFilterApplied": False, "financialOutcome": "UNKNOWN", "receiverAccountMapping": "UNAVAILABLE",
              "rowCapPlusLookaheadPerTableDay": pg.DAY_CAP + 1, "scoringEnabled": False, "dispatchEnabled": False, "blockingEnabled": False, "productionReady": False}
    private.publish(output, "request.json", private.json_bytes(report))
    print("MARIA_PRIVATE_EXPORT_STARTED " + str(output), flush=True)
    try:
        report["registeredScope"] = registered_scope(psql, output / "scope-start", c, fingerprints, connection, digests)
        source = source_login(endpoint)
        schema_dir = output / "metadata"
        schema_dir.mkdir(mode=0o700)
        report["sourceSession"] = inspect_source(client, source, schema_dir, contract, output)
        for index in range(30):
            require(pg.settings(root / "private/intake.json", root / "admin.env", args.member, args.local_synthetic)
                    == (c, fingerprints, connection, config_sha) and source_settings() == endpoint, "MARIA_PRIVATE_INPUT_DRIFT")
            date = end - dt.timedelta(days=30 - index)
            directory = output / str(date)
            directory.mkdir(mode=0o700)
            registered_scope(psql, directory / "scope-before", c, fingerprints, connection, digests)
            start = dt.datetime.combine(date, dt.time()) - (dt.timedelta(seconds=300) if index == 0 else dt.timedelta())
            finish = dt.datetime.combine(date + dt.timedelta(days=1), dt.time())
            windows = collect_source_day(client, source, psql, directory, c, fingerprints, connection, digests,
                                         contract, args.member, start, finish, output)
            registered_scope(psql, directory / "scope-after", c, fingerprints, connection, digests)
            tables = {table: publish_table(directory / (table + ".ndjson.partial"), directory, table,
                                          contract["tables"][table], c["members"], args.member) for table in TABLES}
            day = {"dateLao": str(date), "fromWallInclusive": str(start), "toWallExclusive": str(finish),
                   "sourceSnapshot": None, "wholeDaySnapshot": "UNAVAILABLE_DIFFERENT_SLICE_SNAPSHOTS",
                   "adaptiveWindows": windows, "tables": tables}
            private.publish(directory, "day.json", private.json_bytes(day))
            check_budget(output)
            report["days"].append(day)
            print("MARIA_DAY_VERIFIED " + str(date) + " truncated=" + str(any(t["truncated"] for t in tables.values())).lower(), flush=True)
        report["state"] = "EXPORTED_BOUNDED_SAMPLE" if any(t["truncated"] for d in report["days"] for t in d["tables"].values()) else "EXPORTED_SELECTED_SOURCE_WINDOW_RETENTION_UNVERIFIED"
        safe = safe_summary(report, contract)
        manifest_bytes, safe_bytes = private.json_bytes(report), private.json_bytes(safe)
        check_budget(output, 2 * (len(manifest_bytes) + len(safe_bytes)))
        private.publish(output, "safe-summary.json", safe_bytes)
        private.publish(output, "manifest.json", manifest_bytes)
        print(json.dumps(safe, separators=(",", ":")))
        print("MARIA_PRIVATE_EXPORT_FINISHED " + str(output))
    except BaseException as error:
        report["state"] = "FAILED_RETAIN_ALL_PARTIALS_NOT_ANALYSIS_READY"
        report["failureCode"] = failure_code(error)
        private.publish(output, "failure.json", private.json_bytes(report))
        print("MARIA_EXPORT_FAILED_RETAIN_PRIVATE_EVIDENCE " + str(output), flush=True)
        raise


if __name__ == "__main__":
    try:
        main()
    except BaseException as error:
        print(failure_code(error), file=sys.stderr)
        sys.exit(1)
