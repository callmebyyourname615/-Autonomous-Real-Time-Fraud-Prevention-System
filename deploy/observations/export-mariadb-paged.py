#!/usr/bin/env python3
"""Private paged, resumable read-only 30-day MariaDB TSV export (fast paged v2).

Preserves all existing source/plan/scope/privacy guards while removing the
10k/day and 256MiB total caps via keyset (clock, id, requesttime) pagination,
per-page <=32MiB TSV receipts, O(1) incremental budget tracking, per-slice
plan/scope checks, and operator-supplied total output budget.
Source extraction never admits rows to fraud evaluation or activates rules.
"""
import argparse
import csv
import datetime as dt
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
_mr_spec = importlib.util.spec_from_file_location("review_maria", HERE / "export-mariadb-review.py")
mr = importlib.util.module_from_spec(_mr_spec)
_mr_spec.loader.exec_module(mr)
pg = mr.pg
private = mr.private
require = mr.require
TABLES = mr.TABLES

CONTRACT = "lmps-private-mariadb-paged-tsv-v1"
DEFAULT_PAGE_ROWS = 15000
MAX_PAGE_ROWS = 25000
DEFAULT_MAX_TOTAL_GB = 40.0
MAX_TSV_PAGE_BYTES = 30 * 1024 * 1024  # Keep safely under pg.FILE_CAP (32 MiB)
MAX_ADAPTIVE_WINDOWS_PER_TABLE_DAY = 2048
SCOPE_RECHECK_INTERVAL_SEC = 60.0
MIN_FREE_BYTES_PROD = 5 * 1024 * 1024 * 1024  # Leave >=5 GiB free headroom on server
MIN_FREE_BYTES_LOCAL = 64 * 1024 * 1024


class BudgetTracker:
    """O(1) incremental output budget tracker with inode-deduplicated daily sync."""

    def __init__(self, root: Path, max_total_bytes: int, min_free_bytes: int):
        self.root = root
        self.max_total_bytes = max_total_bytes
        self.min_free_bytes = min_free_bytes
        self.total_bytes = 0
        self._last_df_check = 0.0
        self.sync()

    def sync(self):
        seen_inodes = set()
        total = 0
        max_file = 0
        for p in self.root.rglob("*"):
            if p.is_file():
                st = p.lstat()
                inode = (st.st_dev, st.st_ino)
                if inode not in seen_inodes:
                    seen_inodes.add(inode)
                    total += st.st_size
                    if st.st_size > max_file:
                        max_file = st.st_size
        self.total_bytes = total
        require(max_file <= pg.FILE_CAP, "MARIA_TSV_BYTE_LIMIT")
        self.check(0, force_df=True)

    def add(self, nbytes: int):
        if nbytes > 0:
            self.total_bytes += nbytes

    def check(self, additional_bytes: int = 0, active_files=(), force_df: bool = False):
        active_total = 0
        for fp in active_files:
            try:
                sz = fp.lstat().st_size
            except FileNotFoundError:
                sz = 0
            require(sz <= pg.FILE_CAP, "MARIA_TSV_BYTE_LIMIT")
            active_total += sz
        require(self.total_bytes + active_total + additional_bytes <= self.max_total_bytes, "MARIA_EXPORT_BYTE_LIMIT")
        now = time.monotonic()
        if force_df or (now - self._last_df_check) >= 2.0:
            free = shutil.disk_usage(self.root).free
            require(free - active_total - additional_bytes >= self.min_free_bytes, "MARIA_DISK_HEADROOM_LIMIT")
            self._last_df_check = now


def keyset_tuple(row, clock_col):
    clock_val = row[clock_col]
    id_val = int(row["id"])
    req_val = row["requesttime"]
    require(isinstance(clock_val, str) and isinstance(req_val, str), "MARIA_KEYSET_FIELD_INVALID")
    return (clock_val, id_val, req_val)


def paged_select_sql(table, contract, members, member, start, end, page_rows, cursor=None):
    require(table in TABLES, "MARIA_TABLE_INVALID")
    require(type(page_rows) is int and 1 <= page_rows <= MAX_PAGE_ROWS, "MARIA_QUERY_ROW_LIMIT_INVALID")
    fields = list(contract["columns"])
    require(all(re.fullmatch(r"[a-z][a-z0-9_]{0,63}", name) for name in fields), "MARIA_COLUMN_INVALID")
    clock = contract["clock"]
    require(clock in ["txtime", "requesttime"], "MARIA_CLOCK_INVALID")
    pairs = ",".join(mr.member_hex(m) for m in members)
    values = ",".join("'" + name + "',CAST(`" + name + "` AS CHAR CHARACTER SET utf8mb4)" for name in fields)
    where = [f"`{clock}`>='{start.isoformat(sep=' ')}'", f"`{clock}`<'{end.isoformat(sep=' ')}'"]
    if cursor is not None:
        c_clock, c_id, c_req = cursor
        require(re.fullmatch(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d{1,6})?", c_clock) is not None, "MARIA_CURSOR_INVALID")
        require(type(c_id) is int and c_id >= 0, "MARIA_CURSOR_INVALID")
        require(re.fullmatch(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d{1,6})?", c_req) is not None, "MARIA_CURSOR_INVALID")
        where.append(f"`{clock}`>='{c_clock}'")
        where.append(
            f"(`{clock}`>'{c_clock}' OR (`id`>{c_id} OR (`id`={c_id} AND `requesttime`>'{c_req}')))"
        )
    where.append(f"BINARY `frommember` IN ({pairs}) AND BINARY `tomember` IN ({pairs})")
    where.append(f"(BINARY `frommember`={mr.member_hex(member)} OR BINARY `tomember`={mr.member_hex(member)})")
    return (
        f"SELECT JSON_OBJECT('source_table','{table}','values',JSON_OBJECT({values})) FROM `{table}` "
        f"WHERE {' AND '.join(where)} ORDER BY `{clock}`,`id`,`requesttime` LIMIT {page_rows}"
    )


def run_paged_source(client, source, directory, name, sql, budget: BudgetTracker, headers=False):
    sql_path = directory / (name + ".sql")
    private.publish(directory, name + ".sql", sql.encode("utf-8"))
    partial = directory / (name + ".source.partial")
    stderr_path = directory / (name + ".stderr")
    env = {"PATH": os.defpath, "LC_ALL": "C", "MYSQL_PWD": source["password"], "MYSQL_HISTFILE": os.devnull}
    if os.name == "nt":
        env["SystemRoot"] = os.environ["SystemRoot"]
    args = [
        client, "--protocol=TCP", "--connect-timeout=5", "--batch", "--raw", "--quick", "--binary-mode",
        "--skip-reconnect", "--skip-force", "--local-infile=0",
        "--init-command=SET SESSION max_statement_time=5", "--default-character-set=utf8mb4",
        "--host=" + source["host"], "--port=" + source["port"], "--user=" + source["user"],
        "--database=" + source["database"], "--column-names" if headers else "--skip-column-names",
    ]
    with sql_path.open("rb") as inp, partial.open("xb") as out, stderr_path.open("xb") as err:
        process = subprocess.Popen(args, env=env, stdin=inp, stdout=out, stderr=err)
        started = time.monotonic()
        try:
            while True:
                budget.check(active_files=(partial, stderr_path))
                require(time.monotonic() - started <= 12, "MARIA_CLIENT_TIMEOUT")
                if process.poll() is not None:
                    require(process.returncode == 0, "MARIA_READ_ONLY_QUERY_FAILED")
                    break
                time.sleep(0.05)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)
    return partial, sql_path, stderr_path


def plan_review_paged(client, source, directory, name, query, budget: BudgetTracker):
    path, sql_p, err_p = run_paged_source(
        client, source, directory, name, mr.sql_header() + "EXPLAIN " + query + ";\nROLLBACK;\n",
        budget, headers=True,
    )
    with path.open(encoding="utf-8", newline="") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    require(
        1 <= len(rows) <= 8 and all(
            row.get("type") in ["range", "ref", "const", "system"]
            and row.get("key") not in [None, "NULL", ""]
            and row.get("rows", "").isdecimal()
            and int(row["rows"]) <= 100000
            for row in rows
        ),
        "MARIA_ACCESS_PLAN_REVIEW_REQUIRED",
    )
    return path, sql_p, err_p


def inspect_source_paged(client, source, directory, contract, budget: BudgetTracker):
    names = "'transfer','transfer_hist','inquiry','inquiry_hist'"
    sql = mr.sql_header() + f"""SELECT JSON_OBJECT('kind','server','version',VERSION(),'database',DATABASE(),
 'sessionTimeZone',@@session.time_zone,'globalTimeZone',@@global.time_zone,'localNow',NOW(6),'utcNow',UTC_TIMESTAMP(6));
 SELECT JSON_OBJECT('kind','table','table',TABLE_NAME,'engine',ENGINE) FROM information_schema.TABLES
 WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ({names}) ORDER BY TABLE_NAME;
 SELECT JSON_OBJECT('kind','column','table',TABLE_NAME,'name',COLUMN_NAME,'type',COLUMN_TYPE,'charset',CHARACTER_SET_NAME)
 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ({names}) ORDER BY TABLE_NAME,ORDINAL_POSITION LIMIT 201;
 SELECT JSON_OBJECT('kind','index','table',TABLE_NAME,'name',INDEX_NAME,'column',COLUMN_NAME,'position',SEQ_IN_INDEX)
 FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ({names}) ORDER BY TABLE_NAME,INDEX_NAME,SEQ_IN_INDEX LIMIT 201;
 ROLLBACK;
"""
    path, _, _ = run_paged_source(client, source, directory, "schema", sql, budget)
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


def publish_tsv_pages(rows_list, directory, table, expected, start_page_num, meta, budget: BudgetTracker):
    """Split validated rows into one or more <=30 MiB TSV files with durable receipts."""
    columns = list(expected["columns"])
    clock_col = expected["clock"]
    receipts = []
    page_num = start_page_num
    idx = 0
    while idx < len(rows_list):
        buf = io.StringIO(newline="")
        writer = csv.writer(buf, delimiter="\t", lineterminator="\n", quoting=csv.QUOTE_ALL)
        writer.writerow(["source_table", *columns, "null_fields_json"])
        count = 0
        available = {name: 0 for name in columns}
        first_key = None
        last_key = None
        approx_bytes = buf.tell()
        while idx < len(rows_list):
            row = rows_list[idx]
            nulls = [name for name in columns if row[name] is None]
            line_buf = io.StringIO(newline="")
            csv.writer(line_buf, delimiter="\t", lineterminator="\n", quoting=csv.QUOTE_ALL).writerow(
                [table, *["\\N" if row[name] is None else row[name] for name in columns], json.dumps(nulls, separators=(",", ":"))]
            )
            line_text = line_buf.getvalue()
            line_bytes = len(line_text.encode("utf-8"))
            if count > 0 and approx_bytes + line_bytes > MAX_TSV_PAGE_BYTES:
                break
            buf.write(line_text)
            approx_bytes += line_bytes
            for name in columns:
                available[name] += row[name] is not None and row[name] != ""
            key = keyset_tuple(row, clock_col)
            if first_key is None:
                first_key = key
            last_key = key
            count += 1
            idx += 1
        encoded = buf.getvalue().encode("utf-8")
        require(len(encoded) <= pg.FILE_CAP, "MARIA_TSV_BYTE_LIMIT")
        budget.check(len(encoded) + 4096)
        tsv_name = f"{table}.page-{page_num:04d}.tsv"
        receipt_name = f"{table}.page-{page_num:04d}.receipt.json"
        private.publish(directory, tsv_name, encoded)
        receipt = {
            "contract": CONTRACT,
            "table": table,
            "page": page_num,
            "file": tsv_name,
            "rows": count,
            "bytes": len(encoded),
            "sha256": private.sha(encoded),
            "firstKey": {"clock": first_key[0], "id": first_key[1], "requesttime": first_key[2]},
            "lastKey": {"clock": last_key[0], "id": last_key[1], "requesttime": last_key[2]},
            "fromWallInclusive": meta["fromWallInclusive"],
            "toWallExclusive": meta["toWallExclusive"],
            "sourceSnapshot": meta["sourceSnapshot"],
            "nonEmptyFields": available,
        }
        receipt_bytes = private.json_bytes(receipt)
        private.publish(directory, receipt_name, receipt_bytes)
        budget.add(len(encoded) + len(receipt_bytes))
        receipts.append(receipt)
        page_num += 1
    return receipts, page_num


def verify_existing_receipts(directory, table, columns):
    """Verify sequential published page receipts for resume without modifying existing evidence."""
    receipts = []
    page_num = 1
    prev_last = None
    while True:
        rpath = directory / f"{table}.page-{page_num:04d}.receipt.json"
        if not rpath.exists():
            break
        rec = private.decode(private.private_read(rpath, 256 * 1024))
        require(rec.get("contract") == CONTRACT and rec.get("table") == table and rec.get("page") == page_num, "MARIA_RESUME_RECEIPT_INVALID")
        tpath = directory / rec["file"]
        require(tpath.exists() and tpath.name == f"{table}.page-{page_num:04d}.tsv", "MARIA_RESUME_TSV_MISSING")
        data = private.private_read(tpath, pg.FILE_CAP)
        require(private.sha(data) == rec["sha256"] and len(data) == rec["bytes"], "MARIA_RESUME_CHECKSUM_MISMATCH")
        fk = (rec["firstKey"]["clock"], int(rec["firstKey"]["id"]), rec["firstKey"]["requesttime"])
        lk = (rec["lastKey"]["clock"], int(rec["lastKey"]["id"]), rec["lastKey"]["requesttime"])
        if prev_last is not None:
            require(fk > prev_last, "MARIA_RESUME_KEYSET_ORDER_INVALID")
        prev_last = lk
        require(set(rec.get("nonEmptyFields", {})) == set(columns), "MARIA_RESUME_FIELDS_INVALID")
        receipts.append(rec)
        page_num += 1
    orphan = sorted(directory.glob(f"{table}.page-*.receipt.json"))
    require(len(orphan) == len(receipts), "MARIA_RESUME_RECEIPT_GAP")
    return receipts, page_num, prev_last


def quarantine_interrupted_partials(directory):
    partials = [
        p for p in directory.iterdir()
        if (p.name.endswith(".partial") and not (directory / p.name[:-8]).exists())
        or p.name.startswith("work-")
    ]
    if not partials:
        return
    stash = directory / ("interrupted-" + dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(3))
    stash.mkdir(mode=0o700, exist_ok=True)
    for p in partials:
        shutil.move(str(p), str(stash / p.name))


def collect_table_day(
    client, source, psql, directory, c, fingerprints, connection, digests,
    contract, table, member, start, finish, budget: BudgetTracker, page_rows,
):
    expected = contract["tables"][table]
    columns = list(expected["columns"])
    clock_col = expected["clock"]
    done_path = directory / f"{table}.done.json"

    receipts, next_page, cursor = verify_existing_receipts(directory, table, columns)
    if done_path.exists():
        done = private.decode(private.private_read(done_path, 512 * 1024))
        require(done.get("table") == table and done.get("pages") == len(receipts), "MARIA_RESUME_DONE_MISMATCH")
        require([r["sha256"] for r in receipts] == done.get("pageSha256s"), "MARIA_RESUME_DONE_SHA_MISMATCH")
        return done

    effective_start = start
    if cursor is not None:
        cursor_dt = dt.datetime.fromisoformat(cursor[0])
        if cursor_dt > effective_start:
            effective_start = cursor_dt
        require(effective_start < finish, "MARIA_RESUME_CURSOR_OUT_OF_DAY")

    pending = [(effective_start, finish)]
    plan_windows = 0
    slice_snapshots = []
    work_seq = 0

    while pending:
        lower, upper = pending.pop()
        plan_windows += 1
        require(plan_windows <= MAX_ADAPTIVE_WINDOWS_PER_TABLE_DAY, "MARIA_DAY_WINDOW_BUDGET_REVIEW_REQUIRED")
        slice_cursor = cursor if (cursor is not None and dt.datetime.fromisoformat(cursor[0]) >= lower) else None
        probe_query = paged_select_sql(table, expected, c["members"], member, lower, upper, page_rows, slice_cursor)
        work_seq += 1
        wdir = directory / f"work-{table}-{work_seq:04d}"
        wdir.mkdir(mode=0o700)
        try:
            plan_review_paged(client, source, wdir, "plan", probe_query, budget)
        except ValueError as error:
            if str(error) != "MARIA_ACCESS_PLAN_REVIEW_REQUIRED":
                raise
            seconds = int((upper - lower).total_seconds())
            require(seconds >= 2, "MARIA_ACCESS_PLAN_REVIEW_REQUIRED")
            middle = lower + dt.timedelta(seconds=seconds // 2)
            shutil.rmtree(wdir)
            pending.extend([(middle, upper), (lower, middle)])
            continue

        # Verify Core scope at slice start and periodically during long slices (instead of 2x per page).
        mr.registered_scope(psql, wdir / "scope-before", c, fingerprints, connection, digests)
        last_scope_check = time.monotonic()

        slice_page_idx = 0
        keyset_plan_verified = slice_cursor is not None
        active_cursor = slice_cursor
        while True:
            slice_page_idx += 1
            query = paged_select_sql(table, expected, c["members"], member, lower, upper, page_rows, active_cursor)
            if active_cursor is not None and not keyset_plan_verified:
                # Verify once per slice that adding the keyset predicate preserves an indexed plan.
                plan_review_paged(client, source, wdir, "plan-keyset", query, budget)
                keyset_plan_verified = True

            if time.monotonic() - last_scope_check >= SCOPE_RECHECK_INTERVAL_SEC:
                mr.registered_scope(psql, wdir / f"scope-mid-p{slice_page_idx:04d}", c, fingerprints, connection, digests)
                last_scope_check = time.monotonic()

            sql = (
                mr.sql_header()
                + "SELECT JSON_OBJECT('kind','source-snapshot','utcNow',UTC_TIMESTAMP(6),'localNow',NOW(6),'sessionTimeZone',@@session.time_zone);\n"
                + query + ";\nROLLBACK;\n"
            )
            rows_file, sql_f, err_f = run_paged_source(client, source, wdir, f"rows-p{slice_page_idx:04d}", sql, budget)
            snapshot = None
            page_rows_data = []
            prev_key = cursor
            with rows_file.open("rb") as stream:
                for line in stream:
                    require(len(line) <= 131072, "MARIA_EXPORT_ROW_BOUNDS_INVALID")
                    value = private.decode(line)
                    if value.get("kind") == "source-snapshot":
                        require(
                            snapshot is None
                            and set(value) == {"kind", "utcNow", "localNow", "sessionTimeZone"}
                            and value["sessionTimeZone"] == "+07:00",
                            "MARIA_SNAPSHOT_METADATA_INVALID",
                        )
                        snapshot = value
                        continue
                    require(value.get("source_table") == table and len(page_rows_data) < page_rows, "MARIA_EXPORT_ROW_BOUNDS_INVALID")
                    row = value.get("values")
                    require(
                        isinstance(row, dict)
                        and set(row) == set(columns)
                        and all(v is None or isinstance(v, str) for v in row.values()),
                        "MARIA_EXPORT_FIELD_SHAPE_INVALID",
                    )
                    require(
                        row["frommember"] in c["members"]
                        and row["tomember"] in c["members"]
                        and member in [row["frommember"], row["tomember"]],
                        "MARIA_EXPORT_MEMBER_SCOPE_INVALID",
                    )
                    try:
                        clock_dt = dt.datetime.fromisoformat(row[clock_col])
                    except (ValueError, TypeError):
                        raise ValueError("MARIA_EXPORT_CLOCK_RANGE_INVALID") from None
                    require(clock_dt.tzinfo is None and lower <= clock_dt < upper, "MARIA_EXPORT_CLOCK_RANGE_INVALID")
                    k = keyset_tuple(row, clock_col)
                    if prev_key is not None:
                        require(k > prev_key, "MARIA_EXPORT_KEYSET_MONOTONICITY_INVALID")
                    prev_key = k
                    page_rows_data.append(row)
            require(snapshot is not None, "MARIA_SNAPSHOT_METADATA_UNAVAILABLE")

            # Verify Core scope after the final page of the slice (or if >60s elapsed) before publishing.
            is_last_page = len(page_rows_data) < page_rows
            if is_last_page or (time.monotonic() - last_scope_check >= SCOPE_RECHECK_INTERVAL_SEC):
                mr.registered_scope(psql, wdir / f"scope-after-p{slice_page_idx:04d}", c, fingerprints, connection, digests)
                last_scope_check = time.monotonic()

            if page_rows_data:
                meta = {"fromWallInclusive": str(lower), "toWallExclusive": str(upper), "sourceSnapshot": snapshot}
                new_receipts, next_page = publish_tsv_pages(
                    page_rows_data, directory, table, expected, next_page, meta, budget
                )
                receipts.extend(new_receipts)
                cursor = prev_key
                active_cursor = prev_key

            # Remove transient raw page transport only after verified TSV + receipt are durably fsync'd.
            for tmpf in (rows_file, sql_f, err_f, wdir / (sql_f.name + ".partial")):
                try:
                    tmpf.unlink()
                except FileNotFoundError:
                    pass

            slice_snapshots.append({
                "fromWallInclusive": str(lower),
                "toWallExclusive": str(upper),
                "pageIndexInSlice": slice_page_idx,
                "rows": len(page_rows_data),
                "sourceSnapshot": snapshot,
            })
            if is_last_page:
                break

        shutil.rmtree(wdir)
        budget.check()

    total_rows = sum(r["rows"] for r in receipts)
    total_bytes = sum(r["bytes"] for r in receipts)
    non_empty = {name: sum(r["nonEmptyFields"][name] for r in receipts) for name in columns}
    done = {
        "contract": CONTRACT,
        "table": table,
        "rows": total_rows,
        "pages": len(receipts),
        "tsvBytes": total_bytes,
        "truncated": False,
        "planWindows": plan_windows,
        "pageFiles": [r["file"] for r in receipts],
        "pageSha256s": [r["sha256"] for r in receipts],
        "nonEmptyFields": non_empty,
        "snapshotCount": len(slice_snapshots),
    }
    done_bytes = private.json_bytes(done)
    private.publish(directory, f"{table}.done.json", done_bytes)
    budget.add(len(done_bytes))
    print(f"MARIA_TABLE_VERIFIED {directory.name} {table} rows={total_rows} pages={len(receipts)}", flush=True)
    return done


def safe_summary(report, contract):
    tables = {}
    for table in TABLES:
        columns = list(contract["tables"][table]["columns"])
        tables[table] = {
            "capturedRows": sum(d["tables"][table]["rows"] for d in report["days"]),
            "totalPages": sum(d["tables"][table]["pages"] for d in report["days"]),
            "totalTsvBytes": sum(d["tables"][table]["tsvBytes"] for d in report["days"]),
            "emptyDates": [d["dateLao"] for d in report["days"] if not d["tables"][table]["rows"]],
            "truncatedDates": [d["dateLao"] for d in report["days"] if d["tables"][table]["truncated"]],
            "nonEmptyFields": {
                name: sum(d["tables"][table]["nonEmptyFields"][name] for d in report["days"]) for name in columns
            },
            "columns": columns,
        }
    return {
        "contract": CONTRACT,
        "state": report["state"],
        "completedDays": len(report["days"]),
        "requestedDays": report["requestedDays"],
        "coverage": report["coverage"],
        "policy": "NONE",
        "tables": tables,
        "financialOutcome": "UNKNOWN",
        "sourceAmountUnitApproval": "UNAVAILABLE",
        "fraudAccuracy": "UNAVAILABLE_NO_LABELS",
        "receiverAccountMapping": "UNAVAILABLE",
        "scoringEnabled": False,
        "dispatchEnabled": False,
        "blockingEnabled": False,
        "productionReady": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default="/home/admin/fraud_observation")
    parser.add_argument("--member", required=True)
    parser.add_argument("--end-date", help="Exclusive UTC+7 date, default today")
    parser.add_argument("--days", type=int, default=30, help="Completed days to export (1..30, default 30)")
    parser.add_argument("--page-rows", type=int, default=DEFAULT_PAGE_ROWS, help="Rows per keyset query page (100..25000, default 15000)")
    parser.add_argument("--max-total-gb", type=float, default=DEFAULT_MAX_TOTAL_GB, help="Explicit total output budget in GiB (0.5..500, default 40)")
    parser.add_argument("--resume", help="Existing mariadb-paged30.* directory inside --root to resume")
    parser.add_argument("--local-synthetic", action="store_true")
    args = parser.parse_args()

    require(os.name == "posix", "MARIA_POSIX_PRIVATE_FILES_REQUIRED")
    require(1 <= args.days <= 30, "MARIA_DAYS_INVALID")
    require(10 <= args.page_rows <= MAX_PAGE_ROWS, "MARIA_PAGE_ROWS_INVALID")
    require(0.05 <= args.max_total_gb <= 500.0, "MARIA_TOTAL_BUDGET_INVALID")
    if not args.local_synthetic:
        require(args.page_rows >= 100 and args.max_total_gb >= 0.5, "MARIA_TOTAL_BUDGET_INVALID")
    max_total_bytes = int(args.max_total_gb * 1024 * 1024 * 1024)
    min_free_bytes = MIN_FREE_BYTES_LOCAL if args.local_synthetic else MIN_FREE_BYTES_PROD

    os.umask(0o077)
    root = Path(args.root)
    require(
        root.is_absolute()
        and stat.S_ISDIR(root.lstat().st_mode)
        and not (root.lstat().st_mode & 0o077)
        and re.fullmatch(r"/[A-Za-z0-9_./-]+", root.as_posix()),
        "MARIA_PRIVATE_ROOT_REQUIRED",
    )
    c, fingerprints, connection, config_sha = pg.settings(
        root / "private/intake.json", root / "admin.env", args.member, args.local_synthetic
    )
    contract = private.decode((HERE / "review-mariadb-schema.json").read_bytes())
    require(
        contract["contract"] == "lmps-reviewed-mariadb-export-schema-v1"
        and contract["database"] == "lmps"
        and set(contract["tables"]) == set(TABLES),
        "MARIA_REVIEWED_SCHEMA_REQUIRED",
    )
    digests = private.decode((HERE / "review-tsv-witnesses.json").read_bytes())
    require(digests.get("producer") == private.PRODUCER, "MARIA_CORE_SCHEMA_WITNESS_INVALID")

    today = dt.datetime.now(dt.timezone(dt.timedelta(hours=7))).date()
    end = dt.date.fromisoformat(args.end_date) if args.end_date else today
    require(today - dt.timedelta(days=60) <= end <= today, "MARIA_DATE_INVALID")

    client_search_path = os.environ.get("PATH", os.defpath) if args.local_synthetic else os.defpath
    psql = shutil.which("psql", path=client_search_path)
    client = shutil.which("mariadb", path=client_search_path) or shutil.which("mysql", path=client_search_path)
    require(psql is not None and client is not None, "MARIA_EXISTING_DATABASE_CLIENTS_REQUIRED")
    endpoint = mr.source_settings()

    if args.resume:
        output = Path(args.resume).resolve()
        require(output.parent == root.resolve() and stat.S_ISDIR(output.lstat().st_mode) and not (output.lstat().st_mode & 0o077), "MARIA_RESUME_DIR_INVALID")
        prior_req = private.decode(private.private_read(output / "request.json", 256 * 1024))
        require(
            prior_req.get("contract") == CONTRACT
            and prior_req.get("selectedMember") == args.member
            and prior_req.get("sourceSchemaSha256") == contract["ownerSchemaSha256"]
            and prior_req.get("configurationFileSha256") == config_sha,
            "MARIA_RESUME_REQUEST_MISMATCH",
        )
        end = dt.date.fromisoformat(prior_req["endDateLaoExclusive"])
        days_count = int(prior_req["requestedDays"])
        report = dict(prior_req)
        report["state"] = "RESUMING"
        report["days"] = []
        report["pageRows"] = args.page_rows
        report["maxTotalBytes"] = max_total_bytes
        resuming = True
    else:
        days_count = args.days
        output = Path(tempfile.mkdtemp(prefix="mariadb-paged30.", dir=root))
        report = {
            "contract": CONTRACT,
            "state": "RUNNING",
            "days": [],
            "requestedDays": days_count,
            "selectedMember": args.member,
            "configurationFileSha256": config_sha,
            "sourceSchemaSha256": contract["ownerSchemaSha256"],
            "startDateLao": str(end - dt.timedelta(days=days_count)),
            "endDateLaoExclusive": str(end),
            "pageRows": args.page_rows,
            "maxTotalBytes": max_total_bytes,
            "maxTsvFileBytes": pg.FILE_CAP,
            "ownerReportedSourceAvailability": "OWNER_STATES_DATA_EXISTS_100_PERCENT; EXTRACTION_MEASURED_SEPARATELY",
            "coverage": "UNVERIFIED_RETENTION_ARCHIVES_LATE_UPDATES; MULTI_SNAPSHOT_NOT_POINT_IN_TIME",
            "sourceRowIdentity": "source_table+id+requesttime; txtime ALSO_RETAINED; NOT_ECONOMIC_ATTEMPT_IDENTITY",
            "clocks": "TRANSFER_txtime_UTC+7; INQUIRY_CAPTURE_requesttime_UTC+7; SOURCE_DATETIME_VALUES_UNCHANGED",
            "sourceHistory": "CURRENT_AND_HIST_SEPARATE; OVERLAP_AND_ARCHIVE_SEMANTICS_UNVERIFIED; NO_ROW_DEDUPLICATION",
            "sourceSnapshots": "ONE_CONSISTENT_SNAPSHOT_PER_KEYSET_PAGE; DIFFERENT_PAGES_NOT_ATOMIC",
            "adaptiveWindows": f"PER_TABLE_BINARY_HALF_OPEN_CLOCK_SPLIT; MAX{MAX_ADAPTIVE_WINDOWS_PER_TABLE_DAY}_WINDOWS_PER_TABLE_DAY; MIN1SECOND",
            "authentication": "OWNER_INTERACTIVE_DATABASE_PASSWORD_ONCE; NO_SERVICE_PASSWORD_READ_OR_PERSISTED",
            "policy": "NONE",
            "sourceAmountUnitApproval": "UNAVAILABLE",
            "ownerAnalysisBandLAK": ["1000", "200000000"],
            "amountFilterApplied": False,
            "financialOutcome": "UNKNOWN",
            "receiverAccountMapping": "UNAVAILABLE",
            "scoringEnabled": False,
            "dispatchEnabled": False,
            "blockingEnabled": False,
            "productionReady": False,
        }
        private.publish(output, "request.json", private.json_bytes(report))
        resuming = False

    print(("MARIA_PAGED_EXPORT_RESUMED " if resuming else "MARIA_PAGED_EXPORT_STARTED ") + str(output), flush=True)
    if resuming:
        quarantine_interrupted_partials(output)
    budget = BudgetTracker(output, max_total_bytes, min_free_bytes)
    run_tag = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(3)
    try:
        scope_dir = output / (f"scope-start-{run_tag}" if resuming else "scope-start")
        report["registeredScope"] = mr.registered_scope(psql, scope_dir, c, fingerprints, connection, digests)
        source = mr.source_login(endpoint)
        meta_dir = output / (f"metadata-{run_tag}" if resuming else "metadata")
        meta_dir.mkdir(mode=0o700)
        report["sourceSession"] = inspect_source_paged(client, source, meta_dir, contract, budget)

        for index in range(days_count):
            require(
                pg.settings(root / "private/intake.json", root / "admin.env", args.member, args.local_synthetic)
                == (c, fingerprints, connection, config_sha)
                and mr.source_settings() == endpoint,
                "MARIA_PRIVATE_INPUT_DRIFT",
            )
            date = end - dt.timedelta(days=days_count - index)
            directory = output / str(date)
            day_json_path = directory / "day.json"
            if resuming and day_json_path.exists():
                existing_day = private.decode(private.private_read(day_json_path, 1024 * 1024))
                require(existing_day.get("dateLao") == str(date), "MARIA_RESUME_DAY_MISMATCH")
                for table in TABLES:
                    expected_cols = list(contract["tables"][table]["columns"])
                    recs, _, _ = verify_existing_receipts(directory, table, expected_cols)
                    require(len(recs) == existing_day["tables"][table]["pages"], "MARIA_RESUME_DAY_PAGES_MISMATCH")
                    require([r["sha256"] for r in recs] == existing_day["tables"][table]["pageSha256s"], "MARIA_RESUME_DAY_SHA_MISMATCH")
                report["days"].append(existing_day)
                print("MARIA_DAY_RESUMED_VERIFIED " + str(date), flush=True)
                continue

            if directory.exists():
                quarantine_interrupted_partials(directory)
            else:
                directory.mkdir(mode=0o700)

            start = dt.datetime.combine(date, dt.time()) - (dt.timedelta(seconds=300) if index == 0 else dt.timedelta())
            finish = dt.datetime.combine(date + dt.timedelta(days=1), dt.time())
            tables = {}
            for table in TABLES:
                tables[table] = collect_table_day(
                    client, source, psql, directory, c, fingerprints, connection, digests,
                    contract, table, args.member, start, finish, budget, args.page_rows,
                )
            day = {
                "contract": CONTRACT,
                "dateLao": str(date),
                "fromWallInclusive": str(start),
                "toWallExclusive": str(finish),
                "sourceSnapshot": None,
                "wholeDaySnapshot": "UNAVAILABLE_DIFFERENT_PAGE_SNAPSHOTS",
                "tables": tables,
            }
            private.publish(directory, "day.json", private.json_bytes(day))
            budget.sync()
            report["days"].append(day)
            rows_today = sum(t["rows"] for t in tables.values())
            pages_today = sum(t["pages"] for t in tables.values())
            print(f"MARIA_DAY_VERIFIED {date} rows={rows_today} pages={pages_today} truncated=false", flush=True)

        report["state"] = "EXPORTED_PAGED_SELECTED_SOURCE_WINDOW_RETENTION_UNVERIFIED"
        safe = safe_summary(report, contract)
        manifest_bytes, safe_bytes = private.json_bytes(report), private.json_bytes(safe)
        budget.check(2 * (len(manifest_bytes) + len(safe_bytes)), force_df=True)
        private.publish(output, "safe-summary.json", safe_bytes)
        private.publish(output, "manifest.json", manifest_bytes)
        print(json.dumps(safe, separators=(",", ":")))
        print("MARIA_PAGED_EXPORT_FINISHED " + str(output))
    except BaseException as error:
        report["state"] = "FAILED_RETAIN_ALL_RECEIPTS_AND_PARTIALS_RESUMABLE"
        report["failureCode"] = mr.failure_code(error)
        private.publish(output, f"failure-{run_tag}.json" if resuming else "failure.json", private.json_bytes(report))
        print("MARIA_EXPORT_FAILED_RETAIN_PRIVATE_EVIDENCE " + str(output), flush=True)
        raise


if __name__ == "__main__":
    try:
        main()
    except BaseException as error:
        print(mr.failure_code(error), file=sys.stderr)
        sys.exit(1)
