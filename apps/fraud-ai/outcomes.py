"""Transactional synthetic outcome ingestion and scoped, consistent dataset snapshots."""
import argparse
import csv
import hashlib
import io
import itertools
import json
import os
import re
import sys
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit

import psycopg
from intake import Report, SyntheticOutcomeIntake, Transaction, timestamp
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

MAX_BYTES = 1048576
MAX_ROWS = 1000
SNAPSHOT_LIMIT = 10000


class OutcomeError(Exception):
    pass


def connect(database_url):
    endpoint = urlsplit(database_url)
    if (endpoint.scheme not in ("postgres", "postgresql") or endpoint.hostname != "127.0.0.1"
            or endpoint.path != "/fraud_sandbox" or not endpoint.port or not endpoint.password
            or not re.fullmatch(r"lmps_outcomes_[a-z0-9_]{1,40}", endpoint.username or "")
            or endpoint.fragment or any(k != "sslmode" or v != "disable" for k, v in parse_qsl(endpoint.query))):
        raise OutcomeError("INVALID_OUTCOME_DATABASE")
    return psycopg.connect(host="127.0.0.1", hostaddr="127.0.0.1", port=endpoint.port,
                           dbname="fraud_sandbox", user=unquote(endpoint.username), password=unquote(endpoint.password),
                           sslmode="disable", connect_timeout=3, client_encoding="UTF8", row_factory=dict_row,
                           application_name="lmps-outcomes", options="-c timezone=UTC -c statement_timeout=3000 "
                           "-c lock_timeout=1000 -c idle_in_transaction_session_timeout=5000 -c transaction_timeout=15000")


def model(transactions, reports, conflicts):
    intake = SyntheticOutcomeIntake([
        Transaction(row["request_id"], row["member"], row["service"], row["reference"],
                    timestamp(row["txn_at"]) if isinstance(row["txn_at"], str) else row["txn_at"],
                    Decimal(str(row["amount"])), row["currency"]) for row in transactions])
    for row in reports:
        report = Report(row["issuer"], row["report_id"], row["revision"], row["request_id"], row["label"],
                        row["fraud_type"], row["case_ref"],
                        timestamp(row["reported_at"]) if isinstance(row["reported_at"], str) else row["reported_at"],
                        timestamp(row["confirmed_at"]) if isinstance(row["confirmed_at"], str) else row["confirmed_at"],
                        timestamp(row["known_at"]) if isinstance(row["known_at"], str) else row["known_at"],
                        row["correction_reason"], row["source_checksum"])
        if report.transaction_id not in intake.transactions:
            raise OutcomeError("INCOMPLETE_OUTCOME_SNAPSHOT")
        intake.reports[report.key()] = report
    intake.conflicting_revisions = [(row["request_id"], timestamp(row["known_at"])
                                    if isinstance(row["known_at"], str) else row["known_at"]) for row in conflicts]
    return intake


def actor(connection, mode):
    connection.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
    identity = connection.execute("SELECT outcome_store.actor() AS actor").fetchone()["actor"]
    if identity["mode"] != mode:
        raise OutcomeError("OUTCOME_ACCESS_DENIED")
    return identity


def recheck(connection, identity):
    if connection.execute("SELECT outcome_store.actor() AS actor").fetchone()["actor"] != identity:
        raise OutcomeError("OUTCOME_IDENTITY_CHANGED")


def capture(connection, cutoff):
    if not isinstance(cutoff, datetime) or cutoff.tzinfo is None:
        raise OutcomeError("INVALID_OUTCOME_CUTOFF")
    connection.execute("SELECT outcome_store.barrier()")
    # One statement gives a consistent MVCC snapshot while auth is checked again before release.
    snapshot = connection.execute("""SELECT clock_timestamp() AS captured_at,
      (SELECT coalesce(jsonb_agg(to_jsonb(t)),'[]') FROM
        (SELECT * FROM outcome_store.transactions WHERE txn_at<=%s AND decision_at<=%s ORDER BY request_id LIMIT %s) t) AS transactions,
      (SELECT coalesce(jsonb_agg(to_jsonb(r)),'[]') FROM
        (SELECT * FROM outcome_store.reports WHERE known_at<=%s ORDER BY issuer,report_id,revision LIMIT %s) r) AS reports,
      (SELECT coalesce(jsonb_agg(to_jsonb(c)),'[]') FROM
        (SELECT * FROM outcome_store.conflicts WHERE known_at<=%s ORDER BY issuer,source_checksum,request_id LIMIT %s) c) AS conflicts""",
                                  (cutoff, cutoff, SNAPSHOT_LIMIT + 1, cutoff, SNAPSHOT_LIMIT + 1,
                                   cutoff, SNAPSHOT_LIMIT + 1)).fetchone()
    if cutoff > snapshot["captured_at"]:
        raise OutcomeError("FUTURE_OUTCOME_CUTOFF")
    if any(len(snapshot[key]) > SNAPSHOT_LIMIT for key in ("transactions", "reports", "conflicts")):
        raise OutcomeError("OUTCOME_SNAPSHOT_LIMIT")
    return model(snapshot["transactions"], snapshot["reports"], snapshot["conflicts"]), snapshot


class OutcomeStore:
    def __init__(self, database_url):
        self.database_url = database_url

    def ingest(self, data):
        if not isinstance(data, bytes) or not 0 < len(data) <= MAX_BYTES:
            raise OutcomeError("OUTCOME_SOURCE_LIMIT")
        checksum = hashlib.sha256(data).hexdigest()
        with connect(self.database_url) as connection:
            identity = actor(connection, "INGEST")
            connection.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,17))", (identity["issuer"],))
            recheck(connection, identity)
            previous = connection.execute("SELECT source_checksum,known_at,counts FROM outcome_store.sources "
                                          "WHERE issuer=%s AND source_checksum=%s", (identity["issuer"], checksum)).fetchone()
            if previous:
                recheck(connection, identity)
                return self.receipt(identity, previous)
            received = connection.execute("SELECT clock_timestamp() AS now").fetchone()["now"]
            try:
                rows = list(itertools.islice(csv.DictReader(io.StringIO(data.decode("utf-8-sig"), newline=""), strict=True),
                                             MAX_ROWS + 1))
            except (UnicodeDecodeError, csv.Error):
                raise OutcomeError("INVALID_OUTCOME_INPUT") from None
            if len(rows) > MAX_ROWS:
                raise OutcomeError("OUTCOME_ROW_LIMIT")
            # Reuse the domain's complete CSV/header validation before extracting lookup keys.
            SyntheticOutcomeIntake([]).ingest(data, identity["issuer"], identity["members"], received)
            report_ids = list({row.get("report_id") for row in rows if isinstance(row.get("report_id"), str)})
            references = list({row.get("reference") for row in rows if isinstance(row.get("reference"), str)})
            reports = connection.execute("SELECT * FROM outcome_store.reports WHERE issuer=%s AND report_id=ANY(%s) "
                                         "ORDER BY report_id,revision LIMIT %s",
                                         (identity["issuer"], report_ids, SNAPSHOT_LIMIT + 1)).fetchall()
            transactions = connection.execute("SELECT * FROM outcome_store.transactions WHERE reference=ANY(%s) "
                                              "OR request_id=ANY(%s) ORDER BY request_id LIMIT %s",
                                              (references, list({row["request_id"] for row in reports}),
                                               SNAPSHOT_LIMIT + 1)).fetchall()
            if len(reports) > SNAPSHOT_LIMIT or len(transactions) > SNAPSHOT_LIMIT:
                raise OutcomeError("OUTCOME_CONTEXT_LIMIT")
            intake = model(transactions, reports, [])
            before = set(intake.reports)
            result = intake.ingest(data, identity["issuer"], identity["members"], received)
            counts = {key: result[key] for key in ("received", "matched", "duplicate", "conflicting", "quarantined")}
            source = connection.execute("INSERT INTO outcome_store.sources(source_checksum,byte_count,counts) "
                                        "VALUES(%s,%s,%s) RETURNING source_checksum,known_at,counts",
                                        (checksum, len(data), Jsonb(counts))).fetchone()
            for key in set(intake.reports) - before:
                report = intake.reports[key]
                connection.execute("INSERT INTO outcome_store.reports(report_id,revision,request_id,label,fraud_type,"
                                   "case_ref,reported_at,confirmed_at,correction_reason,source_checksum) "
                                   "VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                                   (report.report_id, report.revision, report.transaction_id, report.label, report.fraud_type,
                                    report.case_ref, report.reported_at, report.confirmed_at, report.correction_reason, checksum))
            for request_id in sorted({row[0] for row in intake.conflicting_revisions}):
                connection.execute("INSERT INTO outcome_store.conflicts(source_checksum,request_id) VALUES(%s,%s)",
                                   (checksum, request_id))
            for row in intake.quarantine:
                connection.execute("INSERT INTO outcome_store.quarantine(source_checksum,line) VALUES(%s,%s)",
                                   (checksum, row["line"]))
            recheck(connection, identity)
            return self.receipt(identity, source)

    @staticmethod
    def receipt(identity, source):
        return {"mode": "SYNTHETIC", "issuer": identity["issuer"], "source_checksum": source["source_checksum"],
                "received_at": source["known_at"].isoformat(), **source["counts"]}

    def snapshot(self, cutoff):
        with connect(self.database_url) as connection:
            identity = actor(connection, "READER")
            intake, snapshot = capture(connection, cutoff)
            recheck(connection, identity)
        return intake, snapshot

    def monitor(self, start, split, until, cutoff, minimum_delay):
        from monitoring import monitoring_report
        if (any(not isinstance(t, datetime) or t.tzinfo is None for t in (start, split, until, cutoff))
                or not start < split < until <= cutoff or split-start != until-split
                or (until-start).total_seconds() > 60*86400
                or type(minimum_delay) is not int or not 0 <= minimum_delay <= 366*86400):
            raise OutcomeError('INVALID_MONITORING_WINDOWS_OR_DELAY')
        with connect(self.database_url) as connection:
            identity = actor(connection, 'READER')
            connection.execute('SELECT outcome_store.barrier()')
            snapshot = connection.execute("""WITH transactions AS MATERIALIZED (
              SELECT * FROM outcome_store.transactions WHERE decision_at>=%s AND decision_at<%s AND txn_at<=%s
              ORDER BY request_id LIMIT %s)
              SELECT clock_timestamp() AS captured_at,
              (SELECT coalesce(jsonb_agg(to_jsonb(t)),'[]') FROM transactions t) AS transactions,
              (SELECT coalesce(jsonb_agg(to_jsonb(r)),'[]') FROM (
                SELECT r.* FROM outcome_store.reports r JOIN transactions t USING(request_id)
                WHERE r.known_at<=%s ORDER BY r.issuer,r.report_id,r.revision LIMIT %s) r) AS reports,
              (SELECT coalesce(jsonb_agg(to_jsonb(c)),'[]') FROM (
                SELECT c.* FROM outcome_store.conflicts c JOIN transactions t USING(request_id)
                WHERE c.known_at<=%s ORDER BY c.issuer,c.source_checksum,c.request_id LIMIT %s) c) AS conflicts""",
                (start, until, cutoff, SNAPSHOT_LIMIT+1, cutoff, SNAPSHOT_LIMIT+1, cutoff, SNAPSHOT_LIMIT+1)).fetchone()
            if cutoff > snapshot['captured_at']:
                raise OutcomeError('FUTURE_OUTCOME_CUTOFF')
            if any(len(snapshot[key]) > SNAPSHOT_LIMIT for key in ('transactions', 'reports', 'conflicts')):
                raise OutcomeError('OUTCOME_SNAPSHOT_LIMIT')
            try:
                intake = model(snapshot['transactions'], snapshot['reports'], snapshot['conflicts'])
                result = monitoring_report(intake, snapshot, start, split, until, cutoff, minimum_delay)
            except (AttributeError, InvalidOperation, KeyError, TypeError, ValueError, OverflowError) as error:
                raise OutcomeError('INVALID_RETAINED_MONITORING_EVIDENCE') from error
            recheck(connection, identity)
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("ingest", "dataset", "quality", "monitor"))
    parser.add_argument("--database-env", default="LMPS_OUTCOMES_DATABASE_URL")
    parser.add_argument("--source", type=Path)
    parser.add_argument("--cutoff")
    parser.add_argument('--from', dest='window_start')
    parser.add_argument('--split')
    parser.add_argument('--until')
    parser.add_argument('--minimum-delay-seconds', type=int)
    args = parser.parse_args()
    if not re.fullmatch(r"LMPS_OUTCOMES_[A-Z0-9_]*DATABASE_URL", args.database_env):
        parser.error("Use a dedicated LMPS_OUTCOMES_*DATABASE_URL environment variable")
    store = OutcomeStore(os.environ.get(args.database_env, ""))
    try:
        if args.command == "ingest":
            if args.source is None or args.source.is_symlink() or not args.source.is_file():
                raise OutcomeError("INVALID_OUTCOME_SOURCE")
            with args.source.open("rb") as source:
                result = store.ingest(source.read(MAX_BYTES + 1))
        elif args.command == 'monitor':
            if not all((args.window_start, args.split, args.until, args.cutoff)) or args.minimum_delay_seconds is None:
                raise OutcomeError('MONITORING_WINDOWS_AND_DELAY_REQUIRED')
            result = store.monitor(timestamp(args.window_start), timestamp(args.split), timestamp(args.until),
                                   timestamp(args.cutoff), args.minimum_delay_seconds)
        else:
            cutoff = timestamp(args.cutoff) if args.cutoff else datetime.now(timezone.utc)
            intake, _ = store.snapshot(cutoff)
            result = intake.dataset(cutoff) if args.command == "dataset" else intake.quality_report(cutoff)
        print(json.dumps(result, sort_keys=True, allow_nan=False))
    except (psycopg.Error, ValueError, OSError, OutcomeError) as error:
        code = str(error) if isinstance(error, OutcomeError) else {
            "42501": "OUTCOME_ACCESS_DENIED", "23505": "OUTCOME_REVISION_CONFLICT",
            "23514": "INVALID_OUTCOME_INPUT", "23503": "OUTCOME_SOURCE_CONFLICT",
            "55P03": "OUTCOME_BUSY", "57014": "OUTCOME_BUSY"}.get(
                getattr(error, "sqlstate", None), "OUTCOME_UNAVAILABLE" if isinstance(error, (psycopg.Error, OSError))
                else "INVALID_OUTCOME_INPUT")
        if isinstance(error, psycopg.Error) and (error.sqlstate or "").startswith("22"):
            code = "INVALID_OUTCOME_INPUT"
        print(json.dumps({"code": code}), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
