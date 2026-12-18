"""Synthetic-only member outcome intake; never promotes a model or changes a payment."""
import csv
import hashlib
import io
import itertools
import re
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation

FIELDS = (
    "report_id", "revision", "member_code", "service", "reference", "txn_at", "amount", "ccy",
    "case_ref", "label", "fraud_type", "reported_at", "confirmed_at",
)
LABELS = {"FRAUD", "LEGITIMATE", "UNKNOWN"}
TYPES = {"SCAM", "ACCOUNT_TAKEOVER", "OTHER", "UNKNOWN"}


def timestamp(value):
    result = datetime.fromisoformat(value)
    if "T" not in value or result.tzinfo is None or result.utcoffset() is None:
        raise ValueError("Timestamp needs ISO 8601 time and offset")
    try:
        return result.astimezone(timezone.utc)
    except OverflowError as error:
        raise ValueError("Timestamp is outside the supported UTC range") from error


def amount(value):
    if not re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", value):
        raise ValueError("Invalid decimal amount")
    result = Decimal(value)
    if not result.is_finite() or result <= 0:
        raise ValueError("Amount must be positive")
    return result


def synthetic_member(value):
    return bool(re.fullmatch(r"(?:SIM-|TEST_)[A-Z0-9_-]{1,60}", value))


@dataclass(frozen=True)
class Transaction:
    request_id: str
    member: str
    service: str
    reference: str
    txn_at: datetime
    amount: Decimal
    currency: str

    def match_key(self):
        return (self.member, self.service, self.reference, self.txn_at, self.amount, self.currency)


@dataclass(frozen=True)
class Report:
    issuer: str
    report_id: str
    revision: int
    transaction_id: str
    label: str
    fraud_type: str
    case_ref: str
    reported_at: datetime
    confirmed_at: datetime | None
    known_at: datetime
    correction_reason: str
    source_checksum: str

    def key(self):
        return self.issuer, self.report_id, self.revision


class SyntheticOutcomeIntake:
    """The issuer/scope come from the test harness, never from CSV authentication claims."""

    # shortcut: single-writer in-memory fixtures, use approved durable revision keys before live imports.

    mode = "SYNTHETIC"

    def __init__(self, transactions):
        self.transactions = {}
        self.index = defaultdict(list)
        for transaction in transactions:
            if (not transaction.request_id.startswith("SIM-") or not synthetic_member(transaction.member)
                    or not transaction.reference.startswith("SIM-") or transaction.txn_at.tzinfo is None
                    or not transaction.service or len(transaction.service) > 64
                    or not isinstance(transaction.amount, Decimal) or not transaction.amount.is_finite()
                    or transaction.amount <= 0 or not re.fullmatch(r"[A-Z]{3}", transaction.currency)
                    or transaction.request_id in self.transactions):
                raise ValueError("Expected unique synthetic transaction fixtures")
            self.transactions[transaction.request_id] = transaction
            self.index[transaction.match_key()].append(transaction.request_id)
        self.reports = {}
        self.conflicting_revisions = []
        self.quarantine = []

    def ingest(self, data, issuer, approved_members, received_at):
        approved_members = frozenset(approved_members)
        if (not synthetic_member(issuer) or not approved_members
                or not all(synthetic_member(member) for member in approved_members)):
            raise ValueError("Only synthetic reporting identities and scopes are allowed")
        if received_at.tzinfo is None:
            raise ValueError("received_at must be assigned by the harness with an offset")
        received_at = received_at.astimezone(timezone.utc)
        checksum = hashlib.sha256(data).hexdigest()
        try:
            reader = csv.DictReader(io.StringIO(data.decode("utf-8-sig"), newline=""), strict=True)
            header = reader.fieldnames or []
            rows = [(reader.line_num, row) for row in reader]
        except (UnicodeDecodeError, csv.Error) as error:
            raise ValueError("Malformed UTF-8 outcome CSV; batch was not applied") from error
        if (len(header) != len(set(header)) or not set(FIELDS).issubset(header)
                or set(header) - set(FIELDS) - {"correction_reason"}):
            raise ValueError("Invalid or duplicate outcome CSV headers")
        counts = dict(received=0, matched=0, duplicate=0, conflicting=0, quarantined=0)
        for line, row in rows:
            counts["received"] += 1
            previous, conflict_recorded = None, False
            try:
                if None in row or any(value is None or len(value) > 256 for value in row.values()):
                    raise ValueError("Invalid CSV field count or size")
                report_id, revision = row["report_id"], int(row["revision"])
                if not report_id.startswith(("SIM-", "DEMO-")) or revision < 1:
                    raise ValueError("Expected synthetic report ID and positive revision")
                previous = self.reports.get((issuer, report_id, revision))
                if row["member_code"] not in approved_members:
                    raise ValueError("Origin member is outside the reporting scope")
                if row["label"] not in LABELS or (row["fraud_type"] or "UNKNOWN") not in TYPES:
                    raise ValueError("Unsupported label or fraud category")
                if not row["reference"].startswith("SIM-") or not row["case_ref"]:
                    raise ValueError("Synthetic reference and case link are required")
                txn_at = timestamp(row["txn_at"])
                reported_at = timestamp(row["reported_at"])
                confirmed_at = timestamp(row["confirmed_at"]) if row["confirmed_at"] else None
                if not txn_at <= reported_at <= received_at:
                    raise ValueError("Invalid report chronology")
                if row["label"] != "UNKNOWN" and confirmed_at is None:
                    raise ValueError("Confirmed outcomes need confirmed_at")
                if confirmed_at and not reported_at <= confirmed_at <= received_at:
                    raise ValueError("Invalid confirmation chronology")
                reason = row.get("correction_reason", "")
                if revision > 1 and not reason:
                    raise ValueError("A revision needs its correction reason")
                match = (row["member_code"], row["service"], row["reference"], txn_at,
                         amount(row["amount"]), row["ccy"])
                candidates = self.index.get(match, [])
                if len(candidates) != 1:
                    raise ValueError("Transaction has zero or multiple exact matches")
                report = Report(issuer, report_id, revision, candidates[0], row["label"],
                                row["fraud_type"] or "UNKNOWN", row["case_ref"], reported_at, confirmed_at,
                                received_at, reason, checksum)
                if previous is not None:
                    # A re-delivered row may have a different receipt time/batch checksum.
                    fields = ("transaction_id", "label", "fraud_type", "case_ref", "reported_at", "confirmed_at", "correction_reason")
                    if all(getattr(previous, field) == getattr(report, field) for field in fields):
                        counts["duplicate"] += 1
                        continue
                    self.conflicting_revisions.append((previous.transaction_id, received_at))
                    self.conflicting_revisions.append((report.transaction_id, received_at))
                    counts["conflicting"] += 1
                    conflict_recorded = True
                    raise ValueError("Conflicting content for an existing report revision")
                self.reports[report.key()] = report
                counts["matched"] += 1
            except (ValueError, InvalidOperation):
                if previous is not None and not conflict_recorded:
                    self.conflicting_revisions.append((previous.transaction_id, received_at))
                    counts["conflicting"] += 1
                counts["quarantined"] += 1
                # Retain provenance and a row number, never raw customer-like CSV values.
                self.quarantine.append({"source_checksum": checksum, "line": line, "status": "REVIEW_REQUIRED"})
        return {"mode": self.mode, "source_checksum": checksum, "issuer": issuer,
                "received_at": received_at.isoformat(), **counts}

    def dataset(self, as_of):
        if as_of.tzinfo is None:
            raise ValueError("Dataset cutoff requires an offset")
        as_of = as_of.astimezone(timezone.utc)
        blocked = {transaction_id for transaction_id, known_at in self.conflicting_revisions if known_at <= as_of}
        grouped = defaultdict(list)
        for report in self.reports.values():
            if report.known_at <= as_of:
                grouped[report.transaction_id].append(report)
        rows = []
        conflicts = set(blocked)
        cases = set()
        for transaction_id, events in grouped.items():
            latest = {}
            had_conflict = transaction_id in blocked
            # Group equal observation times before testing conflicts; row order cannot alter a dataset.
            events.sort(key=lambda report: (report.known_at, report.issuer, report.report_id, report.revision))
            for _, simultaneous in itertools.groupby(events, key=lambda report: report.known_at):
                for report in simultaneous:
                    key = report.issuer, report.report_id
                    if key not in latest or report.revision > latest[key].revision:
                        latest[key] = report
                labels = {report.label for report in latest.values() if report.label != "UNKNOWN"}
                had_conflict = had_conflict or len(labels) > 1
            if had_conflict:
                conflicts.add(transaction_id)
                continue  # Explicit reviewer resolution is required; withdrawal cannot silently clear conflict.
            verified = [report for report in latest.values() if report.label != "UNKNOWN"]
            if not verified:
                continue
            label = verified[0].label
            rows.append({"request_id": transaction_id, "label": label,
                         "known_at": max(report.known_at for report in verified).isoformat(),
                         "provenance": [{"issuer": report.issuer, "report_id": report.report_id,
                                         "revision": report.revision, "source_checksum": report.source_checksum}
                                        for report in sorted(verified, key=lambda report: (report.issuer, report.report_id))]})
            cases.update((report.issuer, report.case_ref) for report in verified)
        return {"mode": self.mode, "schema_version": "synthetic-member-outcomes-v1",
                "cutoff": as_of.isoformat(), "rows": sorted(rows, key=lambda row: row["request_id"]),
                "reported_case_groups": len(cases), "unresolved_conflicts": len(conflicts)}

    def quality_report(self, as_of):
        dataset = self.dataset(as_of)
        cutoff = as_of.astimezone(timezone.utc)
        accepted = {row["request_id"]: row for row in dataset["rows"]}
        buckets = {}
        all_cases = set()
        registered = confirmed = type_conflicts = 0
        for transaction in self.transactions.values():
            if transaction.txn_at > cutoff:
                continue
            registered += 1
            row = accepted.get(transaction.request_id)
            label, fraud_type, reports = "UNKNOWN", None, []
            if row is not None:
                confirmed += 1
                label = row["label"]
                reports = [self.reports[(item["issuer"], item["report_id"], item["revision"])]
                           for item in row["provenance"]]
                if label == "FRAUD":
                    types = {report.fraud_type for report in reports}
                    fraud_type = next(iter(types)) if len(types) == 1 else "TYPE_CONFLICT"
                    type_conflicts += len(types) > 1
            month = transaction.txn_at.astimezone(timezone.utc).strftime("%Y-%m")
            key = transaction.member, month, label, fraud_type
            bucket = buckets.setdefault(key, {"transactions": 0, "cases": set()})
            bucket["transactions"] += 1
            cases = {(report.issuer, report.case_ref) for report in reports}
            bucket["cases"].update(cases)
            all_cases.update(cases)
        rows = [{"member": member, "transaction_month_utc": month, "label": label, "fraud_type": kind,
                 "transactions": bucket["transactions"], "reported_case_groups": len(bucket["cases"])}
                for (member, month, label, kind), bucket in sorted(
                    buckets.items(), key=lambda item: (*item[0][:3], item[0][3] or ""))]
        return {"mode": self.mode, "schema_version": "synthetic-outcome-quality-v1", "cutoff": dataset["cutoff"],
                "registered_fixture_transactions": registered, "confirmed_label_transactions": confirmed,
                "unlabeled_transactions": registered - confirmed, "unresolved_conflicts": dataset["unresolved_conflicts"],
                "unresolved_type_conflicts": type_conflicts, "reported_case_groups": len(all_cases),
                "independent_cases": None, "network_independence": "NOT_ASSESSED",
                "coverage_basis": "Fixture registry with transaction occurrence at or before cutoff; ingestion observation times are not modeled.",
                "rows": rows}
