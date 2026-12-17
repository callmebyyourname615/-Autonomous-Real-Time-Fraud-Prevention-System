"""Versioned synthetic outcome bundles; no publication or model approval capability."""
import hashlib
import json
import re
from datetime import datetime, timezone

from intake import LABELS, TYPES, synthetic_member, timestamp

USES = ["SYNTHETIC_REPLAY", "TESTS"]
DATA_SCHEMA = "synthetic-member-outcomes-v1"


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")


def version(manifest, dataset):
    return hashlib.sha256(canonical({"manifest": manifest, "dataset": dataset})).hexdigest()


def utc(value):
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("Dataset clocks require offset-aware datetimes")
    return value.astimezone(timezone.utc)


def make_bundle(intake, cutoff, issued_at, expires_at):
    cutoff, issued_at, expires_at = map(utc, (cutoff, issued_at, expires_at))
    dataset = intake.dataset(cutoff)
    manifest = {"mode": "SYNTHETIC", "schema_version": "synthetic-dataset-bundle-v1",
                "mapping_version": DATA_SCHEMA, "cutoff": dataset["cutoff"],
                "issued_at": issued_at.isoformat(), "expires_at": expires_at.isoformat(),
                "allowed_uses": USES.copy(), "row_count": len(dataset["rows"]),
                "label_coverage": intake.quality_report(cutoff),
                "data_sha256": hashlib.sha256(canonical(dataset)).hexdigest()}
    bundle = {"version": version(manifest, dataset), "manifest": manifest, "dataset": dataset}
    verify_bundle(bundle, expected_version=bundle["version"], now=issued_at, use="TESTS")
    return bundle


def verify_bundle(bundle, *, expected_version, now, use):
    now = utc(now)
    if not isinstance(bundle, dict) or set(bundle) != {"version", "manifest", "dataset"}:
        raise ValueError("Invalid dataset bundle fields")
    manifest, dataset = bundle["manifest"], bundle["dataset"]
    if not isinstance(expected_version, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_version):
        raise ValueError("An externally retained expected dataset version is required")
    if bundle["version"] != expected_version or version(manifest, dataset) != expected_version:
        raise ValueError("Dataset version mismatch")
    fields = {"mode", "schema_version", "mapping_version", "cutoff", "issued_at", "expires_at",
              "allowed_uses", "row_count", "label_coverage", "data_sha256"}
    if not isinstance(manifest, dict) or set(manifest) != fields:
        raise ValueError("Invalid manifest fields")
    if (manifest["mode"] != "SYNTHETIC" or manifest["schema_version"] != "synthetic-dataset-bundle-v1"
            or manifest["mapping_version"] != DATA_SCHEMA or manifest["allowed_uses"] != USES or use not in USES):
        raise ValueError("Unsupported dataset schema, mode or use")
    if not all(isinstance(manifest[field], str) for field in ("cutoff", "issued_at", "expires_at")):
        raise ValueError("Invalid dataset timestamps")
    cutoff, issued, expiry = (timestamp(manifest[field]) for field in ("cutoff", "issued_at", "expires_at"))
    if not cutoff <= issued <= now < expiry:
        raise ValueError("Future-issued, expired or inconsistent dataset timestamps")
    if not isinstance(dataset, dict) or set(dataset) != {"mode", "schema_version", "cutoff", "rows", "reported_case_groups", "unresolved_conflicts"}:
        raise ValueError("Invalid dataset fields")
    if (dataset["mode"] != "SYNTHETIC" or dataset["schema_version"] != DATA_SCHEMA
            or dataset["cutoff"] != manifest["cutoff"] or not isinstance(dataset["rows"], list)
            or not all(type(dataset[field]) is int and dataset[field] >= 0 for field in ("reported_case_groups", "unresolved_conflicts"))
            or type(manifest["row_count"]) is not int or manifest["row_count"] != len(dataset["rows"])
            or hashlib.sha256(canonical(dataset)).hexdigest() != manifest["data_sha256"]):
        raise ValueError("Dataset content/schema mismatch")
    seen = set()
    for row in dataset["rows"]:
        if not isinstance(row, dict) or set(row) != {"request_id", "label", "known_at", "provenance"}:
            raise ValueError("Invalid outcome row fields")
        request_id = row["request_id"]
        if (not isinstance(request_id, str) or not request_id.startswith("SIM-") or len(request_id) > 256
                or request_id in seen or not isinstance(row["label"], str) or row["label"] not in {"FRAUD", "LEGITIMATE"}
                or not isinstance(row["known_at"], str) or timestamp(row["known_at"]) > cutoff or not isinstance(row["provenance"], list)
                or not row["provenance"]):
            raise ValueError("Invalid, duplicated, unlabeled or future outcome row")
        seen.add(request_id)
        for item in row["provenance"]:
            if not isinstance(item, dict) or set(item) != {"issuer", "report_id", "revision", "source_checksum"}:
                raise ValueError("Invalid provenance fields")
            if (not isinstance(item["issuer"], str) or not synthetic_member(item["issuer"])
                    or not isinstance(item["report_id"], str) or not item["report_id"].startswith(("SIM-", "DEMO-"))
                    or len(item["report_id"]) > 256 or type(item["revision"]) is not int or item["revision"] < 1
                    or not isinstance(item["source_checksum"], str) or not re.fullmatch(r"[0-9a-f]{64}", item["source_checksum"])):
                raise ValueError("Invalid synthetic provenance")
    coverage = manifest["label_coverage"]
    count_fields = {"registered_fixture_transactions", "confirmed_label_transactions", "unlabeled_transactions",
                    "unresolved_conflicts", "unresolved_type_conflicts", "reported_case_groups"}
    coverage_fields = count_fields | {"mode", "schema_version", "cutoff", "independent_cases",
                                      "network_independence", "coverage_basis", "rows"}
    if (not isinstance(coverage, dict) or set(coverage) != coverage_fields or coverage.get("mode") != "SYNTHETIC"
            or coverage.get("schema_version") != "synthetic-outcome-quality-v1" or coverage.get("cutoff") != dataset["cutoff"]
            or coverage.get("confirmed_label_transactions") != len(seen) or coverage.get("independent_cases") is not None
            or coverage.get("network_independence") != "NOT_ASSESSED" or not isinstance(coverage["rows"], list)
            or not all(type(coverage[field]) is int and coverage[field] >= 0 for field in count_fields)
            or coverage["registered_fixture_transactions"] != coverage["confirmed_label_transactions"] + coverage["unlabeled_transactions"]
            or coverage["unresolved_conflicts"] != dataset["unresolved_conflicts"]
            or coverage["reported_case_groups"] != dataset["reported_case_groups"]
            or coverage["coverage_basis"] != "Fixture registry with transaction occurrence at or before cutoff; ingestion observation times are not modeled."):
        raise ValueError("Invalid synthetic label-coverage metadata")
    total = confirmed = 0
    cohort_keys = set()
    for cohort in coverage["rows"]:
        if (not isinstance(cohort, dict) or set(cohort) != {"member", "transaction_month_utc", "label", "fraud_type", "transactions", "reported_case_groups"}
                or not isinstance(cohort["member"], str) or not synthetic_member(cohort["member"])
                or not isinstance(cohort["transaction_month_utc"], str)
                or not re.fullmatch(r"[0-9]{4}-(0[1-9]|1[0-2])", cohort["transaction_month_utc"])
                or cohort["transaction_month_utc"] > f"{cutoff.year:04d}-{cutoff.month:02d}"
                or not isinstance(cohort["label"], str) or cohort["label"] not in LABELS
                or type(cohort["transactions"]) is not int or cohort["transactions"] < 1
                or type(cohort["reported_case_groups"]) is not int or cohort["reported_case_groups"] < 0):
            raise ValueError("Invalid label-coverage cohort")
        if cohort["label"] == "FRAUD":
            if not isinstance(cohort["fraud_type"], str) or cohort["fraud_type"] not in TYPES | {"TYPE_CONFLICT"}:
                raise ValueError("Invalid reported fraud category")
        elif cohort["fraud_type"] is not None:
            raise ValueError("Nonfraud cohorts cannot carry fraud categories")
        key = cohort["member"], cohort["transaction_month_utc"], cohort["label"], cohort["fraud_type"]
        if key in cohort_keys:
            raise ValueError("Duplicate label-coverage cohort")
        cohort_keys.add(key)
        total += cohort["transactions"]
        confirmed += cohort["transactions"] if cohort["label"] != "UNKNOWN" else 0
    if total != coverage["registered_fixture_transactions"] or confirmed != len(seen):
        raise ValueError("Label-coverage totals disagree")
    return dataset
