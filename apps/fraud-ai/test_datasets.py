import copy
import csv
import hashlib
import io
import unittest
from datetime import datetime, timedelta, timezone
from decimal import Decimal

from datasets import canonical, make_bundle, verify_bundle, version
from intake import FIELDS, SyntheticOutcomeIntake, Transaction


class DatasetBundleTest(unittest.TestCase):
    def setUp(self):
        self.at = datetime(2026, 7, 1, tzinfo=timezone.utc)
        self.cutoff = self.at + timedelta(days=5)
        self.expiry = self.cutoff + timedelta(days=1)
        transaction = Transaction("SIM-DATASET-1", "TEST_A", "TRANSFER", "SIM-0001", self.at, Decimal("100"), "LAK")
        self.intake = SyntheticOutcomeIntake([transaction])
        self.row = dict(zip(FIELDS, ["DEMO-DATASET", "1", "TEST_A", "TRANSFER", "SIM-0001", self.at.isoformat(),
                                    "100", "LAK", "PRIVATE-CASE", "FRAUD", "SCAM", self.at.isoformat(), self.at.isoformat()]))
        self.ingest(self.row, self.cutoff)

    def ingest(self, row, received):
        stream = io.StringIO(newline="")
        writer = csv.DictWriter(stream, fieldnames=[*FIELDS, "correction_reason"])
        writer.writeheader()
        writer.writerow(row)
        result = self.intake.ingest(stream.getvalue().encode(), "TEST_A", {"TEST_A"}, received)
        self.assertEqual(result["matched"], 1)

    def bundle(self):
        return make_bundle(self.intake, self.cutoff, self.cutoff, self.expiry)

    def test_deterministic_version_covers_metadata_and_omits_case_identifiers(self):
        bundle = self.bundle()
        self.assertEqual(canonical(bundle), canonical(self.bundle()))
        restored = verify_bundle(bundle, expected_version=bundle["version"], now=self.cutoff, use="SYNTHETIC_REPLAY")
        self.assertEqual(restored["rows"][0]["label"], "FRAUD")
        self.assertNotIn(b"PRIVATE-CASE", canonical(bundle))
        changed_expiry = make_bundle(self.intake, self.cutoff, self.cutoff, self.expiry + timedelta(days=1))
        self.assertNotEqual(bundle["version"], changed_expiry["version"])

    def test_tampered_content_metadata_or_expected_version_is_rejected(self):
        original = self.bundle()
        for field in ("data", "expiry", "permissions", "version"):
            bundle = copy.deepcopy(original)
            if field == "data":
                bundle["dataset"]["rows"][0]["label"] = "LEGITIMATE"
            elif field == "expiry":
                bundle["manifest"]["expires_at"] = (self.expiry + timedelta(days=5)).isoformat()
            elif field == "permissions":
                bundle["manifest"]["allowed_uses"].append("PRODUCTION")
            else:
                bundle["version"] = "0" * 64
            with self.subTest(field=field), self.assertRaises(ValueError):
                verify_bundle(bundle, expected_version=original["version"], now=self.cutoff, use="TESTS")

    def test_expiry_future_issue_naive_clocks_and_production_use_are_denied(self):
        bundle = self.bundle()
        for at, use in ((self.expiry, "TESTS"), (self.cutoff - timedelta(seconds=1), "TESTS"),
                        (self.cutoff, "PRODUCTION"), (self.cutoff.replace(tzinfo=None), "TESTS")):
            with self.subTest(at=at, use=use), self.assertRaises(ValueError):
                verify_bundle(bundle, expected_version=bundle["version"], now=at, use=use)
        with self.assertRaises(ValueError):
            make_bundle(self.intake, self.cutoff, self.cutoff - timedelta(seconds=1), self.expiry)

    def test_rehashed_future_unknown_or_extra_raw_fields_still_fail_schema_validation(self):
        for field in ("future", "unknown", "raw", "coverage_raw", "coverage_totals"):
            bundle = copy.deepcopy(self.bundle())
            row = bundle["dataset"]["rows"][0]
            if field == "future":
                row["known_at"] = (self.cutoff + timedelta(seconds=1)).isoformat()
            elif field == "unknown":
                row["label"] = "UNKNOWN"
            elif field == "raw":
                row["raw_account"] = "PRIVATE-RAW-SENTINEL"
            elif field == "coverage_raw":
                bundle["manifest"]["label_coverage"]["raw_account"] = "PRIVATE-RAW-SENTINEL"
            else:
                bundle["manifest"]["label_coverage"]["rows"][0]["transactions"] += 1
            # Rebind hashes so this exercises the schema/time guard, not just tamper detection.
            bundle["manifest"]["data_sha256"] = hashlib.sha256(canonical(bundle["dataset"])).hexdigest()
            bundle["version"] = version(bundle["manifest"], bundle["dataset"])
            with self.subTest(field=field), self.assertRaises(ValueError):
                verify_bundle(bundle, expected_version=bundle["version"], now=self.cutoff, use="TESTS")

    def test_later_correction_does_not_rewrite_the_old_snapshot(self):
        original = self.bundle()
        before = canonical(original)
        later = self.cutoff + timedelta(hours=1)
        self.ingest({**self.row, "revision": "2", "label": "LEGITIMATE", "correction_reason": "Synthetic correction"}, later)
        changed = make_bundle(self.intake, later, later, self.expiry)
        self.assertEqual(canonical(original), before)
        self.assertEqual(original["dataset"]["rows"][0]["label"], "FRAUD")
        self.assertEqual(changed["dataset"]["rows"][0]["label"], "LEGITIMATE")
        self.assertNotEqual(original["version"], changed["version"])
