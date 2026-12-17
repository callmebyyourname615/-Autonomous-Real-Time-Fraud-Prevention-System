import copy
import csv
import io
import unittest
from datetime import datetime, timedelta, timezone
from decimal import Decimal

from intake import FIELDS, SyntheticOutcomeIntake, Transaction
from splits import chronological_split, verify_locked_test


class ChronologicalSplitTest(unittest.TestCase):
    def setUp(self):
        self.start = datetime(2026, 1, 1, tzinfo=timezone.utc)
        self.schedule = dict(train_start=self.start, train_end=self.start + timedelta(days=9),
                             validation_start=self.start + timedelta(days=14), validation_end=self.start + timedelta(days=24),
                             test_start=self.start + timedelta(days=31), test_end=self.start + timedelta(days=40),
                             frozen_at=self.start + timedelta(days=45))

    def fixture(self, days):
        transactions = [Transaction(f"SIM-SPLIT-{index}", "TEST_A", "TRANSFER", f"SIM-REF-{index}",
                                    self.start + timedelta(days=day), Decimal("100"), "LAK")
                        for index, day in enumerate(days)]
        return SyntheticOutcomeIntake(transactions)

    def report(self, intake, index, received_day, *, issuer="TEST_A", case=None, report=None, revision=1, label="FRAUD"):
        transaction = intake.transactions[f"SIM-SPLIT-{index}"]
        row = dict(zip(FIELDS, [report or f"DEMO-{index}", str(revision), "TEST_A", "TRANSFER", transaction.reference,
                               transaction.txn_at.isoformat(), "100", "LAK", case or f"CASE-{index}", label, "SCAM",
                               transaction.txn_at.isoformat(), transaction.txn_at.isoformat()]))
        row["correction_reason"] = "Synthetic correction" if revision > 1 else ""
        stream = io.StringIO(newline="")
        writer = csv.DictWriter(stream, fieldnames=[*FIELDS, "correction_reason"])
        writer.writeheader()
        writer.writerow(row)
        result = intake.ingest(stream.getvalue().encode(), issuer, {"TEST_A"}, self.start + timedelta(days=received_day))
        self.assertEqual(result["matched"], 1)

    def test_phase_label_cutoffs_exclude_late_training_and_unmatured_test_reports(self):
        intake = self.fixture([1, 2, 15, 32, 33])
        for index, received in enumerate([12, 16, 29, 44, 46]):
            self.report(intake, index, received)
        split = chronological_split(intake, **self.schedule)
        self.assertEqual([row["request_id"] for row in split["rows"]["train"]], ["SIM-SPLIT-0"])
        self.assertEqual([row["request_id"] for row in split["rows"]["validation"]], ["SIM-SPLIT-2"])
        self.assertEqual([row["request_id"] for row in split["rows"]["test"]], ["SIM-SPLIT-3"])
        self.assertFalse(split["feature_point_in_time_validated"])

    def test_half_open_windows_and_feedback_gaps(self):
        intake = self.fixture([0, 9, 14, 24, 31, 40])
        for index, day in enumerate([1, 10, 15, 25, 32, 41]):
            self.report(intake, index, day)
        split = chronological_split(intake, **self.schedule)
        self.assertEqual([row["request_id"] for row in split["rows"]["train"]], ["SIM-SPLIT-0"])
        self.assertEqual([row["request_id"] for row in split["rows"]["validation"]], ["SIM-SPLIT-2"])
        self.assertEqual([row["request_id"] for row in split["rows"]["test"]], ["SIM-SPLIT-4"])

    def test_transitive_reported_case_overlap_keeps_only_latest_period(self):
        intake = self.fixture([1, 15, 32])
        self.report(intake, 0, 5, case="PRIVATE-X")
        self.report(intake, 1, 20, case="PRIVATE-X")
        self.report(intake, 1, 21, issuer="TEST_B", case="PRIVATE-Y", report="DEMO-OTHER")
        self.report(intake, 2, 35, issuer="TEST_B", case="PRIVATE-Y")
        split = chronological_split(intake, **self.schedule)
        self.assertEqual(split["rows"]["train"], [])
        self.assertEqual(split["rows"]["validation"], [])
        self.assertEqual(split["purged_for_reported_case_overlap"]["train"], ["SIM-SPLIT-0"])
        self.assertEqual(split["purged_for_reported_case_overlap"]["validation"], ["SIM-SPLIT-1"])
        self.assertEqual(len(split["rows"]["test"]), 1)
        self.assertEqual(split["candidate_case_components"], 1)
        self.assertIsNone(split["independent_cases"])
        self.assertNotIn("PRIVATE-", str(split))

    def test_frozen_manifest_ignores_later_corrections_and_detects_test_mutation(self):
        intake = self.fixture([32])
        self.report(intake, 0, 35)
        original = chronological_split(intake, **self.schedule)
        self.report(intake, 0, 46, revision=2, label="LEGITIMATE")
        self.assertEqual(chronological_split(intake, **self.schedule), original)
        verify_locked_test(original, original["test_sha256"])
        changed = copy.deepcopy(original)
        changed["rows"]["test"][0]["label"] = "LEGITIMATE"
        with self.assertRaises(ValueError):
            verify_locked_test(changed, original["test_sha256"])

    def test_naive_unordered_and_zero_delay_schedules_are_rejected(self):
        intake = self.fixture([1])
        for changes in ({"train_start": self.start.replace(tzinfo=None)},
                        {"train_end": self.schedule["validation_start"]},
                        {"frozen_at": self.schedule["test_start"]}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                chronological_split(intake, **{**self.schedule, **changes})
