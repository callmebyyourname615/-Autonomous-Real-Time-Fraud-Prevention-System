import csv
import io
import json
import unittest
from datetime import datetime, timedelta, timezone
from decimal import Decimal

from intake import FIELDS, SyntheticOutcomeIntake, Transaction


class OutcomeIntakeTest(unittest.TestCase):
    def setUp(self):
        self.txn_at = datetime(2026, 7, 1, 2, 0, tzinfo=timezone.utc)
        self.received = self.txn_at + timedelta(days=5)
        self.transaction = Transaction("SIM-REQ-1", "TEST_A", "TRANSFER", "SIM-0001",
                                       self.txn_at, Decimal("500000.00"), "LAK")
        self.intake = SyntheticOutcomeIntake([self.transaction])

    def row(self, **changes):
        row = dict(zip(FIELDS, ["DEMO-1", "1", "TEST_A", "TRANSFER", "SIM-0001",
                               self.txn_at.isoformat(), "500000.00", "LAK", "CASE-X", "FRAUD", "SCAM",
                               (self.txn_at + timedelta(days=1)).isoformat(),
                               (self.txn_at + timedelta(days=3)).isoformat()]))
        row["correction_reason"] = ""
        row.update(changes)
        return row

    def ingest(self, *rows, issuer="TEST_A", received=None, intake=None):
        stream = io.StringIO(newline="")
        writer = csv.DictWriter(stream, fieldnames=[*FIELDS, "correction_reason"])
        writer.writeheader()
        writer.writerows(rows)
        return (intake or self.intake).ingest(stream.getvalue().encode(), issuer, {"TEST_A"}, received or self.received)

    def test_exact_link_and_receipt_cutoff_prevent_future_label_leakage(self):
        report = self.ingest(self.row())
        self.assertEqual(report["matched"], 1)
        before = self.intake.dataset(self.received - timedelta(seconds=1))
        self.assertEqual(before["rows"], [])
        current = self.intake.dataset(self.received)
        self.assertEqual(current["mode"], "SYNTHETIC")
        self.assertEqual(current["rows"][0]["label"], "FRAUD")
        self.assertEqual(current["rows"][0]["request_id"], "SIM-REQ-1")
        self.assertEqual(self.ingest(self.row(), received=self.received + timedelta(days=1))["duplicate"], 1)
        self.assertEqual(self.intake.dataset(self.received)["rows"], current["rows"])

    def test_missing_confirmation_unknown_and_rule_decisions_never_become_labels(self):
        for changes in ({"confirmed_at": ""}, {"label": "BLOCK"}, {"label": "ALLOW"},
                        {"amount": "NaN"}, {"amount": "1e6"}, {"ccy": "USD"},
                        {"member_code": "TEST_B"}, {"txn_at": "2026-07-01"}):
            with self.subTest(changes=changes):
                self.assertEqual(self.ingest(self.row(**changes))["quarantined"], 1)
        self.assertEqual(self.ingest(self.row(label="UNKNOWN", confirmed_at=""))["matched"], 1)
        self.assertEqual(self.intake.dataset(self.received)["rows"], [])

    def test_revisions_are_append_only_out_of_order_and_withdrawal_is_point_in_time(self):
        later = self.received + timedelta(days=1)
        self.ingest(self.row(revision="2", label="LEGITIMATE", correction_reason="Synthetic review correction"), received=later)
        self.ingest(self.row(), received=self.received)
        self.assertEqual(self.intake.dataset(self.received)["rows"][0]["label"], "FRAUD")
        self.assertEqual(self.intake.dataset(later)["rows"][0]["label"], "LEGITIMATE")
        withdrawn = later + timedelta(days=1)
        self.ingest(self.row(revision="3", label="UNKNOWN", confirmed_at="", correction_reason="Withdrawn pending review"), received=withdrawn)
        self.assertEqual(len(self.intake.reports), 3)
        self.assertEqual(self.intake.dataset(withdrawn)["rows"], [])
        self.assertEqual(self.intake.dataset(later)["rows"][0]["label"], "LEGITIMATE")

    def test_cross_issuer_conflict_needs_review_even_after_one_withdrawal(self):
        self.ingest(self.row())
        later = self.received + timedelta(days=1)
        self.ingest(self.row(report_id="DEMO-OTHER", label="LEGITIMATE"), issuer="TEST_B", received=later)
        self.assertEqual(self.intake.dataset(later)["unresolved_conflicts"], 1)
        self.assertEqual(self.intake.dataset(later)["rows"], [])
        self.ingest(self.row(report_id="DEMO-OTHER", revision="2", label="UNKNOWN", confirmed_at="",
                             correction_reason="Withdrawn"), issuer="TEST_B", received=later + timedelta(days=1))
        self.assertEqual(self.intake.dataset(later + timedelta(days=1))["rows"], [])
        self.assertEqual(len(self.intake.dataset(self.received)["rows"]), 1)

    def test_changed_same_revision_is_quarantined_and_cannot_publish_training_truth(self):
        self.ingest(self.row())
        later = self.received + timedelta(days=1)
        result = self.ingest(self.row(label="LEGITIMATE"), received=later)
        self.assertEqual(result["conflicting"], 1)
        self.assertEqual(result["quarantined"], 1)
        self.assertEqual(len(self.intake.reports), 1)
        self.assertEqual(self.intake.dataset(later)["rows"], [])
        self.assertEqual(self.intake.dataset(self.received)["rows"][0]["label"], "FRAUD")

    def test_ambiguous_exact_matches_are_not_resolved_by_similarity(self):
        duplicate = Transaction("SIM-REQ-2", "TEST_A", "TRANSFER", "SIM-0001", self.txn_at, Decimal("500000"), "LAK")
        intake = SyntheticOutcomeIntake([self.transaction, duplicate])
        self.assertEqual(self.ingest(self.row(), intake=intake)["quarantined"], 1)
        self.assertEqual(intake.dataset(self.received)["rows"], [])

    def test_duplicate_headers_and_real_member_identity_are_rejected(self):
        with self.assertRaises(ValueError):
            self.intake.ingest(b"report_id,report_id\nDEMO-1,DEMO-1\n", "TEST_A", {"TEST_A"}, self.received)
        with self.assertRaises(ValueError):
            self.ingest(self.row(), issuer="REAL_BANK")

    def test_multi_transaction_case_counts_once_and_reused_references_match_exactly(self):
        later = self.txn_at + timedelta(days=1)
        second = Transaction("SIM-REQ-2", "TEST_A", "TRANSFER", "SIM-0001", later, Decimal("500000"), "LAK")
        intake = SyntheticOutcomeIntake([self.transaction, second])
        self.ingest(self.row(), intake=intake)
        self.ingest(self.row(report_id="DEMO-2", txn_at=later.isoformat(),
                             reported_at=(later + timedelta(days=1)).isoformat(),
                             confirmed_at=(later + timedelta(days=2)).isoformat()), intake=intake)
        dataset = intake.dataset(self.received)
        self.assertEqual({row["request_id"] for row in dataset["rows"]}, {"SIM-REQ-1", "SIM-REQ-2"})
        self.assertEqual(dataset["reported_case_groups"], 1)

    def test_corrupt_redelivery_cannot_leave_the_same_revision_as_training_truth(self):
        self.ingest(self.row())
        later = self.received + timedelta(days=1)
        result = self.ingest(self.row(amount="NaN"), received=later)
        self.assertEqual(result["conflicting"], 1)
        self.assertEqual(self.intake.dataset(later)["rows"], [])
        self.assertEqual(self.intake.dataset(self.received)["rows"][0]["label"], "FRAUD")

    def test_malformed_csv_cannot_partially_apply_a_batch(self):
        stream = io.StringIO(newline="")
        writer = csv.DictWriter(stream, fieldnames=[*FIELDS, "correction_reason"])
        writer.writeheader()
        writer.writerow(self.row())
        bad = stream.getvalue().encode() + b'"unterminated synthetic report'
        with self.assertRaises(ValueError):
            self.intake.ingest(bad, "TEST_A", {"TEST_A"}, self.received)
        self.assertEqual(self.intake.reports, {})
        self.assertEqual(self.intake.dataset(self.received)["rows"], [])

    def test_quality_cohorts_count_cases_once_without_future_registry_rows(self):
        august = datetime(2026, 8, 1, tzinfo=timezone.utc)
        transactions = [self.transaction,
                        Transaction("SIM-REQ-2", "TEST_A", "TRANSFER", "SIM-AUG", august, Decimal("50"), "LAK"),
                        Transaction("SIM-REQ-3", "TEST_B", "TRANSFER", "SIM-UNKNOWN", self.txn_at, Decimal("10"), "LAK"),
                        Transaction("SIM-FUTURE", "TEST_A", "TRANSFER", "SIM-FUTURE", august + timedelta(days=90), Decimal("10"), "LAK")]
        intake = SyntheticOutcomeIntake(transactions)
        self.ingest(self.row(), intake=intake)
        self.ingest(self.row(report_id="DEMO-AUG", reference="SIM-AUG", txn_at=august.isoformat(), amount="50",
                             reported_at=august.isoformat(), confirmed_at=august.isoformat()),
                    intake=intake, received=august + timedelta(days=1))
        report = intake.quality_report(august + timedelta(days=1))
        self.assertEqual(report["registered_fixture_transactions"], 3)
        self.assertEqual(report["confirmed_label_transactions"], 2)
        self.assertEqual(report["unlabeled_transactions"], 1)
        self.assertEqual(report["reported_case_groups"], 1)
        self.assertEqual(sum(row["transactions"] for row in report["rows"]), 3)
        self.assertEqual({row["transaction_month_utc"] for row in report["rows"]}, {"2026-07", "2026-08"})
        self.assertEqual(sum(row["reported_case_groups"] for row in report["rows"]), 2)
        self.assertIsNone(report["independent_cases"])
        self.assertEqual(report["network_independence"], "NOT_ASSESSED")
        self.assertNotIn("SIM-FUTURE", json.dumps(report))

    def test_quality_revisions_and_withdrawals_keep_point_in_time_unknown_separate(self):
        self.ingest(self.row())
        later = self.received + timedelta(days=1)
        self.ingest(self.row(revision="2", label="LEGITIMATE", correction_reason="Synthetic review correction"), received=later)
        withdrawn = later + timedelta(days=1)
        self.ingest(self.row(revision="3", label="UNKNOWN", confirmed_at="", correction_reason="Withdrawn"), received=withdrawn)
        self.assertEqual(self.intake.quality_report(self.received)["rows"][0]["label"], "FRAUD")
        legitimate = self.intake.quality_report(later)["rows"][0]
        self.assertEqual(legitimate["label"], "LEGITIMATE")
        self.assertIsNone(legitimate["fraud_type"])
        unknown = self.intake.quality_report(withdrawn)
        self.assertEqual(unknown["rows"][0]["label"], "UNKNOWN")
        self.assertEqual(unknown["confirmed_label_transactions"], 0)
        self.assertEqual(unknown["reported_case_groups"], 0)
        with self.assertRaises(ValueError):
            self.intake.quality_report(withdrawn.replace(tzinfo=None))

    def test_quality_conflicts_are_unlabeled_and_future_reports_do_not_change_old_counts(self):
        self.ingest(self.row())
        earlier = self.intake.quality_report(self.received)
        later = self.received + timedelta(days=1)
        self.ingest(self.row(report_id="DEMO-OTHER", label="LEGITIMATE"), issuer="TEST_B", received=later)
        self.assertEqual(self.intake.quality_report(self.received), earlier)
        report = self.intake.quality_report(later)
        self.assertEqual(report["unresolved_conflicts"], 1)
        self.assertEqual(report["confirmed_label_transactions"], 0)
        self.assertEqual(report["rows"][0]["label"], "UNKNOWN")

    def test_quality_type_disagreement_does_not_double_count_or_expose_identifiers(self):
        self.ingest(self.row(case_ref="PRIVATE-CASE-A"))
        imported = self.ingest(self.row(report_id="SIM-PRIVATE-REPORT-B", case_ref="PRIVATE-CASE-B", fraud_type="OTHER"), issuer="TEST_B")
        self.assertEqual(imported["matched"], 1)
        report = self.intake.quality_report(self.received)
        self.assertEqual(report["confirmed_label_transactions"], 1)
        self.assertEqual(report["unresolved_conflicts"], 0)
        self.assertEqual(report["unresolved_type_conflicts"], 1)
        self.assertEqual(report["rows"][0]["fraud_type"], "TYPE_CONFLICT")
        self.assertEqual(report["rows"][0]["transactions"], 1)
        for private in ("SIM-REQ-1", "PRIVATE-CASE-A", "SIM-PRIVATE-REPORT-B", "PRIVATE-CASE-B"):
            self.assertNotIn(private, json.dumps(report))

    def test_quality_unknown_fraud_category_does_not_become_an_unknown_label(self):
        self.ingest(self.row(fraud_type="UNKNOWN"))
        report = self.intake.quality_report(self.received)
        self.assertEqual(report["confirmed_label_transactions"], 1)
        self.assertEqual(report["unlabeled_transactions"], 0)
        self.assertEqual(report["rows"][0]["label"], "FRAUD")
        self.assertEqual(report["rows"][0]["fraud_type"], "UNKNOWN")
