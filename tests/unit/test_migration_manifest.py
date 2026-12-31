"""Migration inventory/hash failures cannot initialize a database or change verified SQL."""
import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tests.integration.migrations import ROOT, check_migrations
from tests.support.migration_manifest import verified_sources


class MigrationManifestTest(unittest.TestCase):
    def setUp(self):
        (ROOT / "artifacts").mkdir(exist_ok=True)
        temporary = tempfile.TemporaryDirectory(prefix="migration-manifest-", dir=ROOT / "artifacts")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.directory = self.root / "database/migrations"
        self.directory.mkdir(parents=True)
        self.sources = {"001_first.sql": "BEGIN;\nSELECT 1;\nCOMMIT;\n",
                        "002_second.sql": "BEGIN;\nSELECT 2;\nCOMMIT;\n"}
        for name, source in self.sources.items():
            (self.directory / name).write_bytes(source.encode("utf-8"))
        self.manifest = {"schema_version": 1, "migrations": [
            {"file": name, "sha256": hashlib.sha256(source.encode("utf-8")).hexdigest()}
            for name, source in self.sources.items()]}
        self.write_manifest(self.manifest)

    def write_manifest(self, value):
        (self.directory / "manifest.json").write_text(json.dumps(value), encoding="utf-8")

    def test_normalized_snapshot_and_current_inventory(self):
        current = verified_sources(ROOT / "database/migrations")
        self.assertEqual(list(current), [
            "001_shadow.sql", "002_mock_requests.sql", "003_mock_outbox.sql", "004_mock_access.sql",
            "005_mock_reconciliation.sql", "006_recovery_index.sql", "007_case_notice_context.sql",
            "008_verified_outcomes.sql", "009_frozen_datasets.sql", "010_dispatch_control.sql",
            "011_dispatch_status.sql", "012_account_activity.sql", "013_score100_alerts.sql",
            "014_activity_counters.sql", "015_behavior_analysis.sql", "016_analysis_operations.sql",
            "017_alert_delivery.sql", "018_alert_delivery_recovery.sql",
        ])
        path = self.directory / "001_first.sql"
        path.write_bytes(self.sources[path.name].replace("\n", "\r\n").encode("utf-8"))
        snapshot = verified_sources(self.directory)
        self.assertEqual(snapshot, self.sources)
        path.write_text("SELECT 'SIM-CHANGED';", encoding="utf-8")
        self.assertEqual(snapshot, self.sources)
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            verified_sources(self.directory)

    def test_changed_missing_extra_sources_fail_before_database_start(self):
        path = self.directory / "001_first.sql"
        for failure in ("changed", "missing", "extra"):
            with self.subTest(failure=failure):
                path.write_bytes(self.sources[path.name].encode("utf-8"))
                if failure == "changed":
                    path.write_text("SELECT 'SIM-TAMPERED';", encoding="utf-8")
                elif failure == "missing":
                    path.unlink()
                else:
                    (self.directory / "003_unreviewed.sql").write_text("SELECT 3;", encoding="utf-8")
                with patch("tests.integration.migrations.ROOT", self.root), patch("tests.integration.migrations.subprocess.run") as command:
                    with self.assertRaises(ValueError):
                        check_migrations(self.root / "no-postgres")
                    command.assert_not_called()
                self.assertFalse((self.root / "artifacts").exists())

    def test_bad_order_duplicate_names_and_unsafe_metadata(self):
        variants = [{**self.manifest, "schema_version": True}, {**self.manifest, "extra": 1},
                    {**self.manifest, "migrations": []},
                    {**self.manifest, "migrations": list(reversed(self.manifest["migrations"]))},
                    {**self.manifest, "migrations": self.manifest["migrations"] * 2}]
        for name in ("../001_first.sql", "C:/001_first.sql", "sub\\001_first.sql", "001_FIRST.sql", "000_first.sql"):
            value = copy.deepcopy(self.manifest)
            value["migrations"][0]["file"] = name
            variants.append(value)
        for digest in ("A" * 64, "0" * 63, "not-a-hash", 123):
            value = copy.deepcopy(self.manifest)
            value["migrations"][0]["sha256"] = digest
            variants.append(value)
        for value in variants:
            with self.subTest(value=value):
                self.write_manifest(value)
                with self.assertRaises(ValueError):
                    verified_sources(self.directory)

    def test_duplicate_json_and_non_file_source_are_denied(self):
        path = self.directory / "manifest.json"
        path.write_text(json.dumps(self.manifest).replace('"schema_version": 1',
                                                        '"schema_version": 1, "schema_version": 1'), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            verified_sources(self.directory)
        self.write_manifest(self.manifest)
        source = self.directory / "001_first.sql"
        source.unlink()
        source.mkdir()
        with self.assertRaisesRegex(ValueError, "source path"):
            verified_sources(self.directory)
