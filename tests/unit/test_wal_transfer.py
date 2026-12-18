"""Archive checksum, idempotency and confined filesystem paths before native PITR."""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tests.support.wal_transfer import ROOT, transfer

NAME = "000000010000000000000001"


class WalTransferTest(unittest.TestCase):
    def setUp(self):
        (ROOT / "artifacts").mkdir(exist_ok=True)
        self.directory = tempfile.TemporaryDirectory(prefix="migration-wal-test-", dir=ROOT / "artifacts")
        self.root = Path(self.directory.name)
        (self.root / ".pitr-owner").write_text("f" * 32, encoding="ascii")
        for name in ("data/pg_wal", "recovered/pg_wal", "archive", "wal-digests", "restored-wal"):
            (self.root / name).mkdir(parents=True, exist_ok=True)
        (self.root / "data/PG_VERSION").write_text("18", encoding="ascii")
        self.source = self.root / "data/pg_wal" / NAME
        self.source.write_bytes(b"SIM-SYNTHETIC-WAL")

    def tearDown(self):
        self.directory.cleanup()

    def test_archive_retry_and_verified_restore(self):
        transfer("archive", self.root, "pg_wal/" + NAME, NAME)
        transfer("archive", self.root, "pg_wal/" + NAME, NAME)
        target = self.root / "recovered/pg_wal/RECOVERYXLOG"
        target.write_bytes(b"SIM-PREVIOUS-SCRATCH")
        transfer("restore", self.root, "pg_wal/RECOVERYXLOG", NAME)
        self.assertEqual(target.read_bytes(), self.source.read_bytes())
        self.assertEqual((self.root / "restored-wal" / (NAME + ".sha256")).read_bytes(),
                         (self.root / "wal-digests" / (NAME + ".sha256")).read_bytes())
        self.assertEqual(list((self.root / "archive").iterdir()), [self.root / "archive" / NAME])

    def test_conflicting_archive_and_checksum_fail_closed(self):
        transfer("archive", self.root, "pg_wal/" + NAME, NAME)
        archived = self.root / "archive" / NAME
        before = archived.read_bytes()
        self.source.write_bytes(b"SIM-CONFLICT")
        with self.assertRaises(ValueError):
            transfer("archive", self.root, "pg_wal/" + NAME, NAME)
        self.assertEqual(archived.read_bytes(), before)
        archived.write_bytes(b"SIM-TAMPER")
        with self.assertRaisesRegex(ValueError, "checksum"):
            transfer("restore", self.root, "pg_wal/RECOVERYXLOG", NAME)
        self.assertFalse((self.root / "recovered/pg_wal/RECOVERYXLOG").exists())

    def test_path_names_and_ownership_are_required(self):
        for mode, relative, name in (("archive", "../outside", NAME), ("archive", str(self.root / "outside"), NAME),
                                     ("restore", "../../outside", NAME), ("restore", "pg_wal/RECOVERYXLOG", "../outside"),
                                     ("delete", "pg_wal/" + NAME, NAME)):
            with self.subTest(mode=mode, relative=relative), self.assertRaises(ValueError):
                transfer(mode, self.root, relative, name)
        (self.root / ".pitr-owner").write_text("invalid", encoding="ascii")
        with self.assertRaises(ValueError):
            transfer("archive", self.root, "pg_wal/" + NAME, NAME)
        self.assertFalse((self.root / "outside").exists())

    def test_missing_archive_is_not_restored(self):
        with self.assertRaises(FileNotFoundError):
            transfer("restore", self.root, "pg_wal/RECOVERYXLOG", NAME)

    def test_cli_diagnostics_identify_only_valid_wal_names(self):
        for name, expected in ((NAME, "Synthetic WAL unavailable: " + NAME),
                               ("SIM-PRIVATE\nFORGED", "Synthetic WAL callback refused [INVALID]: Invalid WAL callback operation/name")):
            result = subprocess.run([sys.executable, str(ROOT / "tests/support/wal_transfer.py"), "restore", str(self.root),
                                     "pg_wal/RECOVERYXLOG", name], text=True, capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stderr.strip(), expected)
            self.assertEqual(result.stdout, "")

    def test_corruption_during_copy_is_not_published(self):
        with patch("tests.support.wal_transfer.shutil.copyfileobj", side_effect=lambda source, target: target.write(b"SIM-CHANGED-IN-FLIGHT")):
            with self.assertRaisesRegex(ValueError, "Staged WAL checksum"):
                transfer("archive", self.root, "pg_wal/" + NAME, NAME)
        self.assertEqual(list((self.root / "archive").iterdir()), [])
        self.assertEqual(list((self.root / "wal-digests").iterdir()), [])

    def test_symlink_is_not_followed(self):
        try:
            (self.root / "archive" / NAME).symlink_to(self.source)
        except OSError as error:
            self.skipTest("Symlink creation unavailable: " + str(error))
        with self.assertRaises(ValueError):
            transfer("archive", self.root, "pg_wal/" + NAME, NAME)
