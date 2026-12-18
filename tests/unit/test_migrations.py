"""Startup diagnostics survive owned fixture cleanup without unbounded log output."""
import io
import os
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from tests.integration.migrations import ROOT, check_migrations
from tests.integration.pitr import recovery_copy


class MigrationStartupTest(unittest.TestCase):
    @unittest.skipIf(os.name == "nt", "Requires POSIX directory permission semantics")
    def test_recovery_copy_restricts_filtered_directory_permissions(self):
        (ROOT / "artifacts").mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="migration-mode-test-", dir=ROOT / "artifacts") as directory:
            root = Path(directory)
            (root / ".pitr-owner").write_text("f" * 32, encoding="ascii")
            (root / "data").mkdir()
            (root / "data/PG_VERSION").write_text("18", encoding="ascii")
            base = root / "base"
            (base / "pg_wal").mkdir(parents=True)
            base.chmod(0o755)
            name = "000000010000000000000001"
            (base / "pg_wal" / name).write_bytes(b"SIM-BUNDLED-WAL")
            recovered = recovery_copy(base, root)
            self.assertEqual(recovered.stat().st_mode & 0o777, 0o700)
            self.assertEqual(base.stat().st_mode & 0o777, 0o755)
            self.assertFalse((recovered / "pg_wal" / name).exists())
            self.assertEqual((base / "pg_wal" / name).read_bytes(), b"SIM-BUNDLED-WAL")

    def test_failed_start_preserves_bounded_diagnostic_and_removes_owned_data(self):
        (ROOT / "artifacts").mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="migration-startup-test-", dir=ROOT / "artifacts") as directory:
            pg_bin = Path(directory)
            suffix = ".exe" if os.name == "nt" else ""
            for name in ("initdb", "pg_ctl", "psql"):
                (pg_bin / (name + suffix)).touch()
            owned = []

            def command(args, **kwargs):
                if Path(args[0]).stem == "initdb":
                    data = Path(args[args.index("-D") + 1])
                    data.mkdir()
                    owned.append(data.parent)
                    return subprocess.CompletedProcess(args, 0)
                self.assertEqual(Path(args[0]).stem, "pg_ctl")
                self.assertEqual(args[-1], "start")
                self.assertIn("unix_socket_directories=''", (owned[0] / "data/postgresql.auto.conf").read_text())
                Path(args[args.index("-l") + 1]).write_text("SIM-OMITTED-HEAD" + "x" * 16384 + "SIM-STARTUP-FAILURE\n")
                raise subprocess.CalledProcessError(1, args)

            output = io.StringIO()
            with patch("tests.integration.migrations.subprocess.run", side_effect=command), redirect_stdout(output):
                with self.assertRaises(subprocess.CalledProcessError):
                    check_migrations(pg_bin, scenario="clean")
            text = output.getvalue()
            self.assertNotIn("SIM-OMITTED-HEAD", text)
            self.assertIn("SIM-STARTUP-FAILURE", text)
            self.assertLessEqual(len(text.split("Owned PostgreSQL startup log:\n", 1)[1]), 8193)
            self.assertEqual(len(owned), 1)
            self.assertFalse(owned[0].exists())
