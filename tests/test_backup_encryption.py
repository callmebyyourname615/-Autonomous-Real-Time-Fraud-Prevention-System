"""Actual AES-GCM, publication safety and encrypted archive extraction checks."""
import io
import secrets
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

from backup_encryption import crypt, extract_checked
from wal_transfer import ROOT, digest


class BackupEncryptionTest(unittest.TestCase):
    def setUp(self):
        (ROOT / "artifacts").mkdir(exist_ok=True)
        self.directory = tempfile.TemporaryDirectory(prefix="migration-crypto-test-", dir=ROOT / "artifacts")
        self.root = Path(self.directory.name)
        self.key, self.source, self.encrypted = (self.root / name for name in ("test.key", "source", "encrypted"))
        self.key.write_bytes(secrets.token_bytes(32))
        self.source.write_bytes(b"SIM-PRIVATE-SYNTHETIC-BACKUP\x00" * 100)
        crypt("encrypt", self.key, self.source, self.encrypted)

    def tearDown(self):
        self.directory.cleanup()

    def test_round_trip_uses_fresh_nonce_and_preserves_existing_destinations(self):
        other, target = self.root / "other", self.root / "plain"
        crypt("encrypt", self.key, self.source, other)
        self.assertNotEqual(self.encrypted.read_bytes(), other.read_bytes())
        self.assertNotIn(self.source.read_bytes(), self.encrypted.read_bytes())
        crypt("decrypt", self.key, self.encrypted, target)
        self.assertEqual(target.read_bytes(), self.source.read_bytes())
        before = target.read_bytes()
        with self.assertRaises(AssertionError):
            crypt("decrypt", self.key, other, target)
        self.assertEqual(target.read_bytes(), before)
        self.assertEqual(list(self.root.glob("*.tmp")), [])

    def test_header_nonce_tag_payload_truncation_and_wrong_keys_release_nothing(self):
        original = self.encrypted.read_bytes()
        offset = len(b"SIM-PITR-AES256GCM-v1\n")
        for index in (0, offset, offset + 12, len(original) - 1):
            changed = bytearray(original)
            changed[index] ^= 1
            candidate = self.root / "changed"
            candidate.write_bytes(changed)
            crypt("decrypt", self.key, candidate, self.root / "refused", denied=True)
        for value in (b"", original[:30], original[:-1], original + b"SIM-EXTRA"):
            candidate.write_bytes(value)
            crypt("decrypt", self.key, candidate, self.root / "refused", denied=True)
        for value in (secrets.token_bytes(32), b"short", b"x" * 33):
            wrong = self.root / "wrong.key"
            wrong.write_bytes(value)
            crypt("decrypt", wrong, self.encrypted, self.root / "refused", denied=True)
        crypt("decrypt", self.root / "absent.key", self.encrypted, self.root / "refused", denied=True)
        self.assertEqual(self.encrypted.read_bytes(), original)
        self.assertEqual(list(self.root.glob("*.tmp")), [])

    def test_unsafe_or_changed_archive_cannot_create_restore_directory(self):
        archive, target = self.root / "payload.tar.gz", self.root / "restored"
        for name, kind in (("../SIM-ESCAPE", tarfile.REGTYPE), ("base/link", tarfile.SYMTYPE),
                           ("base/link", tarfile.LNKTYPE), ("base/device", tarfile.CHRTYPE),
                           ("base/C:escape", tarfile.REGTYPE), ("base/../escape", tarfile.REGTYPE),
                           ("base/./alias", tarfile.REGTYPE), ("base\\escape", tarfile.REGTYPE),
                           ("/SIM-ABSOLUTE", tarfile.REGTYPE), ("other/file", tarfile.REGTYPE)):
            with self.subTest(name=name, kind=kind):
                with tarfile.open(archive, "w:gz") as output:
                    item = tarfile.TarInfo(name)
                    item.type, item.linkname = kind, "../SIM-ESCAPE"
                    output.addfile(item, io.BytesIO())
                with self.assertRaises(ValueError):
                    extract_checked(archive, target, digest(archive))
                self.assertFalse(target.exists())
        with self.assertRaisesRegex(ValueError, "witness"):
            extract_checked(archive, target, "0" * 64)
        self.assertFalse(target.exists())
        with tarfile.open(archive, "w:gz") as output:
            for name in ("base", "archive", "wal-digests"):
                item = tarfile.TarInfo(name)
                item.type = tarfile.DIRTYPE
                output.addfile(item)
            item = tarfile.TarInfo("base/SIM-FILE")
            item.size = 4
            output.addfile(item, io.BytesIO(b"SIM!"))
        extract_checked(archive, target, digest(archive))
        self.assertEqual((target / "base/SIM-FILE").read_bytes(), b"SIM!")
        with self.assertRaises(FileExistsError):
            extract_checked(archive, target, digest(archive))
        self.assertEqual((target / "base/SIM-FILE").read_bytes(), b"SIM!")

    def test_input_budget_modes_directories_and_symlinks_are_rejected(self):
        large = self.root / "large"
        with large.open("wb") as output:
            output.truncate(128 * 1024 * 1024 + 100)
        crypt("encrypt", self.key, large, self.root / "refused", denied=True)
        crypt("delete", self.key, self.source, self.root / "refused", denied=True)
        crypt("encrypt", self.key, self.root, self.root / "refused", denied=True)
        link = self.root / "linked"
        try:
            link.symlink_to(self.key)
        except OSError:
            self.skipTest("Platform does not permit fixture symlink creation")
        crypt("decrypt", link, self.encrypted, self.root / "refused", denied=True)

    def test_staging_name_collision_preserves_existing_file(self):
        target = self.root / "collision"
        staged = Path(str(target) + "." + "00" * 12 + ".tmp")
        staged.write_bytes(b"SIM-KEEP-EXISTING")
        preload = self.root / "inject.cjs"
        preload.write_text("require('node:crypto').randomBytes = size => Buffer.alloc(size);", encoding="ascii")
        result = subprocess.run(["node", "--require", str(preload), str(ROOT / "tests/backup_crypto.cjs"),
                                 "encrypt", str(self.key), str(self.source), str(target)],
                                capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr, b"Synthetic encrypted backup refused\n")
        self.assertEqual(staged.read_bytes(), b"SIM-KEEP-EXISTING")
        self.assertFalse(target.exists())
