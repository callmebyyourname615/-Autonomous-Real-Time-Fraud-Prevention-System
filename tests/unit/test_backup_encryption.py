"""Actual AES-GCM, publication safety and encrypted archive extraction checks."""
import io
import json
import secrets
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path
from time import monotonic, sleep

from tests.support.backup_encryption import crypt, extract_checked
from tests.support.wal_transfer import ROOT, digest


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

    def injected_command(self, mode, target, script):
        preload = Path(str(target) + ".cjs")
        preload.write_text("""const fs = require('node:fs');
const write = fs.writeFileSync.bind(fs), sync = fs.fsyncSync.bind(fs), link = fs.linkSync.bind(fs);
const target = process.argv[5], marker = target + '.checkpoint';
let stagedFd;
const open = fs.openSync.bind(fs);
fs.openSync = (file, ...args) => {
  const fd = open(file, ...args);
  if (typeof file === 'string' && file.startsWith(target + '.') && file.endsWith('.tmp')) stagedFd = fd;
  return fd;
};
""" + script, encoding="utf-8")
        source = self.source if mode == "encrypt" else self.encrypted
        return ["node", "--require", str(preload), str(ROOT / "tests/support/backup_crypto.cjs"),
                mode, str(self.key), str(source), str(target)]

    def assert_complete_output(self, mode, target):
        if mode == "encrypt":
            plain = Path(str(target) + ".verified")
            crypt("decrypt", self.key, target, plain)
        else:
            plain = target
        self.assertEqual(plain.read_bytes(), self.source.read_bytes())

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
        result = subprocess.run(["node", "--require", str(preload), str(ROOT / "tests/support/backup_crypto.cjs"),
                                 "encrypt", str(self.key), str(self.source), str(target)],
                                capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr, b"Synthetic encrypted backup refused\n")
        self.assertEqual(staged.read_bytes(), b"SIM-KEEP-EXISTING")
        self.assertFalse(target.exists())

    def test_io_failures_remove_owned_staging_preserve_destinations_and_allow_retry(self):
        original = {path: digest(path) for path in (self.key, self.source, self.encrypted)}
        for mode in ("encrypt", "decrypt"):
            for phase in ("write", "fsync", "publish"):
                for existing in (False, True):
                    with self.subTest(mode=mode, phase=phase, existing=existing):
                        target = self.root / f"io-{mode}-{phase}-{existing}"
                        if existing:
                            target.write_bytes((self.encrypted if mode == "encrypt" else self.source).read_bytes())
                        before = target.read_bytes() if existing else None
                        script = "const phase = " + json.dumps(phase) + ";\n" + """
const fail = () => { write(marker, phase, { flag: 'wx' }); throw new Error('SIM-IO-FAILURE'); };
fs.writeFileSync = (fd, data, ...args) => {
  if (fd !== stagedFd || phase !== 'write') return write(fd, data, ...args);
  write(fd, data.subarray(0, 7)); fail();
};
fs.fsyncSync = fd => { if (fd === stagedFd && phase === 'fsync') fail(); return sync(fd); };
fs.linkSync = (source, destination) => { if (destination === target && phase === 'publish') fail(); return link(source, destination); };
"""
                        result = subprocess.run(self.injected_command(mode, target, script),
                                                capture_output=True, timeout=10)
                        self.assertEqual(result.returncode, 1)
                        self.assertEqual(result.stderr, b"Synthetic encrypted backup refused\n")
                        self.assertFalse(result.stdout)
                        self.assertEqual(Path(str(target) + ".checkpoint").read_text(), phase)
                        self.assertEqual(list(self.root.glob(target.name + ".*.tmp")), [])
                        if existing:
                            self.assertEqual(target.read_bytes(), before)
                        else:
                            self.assertFalse(target.exists())
                            crypt(mode, self.key, self.source if mode == "encrypt" else self.encrypted, target)
                        self.assert_complete_output(mode, target)
                        self.assertEqual({path: digest(path) for path in original}, original)
        print("Exercised 12 encrypted backup write/fsync/publication faults, destination preservation and safe retries")

    def test_owned_process_kills_never_publish_partial_outputs(self):
        original = {path: digest(path) for path in (self.key, self.source, self.encrypted)}
        for mode in ("encrypt", "decrypt"):
            for phase in ("partial", "synced", "published"):
                with self.subTest(mode=mode, phase=phase):
                    target = self.root / f"kill-{mode}-{phase}"
                    script = "const phase = " + json.dumps(phase) + ";\n" + """
const pause = () => {
  write(marker, phase, { flag: 'wx' });
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 30000);
  throw new Error('SIM-CHECKPOINT-NOT-KILLED');
};
fs.writeFileSync = (fd, data, ...args) => {
  if (fd !== stagedFd || phase !== 'partial') return write(fd, data, ...args);
  write(fd, data.subarray(0, 7)); pause();
};
fs.fsyncSync = fd => { sync(fd); if (fd === stagedFd && phase === 'synced') pause(); };
fs.linkSync = (source, destination) => { link(source, destination); if (destination === target && phase === 'published') pause(); };
"""
                    with subprocess.Popen(self.injected_command(mode, target, script),
                                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
                        try:
                            marker = Path(str(target) + ".checkpoint")
                            deadline = monotonic() + 10
                            while process.poll() is None and monotonic() < deadline:
                                try:
                                    if marker.read_text() == phase:
                                        break
                                except OSError:
                                    pass  # The checkpoint may still be opening/writing its receipt.
                                sleep(0.01)
                            self.assertTrue(marker.exists(), "Owned crypto child never reached its checkpoint")
                            self.assertEqual(marker.read_text(), phase)
                            self.assertIsNone(process.poll())
                            process.kill()  # Only the Popen handle created for this fixture.
                            stdout, stderr = process.communicate(timeout=5)
                            self.assertNotEqual(process.returncode, 0)
                            self.assertEqual((stdout, stderr), (b"", b""))
                        finally:
                            if process.poll() is None:
                                process.kill()
                                process.communicate(timeout=5)
                    stages = list(self.root.glob(target.name + ".*.tmp"))
                    self.assertEqual(len(stages), 1)
                    stage = stages[0]
                    self.assertFalse(stage.is_symlink())
                    self.assertEqual(stage.resolve().parent, self.root.resolve())
                    if phase == "published":
                        self.assertTrue(stage.samefile(target))
                        self.assert_complete_output(mode, target)
                        before = target.read_bytes()
                        with self.assertRaises(AssertionError):
                            crypt(mode, self.key, self.source if mode == "encrypt" else self.encrypted, target)
                        self.assertEqual(target.read_bytes(), before)
                    else:
                        self.assertFalse(target.exists())
                        if mode == "encrypt":
                            crypt("decrypt", self.key, target, Path(str(target) + ".unavailable"), denied=True)
                        if phase == "partial":
                            self.assertEqual(stage.stat().st_size, 7)
                            if mode == "encrypt":
                                crypt("decrypt", self.key, stage, Path(str(target) + ".invalid"), denied=True)
                            else:
                                restore = self.root / "partial-restore"
                                with self.assertRaisesRegex(ValueError, "witness"):
                                    extract_checked(stage, restore, digest(self.source))
                                self.assertFalse(restore.exists())
                    stage.unlink()  # Abrupt termination cannot run the child's finally block.
                    self.assertEqual(list(self.root.glob(target.name + ".*.tmp")), [])
                    if phase != "published":
                        crypt(mode, self.key, self.source if mode == "encrypt" else self.encrypted, target)
                        self.assert_complete_output(mode, target)
                    self.assertEqual({path: digest(path) for path in original}, original)
        print("Exercised 6 owned crypto child kills, partial-output rejection and retention of complete published files")
