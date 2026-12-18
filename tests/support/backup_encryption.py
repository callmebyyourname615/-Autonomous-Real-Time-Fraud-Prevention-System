"""Authenticated encrypted backup round-trip in an owned synthetic PITR fixture."""
import secrets
import subprocess
import tarfile
import tempfile
from pathlib import Path

from tests.support.wal_transfer import ROOT, digest, owned_root


def crypt(mode, key, source, target, denied=False):
    result = subprocess.run(["node", str(ROOT / "tests/support/backup_crypto.cjs"), mode, str(key), str(source), str(target)],
                            capture_output=True, timeout=30)
    if denied:
        assert result.returncode == 1 and result.stderr == b"Synthetic encrypted backup refused\n"
        assert not result.stdout and not target.exists(), "Rejected ciphertext released a plaintext destination"
    elif result.returncode:
        raise AssertionError("Synthetic backup crypto failed; check Node version, inputs and private fixture paths")


def extract_checked(archive, target, expected_digest):
    if digest(archive) != expected_digest:
        raise ValueError("Decrypted backup differs from retained plaintext witness")
    # Check every entry before creating a destination, even for authenticated payloads.
    with tarfile.open(archive, "r:gz") as source:
        members = source.getmembers()
        if len(members) > 10000 or sum(item.size for item in members) > 256 * 1024 * 1024:
            raise ValueError("Encrypted backup exceeds fixture extraction budget")
        names = set()
        for item in members:
            path = Path(item.name)
            if (not (item.isdir() or item.isfile()) or path.is_absolute() or ".." in path.parts or
                    "\\" in item.name or ":" in item.name or path.as_posix() != item.name or not path.parts or
                    path.parts[0] not in ("base", "archive", "wal-digests") or item.name in names):
                raise ValueError("Unsafe encrypted backup entry")
            names.add(item.name)
        if not {"base", "archive", "wal-digests"}.issubset(names):
            raise ValueError("Incomplete encrypted backup")
        target.mkdir(mode=0o700, exist_ok=False)
        source.extractall(target, filter="data")


def encrypted_copy(temporary):
    root = owned_root(temporary)
    plain, encrypted, restored = (root / name for name in ("backup.tar.gz", "backup.encrypted", "decrypted.tar.gz"))
    with tarfile.open(plain, "x:gz") as output:
        for name in ("base", "archive", "wal-digests"):
            for path in (root / name).rglob("*"):
                if path.is_symlink():
                    raise ValueError("Symlink in synthetic backup")
            output.add(root / name, arcname=name)
    witness = digest(plain)
    (root / "retained-plaintext-backup.sha256").write_text(witness, encoding="ascii")
    with tempfile.TemporaryDirectory(prefix="migration-backup-keys-", dir=ROOT / "artifacts") as directory:
        vault = Path(directory)
        assert not vault.is_relative_to(root)
        key, wrong = vault / "backup.key", vault / "wrong.key"
        for path in (key, wrong):
            with path.open("xb") as output:
                path.chmod(0o600)
                output.write(secrets.token_bytes(32))
        crypt("encrypt", key, plain, encrypted)
        encrypted_digest = digest(encrypted)
        (root / "retained-encrypted-backup.sha256").write_text(encrypted_digest, encoding="ascii")
        plain.unlink()
        damaged = root / "tampered.encrypted"
        changed = bytearray(encrypted.read_bytes())
        changed[-1] ^= 1
        damaged.write_bytes(changed)
        for fault, candidate, candidate_key in (("tamper", damaged, key), ("wrong-key", encrypted, wrong),
                                               ("missing-key", encrypted, vault / "absent.key")):
            crypt("decrypt", candidate_key, candidate, root / (fault + ".tar.gz"), denied=True)
        crypt("decrypt", key, encrypted, restored)
        target = root / "decrypted"
        extract_checked(restored, target, witness)
        restored.unlink()
        assert digest(encrypted) == encrypted_digest
    assert not vault.exists(), "Disposable encryption keys were not removed"
    return target, {"mode": "SYNTHETIC", "algorithm": "AES-256-GCM", "tag_bits": 128,
                    "key_outside_bundle": True, "test_key_directory_removed": True,
                    "plaintext_sha256": witness, "encrypted_sha256": encrypted_digest,
                    "tamper_denied": True, "wrong_key_denied": True, "missing_key_denied": True,
                    "authentication_before_plaintext_publication": True, "managed_custody_tested": False,
                    "storage_encryption_tested": False}
