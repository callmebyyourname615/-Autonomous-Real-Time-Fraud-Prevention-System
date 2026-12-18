"""WAL copy callbacks restricted to a marked disposable migration fixture."""
import hashlib
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WAL_NAME = re.compile(r"(?:[0-9A-F]{24}(?:\.[0-9A-F]{8}\.backup)?|[0-9A-F]{8}\.history)")


def owned_root(path):
    path = Path(path)
    if (path.is_symlink() or path.resolve().parent != (ROOT / "artifacts").resolve() or
            not path.name.startswith("migration-")):
        raise ValueError("WAL callback requires an owned disposable migration directory")
    path = path.resolve()
    marker = path / ".pitr-owner"
    if marker.is_symlink() or not re.fullmatch(rb"[0-9a-f]{32}", marker.read_bytes()):
        raise ValueError("Invalid PITR ownership marker")
    for name in ("data", "data/pg_wal", "recovered", "recovered/pg_wal", "archive", "wal-digests", "restored-wal"):
        directory = path / name
        if directory.is_symlink() or not directory.resolve().is_relative_to(path):
            raise ValueError("WAL directory escapes the owned fixture")
    if not (path / "data/PG_VERSION").is_file():
        raise ValueError("Missing owned source cluster")
    return path


def digest(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def record(path, value):
    if path.is_symlink():
        raise ValueError("Symlinked WAL witness")
    try:
        with path.open("x", encoding="ascii") as output:
            output.write(value)
            output.flush()
            os.fsync(output.fileno())
    except FileExistsError:
        if path.read_text(encoding="ascii") != value:
            raise ValueError("WAL witness conflict") from None


def copy_file(source, target, expected, replace=False):
    # Archive publication never overwrites a name; restore replaces only validated PG scratch files.
    staging = None
    try:
        with tempfile.NamedTemporaryFile(dir=target.parent, prefix=target.name + ".", delete=False) as output:
            staging = Path(output.name)
            with source.open("rb") as incoming:
                shutil.copyfileobj(incoming, output)
            output.flush()
            os.fsync(output.fileno())
        if digest(staging) != expected:
            raise ValueError("Staged WAL checksum mismatch")
        if replace:
            os.replace(staging, target)
        else:
            try:
                os.link(staging, target)
            except FileExistsError:
                if target.is_symlink() or digest(target) != digest(staging):
                    raise ValueError("Existing WAL archive content differs") from None
    finally:
        if staging is not None:
            staging.unlink(missing_ok=True)


def transfer(mode, root, relative, name):
    root = owned_root(root)
    if not isinstance(name, str) or WAL_NAME.fullmatch(name) is None or mode not in ("archive", "restore"):
        raise ValueError("Invalid WAL callback operation/name")
    archive, witness = root / "archive" / name, root / "wal-digests" / (name + ".sha256")
    base = root / ("data" if mode == "archive" else "recovered")
    candidate = base / relative
    allowed_names = {name} if mode == "archive" else {name, "RECOVERYXLOG", "RECOVERYHISTORY"}
    if candidate.is_symlink() or candidate.resolve().parent != (base / "pg_wal").resolve() or candidate.name not in allowed_names:
        raise ValueError("WAL callback path escapes its allowed directory")
    if archive.is_symlink():
        raise ValueError("Symlinked WAL archive")
    if mode == "archive":
        value = digest(candidate)
        if witness.exists() and (witness.is_symlink() or witness.read_text(encoding="ascii") != value):
            raise ValueError("WAL witness conflict")
        copy_file(candidate, archive, value)
        record(witness, value)
    else:
        if witness.is_symlink():
            raise ValueError("Symlinked WAL witness")
        expected = witness.read_text(encoding="ascii")
        if not re.fullmatch(r"[0-9a-f]{64}", expected) or digest(archive) != expected:
            raise ValueError("Archived WAL checksum mismatch")
        copy_file(archive, candidate, expected, replace=True)
        record(root / "restored-wal" / (name + ".sha256"), expected)


if __name__ == "__main__":
    if len(sys.argv) != 5:
        raise SystemExit("Expected mode, fixture root, PostgreSQL path and WAL name")
    name = sys.argv[4] if WAL_NAME.fullmatch(sys.argv[4]) else "INVALID"
    try:
        transfer(*sys.argv[1:])
    except FileNotFoundError:
        print("Synthetic WAL unavailable: " + name, file=sys.stderr)
        raise SystemExit(1) from None  # PostgreSQL also probes history/WAL files that do not exist.
    except (OSError, ValueError) as error:
        print("Synthetic WAL callback refused [" + name + "]: " + str(error), file=sys.stderr)
        raise SystemExit(1) from None
