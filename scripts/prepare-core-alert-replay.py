#!/usr/bin/env python3
"""Build a standalone Linux replay packet from the clean Windows checkout."""

import argparse
import hashlib
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tarfile
import tempfile


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", required=True, type=Path)
    args = parser.parse_args()
    if platform.system() != "Windows":
        raise SystemExit("Build the operator packet in the Windows checkout.")
    repo = Path(__file__).resolve().parents[1]

    def git(*command):
        return subprocess.check_output(["git", *command], cwd=repo, text=True).strip()

    source = git("rev-parse", "HEAD")
    if not re.fullmatch(r"[0-9a-f]{40}", source) or git("status", "--porcelain"):
        raise SystemExit("The replay checkout must be clean.")
    output_dir = args.output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    archive = output_dir / f"lmps-core-alert-replay-{source[:12]}.tar.gz"
    checksum = archive.with_name(archive.name + ".sha256")
    if archive.exists() or checksum.exists():
        raise SystemExit("A replay packet or checksum already exists.")

    with tempfile.TemporaryDirectory(prefix="lmps-core-alert-replay-") as temp:
        stage = Path(temp)
        worker = stage / "fraud-worker-replay"
        environ = os.environ | {"GOOS": "linux", "GOARCH": "amd64", "CGO_ENABLED": "0", "GOWORK": "off"}
        subprocess.run(
            ["go", "build", "-buildvcs=false", "-trimpath", "-o", str(worker), "./apps/fraud-worker"],
            cwd=repo, env=environ, check=True,
        )
        with worker.open("rb") as stream:
            header = stream.read(20)
        if header[:7] != b"\x7fELF\x02\x01\x01" or header[18:20] != b"\x3e\x00":
            raise SystemExit("Expected a Linux amd64 worker.")
        for name in ("scripts/run-core-alert-comparison.py", "infra/wave2-bcel-policy.candidate.json"):
            shutil.copyfile(repo / name, stage / Path(name).name)
        (stage / "SOURCE_COMMIT").write_bytes((source + "\n").encode())
        entries = sorted(stage.iterdir())
        manifest = stage / "SHA256SUMS"
        manifest.write_bytes("".join(f"{sha256(path)}  {path.name}\n" for path in entries).encode())
        if git("rev-parse", "HEAD") != source or git("status", "--porcelain"):
            raise SystemExit("The replay checkout changed during build.")
        with tarfile.open(archive, "x:gz") as packet:
            for path in (*entries, manifest):
                info = packet.gettarinfo(str(path), arcname=path.name)
                info.uid = info.gid = 0
                info.uname = info.gname = ""
                info.mode = 0o700 if path == worker else 0o600
                with path.open("rb") as stream:
                    packet.addfile(info, stream)
    with checksum.open("xb") as stream:
        stream.write(f"{sha256(archive)}  {archive.name}\n".encode())
    print("REPLAY_PACKET", archive)
    print("CHECKSUM", checksum)


if __name__ == "__main__":
    main()
