#!/usr/bin/env python3
"""Build a coherent Linux Core packet from one exact, clean source commit."""

import argparse
import gzip
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NPM = "npm.cmd" if os.name == "nt" else "npm"
REQUIRE = re.compile(r"""\brequire\s*\(\s*(['"])([^'"]+)\1\s*\)""")


def require(ok, code):
    if not ok:
        raise RuntimeError(code)


def command(*args, cwd=ROOT, env=None, capture=False):
    return subprocess.run(args, cwd=cwd, env=env, check=True, text=True,
                          stdout=subprocess.PIPE if capture else None).stdout


def verifier(path):
    spec = importlib.util.spec_from_file_location("core_packet_verify", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def portal_payload(dist, destination):
    """Walk the standalone CommonJS entrypoint's static local dependency closure."""
    builtins = set(json.loads(command("node", "-p", "JSON.stringify(require('node:module').builtinModules)",
                                      capture=True)))
    queued = [dist / "portal-standalone-main.js"]
    seen = set()
    while queued:
        source = queued.pop()
        if source in seen:
            continue
        seen.add(source)
        relative = source.relative_to(dist)
        require(source.is_file() and (relative.as_posix() == "portal-standalone-main.js"
                or re.fullmatch(r"portal/[a-z][a-z0-9-]*\.js", relative.as_posix())), "UNEXPECTED_PORTAL_DEPENDENCY")
        text = source.read_text(encoding="utf-8")
        refs = REQUIRE.findall(text)
        require(len(refs) == len(re.findall(r"\brequire\s*\(", text)), "DYNAMIC_PORTAL_DEPENDENCY")
        for _, name in refs:
            if name.startswith("./"):
                queued.append((source.parent / (name + ("" if name.endswith(".js") else ".js"))).resolve())
            else:
                require(name.removeprefix("node:") in builtins, "EXTERNAL_PORTAL_DEPENDENCY_NOT_PACKAGED")
        command("node", "--check", str(source))
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)


def archive_packet(out, payload, files):
    with out.open("xb") as raw, gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) as compressed, \
            tarfile.open(fileobj=compressed, mode="w") as tar:
        for name in sorted(files):
            path = payload / name
            item = tarfile.TarInfo(name)
            item.mode = 0o755 if name == "fraud-worker-linux-amd64" else 0o644
            item.size = path.stat().st_size
            with path.open("rb") as source:
                tar.addfile(item, source)


def verify_extraction(archive, root, names, verify, manifest):
    root.mkdir()
    seen = set()
    with tarfile.open(archive, "r:gz") as tar:
        for item in tar:
            require(item.isfile() and item.name in names and item.name not in seen, "ARCHIVE_INVENTORY_MISMATCH")
            expected = manifest["artifacts"].get(item.name, {}).get("mode", "0644")
            require(item.mode == int(expected, 8), "ARCHIVE_ARTIFACT_MODE_MISMATCH")
            seen.add(item.name)
            output = root / item.name
            output.parent.mkdir(parents=True, exist_ok=True)
            with tar.extractfile(item) as src, output.open("xb") as dst:
                shutil.copyfileobj(src, dst)
            output.chmod(item.mode)
    require(seen == names and verify.verify_packet(root, check_mode=os.name != "nt") == manifest, "ARCHIVE_VERIFY_FAILED")
    command("node", "--check", str(root / "core-portal" / "portal-standalone-main.js"))


def build(args):
    require(re.fullmatch(r"[0-9a-f]{40}", args.commit) is not None, "EXACT_SOURCE_SHA_REQUIRED")
    require(command("git", "rev-parse", "HEAD", capture=True).strip() == args.commit
            and not command("git", "status", "--porcelain", "--untracked-files=all", capture=True).strip(),
            "CLEAN_EXACT_SOURCE_CHECKOUT_REQUIRED")
    require(args.output.is_absolute() and not args.output.exists() and args.output.parent.is_dir(),
            "FRESH_ABSOLUTE_OUTPUT_DIRECTORY_REQUIRED")
    deliveries = Path.home() / "Desktop" / "LMPS-deliveries"
    if args.delivery:
        require(os.name == "nt" and args.output.parent.resolve() == deliveries.resolve()
                and args.output.name.isdecimal() and int(args.output.name) > 13, "USE_NEW_NATIVE_WINDOWS_DELIVERY_DIRECTORY")
        highest = max((int(path.name) for path in deliveries.iterdir() if path.name.isdecimal()), default=13)
        require(int(args.output.name) == max(highest, 13) + 1, "USE_NEXT_WINDOWS_DELIVERY_NUMBER")
        purpose = "REVIEWED_DELIVERY"
    else:
        require(not args.output.resolve().is_relative_to(deliveries.resolve()), "REHEARSAL_MUST_STAY_OUTSIDE_DELIVERIES")
        purpose = "REHEARSAL"
    with tempfile.TemporaryDirectory(prefix="lmps-core-build-", dir=args.output.parent) as staging:
        work = Path(staging)
        source, payload = work / "source", work / "payload"
        payload.mkdir()
        exported = work / "source.zip"
        command("git", "-c", "core.autocrlf=false", "-c", "core.eol=lf",
                "archive", "--format=zip", "--output", str(exported), args.commit)
        with zipfile.ZipFile(exported) as bundle:
            bundle.extractall(source)
        node_version = "v" + (source / ".nvmrc").read_text().strip()
        go_version = re.search(r"^go ([0-9.]+)$", (source / "go.mod").read_text(), re.MULTILINE).group(1)
        go_env = os.environ | {"GOOS": "linux", "GOARCH": "amd64", "GOAMD64": "v1", "CGO_ENABLED": "0",
                               "GOFLAGS": "", "GOEXPERIMENT": "", "GOWORK": "off",
                               "GOTOOLCHAIN": "go" + go_version, "GOENV": "off"}
        require(command("go", "version", cwd=source, env=go_env, capture=True).split()[2] == "go" + go_version
                and command("node", "--version", capture=True).strip() == node_version, "PINNED_GO_AND_NODE_REQUIRED")
        command("go", "build", "-trimpath", "-buildvcs=false", "-ldflags=-s -w",
                "-o", str(payload / "fraud-worker-linux-amd64"), "./apps/fraud-worker", cwd=source, env=go_env)
        command(NPM, "ci", "--workspace", "@lmps/fraud-api", "--include-workspace-root=false",
                "--ignore-scripts", "--no-audit", "--no-fund", cwd=source)
        command(NPM, "run", "build:core", cwd=source)
        portal_payload(source / "apps/fraud-api/dist", payload / "core-portal")
        for name in ("run-core-candidates.py", "run-core-replay.py"):
            shutil.copyfile(source / "scripts" / name, payload / name)
        deploy = source / "deploy/core-alerts"
        for name in ("install-core-alerts.sh", "upgrade-existing-core.py", "trainer-hold.py", "OPERATE.md"):
            shutil.copyfile(deploy / name, payload / name)
        require(b"\r" not in (payload / "install-core-alerts.sh").read_bytes(), "INSTALLER_REQUIRES_CANONICAL_LF")
        verify = verifier(deploy / "upgrade-existing-core.py")
        files = verify.packet_entries(payload)
        manifest = {"contract": verify.PACKET_CONTRACT, "target": "linux/amd64", "sourceCommit": args.commit,
                    "purpose": purpose, "buildGo": go_version, "buildNode": node_version, "artifacts": files}
        packet_manifest = payload / "release.json"
        packet_manifest.write_bytes((json.dumps(manifest, indent=2) + "\n").encode())
        (payload / "SHA256SUMS").write_bytes(verify.checksum_text(files, verify.digest(packet_manifest)).encode())
        name = "lmps-core-alerts-" + args.commit[:12] + ".tar.gz"
        archive = work / name
        names = set(files) | {"release.json", "SHA256SUMS"}
        archive_packet(archive, payload, names)
        verify_extraction(archive, work / "extracted", names, verify, manifest)
        sha = verify.digest(archive)
        require(command("git", "rev-parse", "HEAD", capture=True).strip() == args.commit
                and not command("git", "status", "--porcelain", "--untracked-files=all", capture=True).strip(),
                "SOURCE_CHANGED_DURING_BUILD")
        args.output.mkdir()
        with archive.open("rb") as src, (args.output / name).open("xb") as dst:
            shutil.copyfileobj(src, dst)
        require(verify.digest(args.output / name) == sha, "PUBLISHED_PACKET_DIGEST_MISMATCH")
        with (args.output / (name + ".sha256")).open("x", encoding="ascii", newline="\n") as checksum:
            checksum.write(f"{sha}  {name}\n")
        print(f"{purpose} {args.commit}\n{args.output / name}\nSHA256 {sha}")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--delivery", action="store_true", help="Publish only an explicitly accepted integration commit")
    build(parser.parse_args())


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError, subprocess.CalledProcessError) as error:
        print("CORE_PACKET_BUILD_FAILED " + str(error), file=sys.stderr)
        raise SystemExit(1) from None
