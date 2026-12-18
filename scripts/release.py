"""Create and verify signed synthetic backend releases; never deploy to a live service."""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts import dev  # noqa: E402

VERSIONS = {"mode": "SYNTHETIC", "feature_version": "synthetic-5m-v1",
            "model_version": "synthetic-median-v1", "policy_version": "synthetic-points-v1"}


def digest(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def signature(mode, bundle, key):
    command = ["go", "run", "./tools/sign", "--mode", mode,
               "--input", str(bundle / "manifest.json"),
               "--signature", str(bundle / "manifest.sig"),
               "--key" if mode == "sign" else "--public", str(key)]
    subprocess.run(command, cwd=ROOT, check=True)


def source_state():
    return {"commit": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
            "dirty": bool(subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT))}


def check_commit(manifest, expected_commit):
    if expected_commit is not None and (not re.fullmatch(r"[0-9a-f]{40}", expected_commit)
                                       or manifest.get("commit") != expected_commit
                                       or manifest.get("dirty") is not False):
        raise RuntimeError("Expected exact clean source commit")


def binary_info(binary):
    return json.loads(subprocess.check_output(["go", "version", "-m", "-json", str(binary)], cwd=ROOT))


def go_sbom(binary, info):
    components = [{"type": "platform", "name": "Go standard library", "version": info["GoVersion"]}]
    for module in info.get("Deps", []):
        components.append({"type": "library", "name": module["Path"], "version": module["Version"]})
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"component": {"type": "application", "name": info["Path"],
                                         "hashes": [{"alg": "SHA-256", "content": digest(binary)}]}},
            "components": components}


def check_provenance(bundle, manifest):
    files = set(manifest["files"])
    binaries = {name: [bundle / path for path in files if path in (f"bin/{name}", f"bin/{name}.exe")]
                for name in ("gateway", "worker")}
    required = {"artifacts/features.json", "artifacts/replay.json", "api-sbom.json", "go-build.txt",
                "gateway-sbom.json", "worker-sbom.json", "package-lock.json", "apps/fraud-api/package.json"}
    if (not required <= files or any(len(paths) != 1 for paths in binaries.values())
            or "apps/fraud-api/dist/main.js" not in files):
        raise RuntimeError("Incomplete release inventory")
    for name, paths in binaries.items():
        binary = paths[0]
        info = binary_info(binary)
        settings = {item["Key"]: item["Value"] for item in info.get("Settings", [])}
        if (info.get("Path") != f"lmps-secure/apps/fraud-{name}"
                or settings.get("vcs") != "git" or settings.get("vcs.revision") != manifest.get("commit")
                or type(manifest.get("dirty")) is not bool
                or settings.get("vcs.modified") != str(manifest["dirty"]).lower()):
            raise RuntimeError("Binary source provenance mismatch: " + name)
        actual = json.loads((bundle / f"{name}-sbom.json").read_text(encoding="utf-8"))
        if actual != go_sbom(binary, info):
            raise RuntimeError("Binary SBOM mismatch: " + name)
    api_sbom = json.loads((bundle / "api-sbom.json").read_text(encoding="utf-8"))
    package = json.loads((bundle / "apps/fraud-api/package.json").read_text(encoding="utf-8"))
    lock = json.loads((bundle / "package-lock.json").read_text(encoding="utf-8"))
    expected = {package["name"] + "@" + package["version"]}
    for name in package.get("dependencies", {}):
        dependency = lock["packages"].get("apps/fraud-api/node_modules/" + name,
                                           lock["packages"].get("node_modules/" + name, {}))
        if not dependency.get("version"):
            raise RuntimeError("API dependency missing from lockfile: " + name)
        expected.add(name + "@" + dependency["version"])
    if (api_sbom.get("bomFormat") != "CycloneDX"
            or not expected <= {component.get("bom-ref") for component in api_sbom.get("components", [])}):
        raise RuntimeError("API SBOM mismatch")


def create(bundle, key, expected_commit=None):
    if key.resolve().is_relative_to(bundle.resolve()):
        raise RuntimeError("Signing key must be outside the release bundle")
    state = source_state()
    check_commit(state, expected_commit)
    bundle.mkdir(parents=True, exist_ok=False)
    # A new output directory excludes stale JavaScript and ignored precommit binaries/data.
    dev.build(bundle)
    binaries = [bundle / "bin" / (name + (".exe" if os.name == "nt" else ""))
                for name in ("gateway", "worker")]
    for relative in (Path("package-lock.json"), Path("apps/fraud-api/package.json")):
        source = ROOT / relative
        target = bundle / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
    npm = "npm.cmd" if os.name == "nt" else "npm"
    sbom = subprocess.check_output([npm, "sbom", "--workspace", "@lmps/fraud-api",
                                    "--omit=dev", "--sbom-format", "cyclonedx"], cwd=ROOT)
    (bundle / "api-sbom.json").write_bytes(sbom)
    go_inventory = subprocess.check_output(["go", "version", "-m", *map(str, binaries)], cwd=ROOT)
    (bundle / "go-build.txt").write_bytes(go_inventory)
    for binary in binaries:
        sbom = go_sbom(binary, binary_info(binary))
        (bundle / (binary.stem + "-sbom.json")).write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")
    if source_state() != state:
        raise RuntimeError("Source changed during release build; bundle remains unsigned")
    manifest = {"schema_version": 2, **VERSIONS, **state,
                "files": {path.relative_to(bundle).as_posix(): digest(path)
                          for path in sorted(bundle.rglob("*")) if path.is_file()}}
    check_provenance(bundle, manifest)
    (bundle / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    signature("sign", bundle, key)


def verify(bundle, public_key, expected_commit=None, expected_manifest_sha256=None):
    # The trusted key is supplied outside the bundle, never taken from its files.
    if public_key.resolve().is_relative_to(bundle.resolve()):
        raise RuntimeError("Trusted public key must be outside the release bundle")
    manifest_sha256 = digest(bundle / "manifest.json")
    if expected_manifest_sha256 is not None and (
            not isinstance(expected_manifest_sha256, str)
            or not re.fullmatch(r"[0-9a-f]{64}", expected_manifest_sha256)
            or manifest_sha256 != expected_manifest_sha256):
        raise RuntimeError("Release manifest digest mismatch")
    signature("verify", bundle, public_key)
    manifest = json.loads((bundle / "manifest.json").read_text(encoding="utf-8"))
    if manifest.get("schema_version") not in (1, 2) or any(manifest.get(k) != v for k, v in VERSIONS.items()):
        raise RuntimeError("Unsupported model, feature, policy or mode binding")
    check_commit(manifest, expected_commit)
    if expected_commit is not None and manifest["schema_version"] != 2:
        raise RuntimeError("Legacy release lacks rebuild provenance")
    if not manifest.get("files"):
        raise RuntimeError("Release has no artifacts")
    for name, expected in manifest["files"].items():
        path = bundle / name
        if "\\" in name or not path.resolve().is_relative_to(bundle.resolve()) or not path.is_file():
            raise RuntimeError("Invalid release artifact path")
        if digest(path) != expected:
            raise RuntimeError("Release artifact digest mismatch: " + name)
    actual = {p.relative_to(bundle).as_posix() for p in bundle.rglob("*") if p.is_file()}
    if actual != set(manifest["files"]) | {"manifest.json", "manifest.sig"}:
        raise RuntimeError("Unexpected files in release bundle")
    if manifest["schema_version"] == 2:
        check_provenance(bundle, manifest)
    if digest(bundle / "manifest.json") != manifest_sha256:
        raise RuntimeError("Release manifest digest changed during verification")
    return manifest


def activate(bundle, public_key, expected_commit=None, expected_manifest_sha256=None):
    witness = expected_manifest_sha256 if expected_manifest_sha256 is not None else digest(bundle / "manifest.json")
    verify(bundle, public_key, expected_commit, witness)
    # A simulation pointer cannot route requests or alter payment/database state.
    target = ROOT / "artifacts/active-release.json"
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=target.parent,
                                         prefix=".active-release-", suffix=".tmp", delete=False) as output:
            temporary = Path(output.name)
            json.dump({"mode": "SYNTHETIC", "bundle": str(bundle), "manifest_sha256": witness}, output)
            output.write("\n")
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, target)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("create", "verify", "activate"))
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--key", type=Path, required=True,
                        help="Private key for create; trusted public key for verify/activate")
    parser.add_argument("--expected-commit", help="Require a rebuilt release from this exact clean 40-character Git SHA")
    parser.add_argument("--expected-manifest-sha256", help="Retained exact manifest digest for verify/activate")
    args = parser.parse_args()
    if args.command == "create" and args.expected_manifest_sha256 is not None:
        parser.error("--expected-manifest-sha256 applies only to verify/activate")
    bundle = args.bundle.resolve()
    if not bundle.is_relative_to(ROOT / "artifacts"):
        parser.error("Synthetic releases must be under the repository's ignored artifacts folder")
    if args.command == "create":
        create(bundle, args.key.resolve(), args.expected_commit)
    elif args.command == "verify":
        verify(bundle, args.key.resolve(), args.expected_commit, args.expected_manifest_sha256)
    else:
        activate(bundle, args.key.resolve(), args.expected_commit, args.expected_manifest_sha256)
    print(f"Synthetic release {args.command} passed")
