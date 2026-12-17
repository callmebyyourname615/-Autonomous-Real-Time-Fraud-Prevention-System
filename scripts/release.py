"""Create and verify signed synthetic backend releases; never deploy to a live service."""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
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


def create(bundle, key):
    bundle.mkdir(parents=True, exist_ok=False)
    binaries = [ROOT / "bin" / (name + (".exe" if os.name == "nt" else ""))
                for name in ("gateway", "worker")]
    files = [*binaries,
             ROOT / "artifacts/features.json", ROOT / "artifacts/replay.json"]
    api_files = sorted((ROOT / "apps/fraud-api/dist").rglob("*.js"))
    if not api_files:
        raise RuntimeError("Build the backend before creating a release")
    files.extend(api_files)
    for source in files:
        relative = source.relative_to(ROOT)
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
        info = json.loads(subprocess.check_output(["go", "version", "-m", "-json", str(binary)], cwd=ROOT))
        components = [{"type": "platform", "name": "Go standard library", "version": info["GoVersion"]}]
        for module in info.get("Deps", []):
            components.append({"type": "library", "name": module["Path"], "version": module["Version"]})
        sbom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                "metadata": {"component": {"type": "application", "name": info["Path"],
                                             "hashes": [{"alg": "SHA-256", "content": digest(binary)}]}},
                "components": components}
        (bundle / (binary.stem + "-sbom.json")).write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")
    manifest = {"schema_version": 1, **VERSIONS,
                "commit": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
                "dirty": bool(subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT)),
                "files": {path.relative_to(bundle).as_posix(): digest(path)
                          for path in sorted(bundle.rglob("*")) if path.is_file()}}
    (bundle / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    signature("sign", bundle, key)


def verify(bundle, public_key):
    # The trusted key is supplied outside the bundle, never taken from its files.
    if public_key.resolve().is_relative_to(bundle.resolve()):
        raise RuntimeError("Trusted public key must be outside the release bundle")
    signature("verify", bundle, public_key)
    manifest = json.loads((bundle / "manifest.json").read_text(encoding="utf-8"))
    if manifest.get("schema_version") != 1 or any(manifest.get(k) != v for k, v in VERSIONS.items()):
        raise RuntimeError("Unsupported model, feature, policy or mode binding")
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
    return manifest


def activate(bundle, public_key):
    verify(bundle, public_key)
    # A simulation pointer cannot route requests or alter payment/database state.
    target = ROOT / "artifacts/active-release.json"
    temporary = target.with_suffix(".tmp")
    temporary.write_text(json.dumps({"mode": "SYNTHETIC", "bundle": str(bundle),
                                     "manifest_sha256": digest(bundle / "manifest.json")}) + "\n", encoding="utf-8")
    temporary.replace(target)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("create", "verify", "activate"))
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--key", type=Path, required=True,
                        help="Private key for create; trusted public key for verify/activate")
    args = parser.parse_args()
    bundle = args.bundle.resolve()
    if not bundle.is_relative_to(ROOT / "artifacts"):
        parser.error("Synthetic releases must be under the repository's ignored artifacts folder")
    if args.command == "create":
        create(bundle, args.key.resolve())
    elif args.command == "verify":
        verify(bundle, args.key.resolve())
    else:
        activate(bundle, args.key.resolve())
    print(f"Synthetic release {args.command} passed")
