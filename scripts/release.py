"""Create and verify signed synthetic backend releases; never deploy to a live service."""
import argparse
import hashlib
import importlib.metadata
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts import dev  # noqa: E402

VERSIONS = {"mode": "SYNTHETIC", "feature_version": "synthetic-5m-v1",
            "model_version": "synthetic-median-v1", "policy_version": "synthetic-points-v1"}
CORE_VERSIONS = {"feature_version": "synthetic-velocity-v1", "model_version": "synthetic-median-v1",
                 "rules_version": "synthetic-points-v1", "dataset_schema": "synthetic-frozen-dataset-v1",
                 "default_policy_mode": "OFF"}
REVIEW_FILES = ("scripts/readiness.py", "scripts/core_review.py", "scripts/case_audit.py",
                "infra/review.example.json", "docs/operations/core-review.md",
                *(f"docs/contracts/CR{number}.md" for number in range(15, 20)))
DISPATCH_CAPABILITY = "synthetic-durable-dispatch-v1"
WORKER_CAPABILITY = "synthetic-independent-outbox-v1"
HEALTH_CAPABILITY = "synthetic-owned-health-v1"
PROFILE_CAPABILITY = "synthetic-point-in-time-profiles-v1"
ACTIVITY_CAPABILITY = "synthetic-account-activity-v1"
ACTIVITY_FILES = ("database/migrations/012_account_activity.sql", "docs/data/activity.md")
RULE_CAPABILITY = "synthetic-candidate-rules-v1"
RULE_FILES = ("infra/rules.example.json", "docs/data/rules.md")
EVALUATION_CAPABILITY = "synthetic-rule-evaluation-v1"
EVALUATION_FILES = ("apps/fraud-ai/evaluation.py", "docs/data/evaluation.md")
COMPARISON_CAPABILITY = "synthetic-rule-comparison-v1"
COMPARISON_FILES = ("docs/data/comparison.md",)
ALERT_CAPABILITY = "synthetic-score100-alert-v1"
ALERT_FILES = ("database/migrations/013_score100_alerts.sql",)
COUNTER_CAPABILITY = "synthetic-durable-counters-v1"
COUNTER_FILES = ("database/migrations/014_activity_counters.sql",)
BEHAVIOR_CAPABILITY = "synthetic-behavior-analysis-v1"
BEHAVIOR_FILES = ("database/migrations/015_behavior_analysis.sql", "apps/fraud-ai/behavior.py")
MONITORING_CAPABILITY = "synthetic-behavior-monitoring-v1"
MONITORING_FILES = ("apps/fraud-ai/monitoring.py",)
ANALYTICS_OPS_CAPABILITY = "synthetic-analysis-operations-v1"
ANALYTICS_OPS_FILES = ("database/migrations/016_analysis_operations.sql",)
PROFILE_FILES = ("infra/profiles.example.json", "docs/data/profiles.md")
HEALTH_FILES = ("docs/operations/runtime-health.md",)
AUDIT_FILES = ("scripts/dispatch_audit.py", "docs/operations/dispatch-audit.md")
WORKER_FILES = ("infra/worker.example.json", "docs/operations/notification-worker.md")
DISPATCH_FILES = ("database/migrations/010_dispatch_control.sql", "database/migrations/011_dispatch_status.sql",
                  "docs/api/dispatch-control.md", "docs/operations/dispatch-control.md")


def digest(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def signature(mode, bundle, key):
    signer = ROOT / "bin" / ("sign.exe" if os.name == "nt" else "sign")
    command = [str(signer)] if signer.is_file() else ["go", "run", "./tools/sign"]
    command += ["--mode", mode,
               "--input", str(bundle / "manifest.json"),
               "--signature", str(bundle / "manifest.sig"),
               "--key" if mode == "sign" else "--public", str(key)]
    subprocess.run(command, cwd=ROOT, check=True, capture_output=True, timeout=30)


def source_state():
    return {"commit": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
            "dirty": bool(subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT))}


def check_commit(manifest, expected_commit):
    if expected_commit is not None and (not re.fullmatch(r"[0-9a-f]{40}", expected_commit)
                                       or manifest.get("commit") != expected_commit
                                       or manifest.get("dirty") is not False):
        raise RuntimeError("Expected exact clean source commit")


def binary_info(binary):
    return json.loads(subprocess.check_output(["go", "version", "-m", "-json", str(binary)], cwd=ROOT,
                                             stderr=subprocess.PIPE, timeout=30))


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
                for name in (("gateway", "worker", "sign") if manifest["schema_version"] == 3 else ("gateway", "worker"))}
    required = {"artifacts/features.json", "artifacts/replay.json", "api-sbom.json", "go-build.txt",
                "gateway-sbom.json", "worker-sbom.json", "package-lock.json", "apps/fraud-api/package.json"}
    if (not required <= files or any(len(paths) != 1 for paths in binaries.values())
            or "apps/fraud-api/dist/main.js" not in files):
        raise RuntimeError("Incomplete release inventory")
    for name, paths in binaries.items():
        binary = paths[0]
        info = binary_info(binary)
        settings = {item["Key"]: item["Value"] for item in info.get("Settings", [])}
        expected_path = "lmps-secure/tools/sign" if name == "sign" else f"lmps-secure/apps/fraud-{name}"
        if (info.get("Path") != expected_path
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
    if manifest["schema_version"] == 3:
        check_core_inventory(bundle, manifest)


def copy_core_inventory(bundle):
    names = ["package.json", ".nvmrc", ".python-version", "requirements-ai.txt", "infra/core.example.json",
             "database/experiments/cases.sql", "database/experiments/case_alerts.sql",
             "database/experiments/case_alerts_recovery.sql",
             "docs/operations/alert-delivery.md", "scripts/core_ops.py", "scripts/migrations.py",
             "scripts/release.py", "scripts/dev.py", "scripts/backup_crypto.cjs", "docs/operations/local-core.md",
             "docs/data/outcomes.md", "docs/data/catalog.md", "docs/api/core.md"]
    names += list(REVIEW_FILES)
    names += list(WORKER_FILES)
    names += list(HEALTH_FILES)
    names += list(PROFILE_FILES)
    names += list(RULE_FILES)
    names += [name for name in EVALUATION_FILES if not name.startswith('apps/fraud-ai/')]
    names += list(COMPARISON_FILES)
    names += [name for name in ACTIVITY_FILES if not name.startswith('database/migrations/')]
    names += list(AUDIT_FILES)
    names += ["docs/operations/credential-rotation.md", "docs/operations/database-upgrade.md"]
    names += [name for name in DISPATCH_FILES if not name.startswith("database/migrations/")]
    names += [path.relative_to(ROOT).as_posix() for path in (ROOT / "apps/fraud-ai").glob("*.py") if not path.name.startswith("test_")]
    names += [path.relative_to(ROOT).as_posix() for path in (ROOT / "database/migrations").iterdir() if path.suffix in (".sql", ".json")]
    for name in names:
        target = bundle / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / name, target)
    components = []
    for name in ("psycopg", "psycopg-binary", *(("tzdata",) if os.name == "nt" else ())):
        distribution = importlib.metadata.distribution(name)
        expected = "2026.6" if name == "tzdata" else "3.3.10"
        if distribution.version != expected:
            raise RuntimeError("Pinned Python runtime dependency unavailable: " + name)
        for item in distribution.files or []:
            relative = Path(item)
            if ".." in relative.parts or relative.is_absolute():
                raise RuntimeError("Unsafe Python distribution entry")
            if relative.suffix == ".pyc":
                continue
            source = Path(distribution.locate_file(item))
            if source.is_symlink() or not source.is_file():
                raise RuntimeError("Invalid Python distribution entry")
            target = bundle / "python-runtime" / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, target)
        components.append({"type": "library", "name": name, "version": distribution.version})
    if platform.python_version() != (ROOT / ".python-version").read_text().strip():
        raise RuntimeError("Build with the pinned Python runtime")
    (bundle / "python-sbom.json").write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {"component": {"type": "application", "name": "LMPS synthetic AI CLI"},
                     "runtime": platform.python_version(), "platform": platform.system(), "architecture": platform.machine()},
        "components": components}, indent=2) + "\n", encoding="utf-8")
    npm = "npm.cmd" if os.name == "nt" else "npm"
    with tempfile.TemporaryDirectory(prefix="core-api-runtime-", dir=ROOT / "artifacts") as directory:
        stage = Path(directory)
        (stage / "apps/fraud-api").mkdir(parents=True)
        for name in ("package.json", "package-lock.json", "apps/fraud-api/package.json"):
            shutil.copy2(bundle / name, stage / name)
        subprocess.run([npm, "ci", "--prefix", str(stage), "--workspace", "@lmps/fraud-api", "--omit=dev",
                        "--ignore-scripts", "--no-audit", "--no-fund"], cwd=ROOT, check=True)
        workspace = stage / "node_modules/@lmps/fraud-api"
        if workspace.resolve() != (stage / "apps/fraud-api").resolve():
            raise RuntimeError("Unexpected API workspace link")
        if workspace.is_symlink():
            workspace.unlink()
        elif workspace.is_junction():
            workspace.rmdir()
        else:
            raise RuntimeError("Expected an API workspace link")
        with zipfile.ZipFile(bundle / "api-runtime.zip", "x", compression=zipfile.ZIP_DEFLATED) as archive:
            for path in sorted((stage / "node_modules").rglob("*")):
                if path.is_file() and ".bin" not in path.relative_to(stage).parts:
                    if path.is_symlink() or not path.resolve().is_relative_to(stage):
                        raise RuntimeError("Unsafe API runtime entry")
                    archive.write(path, path.relative_to(stage).as_posix())


def check_core_inventory(bundle, manifest):
    from scripts.migrations import verified_sources
    required = {"package.json", ".nvmrc", ".python-version", "requirements-ai.txt", "python-sbom.json", "sign-sbom.json", "api-runtime.zip",
                "apps/fraud-ai/outcomes.py", "apps/fraud-ai/catalog.py", "apps/fraud-ai/intake.py", "apps/fraud-ai/datasets.py",
                "apps/fraud-ai/splits.py", "scripts/core_ops.py", "scripts/migrations.py", "scripts/backup_crypto.cjs",
                "database/migrations/manifest.json", "database/experiments/cases.sql", "infra/core.example.json"}
    if not required <= set(manifest["files"]) or manifest.get("core_versions") != CORE_VERSIONS:
        raise RuntimeError("Incomplete core release inventory")
    review_files = set(REVIEW_FILES)
    if review_files & set(manifest['files']) and not review_files <= set(manifest['files']):
        raise RuntimeError('Incomplete core review inventory')
    if set(AUDIT_FILES) & set(manifest['files']) and not set(AUDIT_FILES) <= set(manifest['files']):
        raise RuntimeError('Incomplete dispatch audit inventory')
    capabilities = manifest.get('core_capabilities', [])
    if (not isinstance(capabilities, list) or any(not isinstance(item, str) for item in capabilities)
            or len(capabilities) != len(set(capabilities))
            or not set(capabilities) <= {DISPATCH_CAPABILITY, WORKER_CAPABILITY, HEALTH_CAPABILITY, PROFILE_CAPABILITY, ACTIVITY_CAPABILITY, RULE_CAPABILITY, EVALUATION_CAPABILITY, COMPARISON_CAPABILITY, ALERT_CAPABILITY, COUNTER_CAPABILITY, BEHAVIOR_CAPABILITY, MONITORING_CAPABILITY, ANALYTICS_OPS_CAPABILITY}):
        raise RuntimeError('Unsupported core release capability')
    for capability, files, prerequisites in (
            (COUNTER_CAPABILITY, COUNTER_FILES, ()),
            (BEHAVIOR_CAPABILITY, BEHAVIOR_FILES, (COUNTER_CAPABILITY, WORKER_CAPABILITY)),
            (MONITORING_CAPABILITY, MONITORING_FILES, (BEHAVIOR_CAPABILITY,)),
            (ANALYTICS_OPS_CAPABILITY, ANALYTICS_OPS_FILES, (BEHAVIOR_CAPABILITY, MONITORING_CAPABILITY))):
        if set(files) & set(manifest['files']) or capability in capabilities:
            if (not set(files) <= set(manifest['files']) or capability not in capabilities
                    or not set(prerequisites) <= set(capabilities)):
                raise RuntimeError('Incomplete behavior capability inventory')
    dispatch_files = set(DISPATCH_FILES)
    if set(ALERT_FILES) & set(manifest['files']) or ALERT_CAPABILITY in capabilities:
        if not set(ALERT_FILES) <= set(manifest['files']) or ALERT_CAPABILITY not in capabilities:
            raise RuntimeError('Incomplete score100 alert capability')
    if dispatch_files & set(manifest['files']) or DISPATCH_CAPABILITY in capabilities:
        if not dispatch_files <= set(manifest['files']) or DISPATCH_CAPABILITY not in capabilities:
            raise RuntimeError('Incomplete durable dispatch capability')
    worker_files = set(WORKER_FILES)
    if worker_files & set(manifest['files']) or WORKER_CAPABILITY in capabilities:
        if not worker_files <= set(manifest['files']) or WORKER_CAPABILITY not in capabilities:
            raise RuntimeError('Incomplete independent outbox capability')
    if set(HEALTH_FILES) & set(manifest['files']) or HEALTH_CAPABILITY in capabilities:
        if not set(HEALTH_FILES) <= set(manifest['files']) or HEALTH_CAPABILITY not in capabilities:
            raise RuntimeError('Incomplete owned health capability')
    if set(PROFILE_FILES) & set(manifest['files']) or PROFILE_CAPABILITY in capabilities:
        if not set(PROFILE_FILES) <= set(manifest['files']) or PROFILE_CAPABILITY not in capabilities:
            raise RuntimeError('Incomplete point-in-time profile capability')
    if set(ACTIVITY_FILES) & set(manifest['files']) or ACTIVITY_CAPABILITY in capabilities:
        if not set(ACTIVITY_FILES) <= set(manifest['files']) or ACTIVITY_CAPABILITY not in capabilities:
            raise RuntimeError('Incomplete account activity capability')
    if set(RULE_FILES) & set(manifest['files']) or RULE_CAPABILITY in capabilities:
        if not set(RULE_FILES) <= set(manifest['files']) or RULE_CAPABILITY not in capabilities:
            raise RuntimeError('Incomplete candidate rules capability')
    if set(EVALUATION_FILES) & set(manifest['files']) or EVALUATION_CAPABILITY in capabilities:
        if not set(EVALUATION_FILES) <= set(manifest['files']) or EVALUATION_CAPABILITY not in capabilities:
            raise RuntimeError('Incomplete rule evaluation capability')
    if set(COMPARISON_FILES) & set(manifest['files']) or COMPARISON_CAPABILITY in capabilities:
        if (not set(COMPARISON_FILES) <= set(manifest['files']) or COMPARISON_CAPABILITY not in capabilities
                or EVALUATION_CAPABILITY not in capabilities):
            raise RuntimeError('Incomplete rule comparison capability')
    verified_sources(bundle / "database/migrations")
    if "database/migrations/017_alert_delivery.sql" in manifest['files']:
        if not {"database/migrations/018_alert_delivery_recovery.sql",
                "database/experiments/case_alerts.sql", "database/experiments/case_alerts_recovery.sql",
                "docs/operations/alert-delivery.md"} <= set(manifest['files']):
            raise RuntimeError("Incomplete alert delivery recovery inventory")
    sbom = json.loads((bundle / "python-sbom.json").read_text(encoding="utf-8"))
    if (sbom.get("bomFormat") != "CycloneDX" or sbom.get("metadata", {}).get("runtime") != (bundle / ".python-version").read_text().strip()
            or {item["name"]: item["version"] for item in sbom.get("components", [])} != {
                "psycopg": "3.3.10", "psycopg-binary": "3.3.10", **({"tzdata": "2026.6"} if sbom.get("metadata", {}).get("platform") == "Windows" else {})}):
        raise RuntimeError("Python runtime inventory mismatch")
    for name, version in (("psycopg", "3.3.10"), ("psycopg_binary", "3.3.10")):
        if not (bundle / "python-runtime" / name / "__init__.py").is_file() or not (
                bundle / "python-runtime" / f"{name}-{version}.dist-info" / "METADATA").is_file():
            raise RuntimeError("Missing Python runtime package")
    lock = json.loads((bundle / "package-lock.json").read_text(encoding="utf-8"))
    package = json.loads((bundle / "apps/fraud-api/package.json").read_text(encoding="utf-8"))
    with zipfile.ZipFile(bundle / "api-runtime.zip") as archive:
        for name in package.get("dependencies", {}):
            relative = "node_modules/" + name
            expected = lock["packages"].get("apps/fraud-api/" + relative, lock["packages"].get(relative, {})).get("version")
            if json.loads(archive.read(relative + "/package.json")).get("version") != expected:
                raise RuntimeError("Missing locked API runtime package: " + name)


def create(bundle, key, expected_commit=None):
    if key.resolve().is_relative_to(bundle.resolve()):
        raise RuntimeError("Signing key must be outside the release bundle")
    state = source_state()
    check_commit(state, expected_commit)
    bundle.mkdir(parents=True, exist_ok=False)
    # A new output directory excludes stale JavaScript and ignored precommit binaries/data.
    dev.build(bundle)
    if source_state() != state:
        raise RuntimeError("Source changed during release build; bundle remains unsigned")
    binaries = [bundle / "bin" / (name + (".exe" if os.name == "nt" else ""))
                for name in ("gateway", "worker", "sign")]
    for relative in (Path("package-lock.json"), Path("apps/fraud-api/package.json")):
        source = ROOT / relative
        target = bundle / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
    copy_core_inventory(bundle)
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
    manifest = {"schema_version": 3, **VERSIONS, "core_versions": CORE_VERSIONS,
                "core_capabilities": [DISPATCH_CAPABILITY, WORKER_CAPABILITY, HEALTH_CAPABILITY, PROFILE_CAPABILITY, ACTIVITY_CAPABILITY, RULE_CAPABILITY, EVALUATION_CAPABILITY, COMPARISON_CAPABILITY, ALERT_CAPABILITY, COUNTER_CAPABILITY, BEHAVIOR_CAPABILITY, MONITORING_CAPABILITY, ANALYTICS_OPS_CAPABILITY], **state,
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
    if manifest.get("schema_version") not in (1, 2, 3) or any(manifest.get(k) != v for k, v in VERSIONS.items()):
        raise RuntimeError("Unsupported model, feature, policy or mode binding")
    check_commit(manifest, expected_commit)
    if expected_commit is not None and manifest["schema_version"] not in (2, 3):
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
    if manifest["schema_version"] in (2, 3):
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
