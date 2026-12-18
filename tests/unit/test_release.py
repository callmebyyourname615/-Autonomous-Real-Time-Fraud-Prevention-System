"""Exercise actual signatures, tamper rejection and safe synthetic rollback."""
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from time import monotonic, sleep
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from scripts import release  # noqa: E402


class ReleaseTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        (release.ROOT / "artifacts").mkdir(exist_ok=True)
        cls.directory = tempfile.TemporaryDirectory(dir=release.ROOT / "artifacts")
        cls.addClassCleanup(cls.directory.cleanup)
        cls.root = Path(cls.directory.name)
        cls.key, cls.public = cls.root / "test.key", cls.root / "test.pub"
        subprocess.run(["go", "run", "./tools/sign", "--mode", "keygen",
                        "--key", str(cls.key), "--public", str(cls.public)],
                       cwd=release.ROOT, check=True)
        cls.full = cls.root / "full"
        dist = release.ROOT / "apps/fraud-api/dist"
        dist.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="stale-release-", dir=dist) as stale:
            (Path(stale) / "removed-source.js").write_text("throw new Error('stale');", encoding="utf-8")
            release.create(cls.full, cls.key)
            if list((cls.full / "apps/fraud-api/dist").rglob("removed-source.js")):
                raise AssertionError("Release copied stale API output")

    def bundle(self, name, version_overrides=None):
        path = self.root / name
        path.mkdir()
        (path / "engine.bin").write_bytes(b"synthetic backend artifact")
        manifest = {"schema_version": 1, **release.VERSIONS,
                    "files": {"engine.bin": release.digest(path / "engine.bin")}}
        manifest.update(version_overrides or {})
        (path / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        release.signature("sign", path, self.key)
        return path

    def test_tampered_artifact_cannot_replace_active_release(self):
        original = self.bundle("original")
        candidate = self.bundle("tampered")
        pointer = release.ROOT / "artifacts/active-release.json"
        previous = pointer.read_bytes() if pointer.exists() else None
        try:
            release.activate(original, self.public)
            before = pointer.read_bytes()
            (candidate / "engine.bin").write_bytes(b"changed")
            with self.assertRaisesRegex(RuntimeError, "digest mismatch"):
                release.activate(candidate, self.public)
            self.assertEqual(pointer.read_bytes(), before)
        finally:
            if previous is None:
                pointer.unlink(missing_ok=True)
            else:
                pointer.write_bytes(previous)

    def test_incompatible_binding_extra_file_and_embedded_trust(self):
        for field in ("feature_version", "model_version", "policy_version", "mode"):
            with self.subTest(field=field):
                path = self.bundle("incompatible-" + field, {field: "unsupported"})
                with self.assertRaisesRegex(RuntimeError, "binding"):
                    release.verify(path, self.public)
        path = self.bundle("extra")
        (path / "unsigned-file").write_bytes(b"extra")
        with self.assertRaisesRegex(RuntimeError, "Unexpected files"):
            release.verify(path, self.public)
        (path / "embedded.pub").write_bytes(self.public.read_bytes())
        with self.assertRaisesRegex(RuntimeError, "outside"):
            release.verify(path, path / "embedded.pub")

    def test_signed_path_escape_rejected(self):
        path = self.bundle("escape", {"files": {"../test.key": "invalid"}})
        with self.assertRaisesRegex(RuntimeError, "Invalid release artifact path"):
            release.verify(path, self.public)

    def test_create_and_rollback_preserve_data(self):
        # This exercises the real built artifacts and npm's CycloneDX output.
        bundle = self.full
        manifest = release.verify(bundle, self.public)
        self.assertEqual(manifest["schema_version"], 3)
        self.assertEqual(manifest["commit"], release.source_state()["commit"])
        if not manifest["dirty"]:
            self.assertEqual(release.verify(bundle, self.public, manifest["commit"]), manifest)
        else:
            with self.assertRaisesRegex(RuntimeError, "exact clean"):
                release.verify(bundle, self.public, manifest["commit"])
        self.assertTrue(manifest["files"])
        sbom = json.loads((bundle / "api-sbom.json").read_text(encoding="utf-8"))
        self.assertEqual(sbom["bomFormat"], "CycloneDX")
        self.assertTrue(sbom["components"])
        for name in ("gateway", "worker"):
            go_sbom = json.loads((bundle / f"{name}-sbom.json").read_text(encoding="utf-8"))
            self.assertEqual(go_sbom["bomFormat"], "CycloneDX")
            self.assertEqual(go_sbom["components"][0]["name"], "Go standard library")
        old = self.bundle("rollback")
        data = self.root / "new-data.json"
        data.write_text('{"requests":["SIM-NEW"]}', encoding="utf-8")
        pointer = release.ROOT / "artifacts/active-release.json"
        previous = pointer.read_bytes() if pointer.exists() else None
        try:
            release.activate(bundle, self.public)
            release.activate(old, self.public)
            self.assertEqual(json.loads(pointer.read_text())["bundle"], str(old))
            self.assertEqual(data.read_text(), '{"requests":["SIM-NEW"]}')
        finally:
            if previous is None:
                pointer.unlink(missing_ok=True)
            else:
                pointer.write_bytes(previous)

    def resign(self, bundle, manifest):
        manifest["files"] = {path.relative_to(bundle).as_posix(): release.digest(path)
                             for path in bundle.rglob("*") if path.is_file()
                             and path.relative_to(bundle).as_posix() not in ("manifest.json", "manifest.sig")}
        (bundle / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        (bundle / "manifest.sig").unlink()
        release.signature("sign", bundle, self.key)

    def test_signed_stale_provenance_and_incomplete_inventories_are_denied(self):
        for kind in ("commit", "dirty", "missing-sbom", "wrong-sbom", "wrong-api-sbom"):
            with self.subTest(kind=kind):
                bundle = self.root / kind
                shutil.copytree(self.full, bundle)
                manifest = json.loads((bundle / "manifest.json").read_text())
                if kind == "commit":
                    manifest["commit"] = "0" * 40
                elif kind == "dirty":
                    manifest["dirty"] = not manifest["dirty"]
                elif kind == "missing-sbom":
                    (bundle / "gateway-sbom.json").unlink()
                else:
                    path = bundle / ("api-sbom.json" if kind == "wrong-api-sbom" else "gateway-sbom.json")
                    sbom = json.loads(path.read_text())
                    sbom["components"] = []
                    path.write_text(json.dumps(sbom), encoding="utf-8")
                self.resign(bundle, manifest)
                with self.assertRaisesRegex(RuntimeError, "provenance|inventory|SBOM"):
                    release.verify(bundle, self.public)

    def test_expected_commit_never_accepts_legacy_or_dirty_sources(self):
        commit = release.source_state()["commit"]
        legacy = self.bundle("legacy-source", {"commit": commit, "dirty": False})
        release.verify(legacy, self.public)
        with self.assertRaisesRegex(RuntimeError, "Legacy"):
            release.verify(legacy, self.public, commit)
        for expected, state in ((commit, {"commit": commit, "dirty": True}),
                                ("0" * 40, {"commit": commit, "dirty": False}),
                                ("HEAD", {"commit": commit, "dirty": False})):
            with self.subTest(expected=expected, state=state), patch.object(release, "source_state", return_value=state):
                target = self.root / "not-created"
                with self.assertRaisesRegex(RuntimeError, "exact clean"):
                    release.create(target, self.key, expected)
                self.assertFalse(target.exists())
        with self.assertRaisesRegex(RuntimeError, "outside"):
            release.create(self.root / "embedded", self.root / "embedded/key.pem")

    def test_source_change_leaves_candidate_unsigned(self):
        state = release.source_state()

        def built_outputs(target):
            shutil.copytree(self.full, target, dirs_exist_ok=True,
                            ignore=shutil.ignore_patterns("manifest.json", "manifest.sig"))

        bundle = self.root / "source-changed"
        with patch.object(release.dev, "build", side_effect=built_outputs), patch.object(
                release, "source_state", side_effect=[state, {**state, "commit": "0" * 40}]):
            with self.assertRaisesRegex(RuntimeError, "Source changed"):
                release.create(bundle, self.key)
        self.assertFalse((bundle / "manifest.json").exists())
        self.assertFalse((bundle / "manifest.sig").exists())

    def test_retained_manifest_pins_binary_and_config_rollback(self):
        bundles = []
        for name in ("config-a", "config-b"):
            bundle = self.bundle(name, {"commit": "SIM-SAME-SOURCE"})
            (bundle / "engine.bin").write_bytes(("synthetic binary " + name).encode())
            (bundle / "synthetic-config.json").write_text(
                json.dumps({"fixture": name, "enforcementEnabled": False}), encoding="utf-8")
            self.resign(bundle, json.loads((bundle / "manifest.json").read_text()))
            bundles.append((bundle, release.digest(bundle / "manifest.json")))
        (first, first_digest), (second, second_digest) = bundles
        data = self.root / "rollback-data.json"
        data.write_text('{"requests":["SIM-BEFORE"],"state":"UNKNOWN"}', encoding="utf-8")
        pointer = release.ROOT / "artifacts/active-release.json"
        previous = pointer.read_bytes() if pointer.exists() else None
        try:
            for bundle, witness in bundles:
                release.activate(bundle, self.public, expected_manifest_sha256=witness)
            data.write_text('{"requests":["SIM-BEFORE","SIM-NEW"],"state":"UNKNOWN"}', encoding="utf-8")
            new_data, before = data.read_bytes(), pointer.read_bytes()
            # Both candidates have valid signatures and the same source label.
            with self.assertRaisesRegex(RuntimeError, "manifest digest"):
                release.activate(first, self.public, expected_manifest_sha256=second_digest)
            self.assertEqual(pointer.read_bytes(), before)
            release.activate(first, self.public, expected_manifest_sha256=first_digest)
            selected = json.loads(pointer.read_text())
            self.assertEqual(selected["manifest_sha256"], first_digest)
            self.assertEqual(Path(selected["bundle"]), first)
            self.assertEqual((first / "engine.bin").read_bytes(), b"synthetic binary config-a")
            self.assertEqual(json.loads((first / "synthetic-config.json").read_text()),
                             {"fixture": "config-a", "enforcementEnabled": False})
            self.assertEqual(data.read_bytes(), new_data)
        finally:
            if previous is None:
                pointer.unlink(missing_ok=True)
            else:
                pointer.write_bytes(previous)

    def test_pointer_publication_faults_preserve_destination_and_owned_cleanup(self):
        bundle = self.bundle("publication-fault")
        pointer = release.ROOT / "artifacts/active-release.json"
        previous = pointer.read_bytes() if pointer.exists() else None
        shared = pointer.with_suffix(".tmp")
        shared_before = shared.read_bytes() if shared.exists() else None
        with tempfile.NamedTemporaryFile(dir=pointer.parent, prefix=".active-release-unrelated-",
                                         suffix=".tmp", delete=False) as output:
            output.write(b"SIM-UNRELATED-STAGE")
            unrelated = Path(output.name)
        stages = set(pointer.parent.glob(".active-release-*.tmp"))

        def partial_write(value, destination):
            destination.write('{"mode":')
            raise OSError("injected pointer write failure")

        try:
            for existing in (True, False):
                for operation in ("write", "fsync", "replace"):
                    with self.subTest(existing=existing, operation=operation):
                        if existing:
                            pointer.write_bytes(b'{"mode":"SYNTHETIC","bundle":"SIM-EXISTING"}')
                        else:
                            pointer.unlink(missing_ok=True)
                        before = pointer.read_bytes() if pointer.exists() else None
                        owner, method = (release.json, "dump") if operation == "write" else (release.os, operation)
                        failure = partial_write if operation == "write" else OSError("injected pointer " + operation)
                        with patch.object(owner, method, side_effect=failure):
                            with self.assertRaisesRegex(OSError, "injected pointer"):
                                release.activate(bundle, self.public)
                        self.assertEqual(pointer.read_bytes() if pointer.exists() else None, before)
                        self.assertEqual(set(pointer.parent.glob(".active-release-*.tmp")), stages)
                        self.assertEqual(unrelated.read_bytes(), b"SIM-UNRELATED-STAGE")
                        self.assertEqual(shared.read_bytes() if shared.exists() else None, shared_before)
        finally:
            unrelated.unlink()
            if previous is None:
                pointer.unlink(missing_ok=True)
            else:
                pointer.write_bytes(previous)

    def test_manifest_swap_after_signature_verification_is_denied(self):
        bundle = self.bundle("manifest-swap")
        witness = release.digest(bundle / "manifest.json")
        signature = release.signature

        def swap_after_verify(mode, path, key):
            signature(mode, path, key)
            manifest = json.loads((path / "manifest.json").read_text())
            manifest["commit"] = "SIM-UNSIGNED-REPLACEMENT"
            (path / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

        with patch.object(release, "signature", side_effect=swap_after_verify):
            with self.assertRaisesRegex(RuntimeError, "changed during verification"):
                release.verify(bundle, self.public, expected_manifest_sha256=witness)
        for invalid in ("", "A" * 64, "not-a-digest", 123):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(RuntimeError, "manifest digest"):
                release.verify(bundle, self.public, expected_manifest_sha256=invalid)

    def test_owned_process_loss_preserves_complete_pointer_and_new_data(self):
        bundle = self.bundle("pointer-process-loss")
        witness = release.digest(bundle / "manifest.json")
        pointer = release.ROOT / "artifacts/active-release.json"
        previous = pointer.read_bytes() if pointer.exists() else None
        stages = set(pointer.parent.glob(".active-release-*.tmp"))
        data = self.root / "post-promotion-data.json"
        data.write_bytes(b'{"requests":["SIM-NEW"],"state":"UNKNOWN"}')
        new_data = data.read_bytes()
        script = """import json, sys, time
from pathlib import Path
from scripts import release
phase, bundle, public, witness, marker = sys.argv[1:]
dump, replace = json.dump, release.os.replace
def checkpoint(stage):
    with Path(marker).open('x', encoding='utf-8') as output:
        output.write(str(stage))
    time.sleep(30)
    raise RuntimeError('SIM-CHECKPOINT-NOT-KILLED')
def write(value, output):
    if phase != 'partial':
        return dump(value, output)
    output.write('{"mode":')
    output.flush()
    checkpoint(output.name)
def publish(source, target):
    if phase == 'synced':
        checkpoint(source)
    replace(source, target)
    if phase == 'published':
        checkpoint(source)
release.json.dump, release.os.replace = write, publish
release.activate(Path(bundle), Path(public), expected_manifest_sha256=witness)
"""
        try:
            for existing in (True, False):
                for phase in ("partial", "synced", "published"):
                    with self.subTest(existing=existing, phase=phase):
                        if existing:
                            pointer.write_bytes(b'{"mode":"SYNTHETIC","bundle":"SIM-PREVIOUS"}')
                        else:
                            pointer.unlink(missing_ok=True)
                        before = pointer.read_bytes() if pointer.exists() else None
                        marker = self.root / f"pointer-{existing}-{phase}.checkpoint"
                        stage = None
                        try:
                            with subprocess.Popen([sys.executable, "-c", script, phase, str(bundle), str(self.public),
                                                   witness, str(marker)], cwd=release.ROOT,
                                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
                                try:
                                    deadline = monotonic() + 20
                                    while process.poll() is None and monotonic() < deadline:
                                        try:
                                            receipt = marker.read_text(encoding="utf-8")
                                            if receipt.endswith(".tmp"):
                                                candidate = Path(receipt)
                                                self.assertFalse(candidate.is_symlink())
                                                self.assertEqual(candidate.resolve().parent, pointer.parent.resolve())
                                                self.assertTrue(candidate.name.startswith(".active-release-"))
                                                self.assertNotIn(candidate, stages)
                                                stage = candidate
                                                break
                                        except OSError:
                                            pass  # The child may still be writing its receipt.
                                        sleep(0.01)
                                    self.assertIsNotNone(stage, "Owned pointer child never reached its checkpoint")
                                    self.assertIsNone(process.poll())
                                    process.kill()
                                    stdout, stderr = process.communicate(timeout=5)
                                    self.assertNotEqual(process.returncode, 0)
                                    self.assertEqual((stdout, stderr), (b"", b""))
                                finally:
                                    if process.poll() is None:
                                        process.kill()
                                        process.communicate(timeout=5)
                            if phase == "published":
                                self.assertFalse(stage.exists())
                                selected = json.loads(pointer.read_text())
                            else:
                                self.assertEqual(pointer.read_bytes() if pointer.exists() else None, before)
                                if phase == "partial":
                                    self.assertEqual(stage.read_bytes(), b'{"mode":')
                                    with self.assertRaises(json.JSONDecodeError):
                                        json.loads(stage.read_bytes())
                                else:
                                    selected = json.loads(stage.read_text())
                            if phase != "partial":
                                self.assertEqual(selected, {"mode": "SYNTHETIC", "bundle": str(bundle),
                                                            "manifest_sha256": witness})
                            self.assertEqual(data.read_bytes(), new_data)
                        finally:
                            if stage is not None:
                                stage.unlink(missing_ok=True)  # Only the validated, owned child stage.
                        self.assertEqual(set(pointer.parent.glob(".active-release-*.tmp")), stages)
                        release.activate(bundle, self.public, expected_manifest_sha256=witness)
                        self.assertEqual(json.loads(pointer.read_text())["manifest_sha256"], witness)
                        self.assertEqual(data.read_bytes(), new_data)
        finally:
            if previous is None:
                pointer.unlink(missing_ok=True)
            else:
                pointer.write_bytes(previous)
        print("Exercised 6 owned pointer child kills, exact-digest retries and preservation of newer UNKNOWN data")
