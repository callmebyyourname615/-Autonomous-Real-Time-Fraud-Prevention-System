"""Exercise actual signatures, tamper rejection and safe synthetic rollback."""
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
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
        self.assertEqual(manifest["schema_version"], 2)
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
                             and path.name not in ("manifest.json", "manifest.sig")}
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
