"""Exercise actual signatures, tamper rejection and safe synthetic rollback."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts import release  # noqa: E402


class ReleaseTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        (release.ROOT / "artifacts").mkdir(exist_ok=True)
        cls.directory = tempfile.TemporaryDirectory(dir=release.ROOT / "artifacts")
        cls.root = Path(cls.directory.name)
        cls.key, cls.public = cls.root / "test.key", cls.root / "test.pub"
        subprocess.run(["go", "run", "./tools/sign", "--mode", "keygen",
                        "--key", str(cls.key), "--public", str(cls.public)],
                       cwd=release.ROOT, check=True)

    @classmethod
    def tearDownClass(cls):
        cls.directory.cleanup()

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
        path = self.bundle("incompatible", {"feature_version": "unsupported"})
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
        bundle = self.root / "full"
        release.create(bundle, self.key)
        manifest = release.verify(bundle, self.public)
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
