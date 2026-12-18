"""A green local checklist/report cannot grant release activation."""
import copy
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from scripts import readiness, release  # noqa: E402


class ReadinessTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        (release.ROOT / "artifacts").mkdir(exist_ok=True)
        cls.directory = tempfile.TemporaryDirectory(prefix="readiness-", dir=release.ROOT / "artifacts")
        cls.root = Path(cls.directory.name)
        cls.key, cls.public = cls.root / "test.key", cls.root / "test.pub"
        subprocess.run(["go", "run", "./tools/sign", "--mode", "keygen", "--key", str(cls.key), "--public", str(cls.public)],
                       cwd=release.ROOT, check=True)

    @classmethod
    def tearDownClass(cls):
        cls.directory.cleanup()

    def fixture(self):
        root = self.root / self._testMethodName
        bundle, plan = root / "bundle", root / "Plan"
        bundle.mkdir(parents=True)
        plan.mkdir()
        for name in ("README.md", "HANDOFF.md", "ACCEPTANCE.md", *(phase + ".md" for phase in readiness.PHASES)):
            shutil.copyfile(release.ROOT / "Plan" / name, plan / name)
        (bundle / "engine.bin").write_bytes(b"synthetic readiness fixture")
        manifest = {"schema_version": 1, **release.VERSIONS, "dirty": True, "commit": "SIM-FIXTURE",
                    "files": {"engine.bin": release.digest(bundle / "engine.bin")}}
        (bundle / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        release.signature("sign", bundle, self.key)
        return bundle, plan, release.digest(bundle / "manifest.json")

    def test_report_is_bound_and_never_grants_go(self):
        bundle, plan, witness = self.fixture()
        report = readiness.build_report(bundle, self.public, witness, plan)
        self.assertEqual(report["decision"], "NO_GO")
        self.assertFalse(report["enforcementEnabled"])
        self.assertEqual([phase["id"] for phase in report["plan"]["phases"]], readiness.PHASES)
        self.assertEqual(len(report["plan"]["uat"]), 12)
        self.assertTrue(all(test["status"] == "NOT_VERIFIED" for test in report["plan"]["uat"]))
        self.assertIn("P00.01.1", report["plan"]["openTaskIds"])
        self.assertEqual(readiness.verify_report(report, bundle, self.public, witness, plan), report)
        forged = copy.deepcopy(report)
        forged["decision"], forged["enforcementEnabled"] = "GO", True
        with self.assertRaisesRegex(ValueError, "unsupported claims"):
            readiness.verify_report(forged, bundle, self.public, witness, plan)
        forged = copy.deepcopy(report)
        forged["plan"]["uat"][0]["status"] = "PASS"
        with self.assertRaises(ValueError):
            readiness.verify_report(forged, bundle, self.public, witness, plan)
        forged = copy.deepcopy(report)
        forged["enforcementEnabled"] = 0
        with self.assertRaises(ValueError):
            readiness.verify_report(forged, bundle, self.public, witness, plan)

    def test_changed_plan_or_target_release_invalidates_report(self):
        bundle, plan, witness = self.fixture()
        report = readiness.build_report(bundle, self.public, witness, plan)
        with (plan / "ACCEPTANCE.md").open("a", encoding="utf-8") as destination:
            destination.write("\nSynthetic test changes the acceptance snapshot.\n")
        with self.assertRaises(ValueError):
            readiness.verify_report(report, bundle, self.public, witness, plan)
        with self.assertRaisesRegex(ValueError, "target digest"):
            readiness.build_report(bundle, self.public, "0" * 64, plan)
        (bundle / "engine.bin").write_bytes(b"tampered")
        with self.assertRaisesRegex(RuntimeError, "digest mismatch"):
            readiness.build_report(bundle, self.public, witness, plan)

    def test_false_completion_claims_and_malformed_registers_fail_closed(self):
        bundle, plan, witness = self.fixture()
        for path in (plan / "README.md", *(plan / (phase + ".md") for phase in readiness.PHASES)):
            path.write_text(path.read_text(encoding="utf-8").replace("- [ ]", "- [x]"), encoding="utf-8")
        report = readiness.build_report(bundle, self.public, witness, plan)
        self.assertEqual(report["plan"]["openTaskIds"], [])
        self.assertTrue(report["plan"]["invalidCompletionClaims"])
        self.assertEqual(report["decision"], "NO_GO")
        self.assertIn("APPROVALS_NOT_VERIFIED", report["blockingReasons"])
        body = (plan / "P00.md").read_text(encoding="utf-8")
        (plan / "P00.md").write_text(body + "\n- [ ] P00.01.1 Duplicate fixture task.\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "hierarchy"):
            readiness.build_report(bundle, self.public, witness, plan)
