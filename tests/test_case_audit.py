"""Actual signatures and retained-witness checks for synthetic case exports."""
import copy
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts import case_audit  # noqa: E402

CREATED = "2026-12-17T10:00:00.000Z"
EXPIRES = "2026-12-17T10:05:00.000Z"
MEMBER, CASE = "SIM-BANK-A", "SIM-CASE-1"


def envelope():
    opened = {"state": "OPEN", "assignee": None, "evidenceIds": ["SIM-REQUEST-1"]}
    assigned = {**opened, "state": "ASSIGNED", "assignee": "SIM-ANALYST-A"}
    history = [{"revision": 1, "at": "2026-12-17T09:00:00.000Z", "actor": "SIM-ANALYST-A",
                "operation": "CREATE", "reason": "SIM-REVIEW-REQUESTED", "before": None, "after": opened},
               {"revision": 2, "at": "2026-12-17T09:01:00.000Z", "actor": "SIM-ANALYST-A",
                "operation": "ASSIGN", "reason": "SIM-SELF-ASSIGN", "before": opened, "after": assigned}]
    return {"exportedBy": "SIM-AUDITOR-A", "authorizationExpiresAt": "2026-12-17T10:10:00.000Z",
            "case": {"id": CASE, "member": MEMBER, **assigned, "revision": 2, "history": history}}


class CaseAuditTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        (case_audit.ROOT / "artifacts").mkdir(exist_ok=True)
        cls.directory = tempfile.TemporaryDirectory(prefix="case-audit-", dir=case_audit.ROOT / "artifacts")
        cls.root = Path(cls.directory.name)
        cls.key, cls.public = cls.root / "test.key", cls.root / "test.pub"
        cls.wrong_key, cls.wrong_public = cls.root / "wrong.key", cls.root / "wrong.pub"
        for key, public in ((cls.key, cls.public), (cls.wrong_key, cls.wrong_public)):
            subprocess.run(["go", "run", "./tools/sign", "--mode", "keygen", "--key", str(key), "--public", str(public)],
                           cwd=case_audit.ROOT, check=True)

    @classmethod
    def tearDownClass(cls):
        cls.directory.cleanup()

    def bundle(self, name="export", value=None):
        path = self.root / self._testMethodName / name
        value = envelope() if value is None else value
        witness = case_audit.create(path, self.key, value, MEMBER, CASE, CREATED, EXPIRES)
        return path, witness

    def verify(self, path, witness, **overrides):
        options = {"public_key": self.public, "expected_digest": witness, "member": MEMBER, "case_id": CASE, "now": CREATED}
        options.update(overrides)
        return case_audit.verify(path, **options)

    def test_roundtrip_and_no_overwrite(self):
        path, witness = self.bundle()
        self.assertEqual(self.verify(path, witness), envelope())
        before = (path / "manifest.json").read_bytes()
        with self.assertRaises(FileExistsError):
            self.bundle()
        self.assertEqual((path / "manifest.json").read_bytes(), before)

    def test_changed_bytes_wrong_key_and_scope_are_rejected(self):
        path, witness = self.bundle()
        with self.assertRaises(subprocess.CalledProcessError):
            self.verify(path, witness, public_key=self.wrong_public)
        for overrides in ({"member": "SIM-BANK-B"}, {"case_id": "SIM-OTHER"}, {"expected_digest": None}):
            with self.assertRaises(ValueError):
                self.verify(path, witness, **overrides)
        original = (path / "audit.json").read_bytes()
        (path / "audit.json").write_bytes(original + b" ")
        with self.assertRaisesRegex(ValueError, "payload digest"):
            self.verify(path, witness)
        (path / "audit.json").write_bytes(original)
        (path / "manifest.json").write_bytes((path / "manifest.json").read_bytes() + b" ")
        with self.assertRaisesRegex(ValueError, "retained digest"):
            self.verify(path, witness)

    def test_validly_signed_older_history_cannot_replace_retained_version(self):
        newest, witness = self.bundle("newest")
        old = envelope()
        old["case"].update(copy.deepcopy(old["case"]["history"][0]["after"]))
        old["case"]["history"] = old["case"]["history"][:1]
        old["case"]["revision"] = 1
        older, older_witness = self.bundle("older", old)
        self.assertEqual(self.verify(older, older_witness)["case"]["revision"], 1)
        with self.assertRaisesRegex(ValueError, "retained digest"):
            self.verify(older, witness)
        self.assertEqual(self.verify(newest, witness)["case"]["revision"], 2)

    def test_expiry_and_authorization_boundaries(self):
        path, witness = self.bundle()
        for now in (EXPIRES, "2026-12-17T09:59:59.999Z"):
            with self.assertRaisesRegex(ValueError, "validity window"):
                self.verify(path, witness, now=now)
        expired = envelope()
        expired["authorizationExpiresAt"] = CREATED
        with self.assertRaisesRegex(ValueError, "authorization expired"):
            self.bundle("expired", expired)
        self.assertFalse((path.parent / "expired").exists())
        with self.assertRaisesRegex(ValueError, "exceeds authorization"):
            case_audit.create(path.parent / "too-long", self.key, envelope(), MEMBER, CASE, CREATED, "2026-12-17T10:11:00.000Z")

    def test_privacy_sequence_and_current_state_validation(self):
        variants = []
        value = envelope()
        value["case"]["rawAccount"] = "SIM-PRIVATE"
        variants.append(value)
        value = envelope()
        value["case"]["history"].reverse()
        variants.append(value)
        value = envelope()
        value["case"]["history"].pop()
        variants.append(value)
        value = envelope()
        value["case"]["state"] = "RESOLVED"
        variants.append(value)
        value = envelope()
        value["case"]["history"][1]["before"] = None
        variants.append(value)
        value = envelope()
        value["case"]["history"][1]["at"] = "2026-12-18T10:00:00.000Z"
        variants.append(value)
        value = envelope()
        value["case"]["revision"] = True
        variants.append(value)
        for index, value in enumerate(variants):
            with self.subTest(index=index), self.assertRaises(ValueError):
                self.bundle(str(index), value)
        with self.assertRaises(ValueError):
            case_audit.decode(b'{"a":1,"a":2}')
        with self.assertRaises(ValueError):
            case_audit.decode(b'{"a":NaN}')

    def test_resealed_raw_fields_and_duplicate_manifest_rejected(self):
        path, _ = self.bundle()
        value = envelope()
        value["case"]["rawAccount"] = "SIM-PRIVATE"
        payload = case_audit.encode(value)
        manifest = json.loads((path / "manifest.json").read_bytes())
        manifest["payloadSha256"] = hashlib.sha256(payload).hexdigest()
        (path / "audit.json").write_bytes(payload)
        (path / "manifest.json").write_bytes(case_audit.encode(manifest))
        (path / "manifest.sig").unlink()
        case_audit.release.signature("sign", path, self.key)
        with self.assertRaisesRegex(ValueError, "fields"):
            self.verify(path, case_audit.release.digest(path / "manifest.json"))
        data = case_audit.encode(manifest)
        (path / "manifest.json").write_bytes(b'{"mode":"SYNTHETIC",' + data[1:])
        (path / "manifest.sig").unlink()
        case_audit.release.signature("sign", path, self.key)
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            self.verify(path, case_audit.release.digest(path / "manifest.json"))

    def test_file_limits_embedded_trust_and_missing_signer(self):
        path, witness = self.bundle()
        embedded = path / "embedded.pub"
        embedded.write_bytes(self.public.read_bytes())
        with self.assertRaisesRegex(ValueError, "outside"):
            self.verify(path, witness, public_key=embedded)
        with self.assertRaisesRegex(ValueError, "Unexpected"):
            self.verify(path, witness)
        embedded.unlink()
        (path / "audit.json").write_bytes(b"x" * (1024 * 1024 + 1))
        with self.assertRaisesRegex(ValueError, "limit"):
            self.verify(path, witness)
        broken = path.parent / "missing-signer"
        with self.assertRaises(subprocess.CalledProcessError):
            case_audit.create(broken, path.parent / "absent.key", envelope(), MEMBER, CASE, CREATED, EXPIRES)
        self.assertFalse((broken / "manifest.sig").exists())
