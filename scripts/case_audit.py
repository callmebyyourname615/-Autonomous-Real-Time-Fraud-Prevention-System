"""Sign/verify synthetic case exports against an independently retained manifest digest."""
import argparse
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from scripts import release

ROOT = release.ROOT
FILES = {"audit.json", "manifest.json", "manifest.sig"}
IDENTIFIER = re.compile(r"SIM-[A-Z0-9_-]{1,60}")
SHA256 = re.compile(r"[0-9a-f]{64}")


def instant(value):
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z", value):
        raise ValueError("Invalid synthetic audit clock")
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def identifier(value):
    return isinstance(value, str) and IDENTIFIER.fullmatch(value) is not None


def exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        raise ValueError("Invalid synthetic audit fields")


def fields(value):
    exact(value, ("state", "assignee", "evidenceIds"))
    state, assignee, ids = value["state"], value["assignee"], value["evidenceIds"]
    if (state not in ("OPEN", "ASSIGNED", "INVESTIGATING", "RESOLVED", "REOPENED") or
            (assignee is not None and not identifier(assignee)) or
            ((state in ("OPEN", "REOPENED")) != (assignee is None)) or
            not isinstance(ids, list) or not 1 <= len(ids) <= 50 or
            not all(identifier(item) for item in ids) or ids != sorted(set(ids))):
        raise ValueError("Invalid synthetic audit state")


def validate(envelope, member, case_id, created_at):
    exact(envelope, ("exportedBy", "authorizationExpiresAt", "case"))
    if not identifier(member) or not identifier(case_id) or not identifier(envelope["exportedBy"]):
        raise ValueError("Invalid synthetic audit identity")
    authorized_until = instant(envelope["authorizationExpiresAt"])
    created = instant(created_at)
    if created >= authorized_until:
        raise ValueError("Synthetic export authorization expired")
    item = envelope["case"]
    exact(item, ("id", "member", "state", "assignee", "revision", "evidenceIds", "history"))
    if item["id"] != case_id or item["member"] != member:
        raise ValueError("Synthetic audit scope mismatch")
    fields({key: item[key] for key in ("state", "assignee", "evidenceIds")})
    history, revision = item["history"], item["revision"]
    if type(revision) is not int or revision < 1 or not isinstance(history, list) or len(history) != revision:
        raise ValueError("Incomplete synthetic audit history")
    previous = None
    for number, event in enumerate(history, 1):
        exact(event, ("revision", "at", "actor", "operation", "reason", "before", "after"))
        if (type(event["revision"]) is not int or event["revision"] != number or
                not identifier(event["actor"]) or not identifier(event["reason"]) or
                event["operation"] not in ("CREATE", "ASSIGN", "INVESTIGATE", "RESOLVE", "REOPEN", "LINK") or
                ((number == 1) != (event["operation"] == "CREATE")) or
                event["before"] != previous or instant(event["at"]) > created):
            raise ValueError("Invalid synthetic audit sequence")
        fields(event["after"])
        if number == 1 and (event["after"]["state"] != "OPEN" or event["reason"] != "SIM-REVIEW-REQUESTED"):
            raise ValueError("Invalid synthetic audit creation")
        previous = event["after"]
    if previous != {key: item[key] for key in ("state", "assignee", "evidenceIds")}:
        raise ValueError("Synthetic audit current-state mismatch")
    return authorized_until


def encode(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")


def decode(data):
    def pairs(entries):
        result = {}
        for key, value in entries:
            if key in result:
                raise ValueError("Duplicate synthetic audit field")
            result[key] = value
        return result

    def invalid_constant(_):
        raise ValueError("Invalid synthetic audit number")

    return json.loads(data, object_pairs_hook=pairs, parse_constant=invalid_constant)


def bundle_path(bundle):
    if bundle.is_symlink() or not bundle.resolve().is_relative_to((ROOT / "artifacts").resolve()):
        raise ValueError("Synthetic audit bundles must be under ignored artifacts")
    return bundle.resolve()


def read(path, limit):
    if path.is_symlink() or not path.is_file():
        raise ValueError("Invalid synthetic audit file")
    with path.open("rb") as source:
        data = source.read(limit + 1)
    if len(data) > limit:
        raise ValueError("Synthetic audit file exceeds fixture limit")
    return data


def create(bundle, key, envelope, member, case_id, created_at, expires_at):
    bundle = bundle_path(bundle)
    if key.resolve().is_relative_to(bundle):
        raise ValueError("Signing key must be outside the audit bundle")
    authorized_until = validate(envelope, member, case_id, created_at)
    if not instant(created_at) < instant(expires_at) <= authorized_until:
        raise ValueError("Synthetic audit expiry exceeds authorization")
    payload = encode(envelope)
    if len(payload) > 1024 * 1024:
        raise ValueError("Synthetic audit file exceeds fixture limit")
    manifest = {"schemaVersion": 1, "mode": "SYNTHETIC", "use": "CASE_HISTORY_TEST_ONLY",
                "member": member, "caseId": case_id, "revision": envelope["case"]["revision"],
                "createdAt": created_at, "expiresAt": expires_at,
                "payloadSha256": hashlib.sha256(payload).hexdigest()}
    bundle.mkdir(parents=True, exist_ok=False)
    (bundle / "audit.json").write_bytes(payload)
    (bundle / "manifest.json").write_bytes(encode(manifest))
    release.signature("sign", bundle, key)
    # shortcut: caller retains this witness externally; managed WORM/anchor custody is still pending.
    return release.digest(bundle / "manifest.json")


def verify(bundle, public_key, expected_digest, member, case_id, now):
    bundle = bundle_path(bundle)
    if public_key.resolve().is_relative_to(bundle):
        raise ValueError("Trusted key must be outside the audit bundle")
    if not isinstance(expected_digest, str) or not SHA256.fullmatch(expected_digest):
        raise ValueError("Independently retained manifest digest required")
    if {path.name for path in bundle.iterdir()} != FILES:
        raise ValueError("Unexpected synthetic audit files")
    data = read(bundle / "manifest.json", 65536)
    read(bundle / "manifest.sig", 512)
    if hashlib.sha256(data).hexdigest() != expected_digest:
        raise ValueError("Synthetic audit retained digest mismatch")
    release.signature("verify", bundle, public_key)
    manifest = decode(data)
    exact(manifest, ("schemaVersion", "mode", "use", "member", "caseId", "revision",
                     "createdAt", "expiresAt", "payloadSha256"))
    if (type(manifest["schemaVersion"]) is not int or manifest["schemaVersion"] != 1 or
            manifest["mode"] != "SYNTHETIC" or manifest["use"] != "CASE_HISTORY_TEST_ONLY" or
            manifest["member"] != member or manifest["caseId"] != case_id):
        raise ValueError("Synthetic audit binding mismatch")
    if not instant(manifest["createdAt"]) <= instant(now) < instant(manifest["expiresAt"]):
        raise ValueError("Synthetic audit outside validity window")
    payload = read(bundle / "audit.json", 1024 * 1024)
    if hashlib.sha256(payload).hexdigest() != manifest["payloadSha256"]:
        raise ValueError("Synthetic audit payload digest mismatch")
    envelope = decode(payload)
    authorized_until = validate(envelope, member, case_id, manifest["createdAt"])
    if (type(manifest["revision"]) is not int or envelope["case"]["revision"] != manifest["revision"] or
            instant(manifest["expiresAt"]) > authorized_until):
        raise ValueError("Synthetic audit authorization/revision mismatch")
    return envelope


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("create", "verify"))
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--key", type=Path, required=True)
    parser.add_argument("--member", required=True)
    parser.add_argument("--case-id", required=True)
    parser.add_argument("--input", type=Path)
    parser.add_argument("--expires-at")
    parser.add_argument("--expected-manifest-sha256")
    args = parser.parse_args()
    if args.command == "create":
        if not args.input or not args.expires_at:
            parser.error("create requires --input and --expires-at")
        retained = create(args.bundle, args.key, decode(read(args.input, 1024 * 1024)),
                          args.member, args.case_id, utc_now(), args.expires_at)
        print("Retain outside the mutable export/database: " + retained)
    else:
        if not args.expected_manifest_sha256:
            parser.error("verify requires an independently retained --expected-manifest-sha256")
        verify(args.bundle, args.key, args.expected_manifest_sha256, args.member, args.case_id, utc_now())
        print("Synthetic case audit verification passed")
