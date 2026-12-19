"""Publish and independently verify bounded synthetic dispatch-history evidence."""
import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta
from pathlib import Path
from time import monotonic

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts import case_audit, core_ops, core_review, release  # noqa: E402

FILES = {"audit.json", "manifest.json", "manifest.sig"}
MAX_BYTES, MAX_PAGES, MAX_EVENTS = 8 * 1024 * 1024, 100, 5000
SHA = re.compile("[0-9a-f]{64}")


def require(condition):
    if not condition:
        raise ValueError("DISPATCH_AUDIT_INVALID")


def clock(value):
    require(isinstance(value, str) and len(value) <= 40)
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    require(parsed.tzinfo is not None)
    return parsed


def revision(value):
    return type(value) is int and 0 <= value < 2**63


def key_digest(path):
    return hashlib.sha256(case_audit.read(Path(path), 16384)).hexdigest()


def bundle_path(path):
    path = Path(path).absolute()
    core_review.no_links(path)
    return case_audit.bundle_path(path)


def rsa_verify(data, encoded, public, stage, stem):
    require(isinstance(encoded, str) and len(encoded) <= 1400)
    signature = base64.b64decode(encoded, validate=True)
    require(256 <= len(signature) <= 1024)
    payload, proof = stage / (stem + ".json"), stage / (stem + ".sig")
    core_ops.write_new(payload, data)
    core_ops.write_new(proof, signature)
    core_ops.execute(["openssl", "dgst", "-sha256", "-verify", public, "-signature", proof,
                      "-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:digest", payload], timeout=10)


def validate_pages(pages, manifest, requester, responder):
    require(isinstance(pages, list) and 1 <= len(pages) <= MAX_PAGES)
    through, cursor, operations = manifest["throughRevision"], 0, set()
    require(revision(through) and through <= MAX_EVENTS and case_audit.identifier(manifest["actor"])
            and case_audit.identifier(manifest["member"]) and manifest["service"] == "SIM-TRANSFER")
    with tempfile.TemporaryDirectory(prefix="dispatch-verify-", dir=ROOT / "artifacts") as directory:
        stage = Path(directory)
        for number, packet in enumerate(pages):
            case_audit.exact(packet, ("request", "requestSignature", "response", "responseSignature"))
            for field, limit in (("request", 8192), ("response", 131072)):
                require(isinstance(packet[field], str) and len(packet[field]) <= 4 * ((limit + 2) // 3))
            request = base64.b64decode(packet["request"], validate=True)
            response = base64.b64decode(packet["response"], validate=True)
            require(len(request) <= 8192 and len(response) <= 131072)
            rsa_verify(request, packet["requestSignature"], requester, stage, str(number) + "-request")
            rsa_verify(response, packet["responseSignature"], responder, stage, str(number) + "-response")
            query, result = case_audit.decode(request), case_audit.decode(response)
            case_audit.exact(query, ("actor", "member", "service", "requestedAt", "afterRevision", "throughRevision"))
            require(all(query[name] == manifest[name] for name in ("actor", "member", "service"))
                    and type(query["afterRevision"]) is int and query["afterRevision"] == cursor
                    and (query["throughRevision"] is None if number == 0 else
                         type(query["throughRevision"]) is int and query["throughRevision"] == through))
            requested = clock(query["requestedAt"])
            case_audit.exact(result, ("mode", "requestSha256", "observedAt", "control", "history",
                                     "historyThroughRevision", "nextRevision", "historyTruncated", "backlog"))
            require(result["mode"] == "SYNTHETIC" and result["requestSha256"] == hashlib.sha256(request).hexdigest()
                    and revision(result["historyThroughRevision"]) and result["historyThroughRevision"] == through)
            require(abs((clock(result["observedAt"]) - requested).total_seconds()) <= 122)
            control = result["control"]
            case_audit.exact(control, ("member", "service", "paused", "revision", "changedAt"))
            require(control["member"] == manifest["member"] and control["service"] == manifest["service"]
                    and revision(control["revision"]) and control["revision"] >= through
                    and type(control["paused"]) is bool)
            if control["revision"]:
                clock(control["changedAt"])
            else:
                require(control["changedAt"] is None and control["paused"] is False)
            history = result["history"]
            require(isinstance(history, list) and len(history) == min(50, through - cursor))
            for receipt in history:
                cursor += 1
                case_audit.exact(receipt, ("actor", "operationId", "member", "service", "command", "expectedRevision",
                                          "revision", "reason", "requestedAt", "recordedAt", "payloadSha256"))
                require(receipt["member"] == manifest["member"] and receipt["service"] == manifest["service"]
                        and revision(receipt["revision"]) and receipt["revision"] == cursor
                        and revision(receipt["expectedRevision"]) and receipt["expectedRevision"] == cursor - 1
                        and receipt["command"] in ("PAUSE", "RESUME")
                        and all(case_audit.identifier(receipt[name]) for name in ("actor", "operationId", "reason"))
                        and isinstance(receipt["payloadSha256"], str) and SHA.fullmatch(receipt["payloadSha256"]))
                operation = (receipt["actor"], receipt["operationId"])
                require(operation not in operations)
                operations.add(operation)
                clock(receipt["requestedAt"])
                clock(receipt["recordedAt"])
            require(type(result["nextRevision"]) is int and result["nextRevision"] == cursor
                    and type(result["historyTruncated"]) is bool and result["historyTruncated"] == (cursor < through)
                    and (number == len(pages) - 1) == (cursor == through))
            backlog = result["backlog"]
            case_audit.exact(backlog, ("ready", "sending", "unknown", "sampled", "sampleLimitPerState", "truncated",
                                      "countsAreLowerBounds", "truncatedStates", "oldestSampledAt"))
            require(all(type(backlog[name]) is int and 0 <= backlog[name] <= 1000 for name in ("ready", "sending", "unknown"))
                    and type(backlog["sampled"]) is int and backlog["sampled"] == sum(backlog[name] for name in ("ready", "sending", "unknown"))
                    and type(backlog["sampleLimitPerState"]) is int and backlog["sampleLimitPerState"] == 1000)
            states = backlog["truncatedStates"]
            require(isinstance(states, list) and all(isinstance(state, str) for state in states)
                    and states == sorted(set(states)) and set(states) <= {"READY", "SENDING", "UNKNOWN"}
                    and all(backlog[state.lower()] == 1000 for state in states)
                    and type(backlog["truncated"]) is bool and backlog["truncated"] == bool(states)
                    and type(backlog["countsAreLowerBounds"]) is bool and backlog["countsAreLowerBounds"] == bool(states))
            if backlog["sampled"]:
                clock(backlog["oldestSampledAt"])
            else:
                require(backlog["oldestSampledAt"] is None)
    require(cursor == through)


def verify(bundle, public, requester, responder, expected_digest, member, *, at=None):
    bundle = bundle_path(bundle)
    require(set(path.name for path in bundle.iterdir()) == FILES
            and all(not Path(key).resolve().is_relative_to(bundle) for key in (public, requester, responder))
            and isinstance(expected_digest, str) and SHA.fullmatch(expected_digest))
    raw = case_audit.read(bundle / "manifest.json", 16384)
    require(hashlib.sha256(raw).hexdigest() == expected_digest)
    case_audit.read(bundle / "manifest.sig", 256)
    key_digest(public)
    release.signature("verify", bundle, Path(public))
    manifest = case_audit.decode(raw)
    case_audit.exact(manifest, ("schemaVersion", "mode", "use", "actor", "member", "service", "throughRevision",
                               "createdAt", "expiresAt", "payloadSha256", "requesterKeySha256", "responderKeySha256",
                               "configurationSha256"))
    require(type(manifest["schemaVersion"]) is int and manifest["schemaVersion"] == 1
            and manifest["mode"] == "SYNTHETIC" and manifest["use"] == "DISPATCH_HISTORY_TEST_ONLY"
            and manifest["member"] == member and isinstance(manifest["configurationSha256"], str)
            and SHA.fullmatch(manifest["configurationSha256"])
            and manifest["requesterKeySha256"] == key_digest(requester)
            and manifest["responderKeySha256"] == key_digest(responder))
    created, expires = case_audit.instant(manifest["createdAt"]), case_audit.instant(manifest["expiresAt"])
    require(created.year < 9999 and created < expires <= created + timedelta(days=1)
            and created <= case_audit.instant(at or case_audit.utc_now()) < expires)
    payload = case_audit.read(bundle / "audit.json", MAX_BYTES)
    require(manifest["payloadSha256"] == hashlib.sha256(payload).hexdigest())
    validate_pages(case_audit.decode(payload), manifest, Path(requester), Path(responder))
    require(case_audit.read(bundle / "manifest.json", 16384) == raw
            and release.digest(bundle / "audit.json") == manifest["payloadSha256"])
    return manifest


def export(root, configuration, actor, member, output, key, public, expires_at):
    root = core_ops.owned(root)
    output = bundle_path(output)
    if output.exists():
        raise FileExistsError("DISPATCH_AUDIT_EXISTS")
    require(not output.is_relative_to(root) and not Path(key).resolve().is_relative_to(root)
            and not Path(key).resolve().is_relative_to(output))
    key_digest(key)
    require(core_ops.configuration_witness(root) == configuration)
    config = case_audit.decode(case_audit.read(root / "private/core.json", 1048576))
    require(isinstance(config, dict))
    pages, cursor, through, size = [], 0, None, 0
    deadline = monotonic() + 120
    while True:
        if len(pages) >= MAX_PAGES or monotonic() >= deadline:
            raise ValueError("DISPATCH_AUDIT_LIMIT")
        result, packet = core_ops.dispatch(root, configuration, actor, member, "STATUS", after_revision=cursor,
                                           through_revision=through, _evidence=True)
        through = result["historyThroughRevision"] if through is None else through
        size += len(case_audit.encode(packet))
        if through > MAX_EVENTS or size > MAX_BYTES:
            raise ValueError("DISPATCH_AUDIT_LIMIT")
        pages.append(packet)
        if not result.get("historyTruncated"):
            break
        require(type(result.get("nextRevision")) is int and cursor < result["nextRevision"] <= through)
        cursor = result["nextRevision"]
    requester = root / "private" / config["dispatchOperators"][actor]["publicKey"]
    responder = root / "private/response.pub"
    created = case_audit.utc_now()
    require(case_audit.instant(created) < case_audit.instant(expires_at) <= case_audit.instant(created) + timedelta(days=1))
    payload = case_audit.encode(pages)
    if len(payload) > MAX_BYTES:
        raise ValueError("DISPATCH_AUDIT_LIMIT")
    manifest = {"schemaVersion": 1, "mode": "SYNTHETIC", "use": "DISPATCH_HISTORY_TEST_ONLY",
                "actor": actor, "member": member, "service": "SIM-TRANSFER", "throughRevision": through,
                "createdAt": created, "expiresAt": expires_at, "payloadSha256": hashlib.sha256(payload).hexdigest(),
                "requesterKeySha256": key_digest(requester), "responderKeySha256": key_digest(responder),
                "configurationSha256": configuration}
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="dispatch-audit-", dir=output.parent) as directory:
        stage = Path(directory)
        core_ops.write_new(stage / "audit.json", payload)
        core_ops.write_new(stage / "manifest.json", case_audit.encode(manifest))
        release.signature("sign", stage, Path(key))
        witness = release.digest(stage / "manifest.json")
        verify(stage, public, requester, responder, witness, member)
        require(core_ops.configuration_witness(root) == configuration)
        output.mkdir(mode=0o700, exist_ok=False)
        linked = []
        try:
            for name in ("audit.json", "manifest.json", "manifest.sig"):
                os.link(stage / name, output / name)
                linked.append(name)
            verify(output, public, requester, responder, witness, member)
        except BaseException:
            for name in linked:
                if (output / name).is_file() and (output / name).samefile(stage / name):
                    (output / name).unlink()
            if not any(output.iterdir()):
                output.rmdir()
            raise
    return {"mode": "SYNTHETIC", "use": "DISPATCH_HISTORY_TEST_ONLY", "member": member,
            "throughRevision": through, "pages": len(pages), "manifestSha256": witness, "enforcementEnabled": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("export", "verify"))
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--public", type=Path, required=True)
    parser.add_argument("--member", required=True)
    parser.add_argument("--root", type=Path)
    parser.add_argument("--configuration-sha256")
    parser.add_argument("--actor")
    parser.add_argument("--key", type=Path)
    parser.add_argument("--expires-at")
    parser.add_argument("--requester-public", type=Path)
    parser.add_argument("--responder-public", type=Path)
    parser.add_argument("--sha256")
    args = parser.parse_args()
    if os.environ.get("LMPS_ENV", "local") not in ("local", "ci"):
        parser.error("Synthetic operations require a local/ci environment")
    try:
        if args.command == "export":
            result = export(args.root, args.configuration_sha256, args.actor, args.member, args.bundle,
                            args.key, args.public, args.expires_at)
        else:
            manifest = verify(args.bundle, args.public, args.requester_public, args.responder_public,
                              args.sha256, args.member)
            result = {"mode": "SYNTHETIC", "use": manifest["use"], "throughRevision": manifest["throughRevision"],
                      "enforcementEnabled": False}
        print(json.dumps(result, sort_keys=True))
    except KeyboardInterrupt:
        return 130
    except (core_ops.OperationError, ValueError, TypeError, OSError, RuntimeError, AttributeError, KeyError, OverflowError,
            subprocess.CalledProcessError, subprocess.TimeoutExpired):
        error = sys.exception()
        code = "DISPATCH_AUDIT_EXISTS" if isinstance(error, FileExistsError) else "DISPATCH_AUDIT_INVALID"
        if isinstance(error, ValueError) and str(error) == "DISPATCH_AUDIT_LIMIT":
            code = "DISPATCH_AUDIT_LIMIT"
        elif isinstance(error, core_ops.OperationError):
            code = str(error)
        print(json.dumps({"code": code}), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
