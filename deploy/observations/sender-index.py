#!/usr/bin/env python3
"""Explicit owner-run index operations; no automatic installation, retry or recovery."""
import datetime
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import urllib.parse

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("sender_private", HERE / "sender-input.py")
private = importlib.util.module_from_spec(spec)
spec.loader.exec_module(private)
require, read, publish, decode = private.require, private.private_read, private.publish, private.decode
CONTRACT = "lmps-sender-index-approval-v1"
FILES = ["sender-index.py", "sender-index.sql", "sender-index-state.sql", "sender-input.py"]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encoded(value):
    return (json.dumps(value, separators=(",", ":")) + "\n").encode()


def digest(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value)


def connection_environment(uri, database):
    # psql does not expand a URI supplied only through PGDATABASE; keep every URI secret out of argv.
    parsed = urllib.parse.urlsplit(uri)
    require(parsed.scheme in ["postgres", "postgresql"] and parsed.hostname and parsed.username and not parsed.fragment,
            "SENDER_INDEX_EXPLICIT_OWNER_DATABASE_URI_REQUIRED")
    result = {"PGHOST": parsed.hostname, "PGPORT": str(parsed.port or 5432),
              "PGUSER": urllib.parse.unquote(parsed.username, errors="strict"),
              "PGPASSWORD": urllib.parse.unquote(parsed.password or "", errors="strict"),
              "PGDATABASE": urllib.parse.unquote(parsed.path[1:], errors="strict")}
    allowed = {"sslmode": "PGSSLMODE", "sslrootcert": "PGSSLROOTCERT", "sslcert": "PGSSLCERT",
               "sslkey": "PGSSLKEY", "sslpassword": "PGSSLPASSWORD", "channel_binding": "PGCHANNELBINDING",
               "target_session_attrs": "PGTARGETSESSIONATTRS", "gssencmode": "PGGSSENCMODE"}
    for key, value in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True, strict_parsing=True):
        require(key in allowed and allowed[key] not in result, "SENDER_INDEX_UNSUPPORTED_OR_DUPLICATE_URI_OPTION")
        result[allowed[key]] = value
    require(result["PGDATABASE"] == database and all(not any(c in value for c in "\r\n\0") for value in result.values()),
            "SENDER_INDEX_OWNER_URI_DATABASE_OR_VALUE_INVALID")
    return result


def packet():
    metadata = decode((HERE / "packet.json").read_bytes())
    require(metadata["contract"] == "lmps-sender-index-packet-v1" and metadata["database"] in ["lapnet_eslip_db", "fraud_observation_lab"])
    manifest = (HERE / "SHA256SUMS").read_text().splitlines()
    names = set()
    for line in manifest:
        expected, name = line.split("  ", 1)
        require(name not in names and Path(name).name == name and name not in ["", ".", "..", "SHA256SUMS"])
        path = HERE / name
        require(not path.is_symlink() and path.is_file() and digest(expected) and sha(path.read_bytes()) == expected,
                "SENDER_INDEX_PACKET_CHECKSUM_MISMATCH")
        names.add(name)
    require(set(FILES + ["packet.json"]) <= names)
    scripts = sha(encoded({name: sha((HERE / name).read_bytes()) for name in FILES}))
    require(metadata["scriptSetSha256"] == scripts and re.fullmatch("[0-9a-f]{40}", metadata["sourceCommit"]))
    return metadata, scripts


def approval(path, action, metadata, scripts):
    value = decode(read(path, 65536))
    fields = {"contract", "action", "operationId", "expiresAt", "database", "baselineSha256", "packageSourceCommit",
              "scriptSetSha256", "maintenanceWindow", "reviewEvidenceFile", "reviewEvidenceSha256", "headroomReviewed",
              "walReplicationImpactReviewed", "buildTimeoutSeconds", "lockTimeoutSeconds", "maintenanceWorkMemMB",
              "tempFileLimitMB", "maxTransactionAgeSeconds"}
    if action == "RECOVER":
        fields |= {"indexOid", "indexRelFileNode", "applyEvidenceDirectory", "applyEvidenceSha256",
                   "independentlyIdentifiedNewObject", "identityReviewFile", "identityReviewSha256"}
    require(set(value) == fields and value["contract"] == CONTRACT and value["action"] == action,
            "SENDER_INDEX_EXPLICIT_ACTION_APPROVAL_REQUIRED")
    require(re.fullmatch("[0-9a-f]{32}", value["operationId"]) and digest(value["baselineSha256"])
            and value["database"] == metadata["database"]
            and value["packageSourceCommit"] == metadata["sourceCommit"] and value["scriptSetSha256"] == scripts,
            "SENDER_INDEX_APPROVAL_BINDING_INVALID")
    now = datetime.datetime.now(datetime.timezone.utc)
    expires = private.instant(value["expiresAt"])
    require(now < expires <= now + datetime.timedelta(hours=24), "SENDER_INDEX_APPROVAL_EXPIRED_OR_TOO_LONG")
    require(isinstance(value["maintenanceWindow"], str) and 1 <= len(value["maintenanceWindow"]) <= 200
            and value["headroomReviewed"] is True and value["walReplicationImpactReviewed"] is True,
            "SENDER_INDEX_STORAGE_WAL_WINDOW_REVIEW_REQUIRED")
    for key, ceiling in [("buildTimeoutSeconds", 3600), ("lockTimeoutSeconds", 30), ("maintenanceWorkMemMB", 1024),
                         ("tempFileLimitMB", 65536), ("maxTransactionAgeSeconds", 3600)]:
        require(type(value[key]) is int and 1 <= value[key] <= ceiling, "SENDER_INDEX_EXPLICIT_BOUNDED_BUDGET_REQUIRED")
    require(value["lockTimeoutSeconds"] <= value["buildTimeoutSeconds"])
    for prefix in ["reviewEvidence"] + (["identityReview"] if action == "RECOVER" else []):
        name = value[prefix + "File"]
        require(isinstance(name, str) and re.fullmatch("[A-Za-z][A-Za-z0-9_.-]{0,80}", name)
                and digest(value[prefix + "Sha256"]) and sha(read(Path(path).parent / name, 1024 * 1024)) == value[prefix + "Sha256"],
                "SENDER_INDEX_REVIEW_DOCUMENT_BINDING_REQUIRED")
    return value


def recovery_identity(root, value):
    name = value["applyEvidenceDirectory"]
    require(isinstance(name, str) and re.fullmatch(r"sender-index-evidence\.[A-Za-z0-9_-]{6,32}", name)
            and value["independentlyIdentifiedNewObject"] is True
            and type(value["indexOid"]) is int and 0 < value["indexOid"] < 2**32
            and type(value["indexRelFileNode"]) is int and 0 < value["indexRelFileNode"] < 2**32,
            "SENDER_INDEX_RECOVERY_INDEPENDENT_OBJECT_REVIEW_REQUIRED")
    directory = root / name
    attempt_bytes = read(directory / "attempt.json", 65536)
    require(digest(value["applyEvidenceSha256"]) and sha(attempt_bytes) == value["applyEvidenceSha256"])
    attempt = decode(attempt_bytes)
    require(attempt["action"] == "APPLY" and attempt["operationId"] == value["operationId"]
            and attempt["baselineSha256"] == value["baselineSha256"]
            and attempt["scriptSetSha256"] == value["scriptSetSha256"], "SENDER_INDEX_RECOVERY_ATTEMPT_MISMATCH")
    log = read(directory / "psql.stdout", 8 * 1024 * 1024)
    require(sha(log) == attempt["stdoutSha256"] and sha(read(directory / "psql.stderr", 1024 * 1024)) == attempt["stderrSha256"])
    events = events_in(log)
    before = [e for e in events if e.get("stage") == "BEFORE_DDL" and e.get("action") == "APPLY"]
    require(len(before) == 1 and before[0]["state"]["namedObjectOid"] is None
            and before[0]["baselineSha256"] == value["baselineSha256"], "SENDER_INDEX_RECOVERY_ABSENT_BEFORE_CREATE_PROOF_REQUIRED")


def events_in(log):
    events = []
    for line in log.splitlines():
        if line.startswith(b"{"):
            value = decode(line)
            if isinstance(value, dict) and value.get("contract", "").startswith("lmps-sender-index-"):
                events.append(value)
    return events


def run(action, root, metadata, scripts, value):
    directory = Path(tempfile.mkdtemp(prefix="sender-index-evidence.", dir=root))
    database = value["database"] if value else metadata["database"]
    parameters = {"action": action, "database": database, "baseline": value["baselineSha256"] if value else "",
                  "script_set": scripts,
                  "witness": ("lmps-sender-event-index-v1:" + value["operationId"] + ":" + scripts + ":" + value["baselineSha256"]) if value else "",
                  "recovery_oid": str(value.get("indexOid", 0)) if value else "0",
                  "recovery_filenode": str(value.get("indexRelFileNode", 0)) if value else "0",
                  "max_xact_age": str(value["maxTransactionAgeSeconds"]) if value else "300",
                  "mutating": "true" if value else "false", "applying": "true" if action == "APPLY" else "false"}
    if value:
        parameters.update(maintenance_mem=str(value["maintenanceWorkMemMB"]) + "MB", temp_limit=str(value["tempFileLimitMB"]) + "MB",
                          build_timeout=str(value["buildTimeoutSeconds"]) + "s", build_lock_timeout=str(value["lockTimeoutSeconds"]) + "s",
                          idle_timeout=str(value["buildTimeoutSeconds"] + 30) + "s")
    else:
        parameters.update(maintenance_mem="1MB", temp_limit="1MB", build_timeout="1s", build_lock_timeout="1s", idle_timeout="30s")
    publish(directory, "request.json", encoded({"action": action, "sourceCommit": metadata["sourceCommit"], "scriptSetSha256": scripts, "approval": value}))
    # Credentials stay in the child environment; never pass DSNs in argv or print libpq errors.
    lines = read(root / "admin.env", 65536).decode().splitlines()
    matches = [v.split("=", 1)[1] for v in lines if v.startswith("LMPS_OBSERVATION_ADMIN_DATABASE_URL=")]
    require(len(matches) == 1 and matches[0] and not any(c in matches[0] for c in "\r\n\0"), "SENDER_INDEX_PRIVATE_OWNER_CONNECTION_REQUIRED")
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PG", "LMPS_OBSERVATION_"))}
    env.update(connection_environment(matches[0], database))
    env.update(PGCONNECT_TIMEOUT="5", PGAPPNAME="lmps-sender-index-manual", PGPASSFILE=str(directory / "no-password-file"))
    args = ["psql", "-X", "--no-password", "-qAt", "--set", "ON_ERROR_STOP=1"]
    for name, val in parameters.items():
        args += ["--set", name + "=" + val]
    args += ["--file", str(HERE / "sender-index.sql")]
    result, status = 1, "FAILED_OR_UNKNOWN_NO_RETRY"
    started = datetime.datetime.now(datetime.timezone.utc).isoformat()
    process = None
    try:
        with (directory / "psql.stdout").open("xb") as out, (directory / "psql.stderr").open("xb") as err:
            process = subprocess.Popen(args, cwd=HERE, env=env, stdin=subprocess.DEVNULL, stdout=out, stderr=err)
            try:
                result = process.wait(timeout=(value["buildTimeoutSeconds"] + 30) if value else 30)
            except (subprocess.TimeoutExpired, KeyboardInterrupt):
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
                result = 124
            finally:
                out.flush(); os.fsync(out.fileno()); err.flush(); os.fsync(err.fileno())
        stdout = read(directory / "psql.stdout", 8 * 1024 * 1024)
        events = events_in(stdout)
        completed = [e for e in events if e.get("contract") == "lmps-sender-index-result-v1" and e.get("action") == action]
        if result == 0 and len(completed) == 1:
            status = "CATALOG_VERIFIED_PRIVATE_PILOT_REQUIRED" if action in ["APPLY", "VERIFY"] else ("RECOVERY_VERIFIED_NO_REBUILD" if action == "RECOVER" else "READ_ONLY_REVIEW_COMPLETE")
        else:
            result = result or 1
        states = [e for e in events if e.get("contract") == "lmps-sender-index-state-v1"]
        summary = {"contract": "lmps-sender-index-summary-v1", "action": action, "state": status, "exitCode": result,
                   "baselineSha256": states[-1]["baselineSha256"] if states else None,
                   "indexPresent": states[-1]["namedObjectOid"] is not None if states else None,
                   "activeBuilds": states[-1]["activeBuilds"] if states else None,
                   "pilotPlanVerified": False, "realCoverage": "UNVERIFIED", "scoringEnabled": False, "dispatchEnabled": False, "blockingEnabled": False}
        publish(directory, "summary.json", encoded(summary))
    except (OSError, ValueError, subprocess.SubprocessError):
        result = 1
    finally:
        attempt = {"contract": "lmps-sender-index-attempt-record-v1", "action": action, "operationId": value["operationId"] if value else None,
                   "baselineSha256": value["baselineSha256"] if value else None, "scriptSetSha256": scripts,
                   "startedAt": started, "result": result, "state": status,
                   "stdoutSha256": sha((directory / "psql.stdout").read_bytes()) if (directory / "psql.stdout").exists() else None,
                   "stderrSha256": sha((directory / "psql.stderr").read_bytes()) if (directory / "psql.stderr").exists() else None}
        publish(directory, "attempt.json", encoded(attempt))
    print("SENDER_INDEX_" + status)
    print(directory)
    return 0 if status in ["READ_ONLY_REVIEW_COMPLETE", "RECOVERY_VERIFIED_NO_REBUILD", "CATALOG_VERIFIED_PRIVATE_PILOT_REQUIRED"] else result or 1


def main(argv):
    require(os.name == "posix" and os.geteuid() == 0, "SENDER_INDEX_MANUAL_HOST_ROOT_REQUIRED")
    os.umask(0o077)
    require(len(argv) in [1, 2] and argv[0] in ["review", "verify", "apply", "recover"], "SENDER_INDEX_ACTION_REQUIRED")
    action = argv[0].upper()
    require(len(argv) == (2 if action in ["APPLY", "RECOVER"] else 1), "SENDER_INDEX_APPROVAL_BASENAME_REQUIRED")
    root = Path(os.environ.get("LMPS_SENDER_OPERATOR_ROOT", "/home/admin/fraud_observation")).resolve()
    metadata, scripts = packet()
    value = None
    if action in ["APPLY", "RECOVER"]:
        require(re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,80}\.json", argv[1]), "SENDER_INDEX_PRIVATE_APPROVAL_BASENAME_REQUIRED")
        value = approval(root / "private" / argv[1], action, metadata, scripts)
        if action == "RECOVER":
            recovery_identity(root, value)
    return run(action, root, metadata, scripts, value)


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (ValueError, KeyError, TypeError, OSError):
        print("SENDER_INDEX_FAIL_CLOSED_RETAIN_PRIVATE_EVIDENCE", file=sys.stderr)
        sys.exit(1)
