#!/usr/bin/env python3
"""Explicit owner-run index operations; no automatic installation, retry or recovery."""
import datetime
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import signal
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
LOCAL_CONTRACT = "lmps-sender-index-local-postgres-v1"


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


def role_name(value):
    return isinstance(value, str) and 0 < len(value.encode("utf-8")) <= 63 and not any(ord(c) < 32 for c in value)


def dba_connection(path, metadata, scripts):
    raw = read(path, 65536)
    value = decode(raw)
    fields = {"contract", "database", "expectedActor", "expectedOwner", "connectionUri", "packageSourceCommit",
              "scriptSetSha256", "expiresAt", "existingAccessApproved", "accessReviewFile", "accessReviewSha256"}
    require(set(value) == fields and value["contract"] == "lmps-sender-index-dba-connection-v1"
            and value["database"] == metadata["database"] and value["packageSourceCommit"] == metadata["sourceCommit"]
            and value["scriptSetSha256"] == scripts and value["existingAccessApproved"] is True,
            "SENDER_INDEX_EXPLICIT_EXISTING_DBA_CONFIGURATION_REQUIRED")
    require(role_name(value["expectedActor"]) and role_name(value["expectedOwner"])
            and value["expectedActor"] != value["expectedOwner"]
            and (value["database"] != "lapnet_eslip_db" or value["expectedOwner"] == "lev"),
            "SENDER_INDEX_DBA_ACTOR_AND_ORIGINAL_OWNER_REQUIRED")
    now = datetime.datetime.now(datetime.timezone.utc)
    require(now < private.instant(value["expiresAt"]) <= now + datetime.timedelta(hours=24), "SENDER_INDEX_DBA_ACCESS_EXPIRED")
    name = value["accessReviewFile"]
    require(isinstance(name, str) and re.fullmatch("[A-Za-z][A-Za-z0-9_.-]{0,80}", name)
            and digest(value["accessReviewSha256"])
            and sha(read(Path(path).parent / name, 1024 * 1024)) == value["accessReviewSha256"],
            "SENDER_INDEX_DBA_ACCESS_REVIEW_REQUIRED")
    require(connection_environment(value["connectionUri"], value["database"])["PGUSER"] == value["expectedActor"],
            "SENDER_INDEX_DBA_URI_ACTOR_MISMATCH")
    value["configSha256"] = sha(raw)
    return value


def local_connection(path, metadata, scripts):
    raw = read(path, 65536)
    value = decode(raw)
    fields = {"contract", "database", "expectedActor", "expectedOwner", "osUser", "socketDirectory", "port",
              "packageSourceCommit", "scriptSetSha256", "expiresAt", "existingAccessApproved", "accessReviewFile", "accessReviewSha256"}
    require(set(value) == fields and value["contract"] == LOCAL_CONTRACT
            and value["database"] == metadata["database"] == "lapnet_eslip_db"
            and value["expectedActor"] == value["osUser"] == "postgres" and value["expectedOwner"] == "lev"
            and value["socketDirectory"] == "/var/run/postgresql" and type(value["port"]) is int and value["port"] == 5432
            and value["packageSourceCommit"] == metadata["sourceCommit"] and value["scriptSetSha256"] == scripts
            and value["existingAccessApproved"] is True, "SENDER_INDEX_EXPLICIT_LOCAL_POSTGRES_PROFILE_REQUIRED")
    now = datetime.datetime.now(datetime.timezone.utc)
    require(now < private.instant(value["expiresAt"]) <= now + datetime.timedelta(hours=24), "SENDER_INDEX_LOCAL_ACCESS_EXPIRED")
    name = value["accessReviewFile"]
    require(isinstance(name, str) and re.fullmatch("[A-Za-z][A-Za-z0-9_.-]{0,80}", name)
            and digest(value["accessReviewSha256"])
            and sha(read(Path(path).parent / name, 1024 * 1024)) == value["accessReviewSha256"],
            "SENDER_INDEX_LOCAL_ACCESS_REVIEW_REQUIRED")
    value["configSha256"] = sha(raw)
    return value


def local_command(args, database):
    require(os.name == "posix" and sys.platform == "linux" and os.geteuid() == 0,
            "SENDER_INDEX_LOCAL_LINUX_ROOT_REQUIRED")
    import pwd
    account = pwd.getpwnam("postgres")
    require(account.pw_uid > 0 and account.pw_gid > 0, "SENDER_INDEX_EXISTING_OS_POSTGRES_REQUIRED")
    executables = [shutil.which(name, path="/usr/sbin:/usr/bin:/sbin:/bin") for name in ("runuser", "env", "psql")]
    for executable in executables:
        require(executable is not None, "SENDER_INDEX_LOCAL_EXECUTABLE_REQUIRED")
        path = Path(executable).resolve()
        require(path.is_file() and all(p.stat().st_uid == 0 and not p.stat().st_mode & 0o022
                                      for p in [path, *path.parents]), "SENDER_INDEX_TRUSTED_LOCAL_EXECUTABLE_REQUIRED")
    staging = Path(tempfile.mkdtemp(prefix="lmps-sender-index-sql."))
    # Only fresh, secret-free SQL gets postgres group read; original private files stay root-only.
    for name in ("sender-index.sql", "sender-index-state.sql"):
        path = staging / name
        with path.open("xb") as out:
            out.write((HERE / name).read_bytes())
            out.flush(); os.fsync(out.fileno())
        os.chown(path, 0, account.pw_gid)
        os.chmod(path, 0o440)
    os.chown(staging, 0, account.pw_gid)
    os.chmod(staging, 0o750)
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
    child = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "PGHOST": "/var/run/postgresql", "PGPORT": "5432",
             "PGUSER": "postgres", "PGDATABASE": database, "PGCONNECT_TIMEOUT": "5", "PGTARGETSESSIONATTRS": "read-write",
             "PGAPPNAME": "lmps-sender-index-local", "PGPASSFILE": str(staging / "no-password-file"),
             "PGSYSCONFDIR": str(staging)}
    args = [executables[0], "-u", "postgres", "--", executables[1], "-i",
            *[key + "=" + val for key, val in child.items()], executables[2], *args[1:-1], str(staging / "sender-index.sql")]
    return args, env, staging


def connection_witness(connection):
    if connection is None:
        return {"operationMode": "OWNER"}
    value = {"operationMode": "DBA", "expectedActor": connection["expectedActor"], "expectedOwner": connection["expectedOwner"],
             "connectionConfigSha256": connection["configSha256"], "accessReviewSha256": connection["accessReviewSha256"]}
    if connection.get("contract") == LOCAL_CONTRACT:
        value.update(operationMode="LOCAL_OS_POSTGRES", osUser=connection["osUser"], socketDirectory=connection["socketDirectory"], port=connection["port"])
    return value


def approval(path, action, metadata, scripts, connection=None):
    value = decode(read(path, 65536))
    fields = {"contract", "action", "operationId", "expiresAt", "database", "baselineSha256", "instanceSha256", "packageSourceCommit",
              "scriptSetSha256", "maintenanceWindow", "reviewEvidenceFile", "reviewEvidenceSha256", "headroomReviewed",
              "walReplicationImpactReviewed", "buildTimeoutSeconds", "lockTimeoutSeconds", "maintenanceWorkMemMB",
              "tempFileLimitMB", "maxTransactionAgeSeconds"}
    if action == "RECOVER":
        fields |= {"indexOid", "indexRelFileNode", "applyEvidenceDirectory", "applyEvidenceSha256",
                   "independentlyIdentifiedNewObject", "identityReviewFile", "identityReviewSha256"}
    witness = connection_witness(connection)
    if connection is not None:
        fields |= set(witness)
        if action == "RECOVER":
            fields.add("applyConnectionConfigSha256")
    contract = "lmps-sender-index-local-approval-v1" if witness["operationMode"] == "LOCAL_OS_POSTGRES" else ("lmps-sender-index-dba-approval-v1" if connection else CONTRACT)
    require(set(value) == fields and value["contract"] == contract and value["action"] == action,
            "SENDER_INDEX_EXPLICIT_ACTION_APPROVAL_REQUIRED")
    require(connection is None or all(value[key] == expected for key, expected in witness.items()),
            "SENDER_INDEX_DBA_APPROVAL_ACTOR_OWNER_CONNECTION_MISMATCH")
    require(re.fullmatch("[0-9a-f]{32}", value["operationId"]) and digest(value["baselineSha256"]) and digest(value["instanceSha256"])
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


def recovery_identity(root, value, connection=None):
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
    original_connection = attempt.get("connection", {"operationMode": "OWNER"})
    current_connection = connection_witness(connection)
    require((connection is None and original_connection == current_connection)
            or (connection is not None and all(original_connection.get(key) == current_connection[key]
                                              for key in ["operationMode", "expectedActor", "expectedOwner"])
                and digest(value["applyConnectionConfigSha256"])
                and original_connection.get("connectionConfigSha256") == value["applyConnectionConfigSha256"]),
            "SENDER_INDEX_RECOVERY_ACTOR_OWNER_CONNECTION_MISMATCH")
    if current_connection["operationMode"] == "LOCAL_OS_POSTGRES":
        require(all(original_connection.get(k) == current_connection[k] for k in ("osUser", "socketDirectory", "port")),
                "SENDER_INDEX_RECOVERY_LOCAL_CHANNEL_MISMATCH")
    log = read(directory / "psql.stdout", 8 * 1024 * 1024)
    require(sha(log) == attempt["stdoutSha256"] and sha(read(directory / "psql.stderr", 1024 * 1024)) == attempt["stderrSha256"])
    events = events_in(log)
    before = [e for e in events if e.get("stage") == "BEFORE_DDL" and e.get("action") == "APPLY"]
    require(len(before) == 1 and before[0]["state"]["namedObjectOid"] is None
            and before[0]["baselineSha256"] == value["baselineSha256"], "SENDER_INDEX_RECOVERY_ABSENT_BEFORE_CREATE_PROOF_REQUIRED")
    require(digest(attempt.get("instanceSha256")) and before[0]["state"].get("instanceSha256") == attempt["instanceSha256"],
            "SENDER_INDEX_RECOVERY_ORIGINAL_INSTANCE_PROOF_REQUIRED")


def events_in(log):
    events = []
    for line in log.splitlines():
        if line.startswith(b"{"):
            value = decode(line)
            if isinstance(value, dict) and value.get("contract", "").startswith("lmps-sender-index-"):
                events.append(value)
    return events


def run(action, root, metadata, scripts, value, connection=None):
    directory = Path(tempfile.mkdtemp(prefix="sender-index-evidence.", dir=root))
    database = value["database"] if value else metadata["database"]
    witness = connection_witness(connection)
    local = witness["operationMode"] == "LOCAL_OS_POSTGRES"
    parameters = {"action": action, "database": database, "baseline": value["baselineSha256"] if value else "",
                  "instance": value["instanceSha256"] if value else "",
                  "operation_mode": witness["operationMode"],
                  "expected_actor": connection["expectedActor"] if connection else "",
                  "expected_owner": connection["expectedOwner"] if connection else "",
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
    publish(directory, "request.json", encoded({"action": action, "sourceCommit": metadata["sourceCommit"], "scriptSetSha256": scripts,
                                                "connection": witness, "approval": value}))
    # Credentials stay in the child environment; never pass DSNs in argv or print libpq errors.
    if local:
        uri = None
    elif connection is None:
        lines = read(root / "admin.env", 65536).decode().splitlines()
        matches = [v.split("=", 1)[1] for v in lines if v.startswith("LMPS_OBSERVATION_ADMIN_DATABASE_URL=")]
        require(len(matches) == 1 and matches[0] and not any(c in matches[0] for c in "\r\n\0"), "SENDER_INDEX_PRIVATE_OWNER_CONNECTION_REQUIRED")
        uri = matches[0]
    else:
        uri = connection["connectionUri"]
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PG", "LMPS_OBSERVATION_"))}
    if not local:
        env.update(connection_environment(uri, database))
    env.update(PGCONNECT_TIMEOUT="5", PGAPPNAME="lmps-sender-index-manual", PGPASSFILE=str(directory / "no-password-file"))
    args = ["psql", "-X", "--no-password", "-qAt", "--set", "ON_ERROR_STOP=1"]
    for name, val in parameters.items():
        args += ["--set", name + "=" + val]
    args += ["--file", str(HERE / "sender-index.sql")]
    staging = None
    if local:
        args, env, staging = local_command(args, database)
        publish(directory, "local-staging.json", encoded({"directory": str(staging), "secretMaterialCopied": False}))
    result, status = 1, "FAILED_OR_UNKNOWN_NO_RETRY"
    started = datetime.datetime.now(datetime.timezone.utc).isoformat()
    process, summary = None, {}
    try:
        with (directory / "psql.stdout").open("xb") as out, (directory / "psql.stderr").open("xb") as err:
            process = subprocess.Popen(args, cwd=staging or HERE, env=env, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                                       start_new_session=local)
            try:
                result = process.wait(timeout=(value["buildTimeoutSeconds"] + 30) if value else 30)
            except (subprocess.TimeoutExpired, KeyboardInterrupt):
                if local:
                    os.killpg(process.pid, signal.SIGTERM)
                else:
                    process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    if local:
                        os.killpg(process.pid, signal.SIGKILL)
                    else:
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
                   "operationMode": witness["operationMode"],
                   "actor": states[-1]["actor"] if states else None, "owner": states[-1]["owner"] if states else None,
                   "ownerPermissionsSha256": states[-1]["ownerPermissionsSha256"] if states else None,
                   "baselineSha256": states[-1]["baselineSha256"] if states else None,
                   "instanceSha256": states[-1]["instanceSha256"] if states else None,
                   "indexPresent": states[-1]["namedObjectOid"] is not None if states else None,
                   "activeBuilds": states[-1]["activeBuilds"] if states else None,
                   "pilotPlanVerified": False, "realCoverage": "UNVERIFIED", "scoringEnabled": False, "dispatchEnabled": False, "blockingEnabled": False}
        publish(directory, "summary.json", encoded(summary))
    except (OSError, ValueError, subprocess.SubprocessError):
        result = 1
    finally:
        attempt = {"contract": "lmps-sender-index-attempt-record-v1", "action": action, "operationId": value["operationId"] if value else None,
                   "connection": witness,
                   "baselineSha256": value["baselineSha256"] if value else None, "scriptSetSha256": scripts,
                   "instanceSha256": value["instanceSha256"] if value else None,
                   "startedAt": started, "result": result, "state": status,
                   "stdoutSha256": sha((directory / "psql.stdout").read_bytes()) if (directory / "psql.stdout").exists() else None,
                   "stderrSha256": sha((directory / "psql.stderr").read_bytes()) if (directory / "psql.stderr").exists() else None}
        publish(directory, "attempt.json", encoded(attempt))
    print("SENDER_INDEX_" + status)
    if digest(summary.get("instanceSha256")):
        print("SENDER_INDEX_INSTANCE_SHA256=" + summary["instanceSha256"])
    print(directory)
    return 0 if status in ["READ_ONLY_REVIEW_COMPLETE", "RECOVERY_VERIFIED_NO_REBUILD", "CATALOG_VERIFIED_PRIVATE_PILOT_REQUIRED"] else result or 1


def main(argv):
    require(os.name == "posix" and os.geteuid() == 0, "SENDER_INDEX_MANUAL_HOST_ROOT_REQUIRED")
    os.umask(0o077)
    dba_name, local_name = None, None
    if argv[:1] in (["--dba-config"], ["--local-postgres-config"]):
        require(len(argv) >= 3 and re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,80}\.json", argv[1]),
                "SENDER_INDEX_PRIVATE_DBA_CONFIG_BASENAME_REQUIRED")
        if argv[0] == "--local-postgres-config":
            local_name = argv[1]
        else:
            dba_name = argv[1]
        argv = argv[2:]
    require(len(argv) in [1, 2] and argv[0] in ["review", "verify", "apply", "recover"], "SENDER_INDEX_ACTION_REQUIRED")
    action = argv[0].upper()
    require(len(argv) == (2 if action in ["APPLY", "RECOVER"] else 1), "SENDER_INDEX_APPROVAL_BASENAME_REQUIRED")
    root = Path(os.environ.get("LMPS_SENDER_OPERATOR_ROOT", "/home/admin/fraud_observation")).resolve()
    metadata, scripts = packet()
    connection = local_connection(root / "private" / local_name, metadata, scripts) if local_name else (
        dba_connection(root / "private" / dba_name, metadata, scripts) if dba_name else None)
    value = None
    if action in ["APPLY", "RECOVER"]:
        require(re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,80}\.json", argv[1]), "SENDER_INDEX_PRIVATE_APPROVAL_BASENAME_REQUIRED")
        value = approval(root / "private" / argv[1], action, metadata, scripts, connection)
        if action == "RECOVER":
            recovery_identity(root, value, connection)
    return run(action, root, metadata, scripts, value, connection)


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (ValueError, KeyError, TypeError, OSError):
        print("SENDER_INDEX_FAIL_CLOSED_RETAIN_PRIVATE_EVIDENCE", file=sys.stderr)
        sys.exit(1)
