#!/usr/bin/env python3
"""Guard the existing Core92 upgrade through install-core-alerts.sh."""

import hashlib
import http.client
import ipaddress
import json
import os
import platform
import re
import secrets
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
from pathlib import Path

if os.name == "posix":
    import fcntl

HERE = Path(__file__).resolve().parent
DEPLOY_ROOT = Path("/home/admin")
LOCK_ROOT = Path("/run/lock")
WORKER = "fraud-worker-linux-amd64"
PORTAL = "portal-standalone-main.js"
CANDIDATE = "run-core-candidates.py"
ROLES = ("worker", "portal", "candidate")
SESSIONS = dict(zip(ROLES, ("shadow-worker", "portal-live", "core-candidate-trainer")))
BOOT = Path("/proc/sys/kernel/random/boot_id")
REQUIRED = {
    WORKER, CANDIDATE, "run-core-replay.py", "install-core-alerts.sh", "upgrade-existing-core.py",
    "trainer-hold.py", "OPERATE.md", f"core-portal/{PORTAL}",
}
PACKET_CONTRACT = "lmps-core-alert-release-v1"
JOURNAL_CONTRACT = "lmps-core-existing-upgrade-v1"
RESERVE = 6 << 30
CONTEXT_LIMIT = 4 << 20
FILE_LIMIT = 256 << 20
ENV_VOLATILE = {"TMUX", "TMUX_PANE", "PWD", "OLDPWD", "SHLVL", "_"}
TOOL_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/root", "LC_ALL": "C"}


class Refused(RuntimeError):
    pass


def require(condition, code):
    if not condition:
        raise Refused(code)


def exists(path):
    return os.path.lexists(path)


def absolute(value):
    path = Path(value)
    require(path.is_absolute() and ".." not in path.parts and str(path).isprintable(), "INVALID_CONTEXT_PATH")
    return path


def regular(path, limit=FILE_LIMIT, private=False, root=False):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_size <= limit and (os.name == "nt" or not info.st_mode & 0o022)
            and (not private or not info.st_mode & 0o077) and (not root or info.st_uid == 0),
            "UNSAFE_OR_OVERSIZED_FILE")
    return info


def directory(path, private=False):
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and (os.name == "nt" or not info.st_mode & 0o022)
            and (not private or (info.st_uid == 0 and not info.st_mode & 0o077)), "UNSAFE_DIRECTORY")
    return info


def object_id(info):
    return [info.st_dev, info.st_ino]


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def load(path, limit=CONTEXT_LIMIT, private=False):
    regular(path, limit, private=private, root=private)
    return json.loads(path.read_bytes())


def save(path, document):
    with tempfile.NamedTemporaryFile(dir=path.parent, mode="w", encoding="utf-8", delete=False) as out:
        pending = Path(out.name)
        try:
            json.dump(document, out, indent=2)
            out.write("\n")
            out.flush()
            os.fsync(out.fileno())
            os.replace(pending, path)
        finally:
            pending.unlink(missing_ok=True)


def packet_entries(root, allow_rollout=False):
    files = {}
    for parent, dirs, names in os.walk(root):
        if allow_rollout and Path(parent) == root and ".rollout" in dirs:
            directory(root / ".rollout", private=True)
            dirs.remove(".rollout")
        for name in dirs:
            path = Path(parent) / name
            require(path.relative_to(root).as_posix() in {"core-portal", "core-portal/portal"}, "UNEXPECTED_PACKET_DIRECTORY")
            directory(path)
        for leaf in names:
            path = Path(parent) / leaf
            name = path.relative_to(root).as_posix()
            require(name in REQUIRED | {"SHA256SUMS", "release.json"}
                    or re.fullmatch(r"core-portal/portal/[a-z][a-z0-9-]*\.js", name), "UNEXPECTED_PACKET_FILE")
            info = regular(path)
            require(info.st_nlink == 1, "PACKET_FILE_LINKED")
            if name not in {"release.json", "SHA256SUMS"}:
                files[name] = {"bytes": info.st_size, "sha256": digest(path), "mode": "0755" if name == WORKER else "0644"}
            require(len(files) <= 128, "PACKET_INVENTORY_LIMIT")
    require(REQUIRED <= files.keys(), "PACKET_COMPONENT_MISSING")
    return dict(sorted(files.items()))


def checksum_text(files, manifest_hash):
    entries = {name: value["sha256"] for name, value in files.items()}
    entries["release.json"] = manifest_hash
    return "".join(f"{sha}  {name}\n" for name, sha in sorted(entries.items()))


def supported_node(version):
    match = re.fullmatch(r"v(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})",
                         version) if isinstance(version, str) else None
    return bool(match and (24, 24, 0) <= tuple(map(int, match.groups())) < (25, 0, 0))


def verify_packet(root, check_mode=True, allow_rollout=False):
    files = packet_entries(root, allow_rollout)
    manifest_path = root / "release.json"
    manifest = load(manifest_path, 65536)
    require(manifest.get("contract") == PACKET_CONTRACT and manifest.get("target") == "linux/amd64"
            and re.fullmatch(r"[0-9a-f]{40}", manifest.get("sourceCommit", ""))
            and manifest.get("purpose") in ("REHEARSAL", "REVIEWED_DELIVERY")
            and manifest.get("artifacts") == files, "PACKET_MANIFEST_MISMATCH")
    require(supported_node(manifest.get("buildNode")), "PACKET_NODE_VERSION_UNSUPPORTED")
    require((root / "SHA256SUMS").read_bytes() == checksum_text(files, digest(manifest_path)).encode(),
            "PACKET_CHECKSUM_MISMATCH")
    with (root / WORKER).open("rb") as stream:
        elf = stream.read(20)
    require(elf[:6] == b"\x7fELF\x02\x01" and elf[18:20] == b">\x00"
            and (not check_mode or os.access(root / WORKER, os.X_OK)), "PACKET_WORKER_NOT_LINUX_AMD64")
    return manifest


def run(argv, timeout=10, env=None, cwd=None):
    result = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, env=env or TOOL_ENV,
                            cwd=cwd, timeout=timeout)
    require(result.returncode == 0, "LOCAL_COMMAND_FAILED")
    return result.stdout


def tmux(*args):
    return run(["tmux", *args])


def tmux_identity():
    pid = int(tmux("display-message", "-p", "#{pid}").decode().strip())
    return [pid, proc_state(pid)[1][19]]


def pane(role):
    rows = [line.split("|") for line in tmux("list-panes", "-a", "-F",
            "#{session_name}|#{pane_id}|#{pane_pid}|#{pane_dead}").decode().splitlines()
            if line.split("|", 1)[0] == SESSIONS.get(role, role)]
    require(len(rows) <= 1, "MULTIPLE_MATCHING_PANES")
    if not rows:
        return None
    _, name, pid, dead = rows[0]
    require(re.fullmatch(r"%[0-9]+", name) and pid.isdecimal() and dead in ("0", "1"), "INVALID_PANE_IDENTITY")
    return {"pane": name, "pid": int(pid), "dead": dead == "1"}


def proc_state(pid):
    proc = Path("/proc") / str(pid)
    info = (proc / "stat").read_text().rsplit(") ", 1)[1].split()
    require(proc.stat().st_uid == 0, "SERVICE_NOT_ROOT")
    return proc, info


def proc_env(raw):
    entries = {}
    for row in raw.split(b"\0"):
        if not row:
            continue
        key, sep, value = row.partition(b"=")
        require(sep and re.fullmatch(rb"[A-Za-z_][A-Za-z0-9_]*", key), "INVALID_PROCESS_ENVIRONMENT")
        name = os.fsdecode(key)
        require(name not in entries, "DUPLICATE_PROCESS_ENVIRONMENT")
        entries[name] = os.fsdecode(value)
    return {key: value for key, value in entries.items() if key not in ENV_VOLATILE}


def snapshot(role):
    item = pane(role)
    if item is None or item["dead"]:
        return item
    proc, before = proc_state(item["pid"])
    item.update(start=before[19], exe=os.readlink(proc / "exe"),
                argv=[os.fsdecode(value) for value in (proc / "cmdline").read_bytes().split(b"\0")[:-1]],
                cwd=os.readlink(proc / "cwd"), env=proc_env((proc / "environ").read_bytes()))
    require(len(item["argv"]) > 1 and before[19] == proc_state(item["pid"])[1][19] and pane(role) ==
            {key: item[key] for key in ("pane", "pid", "dead")}, "CHANGED_PROCESS_DURING_SNAPSHOT")
    return item


def option(argv, flag):
    require(argv.count(flag) == 1, "INVALID_SERVICE_ARGUMENTS")
    index = argv.index(flag) + 1
    require(index < len(argv), "INVALID_SERVICE_ARGUMENTS")
    return index


def entry(item, name):
    indexes = [i for i, value in enumerate(item["argv"][1:], 1) if Path(value).name == name]
    require(len(indexes) == 1, "INVALID_SERVICE_ENTRYPOINT")
    return indexes[0]


def file_in_context(item, index):
    return absolute(str(Path(item["cwd"]) / item["argv"][index]))


def identity(item):
    return tuple(item[key] for key in ("pane", "pid", "start"))


def match_context(item, context):
    return all(item[key] == context[key] for key in ("exe", "argv", "cwd", "env"))


def close_snapshot(item, destination):
    src = Path("/proc") / str(item["pid"]) / "exe"
    require(src.stat().st_size <= FILE_LIMIT, "SERVICE_EXECUTABLE_TOO_LARGE")
    with src.open("rb") as stream, destination.open("xb") as target:
        shutil.copyfileobj(stream, target)
    destination.chmod(0o700)
    require(digest(destination) == digest(src) and proc_state(item["pid"])[1][19] == item["start"],
            "SERVICE_EXECUTABLE_CHANGED")


@contextmanager
def pin(role, item):
    fd = os.pidfd_open(item["pid"])
    try:
        actual = snapshot(role)
        require(actual and not actual["dead"] and identity(actual) == identity(item) and match_context(actual, item),
                "SERVICE_IDENTITY_CHANGED")
        yield fd
    finally:
        os.close(fd)


def exited(fd, timeout=0):
    import select

    poll = select.poll()
    poll.register(fd, select.POLLIN)
    return bool(poll.poll(int(timeout * 1000)))


def wait_exit(role, item, fd):
    require(exited(fd, 25), "VERIFIED_SERVICE_DID_NOT_EXIT")
    until = time.monotonic() + 3
    while (current := pane(role)) is not None:
        require(current["pane"] == item["pane"] and current["pid"] == item["pid"], "SERVICE_PANE_REPLACED")
        if current["dead"]:
            tmux("kill-pane", "-t", current["pane"])
            return
        require(time.monotonic() < until, "EXITED_SERVICE_PANE_STILL_PRESENT")
        time.sleep(0.05)


def lock_owner(lock):
    info = regular(lock, 65536, private=True, root=True)
    require(info.st_nlink == 1, "CANDIDATE_LOCK_LINKED")
    target = os.major(info.st_dev), os.minor(info.st_dev), info.st_ino
    owners = []
    for line in Path("/proc/locks").read_text().splitlines():
        fields = line.split()
        if len(fields) == 8 and fields[1:4] == ["FLOCK", "ADVISORY", "WRITE"]:
            major, minor, inode = fields[5].split(":")
            if (int(major, 16), int(minor, 16), int(inode)) == target:
                owners.append(int(fields[4]))
    require(len(owners) <= 1, "AMBIGUOUS_CANDIDATE_LOCK")
    return owners[0] if owners else None


@contextmanager
def acquire_lock(path, existing=False):
    flags = os.O_RDWR | os.O_NOFOLLOW | (0 if existing else os.O_CREAT)
    fd = os.open(path, flags, 0o600)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o077
                and info.st_nlink == 1 and info.st_ino == path.lstat().st_ino, "UNSAFE_LOCK")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Refused("RELEASE_OR_CANDIDATE_LOCK_BUSY") from None
        yield fd
    finally:
        os.close(fd)


def no_children(proc):
    return not (proc / "task" / proc.name / "children").read_text().strip()


def idle_state(item, state):
    require(not exists(state / "STOP") and not exists(state / "status.json.pending"), "CANDIDATE_STOP_OR_WRITE_PENDING")
    status = load(state / "status.json", private=True)
    require(status.get("contract") == "lmps-core-candidate-cycle-v1" and status.get("automaticActivation") is False
            and status.get("status") in ("CANDIDATES_READY_FOR_REVIEW", "CYCLE_FAILED", "DISK_SPACE_LOW", "INTERRUPTED")
            and isinstance(status.get("completedAtUtc"), str), "CANDIDATE_CYCLE_BUSY")
    proc, fields = proc_state(item["pid"])
    require(fields[19] == item["start"] and fields[17] == "1" and no_children(proc)
            and lock_owner(state / "controller.lock") == item["pid"], "CANDIDATE_BUSY_OR_WRONG_LOCK")
    require(fields[0] == "S" and (proc / "wchan").read_text().strip() == "hrtimer_nanosleep", "CANDIDATE_NOT_IDLE")
    interval = (int(item["argv"][option(item["argv"], "--interval-seconds")])
                if "--interval-seconds" in item["argv"] else 21600)
    completed = datetime.fromisoformat(status["completedAtUtc"].replace("Z", "+00:00"))
    age = (datetime.now(timezone.utc) - completed).total_seconds()
    require(interval >= 300 and 0 <= age < interval - 120, "CANDIDATE_TOO_CLOSE_TO_NEXT_CYCLE")


def stop(role, item, state, marker_token):
    with pin(role, item) as fd:
        if role == "candidate":
            idle_state(item, state)
            marker = state / "STOP"
            marker_fd = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            try:
                os.write(marker_fd, marker_token.encode("ascii"))
                os.fsync(marker_fd)
                wait_exit(role, item, fd)
            finally:
                with os.fdopen(marker_fd, "wb") as handle:
                    actual = marker.lstat()
                    owned = os.fstat(handle.fileno())
                    require(object_id(actual) == object_id(owned)
                            and marker.read_bytes() == marker_token.encode("ascii"), "CANDIDATE_STOP_MARKER_REPLACED")
                    marker.unlink()
        else:
            signal.pidfd_send_signal(fd, signal.SIGTERM)
            wait_exit(role, item, fd)


def verify_hold(path):
    saved = load(path, 65536, private=True)
    rows = saved.get("processes", [])
    require(saved.get("status") == "HELD" and len(rows) == 1, "ORIGINAL_LEGACY_HOLD_REQUIRED")
    current = pane("ai-trainer")
    parent, child = saved["parent"], rows[0]
    require(current and not current["dead"] and current["pid"] == parent["pid"], "LEGACY_PANE_CHANGED")
    for item, executable, state in ((parent, "bash", "S"), (child, "sleep", "T")):
        proc, fields = proc_state(item["pid"])
        path = os.readlink(proc / "exe").removesuffix(" (deleted)")
        require(fields[19] == item["start"] and int(fields[1]) == item["parent"] and fields[0] == state
                and path == item["exe"] and Path(path).name == executable, "LEGACY_HOLD_IDENTITY_CHANGED")
    root = Path("/proc") / str(parent["pid"])
    require((root / "task" / root.name / "children").read_text().split() == [str(child["pid"])]
            and child["parent"] == parent["pid"], "LEGACY_HOLD_CHILD_CHANGED")


def tree_snapshot(source, destination=None):
    directory(source)
    fingerprints = {}
    total = 0
    for path in sorted(source.rglob("*")):
        if path.is_dir() and not path.is_symlink():
            directory(path)
            continue
        info = regular(path)
        total += info.st_size
        name = path.relative_to(source).as_posix()
        require(total <= FILE_LIMIT and len(fingerprints) < 2048, "PORTAL_SNAPSHOT_TOO_LARGE")
        fingerprints[name] = digest(path)
        if destination:
            target = destination / name
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            shutil.copyfile(path, target)
            require(digest(target) == fingerprints[name], "PORTAL_SNAPSHOT_CHANGED")
    require(bool(fingerprints), "PORTAL_CONTEXT_EMPTY")
    return fingerprints


def scope_hashes(path):
    directory(path.parent)
    config = load(path, 65536)
    require(not path.stat().st_mode & 0o077 and not path.parent.stat().st_mode & 0o077
            and config.get("mode") == "OBSERVATION_SHADOW", "OBSERVATION_SCOPE_NOT_PRIVATE_OR_SHADOW")
    expiry = datetime.fromisoformat(config["expiresAt"].replace("Z", "+00:00"))
    require((expiry - datetime.now(timezone.utc)).total_seconds() >= 900, "OBSERVATION_LEASE_TOO_SHORT")
    keys = config.get("keys", [])
    require(1 <= len(keys) <= 8, "OBSERVATION_KEYS_INVALID")
    fingerprints = {str(path): digest(path)}
    for key in keys:
        name = key["file"]
        require(isinstance(name, str) and Path(name).name == name and name not in (".", ".."), "OBSERVATION_KEYS_INVALID")
        key_path = path.parent / name
        require(regular(key_path, 32, private=True).st_size == 32, "OBSERVATION_KEYS_INVALID")
        fingerprints[str(key_path)] = digest(key_path)
    return fingerprints


def serving_context(worker, portal, candidate, config, state):
    env = worker["env"]
    for item in (worker, portal, candidate):
        directory(absolute(item["cwd"]))
    require(env.get("LMPS_ENV") == "observation-shadow" and env.get("LMPS_OBSERVATION_DATABASE_URL")
            and not env.get("LMPS_OBSERVATION_ADMIN_DATABASE_URL") and env.get("LMPS_SHADOW_ONCE") != "true",
            "INVALID_ACTIVE_WORKER_ENVIRONMENT")
    require(all(item["env"].get("LMPS_OBSERVATION_CONFIG") == str(config) for item in (portal, candidate))
            and candidate["env"].get("LMPS_ENV") == "observation-shadow"
            and not candidate["env"].get("LMPS_OBSERVATION_ADMIN_DATABASE_URL"), "SCOPE_CONTEXT_MISMATCH")
    baseline = absolute(env.get("LMPS_SHADOW_BASELINE_FILE", ""))
    regular(baseline)
    with baseline.open("rb") as source:
        require(source.read(2) == b"\x1f\x8b", "BASELINE_NOT_GZIP")
    directory(absolute(env.get("LMPS_SHADOW_FEATURES_DIR", "")))
    directory(absolute(portal["env"].get("LMPS_PORTAL_STATE_DIR", "")))
    directory(absolute(portal["env"].get("LMPS_PORTAL_STATIC_DIR", "")))
    directory(state, private=True)
    require(shutil.disk_usage(state).free >= RESERVE and shutil.disk_usage(DEPLOY_ROOT).free >= RESERVE,
            "RELEASE_OR_CANDIDATE_DISK_SPACE_LOW")
    pinned = scope_hashes(config)
    for key in ("LMPS_SHADOW_ML_MODEL_FILE", "LMPS_SHADOW_GRAPH_RISK_FILE", "LMPS_SHADOW_SUPERVISED_FILE"):
        if env.get(key):
            path = absolute(env[key])
            directory(path.parent)
            if not exists(path):
                pinned[str(path)] = None
                continue
            regular(path)
            with path.open("rb") as source:
                require(source.read(2) == b"\x1f\x8b", "SERVING_MODEL_NOT_GZIP")
            pinned[str(path)] = digest(path)
    for key in ("LMPS_SHADOW_SUMMARY_FILE", "LMPS_SHADOW_MERCHANTS_FILE", "LMPS_SHADOW_FEEDBACK_FILE",
                "LMPS_SHADOW_DECISION_FILE", "LMPS_SHADOW_SIGNALS_FILE"):
        if env.get(key):
            path = absolute(env[key])
            directory(path.parent)
            if exists(path):
                regular(path)
    if portal["env"].get("LMPS_WA_STATE_FILE"):
        wa = absolute(portal["env"]["LMPS_WA_STATE_FILE"])
        directory(wa.parent)
        if exists(wa):
            regular(wa, private=True)
    return pinned


def local_endpoint(env):
    host = ipaddress.ip_address(env.get("LMPS_PORTAL_HOST", "127.0.0.1"))
    if host.is_unspecified:
        host = ipaddress.ip_address("127.0.0.1" if host.version == 4 else "::1")
    port = int(env.get("LMPS_PORTAL_DEV_PORT", "8787"))
    require(1 <= port <= 65535, "INVALID_PORTAL_HEALTH_PORT")
    with socket.socket(socket.AF_INET if host.version == 4 else socket.AF_INET6) as probe:
        probe.bind((str(host), 0))
    return str(host), port


def health(endpoint):
    connection = http.client.HTTPConnection(*endpoint, timeout=5)
    try:
        connection.request("GET", "/api/portal/v1/health")
        response = connection.getresponse()
        require(response.status == 200, "UNSAFE_OR_UNAVAILABLE_PORTAL_HEALTH")
        data = response.read(262145)
    finally:
        connection.close()
    require(len(data) <= 262144, "PORTAL_HEALTH_RESPONSE_TOO_LARGE")
    report = json.loads(data)
    engine = report.get("shadowEngine", {})
    require(report.get("contract") == "lmps-portal-health-v1" and report.get("state") == "AVAILABLE"
            and report.get("alertMode") == "HIGH_RISK_ALERT_ONLY" and engine.get("state") == "AVAILABLE"
            and engine.get("runtime", {}).get("ready") is True
            and all(report.get(key) is False for key in ("scoringEnabled", "dispatchEnabled", "blockingEnabled", "productionReady")),
            "UNSAFE_OR_UNAVAILABLE_PORTAL_HEALTH")


def context(item, copied_exe):
    return {key: item[key] for key in ("argv", "cwd", "env")} | {"exe": str(copied_exe)}


def release_directory(path):
    require(path.parent == DEPLOY_ROOT and path.name.startswith("lmps-core-alerts."), "UNRECOGNIZED_CORE_RELEASE")
    directory(path, private=True)


def started_as(record, role, kind, item):
    saved = record["starts"].get(role, {})
    return saved.get("kind") == kind and all(saved.get(key) == item[key] for key in ("pane", "pid", "start")) \
        and match_context(item, record[kind][role])


def inherited_hold(root, originals, paths, server):
    restored = set()
    for path, expected in zip(paths, (f"old-worker/{WORKER}", f"old-portal/core-portal/{PORTAL}",
                                       f"old-candidate/{CANDIDATE}")):
        for parent in path.parents:
            if parent.name == ".rollout":
                require(path.relative_to(parent).as_posix() == expected, "INVALID_RESTORED_CORE_ENTRYPOINT")
                restored.add(parent)
                break
    require(len(restored) <= 1, "MIXED_RESTORED_CORE_CONTEXT")
    work = next(iter(restored)) if restored else root / ".rollout"
    release_directory(work.parent)
    directory(work, private=True)
    journal = work / "upgrade.json"
    if not restored and not exists(journal):
        require(paths == (root / WORKER, root / "core-portal" / PORTAL, root / CANDIDATE), "MIXED_ACTIVE_CORE_RELEASE")
        legacy = work / "held-trainer.json"
        verify_hold(legacy)
        return legacy, digest(legacy)

    record = load(journal, private=True)
    require(record.get("contract") == JOURNAL_CONTRACT and record.get("boot") == BOOT.read_text().strip()
            and record.get("server") == server, "INVALID_PREVIOUS_UPGRADE_RECORD")
    if restored:
        require(record.get("phase") == "ROLLED_BACK" and all(
            started_as(record, role, "old", item) or (identity(item) == identity(record["originals"][role])
                and match_context(item, record["originals"][role])) for role, item in originals.items()),
            "RESTORED_CORE_CONTEXT_NOT_VERIFIED")
    else:
        require(record.get("phase") == "APPLIED"
                and paths == (root / WORKER, root / "core-portal" / PORTAL, root / CANDIDATE)
                and all(started_as(record, role, "new", item) for role, item in originals.items()),
                "APPLIED_CORE_CONTEXT_NOT_VERIFIED")
    legacy = absolute(record["legacy"])
    require(legacy.name == "held-trainer.json" and legacy.parent.name == ".rollout", "INVALID_INHERITED_LEGACY_HOLD")
    release_directory(legacy.parent.parent)
    directory(legacy.parent, private=True)
    verify_hold(legacy)
    expected = record["pinned"].get(str(legacy))
    require(digest(legacy) == expected, "INHERITED_LEGACY_HOLD_CHANGED")
    return legacy, expected


def preflight(release, work):
    server = tmux_identity()
    originals = {role: snapshot(role) for role in ROLES}
    require(all(item and not item["dead"] for item in originals.values()), "THREE_LIVE_CORE_PANES_REQUIRED")
    worker, portal, candidate = (originals[role] for role in ROLES)
    current_worker = absolute(worker["exe"])
    original_worker = absolute(portal["env"].get("LMPS_SHADOW_WORKER_BIN", ""))
    old_root = original_worker.parent
    release_directory(old_root)
    require(current_worker.name == original_worker.name == WORKER and Path(portal["exe"]).name in ("node", "nodejs")
            and re.fullmatch(r"python3(?:\.[0-9]+)?", Path(candidate["exe"]).name), "UNRECOGNIZED_CORE92_CONTEXT")
    portal_index = entry(portal, PORTAL)
    candidate_index = entry(candidate, CANDIDATE)
    old_backend = file_in_context(portal, portal_index).parent
    old_script = file_in_context(candidate, candidate_index)
    require(worker["argv"][option(worker["argv"], "-observation-action")] == "run-shadow-rules"
            and "--once" not in candidate["argv"]
            and candidate["argv"][option(candidate["argv"], "--worker")] == str(original_worker), "WRONG_ACTIVE_CORE_COMMAND")
    state = absolute(candidate["argv"][option(candidate["argv"], "--state-dir")])
    config = absolute(worker["argv"][option(worker["argv"], "-observation-config")])
    legacy, hold_digest = inherited_hold(old_root, originals, (current_worker, old_backend / PORTAL, old_script), server)
    idle_state(candidate, state)
    endpoint = local_endpoint(portal["env"])
    health(endpoint)
    pinned = serving_context(worker, portal, candidate, config, state)
    pinned[str(legacy)] = hold_digest
    state_lock_id = object_id(regular(state / "controller.lock", 65536, private=True, root=True))
    state_dir_id = object_id(directory(state, private=True))

    old = {}
    new = {}
    executables = {}
    for role, item in originals.items():
        backup = work / ("old-" + role)
        backup.mkdir(mode=0o700)
        executable = backup / Path(item["exe"]).name
        close_snapshot(item, executable)
        executables[str(executable)] = digest(executable)
        old[role] = context(item, executable)
        new[role] = context(item, executable)
        require(identity(snapshot(role)) == identity(item), "SERVICE_CHANGED_DURING_PREFLIGHT")
    new["worker"]["exe"] = str(release / WORKER)
    new["worker"]["argv"] = [str(release / WORKER), *worker["argv"][1:]]
    regular(original_worker, root=True)
    require(digest(original_worker) == executables[old["worker"]["exe"]], "ORIGINAL_WORKER_ARTIFACT_CHANGED")
    pinned[str(original_worker)] = executables[old["worker"]["exe"]]
    new["portal"]["argv"] = portal["argv"].copy()
    new["portal"]["argv"][portal_index] = str(release / "core-portal" / PORTAL)
    new["portal"]["env"] = portal["env"] | {"LMPS_SHADOW_WORKER_BIN": str(release / WORKER)}
    new["candidate"]["argv"] = candidate["argv"].copy()
    new["candidate"]["argv"][candidate_index] = str(release / CANDIDATE)
    new["candidate"]["argv"][option(candidate["argv"], "--worker")] = str(release / WORKER)

    saved_backend = work / "old-portal" / "core-portal"
    saved_script = work / "old-candidate" / CANDIDATE
    regular(old_script)
    shutil.copyfile(old_script, saved_script)
    old_code = tree_snapshot(old_backend, saved_backend)
    old_script_digest = digest(old_script)
    require(digest(saved_script) == old_script_digest, "CANDIDATE_SNAPSHOT_CHANGED")
    pinned[str(saved_script)] = old_script_digest
    old["portal"]["argv"] = portal["argv"].copy()
    old["portal"]["argv"][portal_index] = str(saved_backend / PORTAL)
    old["candidate"]["argv"] = candidate["argv"].copy()
    old["candidate"]["argv"][candidate_index] = str(saved_script)
    static_root = absolute(portal["env"]["LMPS_PORTAL_STATIC_DIR"])
    policy_root = absolute(portal["env"].get("LMPS_REPO_ROOT", "")) / "infra"
    trees = {str(saved_backend): old_code, str(static_root): tree_snapshot(static_root),
             str(policy_root): tree_snapshot(policy_root)}
    version = run([old["portal"]["exe"], "--version"]).decode().strip()
    require(supported_node(version), "PORTAL_NODE_VERSION_UNSUPPORTED")
    run([old["candidate"]["exe"], "-I", "-c", "import sys; sys.exit(sys.version_info < (3, 11))"])
    run([old["portal"]["exe"], "--check", str(saved_backend / PORTAL)])
    run([old["portal"]["exe"], "--check", new["portal"]["argv"][portal_index]])
    run([old["candidate"]["exe"], "-I", str(saved_script), "--help"])
    run([old["candidate"]["exe"], "-I", str(release / CANDIDATE), "--help"])
    run([old["candidate"]["exe"], "-I", str(release / "run-core-replay.py"), "--help"])
    run([old["worker"]["exe"], "-h"])
    help_output = subprocess.run([str(release / WORKER), "-h"], stdin=subprocess.DEVNULL, capture_output=True,
                                 env=TOOL_ENV, timeout=10, check=True)
    require(b"-core-training-replay" in help_output.stdout + help_output.stderr, "PACKET_REPLAY_FLAG_MISSING")
    probe = work / "empty-features"
    probe.mkdir(mode=0o700)
    checked = json.loads(run([str(release / WORKER), "-observation-config", str(config),
                             "-observation-action", "inspect-core-feature-inputs"],
                            env=TOOL_ENV | {"LMPS_ENV": "observation-shadow", "LMPS_SHADOW_FEATURES_DIR": str(probe)}))
    require(checked.get("code") == "CHECKS_PASSED" and checked.get("readOnly") is True
            and checked.get("sourceWrites") is False and checked.get("productionReady") is False
            and checked.get("featureInputs", {}).get("contract") == "lmps-core-feature-inputs-v1"
            and checked.get("featureInputs", {}).get("rowsRead") == 0
            and re.fullmatch(r"[0-9a-f]{64}", checked.get("configuration", "")), "PACKET_SCOPE_OR_INSPECTOR_CHECK_FAILED")
    probe.rmdir()
    require(tmux_identity() == server, "TMUX_SERVER_CHANGED")
    return {"contract": JOURNAL_CONTRACT, "boot": BOOT.read_text().strip(), "server": server,
            "state": str(state), "config": str(config),
            "stateLockId": state_lock_id, "stateDirId": state_dir_id,
            "configuration": checked["configuration"], "legacy": str(legacy), "endpoint": endpoint,
            "originals": originals, "old": old, "new": new, "pinned": pinned, "executables": executables,
            "originalCode": {"backend": str(old_backend), "tree": old_code,
                             "controller": str(old_script), "sha256": old_script_digest},
            "trees": trees, "starts": {}, "stopToken": secrets.token_hex(24), "phase": "PREFLIGHT_PASSED"}


class Upgrade:
    def __init__(self, work, record):
        self.work = work
        self.record = record
        self.state = Path(record["state"])
        self.lock = ExitStack()
        self.cancelled = False
        self.recovering = False

    def stage(self, name):
        self.record["phase"] = name
        save(self.work / "upgrade.json", self.record)
        with (self.work / "progress.log").open("a", encoding="utf-8") as output:
            output.write(name + "\n")
        print("UPGRADE_STAGE " + name, flush=True)

    def guard(self):
        require(self.recovering or not self.cancelled, "UPGRADE_CANCELLED")

    def check_inputs(self):
        require(self.record["boot"] == BOOT.read_text().strip(), "ROLLBACK_BOOT_CHANGED")
        require(self.record["server"] == tmux_identity(), "TMUX_SERVER_CHANGED")
        self.check_state_identity()
        verify_hold(Path(self.record["legacy"]))
        config = Path(self.record["config"])
        scope_hashes(config)
        for name, expected in (self.record["pinned"] | self.record["executables"]).items():
            path = Path(name)
            if expected is None:
                require(not exists(path), "PINNED_UPGRADE_INPUT_CHANGED")
                continue
            regular(path)
            require(digest(path) == expected, "PINNED_UPGRADE_INPUT_CHANGED")
        for name, expected in self.record["trees"].items():
            require(tree_snapshot(Path(name)) == expected, "PINNED_PORTAL_CONTEXT_CHANGED")
        worker, portal, candidate = (self.record["originals"][role] for role in ROLES)
        stable = serving_context(worker, portal, candidate, config, self.state)
        require(all(self.record["pinned"].get(name) == value for name, value in stable.items()), "SERVING_CONTEXT_CHANGED")

    def check_original_code(self):
        sources = self.record["originalCode"]
        controller = Path(sources["controller"])
        regular(controller)
        require(digest(controller) == sources["sha256"] and tree_snapshot(Path(sources["backend"])) == sources["tree"],
                "ORIGINAL_CORE_CODE_CHANGED")

    def identify(self, role):
        original = self.record["originals"][role]
        created = self.record["starts"].get(role)
        until = time.monotonic() + 2
        while True:
            item = snapshot(role)
            if item is None:
                return None, None
            if not item["dead"] and identity(item) == identity(original) and match_context(item, original):
                return "original", item
            if not created or (created["pane"], created["pid"]) != (item["pane"], item["pid"]):
                break
            kind = created["kind"]
            if item["dead"]:
                return kind, item
            require(created.get("start", item["start"]) == item["start"], "CREATED_CORE_PROCESS_REPLACED")
            if match_context(item, self.record[kind][role]):
                return kind, item
            if "start" in created or time.monotonic() >= until:
                break
            time.sleep(0.05)
        raise Refused("UNRECOGNIZED_OR_REPLACED_CORE_PANE")

    def start(self, role, kind):
        self.guard()
        require(pane(role) is None, "CORE_PANE_ALREADY_EXISTS")
        self.stage("START_" + kind.upper() + "_" + role.upper())
        command = "exec " + shlex.join([sys.executable, "-I", str(self.work.parent / Path(__file__).name),
                                       "--launch", str(self.work), kind, role])
        command += " >>" + shlex.quote(str(self.work / f"{kind}-{role}.log")) + " 2>&1"
        result = tmux("new-session", "-d", "-P", "-F", "#{pane_id}|#{pane_pid}", "-s", SESSIONS[role],
                      "-c", str(self.work), command).decode().strip()
        name, pid = result.split("|")
        require(re.fullmatch(r"%[0-9]+", name) and pid.isdecimal(), "INVALID_CREATED_CORE_PANE")
        self.record["starts"][role] = {"kind": kind, "pane": name, "pid": int(pid)}
        save(self.work / "upgrade.json", self.record)
        until = time.monotonic() + 8
        while time.monotonic() < until:
            self.guard()
            item = snapshot(role)
            if item is None or item["dead"]:
                break
            require(item["pane"] == name and item["pid"] == int(pid), "CREATED_CORE_PANE_REPLACED")
            if match_context(item, self.record[kind][role]):
                if role == "candidate":
                    owner = lock_owner(self.state / "controller.lock")
                    require(owner in (None, int(pid)), "CANDIDATE_LOCK_TAKEN_BY_OTHER_PROCESS")
                    if owner is None:
                        time.sleep(0.1)
                        continue
                self.record["starts"][role]["start"] = item["start"]
                save(self.work / "upgrade.json", self.record)
                return
            time.sleep(0.1)
        raise Refused("CORE_LAUNCH_NOT_VERIFIED")

    def check_state_identity(self):
        require(object_id(directory(self.state, private=True)) == self.record["stateDirId"]
                and object_id(regular(self.state / "controller.lock", 65536, private=True, root=True))
                == self.record["stateLockId"], "CANDIDATE_STATE_IDENTITY_CHANGED")

    def take_lock(self):
        fd = self.lock.enter_context(acquire_lock(self.state / "controller.lock", existing=True))
        self.check_state_identity()
        require(object_id(os.fstat(fd)) == self.record["stateLockId"], "CANDIDATE_LOCK_IDENTITY_CHANGED")
        require(not exists(self.state / "STOP"), "CANDIDATE_OPERATOR_STOP_PRESENT")

    def await_health(self):
        until = time.monotonic() + 40
        while time.monotonic() < until:
            self.guard()
            for role in ("worker", "portal"):
                _, item = self.identify(role)
                require(item and not item["dead"], "CORE_SERVICE_EXITED_BEFORE_HEALTH")
            try:
                health(self.record["endpoint"])
                return
            except (OSError, ValueError, http.client.HTTPException, Refused):
                time.sleep(0.5)
        raise Refused("CORE_HEALTH_NOT_READY")

    def remove(self, role, item):
        self.stage("STOP_" + role.upper())
        if item["dead"]:
            require(pane(role) == item, "DEAD_CORE_PANE_CHANGED")
            tmux("kill-pane", "-t", item["pane"])
            return
        if role == "candidate" and self.recovering:
            until = time.monotonic() + 12
            while True:
                try:
                    idle_state(item, self.state)
                    break
                except Refused:
                    require(time.monotonic() < until, "ROLLBACK_CANDIDATE_BUSY_RETRY_WHEN_IDLE")
                    time.sleep(0.25)
        stop(role, item, self.state, self.record["stopToken"])

    def recover_owned_stop(self):
        marker = self.state / "STOP"
        if not exists(marker):
            return
        info = regular(marker, 48, private=True, root=True)
        require(marker.read_bytes() == self.record["stopToken"].encode("ascii"), "CANDIDATE_OPERATOR_STOP_PRESENT")
        _, item = self.identify("candidate")
        if item and not item["dead"]:
            with pin("candidate", item) as fd:
                wait_exit("candidate", item, fd)
        current = marker.lstat()
        require(object_id(current) == object_id(info)
                and marker.read_bytes() == self.record["stopToken"].encode("ascii"), "CANDIDATE_STOP_MARKER_REPLACED")
        marker.unlink()

    def apply(self):
        self.check_inputs()
        self.check_original_code()
        for role in ROLES:
            require(self.identify(role)[0] == "original", "PREFLIGHT_PROCESS_CHANGED")
        health(self.record["endpoint"])
        try:
            self.guard()
            self.stage("SWITCHING")
            for role in ("candidate", "portal", "worker"):
                self.guard()
                kind, item = self.identify(role)
                require(kind == "original", "ORIGINAL_SERVICE_IDENTITY_CHANGED")
                self.remove(role, item)
                if role == "candidate":
                    self.take_lock()
                    self.check_inputs()
                    self.check_original_code()
            self.check_inputs()
            self.start("worker", "new")
            self.start("portal", "new")
            self.await_health()
            self.lock.close()
            self.start("candidate", "new")
            self.verify_candidate("new")
            self.guard()
            self.stage("APPLIED")
        except (Refused, OSError, ValueError, KeyError, TypeError, AttributeError, IndexError, subprocess.SubprocessError) as error:
            code = str(error) if isinstance(error, Refused) else "UPGRADE_OPERATION_FAILED"
            self.record["failure"] = code
            print("UPGRADE_FAILURE " + code, flush=True)
            self.rollback()
            raise Refused("UPGRADE_FAILED_PRIOR_CONTEXT_RESTORED") from None

    def rollback(self):
        self.recovering = True
        self.lock.close()
        try:
            self.check_inputs()
            self.recover_owned_stop()
            current = {role: self.identify(role) for role in ROLES}
            for role in ("candidate", "portal", "worker"):
                kind, item = current[role]
                if item and (kind == "new" or item["dead"]):
                    require(self.identify(role) == (kind, item), "ROLLBACK_PROCESS_CHANGED")
                    self.remove(role, item)
                if role == "candidate" and (not item or kind == "new" or item["dead"]):
                    self.take_lock()
            for role in ("worker", "portal"):
                if pane(role) is None:
                    self.start(role, "old")
            self.await_health()
            self.lock.close()
            if pane("candidate") is None:
                self.start("candidate", "old")
            self.verify_candidate("old", "original")
            verify_hold(Path(self.record["legacy"]))
            self.stage("ROLLED_BACK")
        except (Refused, OSError, ValueError, KeyError, TypeError, AttributeError, IndexError, subprocess.SubprocessError) as error:
            code = str(error) if isinstance(error, Refused) else "ROLLBACK_OPERATION_FAILED"
            self.record["rollbackFailure"] = code
            self.stage("ROLLBACK_INCOMPLETE")
            raise Refused(code) from None
        finally:
            self.lock.close()

    def verify_candidate(self, *allowed):
        self.check_state_identity()
        kind, item = self.identify("candidate")
        require(kind in allowed and item and not item["dead"]
                and lock_owner(self.state / "controller.lock") == item["pid"], "CANDIDATE_LOCK_OWNER_NOT_VERIFIED")


def launch(work, kind, role):
    require(kind in ("old", "new") and role in ROLES, "INVALID_LAUNCH_REQUEST")
    directory(work, private=True)
    record = load(work / "upgrade.json", private=True)
    require(record["contract"] == JOURNAL_CONTRACT and record["boot"] == BOOT.read_text().strip(), "INVALID_LAUNCH_RECORD")
    item = record[kind][role]
    regular(Path(item["exe"]), root=True)
    if kind == "old":
        require(digest(Path(item["exe"])) == record["executables"][item["exe"]], "ROLLBACK_EXECUTABLE_CHANGED")
        if role == "portal":
            backend = file_in_context(item, entry(item, PORTAL)).parent
            require(tree_snapshot(backend) == record["trees"][str(backend)], "ROLLBACK_BACKEND_CHANGED")
        if role == "candidate":
            controller = file_in_context(item, entry(item, CANDIDATE))
            regular(controller, root=True)
            require(digest(controller) == record["pinned"][str(controller)], "ROLLBACK_CONTROLLER_CHANGED")
    os.chdir(item["cwd"])
    env = item["env"].copy()
    for key in ("TMUX", "TMUX_PANE"):
        if key in os.environ:
            env[key] = os.environ[key]
    os.execve(item["exe"], item["argv"], env)


def platform_check():
    require(os.geteuid() == 0 and platform.system() == "Linux" and platform.machine() == "x86_64"
            and sys.version_info >= (3, 11) and hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal"),
            "ROOT_LINUX_AMD64_PYTHON311_PIDFD_REQUIRED")
    os.close(os.pidfd_open(os.getpid()))


def main(args):
    if len(args) == 1 and args[0] == "--verify-packet":
        manifest = verify_packet(HERE)
        print("PACKET_VERIFIED " + manifest["sourceCommit"], flush=True)
        return
    platform_check()
    if len(args) == 4 and args[0] == "--launch":
        launch(absolute(args[1]), args[2], args[3])
        return
    require(len(args) == 1 and args[0] in ("--upgrade-check", "--upgrade") or
            len(args) == 2 and args[0] == "--upgrade-rollback", "INVALID_EXISTING_CORE_UPGRADE_COMMAND")
    with acquire_lock(LOCK_ROOT / "lmps-core-alerts.lock"), acquire_lock(LOCK_ROOT / "lmps-whatsapp77.lock"):
        if args[0] == "--upgrade-rollback":
            release = absolute(args[1])
            require(release == HERE and release.parent == DEPLOY_ROOT and release.name.startswith("lmps-core-alerts."),
                    "ROLLBACK_REQUIRES_EXACT_UPGRADE_DIRECTORY")
            directory(release, private=True)
            verify_packet(release, allow_rollout=True)
            work = release / ".rollout"
            directory(work, private=True)
            record = load(work / "upgrade.json", private=True)
            require(record["contract"] == JOURNAL_CONTRACT and record["phase"] not in ("PREFLIGHT_PASSED",),
                    "ROLLBACK_REQUIRES_STARTED_UPGRADE")
            job = Upgrade(work, record)
            install_cancel_handlers(job)
            job.rollback()
            print("CORE92_ROLLBACK_VERIFIED", flush=True)
            return
        manifest = verify_packet(HERE)
        require(args[0] == "--upgrade-check" or manifest["purpose"] == "REVIEWED_DELIVERY",
                "REHEARSAL_PACKET_CANNOT_APPLY")
        require(shutil.disk_usage(DEPLOY_ROOT).free >= RESERVE, "RELEASE_DISK_SPACE_LOW")
        release = Path(tempfile.mkdtemp(prefix="lmps-core-alerts.", dir=DEPLOY_ROOT))
        for name in (*manifest["artifacts"], "release.json", "SHA256SUMS"):
            target = release / name
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            shutil.copyfile(HERE / name, target)
            target.chmod(0o700 if name == WORKER else 0o600)
        require(verify_packet(release) == manifest, "PACKET_CHANGED_DURING_COPY")
        work = release / ".rollout"
        work.mkdir(mode=0o700)
        print("UPGRADE_RECORD " + str(work), flush=True)
        job = Upgrade(work, preflight(release, work))
        job.stage("PREFLIGHT_PASSED")
        if args[0] == "--upgrade-check":
            return

        install_cancel_handlers(job)
        print("Rollback: sudo bash " + shlex.join([str(release / "install-core-alerts.sh"),
                                                   "--upgrade-rollback", str(release)]), flush=True)
        job.apply()
        print("CORE_UPGRADE_VERIFIED", flush=True)


def install_cancel_handlers(job):
    def cancel(_signal, _frame):
        job.cancelled = True

    signal.signal(signal.SIGINT, cancel)
    signal.signal(signal.SIGTERM, cancel)


if __name__ == "__main__":
    os.umask(0o077)
    try:
        main(sys.argv[1:])
    except Refused as error:
        print("ERROR " + str(error), file=sys.stderr)
        raise SystemExit(1) from None
    except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError, subprocess.SubprocessError):
        print("ERROR EXISTING_CORE_UPGRADE_IO_OR_CONTEXT_FAILED", file=sys.stderr)
        raise SystemExit(1) from None
