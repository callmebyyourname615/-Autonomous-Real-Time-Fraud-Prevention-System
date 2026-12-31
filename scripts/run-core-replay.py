#!/usr/bin/env python3
"""Run one private, offline Core replay with an explicit synthetic input and worker."""

import argparse
import ctypes
import errno
import hashlib
import json
import math
import os
import re
import secrets
import selectors
import shlex
import signal
import stat
import subprocess
import sys
import time
from contextlib import contextmanager, suppress
from datetime import datetime, timezone
from pathlib import Path

INPUT_LIMIT = 8 << 20
WORKER_LIMIT = 256 << 20
STREAM_LIMIT = 1 << 20
DISK_RESERVE = 1 << 30
CHUNK = 64 << 10
ROW_LIMIT = 10000
MAX_JSON_DEPTH = 64
HEARTBEAT_SECONDS = 5
STDOUT = "worker.stdout.json"
STDERR = "worker.stderr.log"
RUN_CONTRACT = "lmps-core-replay-run-v1"
AUDIT_CONSTANTS = {
    "contract": "lmps-core-training-replay-audit-v1",
    "dataKind": "SYNTHETIC",
    "eventClock": "TX_TIME_LAO_ASIA_VIENTIANE_V1",
    "featureContract": "lmps-feature-snapshot-v1",
    "featurePointInTime": "UNVERIFIED",
    "candidateKind": "IN_MEMORY_RETRAINED_SUPERVISED",
    "trainingOrder": "EVENT_TIME_THEN_SOURCE_ID",
    "caseOverlapPolicy": "EXCLUDE_TRAIN_CASES_SEEN_IN_VALIDATION",
    "metricBasis": "SYNTHETIC_BATCH_OUTCOMES_ONLY",
}
AUDIT_CLOCKS = ("trainStartUtc", "trainEndUtc", "validationStartUtc", "validationEndUtc", "freezeAtUtc")
AUDIT_KEYS = set(AUDIT_CONSTANTS) | set(AUDIT_CLOCKS) | {
    "inputSha256", "inputBytes", "rowsRead", "featureMethodCounts", "referenceScores",
    "activationAllowed", "fraudAccuracyEstablished", "limitations",
}
UTC_CLOCK = re.compile(r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.([0-9]{1,9}))?Z")


class ReplayError(RuntimeError):
    """A fixed, safe code suitable for the terminal and private run status."""

    def __init__(self, code, status="FAILED"):
        super().__init__(code)
        self.status = status


def utc_now():
    return datetime.now(timezone.utc).isoformat()


@contextmanager
def directory_fd(path):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open("/", flags)
    try:
        for part in path.parts[1:]:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def file_version(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def open_readonly(name, parent=None):
    def opener(path, flags):
        return os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)

    return open(name, "rb", buffering=0, opener=opener)


def executable_by_caller(info):
    uid = os.geteuid()
    if uid == 0:
        return bool(info.st_mode & 0o111)
    if uid == info.st_uid:
        return bool(info.st_mode & stat.S_IXUSR)
    if info.st_gid == os.getegid() or info.st_gid in os.getgroups():
        return bool(info.st_mode & stat.S_IXGRP)
    return bool(info.st_mode & stat.S_IXOTH)


def create_run(root):
    try:
        with directory_fd(root.parent) as parent:
            flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
            try:
                output = os.open(root.name, flags, dir_fd=parent)
            except FileNotFoundError:
                info = os.fstat(parent)
                if info.st_uid not in (os.geteuid(), 0) or info.st_mode & 0o022:
                    raise ReplayError("OUTPUT_PARENT_UNSAFE") from None
                os.mkdir(root.name, 0o700, dir_fd=parent)
                output = os.open(root.name, flags, dir_fd=parent)
            try:
                info = os.fstat(output)
                if info.st_uid != os.geteuid() or info.st_mode & 0o077:
                    raise ReplayError("OUTPUT_ROOT_NOT_PRIVATE")
                name = "replay-" + secrets.token_hex(12)
                os.mkdir(name, 0o700, dir_fd=output)
                run = os.open(name, flags, dir_fd=output)
                try:
                    os.fchdir(run)
                finally:
                    os.close(run)
                return root / name
            finally:
                os.close(output)
    except OSError:
        raise ReplayError("OUTPUT_DIRECTORY_UNAVAILABLE") from None


def hash_bytes(source, size, guard, target=None):
    digest = hashlib.sha256()
    remaining = size
    while remaining:
        guard()
        block = source.read(min(remaining, CHUNK))
        if not block:
            raise ReplayError("SOURCE_OR_ARTIFACT_SHORT_READ")
        if target is not None:
            target.write(block)
        digest.update(block)
        remaining -= len(block)
    return {"sha256": digest.hexdigest(), "bytes": size}


def copy_source(path, name, limit, mode, guard):
    try:
        with directory_fd(path.parent) as parent, open_readonly(path.name, parent) as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_mode & 0o022:
                raise ReplayError("SOURCE_NOT_SAFE_REGULAR_FILE")
            if mode == 0o700 and not executable_by_caller(info):
                raise ReplayError("WORKER_NOT_EXECUTABLE")
            if not 0 < info.st_size <= limit:
                raise ReplayError("SOURCE_SIZE_LIMIT_OR_EMPTY")
            version = file_version(info)
            guard(info.st_size)
            with open(name, "xb") as target:
                copied = hash_bytes(source, info.st_size, guard, target)
                source.seek(0)
                if hash_bytes(source, info.st_size, guard) != copied:
                    raise ReplayError("SOURCE_CHANGED_DURING_COPY")
                target.flush()
                os.fchmod(target.fileno(), mode)
                os.fsync(target.fileno())
                with directory_fd(path.parent) as current_parent:
                    current = os.stat(path.name, dir_fd=current_parent, follow_symlinks=False)
                    if file_version(current) != version or file_version(os.fstat(source.fileno())) != version:
                        raise ReplayError("SOURCE_CHANGED_DURING_COPY")
                frozen = file_version(os.fstat(target.fileno()))
            guard()
            return copied, frozen
    except OSError:
        raise ReplayError("SOURCE_COPY_IO_FAILED") from None


def atomic_json(name, document):
    pending = "." + name + "-" + secrets.token_hex(8)
    out = open(pending, "x", encoding="utf-8")
    try:
        with out:
            json.dump(document, out, indent=2)
            out.write("\n")
            out.flush()
            os.fsync(out.fileno())
        os.replace(pending, name)
    finally:
        with suppress(FileNotFoundError):
            os.unlink(pending)


def strict_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("Duplicate JSON key")
        obj[key] = value
    return obj


def reject_non_json(_token):
    raise ValueError("Nonfinite JSON number")


def finite_float(token):
    value = float(token)
    if not math.isfinite(value):
        reject_non_json(token)
    return value


def check_json_depth(text):
    depth = 0
    quoted = escaped = False
    for char in text:
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char in "[{":
            depth += 1
            if depth > MAX_JSON_DEPTH:
                raise ValueError("JSON nesting limit")
        elif char in "]}":
            depth -= 1
            if depth < 0:
                raise ValueError("Invalid JSON nesting")


def load_object(raw, error_code):
    try:
        text = raw.decode("utf-8")
        check_json_depth(text)
        obj = json.loads(text, object_pairs_hook=strict_object,
                         parse_constant=reject_non_json, parse_float=finite_float)
        if not isinstance(obj, dict):
            raise ValueError("Expected a JSON object")
        return obj
    except (ValueError, RecursionError):
        raise ReplayError(error_code) from None


def frozen_info(name, source, expected):
    current = file_version(os.fstat(source.fileno()))
    if current != expected or file_version(os.stat(name, follow_symlinks=False)) != expected:
        raise ReplayError("FROZEN_ARTIFACT_CHANGED")


def input_field(batch, key):
    # Go's struct decoder also accepts case-insensitive names.
    value = None
    for name, field in batch.items():
        if name.casefold() == key.casefold():
            value = field
    return value


def replay_input(source, expected, artifact):
    frozen_info("input.json", source, expected)
    raw = source.read(INPUT_LIMIT + 1)
    if len(raw) != artifact["bytes"] or hashlib.sha256(raw).hexdigest() != artifact["sha256"]:
        raise ReplayError("FROZEN_ARTIFACT_CHANGED")
    batch = load_object(raw, "INVALID_INPUT_JSON")
    if batch.get("mode") != "SYNTHETIC":
        raise ReplayError("INPUT_MODE_NOT_SYNTHETIC")
    rows = input_field(batch, "rows")
    budget = input_field(batch, "dailyReviewBudget")
    if (rows is not None and (not isinstance(rows, list) or len(rows) > ROW_LIMIT)
            or budget is not None and (type(budget) is not int or not 0 <= budget <= ROW_LIMIT)):
        raise ReplayError("INVALID_INPUT_AUDIT_FIELDS")
    source.seek(0)
    return len(rows or ()), bool(budget)


def clock_key(value):
    match = UTC_CLOCK.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        raise ValueError("Invalid UTC clock")
    base, fraction = match.groups()
    datetime.fromisoformat("0400" + base[4:] if base.startswith("0000") else base)
    return base, (fraction or "").ljust(9, "0")


def validate_report(raw, artifact, rows, compared):
    report = load_object(raw, "INVALID_REPLAY_REPORT_JSON")
    report_status = report.get("status")
    if report.get("mode") != "SYNTHETIC" or report_status not in ("INSUFFICIENT_LABELS", "SYNTHETIC_VALIDATION_COMPLETE"):
        raise ReplayError("INVALID_REPLAY_REPORT")
    audit = report.get("audit")
    if not isinstance(audit, dict) or set(audit) != AUDIT_KEYS:
        raise ReplayError("REPLAY_AUDIT_MISSING_OR_INVALID_SHAPE")
    if (audit["inputSha256"] != artifact["sha256"] or type(audit["inputBytes"]) is not int
            or audit["inputBytes"] != artifact["bytes"] or type(audit["rowsRead"]) is not int or audit["rowsRead"] != rows):
        raise ReplayError("REPLAY_AUDIT_INPUT_MISMATCH")
    reference = "CALLER_SUPPLIED_SYNTHETIC" if compared else "NOT_REQUESTED"
    limitations = [
        "FRAUD_ACCURACY_NOT_ESTABLISHED", "INPUT_FEATURE_LINEAGE_UNVERIFIED", "NO_DEPLOYED_CORE_COMPARISON",
        "REFERENCE_SCORES_CALLER_SUPPLIED" if compared else "REFERENCE_COMPARISON_NOT_REQUESTED",
        "SYNTHETIC_OUTCOMES_ONLY",
    ]
    if (any(audit[key] != value for key, value in AUDIT_CONSTANTS.items())
            or audit["activationAllowed"] is not False or audit["fraudAccuracyEstablished"] is not False
            or audit["referenceScores"] != reference or audit["limitations"] != limitations):
        raise ReplayError("REPLAY_AUDIT_LIMITS_INVALID")
    methods = audit["featureMethodCounts"]
    if (not isinstance(methods, dict) or set(methods) != {"current", "missing", "other"}
            or any(type(count) is not int or not 0 <= count <= rows for count in methods.values())
            or sum(methods.values()) != rows):
        raise ReplayError("REPLAY_AUDIT_METHOD_COUNTS_INVALID")
    try:
        clocks = [clock_key(audit[key]) for key in AUDIT_CLOCKS]
        if any(a >= b for a, b in zip(clocks, clocks[1:])):
            raise ValueError("Unordered UTC clocks")
    except ValueError:
        raise ReplayError("REPLAY_AUDIT_CLOCKS_INVALID") from None
    return report_status


def darwin_group_has_exited(pgid):
    try:
        libproc = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
        list_group = libproc.proc_listpgrppids
        pid_info = libproc.proc_pidinfo
    except (AttributeError, OSError):
        return False
    list_group.argtypes = (ctypes.c_int, ctypes.c_void_p, ctypes.c_int)
    pid_info.argtypes = (ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int)
    pids = (ctypes.c_int * 64)()
    count = list_group(pgid, pids, ctypes.sizeof(pids))
    members = set(pids[:count])
    if not 0 < count < len(pids) or pgid not in members:
        return False
    # PROC_PIDT_SHORTBSDINFO with arg=0 looks up live processes only.
    info = ctypes.create_string_buffer(128)
    for pid in members:
        ctypes.set_errno(0)
        if pid <= 0 or pid_info(pid, 13, 0, info, ctypes.sizeof(info)) != 0 or ctypes.get_errno() != errno.ESRCH:
            return False
    count = list_group(pgid, pids, ctypes.sizeof(pids))
    return 0 < count < len(pids) and pgid in pids[:count] and members.issuperset(pids[:count])


def group_signal(child, signum):
    if child.returncode is not None:
        return
    try:
        os.killpg(child.pid, signum)
    except ProcessLookupError:
        pass
    except PermissionError as error:
        # Darwin can deny a group signal when only unreaped members remain.
        if sys.platform != "darwin" or error.errno != errno.EPERM or not darwin_group_has_exited(child.pid):
            raise


def stop_worker(child):
    signal_error = None
    for signum in (signal.SIGTERM, signal.SIGKILL):
        try:
            group_signal(child, signum)
        except OSError as error:
            if signal_error is None:
                signal_error = error
        if signum == signal.SIGTERM:
            time.sleep(0.25)
    try:
        child.wait(timeout=2)
    except subprocess.TimeoutExpired:
        if signal_error is None:
            raise ReplayError("WORKER_REAP_TIMEOUT") from None
    if signal_error is not None:
        raise signal_error


def run_worker(source, guard, captured):
    guard(2 * STREAM_LIMIT)
    with open(STDOUT, "xb") as output, open(STDERR, "xb") as errors, selectors.DefaultSelector() as selector:
        try:
            child = subprocess.Popen(["./frozen-worker", "-core-training-replay"], cwd=".", stdin=source,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
                                     env={"PATH": os.defpath, "LC_ALL": "C", "TZ": "UTC"})
        except OSError:
            raise ReplayError("WORKER_START_FAILED") from None
        streams = {STDOUT: [output, 0, hashlib.sha256()], STDERR: [errors, 0, hashlib.sha256()]}
        try:
            selector.register(child.stdout, selectors.EVENT_READ, streams[STDOUT])
            selector.register(child.stderr, selectors.EVENT_READ, streams[STDERR])
            while selector.get_map():
                guard()
                for key, _ in selector.select(timeout=0.25):
                    target, written, digest = key.data
                    left = STREAM_LIMIT - written
                    block = os.read(key.fd, min(CHUNK, left + 1))
                    if not block:
                        selector.unregister(key.fileobj)
                        continue
                    chunk = block[:left]
                    target.write(chunk)
                    digest.update(chunk)
                    key.data[1] += len(chunk)
                    if len(block) > left:
                        raise ReplayError("WORKER_OUTPUT_LIMIT_EXCEEDED")
            if hasattr(os, "waitid"):
                # Keep the leader waitable until the group ID is no longer needed.
                while not os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT):
                    guard()
                    time.sleep(0.05)
                group_signal(child, signal.SIGKILL)
                return child.wait()
            while True:
                guard()
                try:
                    return child.wait(timeout=0.25)
                except subprocess.TimeoutExpired:
                    continue
        except BaseException:
            if child.returncode is None:
                stop_worker(child)
            raise
        finally:
            child.stdout.close()
            child.stderr.close()
            for name, (_, written, digest) in streams.items():
                captured[name] = {"sha256": digest.hexdigest(), "bytes": written}


def collect_streams(artifacts, captured):
    stdout = None
    for name in (STDOUT, STDERR):
        try:
            with open_readonly(name) as stream:
                info = os.fstat(stream.fileno())
                if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_mode & 0o077
                        or info.st_size > STREAM_LIMIT):
                    raise ReplayError("INVALID_WORKER_OUTPUT_ARTIFACT")
                raw = stream.read(STREAM_LIMIT + 1)
                if len(raw) != info.st_size or file_version(info) != file_version(
                    os.stat(name, follow_symlinks=False)
                ):
                    raise ReplayError("INVALID_WORKER_OUTPUT_ARTIFACT")
        except FileNotFoundError:
            continue
        actual = {"sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)}
        artifacts[name] = actual
        if name in captured and captured[name] != actual:
            raise ReplayError("INVALID_WORKER_OUTPUT_ARTIFACT")
        if name == STDOUT:
            stdout = raw
    return stdout


def main():
    if os.name != "posix":
        print("UNSUPPORTED_PLATFORM_USE_POSIX_OR_WSL", flush=True)
        return 1
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--worker", required=True, type=Path)
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--output-root", required=True, type=Path)
    parser.add_argument("--max-seconds", type=int, default=300, help="Whole-run budget (1 to 1800 seconds)")
    args = parser.parse_args()
    if not 1 <= args.max_seconds <= 1800:
        parser.error("--max-seconds must be between 1 and 1800")
    if any(path.anchor != "/" or len(path.parts) < 2 or ".." in path.parts
           for path in (args.worker, args.input, args.output_root)) or not str(args.output_root).isprintable():
        parser.error("absolute paths with no parent traversal and a printable output root are required")
    os.umask(0o077)
    interrupted = False

    def interrupt(_signum, _frame):
        nonlocal interrupted
        interrupted = True

    signal.signal(signal.SIGINT, interrupt)
    signal.signal(signal.SIGTERM, interrupt)
    started = time.monotonic()
    deadline = started + args.max_seconds
    try:
        run = create_run(args.output_root)
    except ReplayError as error:
        print("FAILED " + str(error), flush=True)
        return 1
    record = {
        "contract": RUN_CONTRACT, "status": "RUNNING", "reportStatus": None, "evaluationComplete": False,
        "activationAllowed": False, "fraudAccuracyEstablished": False, "startedAtUtc": utc_now(),
        "maxSeconds": args.max_seconds,
    }
    artifacts = {}
    stage = "prepare"
    heartbeat = started

    def log(message):
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK
        fd = os.open("progress.log", flags, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as output:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_mode & 0o077:
                raise OSError("Unsafe progress log")
            output.write(f"[{utc_now()}] {message} elapsed_seconds={int(time.monotonic() - started)}\n")

    def publish():
        atomic_json("manifest.json", {**record, "artifacts": artifacts})
        atomic_json("status.json", record)

    def change_stage(name):
        nonlocal stage
        stage = name
        log(stage)

    def guard(reserve=0):
        nonlocal heartbeat
        if interrupted:
            raise ReplayError("REPLAY_INTERRUPTED", "INTERRUPTED")
        now = time.monotonic()
        if now >= deadline:
            raise ReplayError("REPLAY_TIME_BUDGET_EXCEEDED", "TIMED_OUT")
        disk = os.statvfs(".")
        if disk.f_bavail * disk.f_frsize < DISK_RESERVE + reserve:
            raise ReplayError("REPLAY_DISK_RESERVE_LOW")
        if now - heartbeat >= HEARTBEAT_SECONDS:
            log(stage + " running")
            heartbeat = now

    try:
        log(stage)
        print("Follow: tail -f " + shlex.quote(str(run / "progress.log")), flush=True)
        publish()
        change_stage("copy-input")
        artifacts["input.json"], input_version = copy_source(args.input, "input.json", INPUT_LIMIT, 0o400, guard)
        with open_readonly("input.json") as source:
            rows, compared = replay_input(source, input_version, artifacts["input.json"])
            change_stage("copy-worker")
            artifacts["frozen-worker"], worker_version = copy_source(
                args.worker, "frozen-worker", WORKER_LIMIT, 0o700, guard
            )
            publish()
            change_stage("worker")
            captured = {}
            try:
                exit_code = run_worker(source, guard, captured)
            except (ReplayError, OSError):
                with suppress(ReplayError, OSError):
                    collect_streams(artifacts, captured)
                raise
            record["workerExitCode"] = exit_code
            change_stage("validate-report")
            stdout = collect_streams(artifacts, captured)
            guard()
            if exit_code != 0:
                raise ReplayError("WORKER_EXIT_NONZERO")
            for name, version in (("input.json", input_version), ("frozen-worker", worker_version)):
                with open_readonly(name) as copied:
                    frozen_info(name, copied, version)
                    if hash_bytes(copied, artifacts[name]["bytes"], guard) != artifacts[name]:
                        raise ReplayError("FROZEN_ARTIFACT_CHANGED")
                    frozen_info(name, copied, version)
            if stdout is None or STDERR not in artifacts:
                raise ReplayError("INVALID_WORKER_OUTPUT_ARTIFACT")
            result = validate_report(stdout, artifacts["input.json"], rows, compared)
            guard()
        record.update(status="COMPLETED", reportStatus=result, evaluationComplete=result == "SYNTHETIC_VALIDATION_COMPLETE")
    except ReplayError as error:
        record.update(status=error.status, failureCode=str(error))
    except OSError:
        record.update(status="FAILED", failureCode="REPLAY_RUN_IO_FAILED")

    record["completedAtUtc"] = utc_now()
    terminal = record.get("failureCode") or record["reportStatus"]
    try:
        publish()
        log(record["status"] + " " + terminal)
    except OSError:
        record.update(status="FAILED", failureCode="REPLAY_STATUS_IO_FAILED", reportStatus=None, evaluationComplete=False)
        with suppress(OSError):
            publish()
        print("FAILED REPLAY_STATUS_IO_FAILED", flush=True)
        return 1
    print(record["status"] + " " + terminal, flush=True)
    return {"COMPLETED": 0, "TIMED_OUT": 124, "INTERRUPTED": 130}.get(record["status"], 1)


if __name__ == "__main__":
    raise SystemExit(main())
