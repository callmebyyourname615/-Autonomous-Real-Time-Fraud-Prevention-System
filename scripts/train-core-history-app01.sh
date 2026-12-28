#!/usr/bin/env bash
set -euo pipefail
exec python3 - "$@" <<'PY'
import argparse
import fcntl
import gzip
import getpass
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit, unquote, parse_qs, quote


def fail(code):
    raise RuntimeError(code)


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def process_start(proc):
    return (proc / "stat").read_text().rsplit(") ", 1)[1].split()[19]


def discover():
    result = subprocess.run(
        ["tmux", "list-panes", "-a", "-F", "#{session_name}\t#{pane_pid}\t#{pane_dead}"],
        capture_output=True, text=True, check=True, timeout=10)
    matches = [line.split("\t") for line in result.stdout.splitlines()
               if line.split("\t")[0] == "shadow-worker"]
    if len(matches) != 1 or len(matches[0]) != 3 or matches[0][2] != "0":
        fail("ONE_LIVE_SHADOW_WORKER_PANE_REQUIRED")
    proc = Path("/proc") / str(int(matches[0][1]))
    started = process_start(proc)
    args = (proc / "cmdline").read_bytes().split(b"\0")
    args = [os.fsdecode(arg) for arg in args if arg]
    executable = os.readlink(proc / "exe").removesuffix(" (deleted)")
    if Path(executable).name != "fraud-worker-linux-amd64":
        fail("UNRECOGNIZED_WORKER_EXECUTABLE")
    if args.count("-observation-action") != 1 or args.count("-observation-config") != 1:
        fail("UNRECOGNIZED_WORKER_ARGUMENTS")
    if args[args.index("-observation-action") + 1] != "run-shadow-rules":
        fail("UNRECOGNIZED_WORKER_ACTION")
    config = Path(args[args.index("-observation-config") + 1])
    if not config.is_absolute() or not config.is_file():
        fail("ABSOLUTE_READABLE_WORKER_CONFIG_REQUIRED")
    original = {}
    for pair in (proc / "environ").read_bytes().split(b"\0"):
        if b"=" in pair:
            key, value = pair.split(b"=", 1)
            original[os.fsdecode(key)] = os.fsdecode(value)
    if original.get("LMPS_ENV") != "observation-shadow":
        fail("OBSERVATION_SHADOW_ENV_REQUIRED")
    database = original.get("LMPS_OBSERVATION_DATABASE_URL")
    if not database:
        fail("WORKER_DATABASE_CONNECTION_UNAVAILABLE")
    env = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
           "LANG": "C.UTF-8", "TZ": "UTC", "LMPS_ENV": "observation-shadow",
           "LMPS_OBSERVATION_ADMIN_DATABASE_URL": database}
    for key in ("LMPS_SHADOW_ALL_MEMBERS", "LMPS_SHADOW_EXCLUDED_MEMBERS"):
        if key in original:
            env[key] = original[key]
    if process_start(proc) != started:
        fail("WORKER_CHANGED_DURING_DISCOVERY")
    return proc, started, config, env



def reader_connection(env, prompt):
    original = urlsplit(env["LMPS_OBSERVATION_ADMIN_DATABASE_URL"])
    if prompt:
        username = getpass.getpass("Existing authorized PostgreSQL reader username (hidden): ")
        password = getpass.getpass("Reader password (hidden): ")
        if not username or username != username.strip() or len(username) > 128 or "\x00" in username + password:
            fail("INVALID_READER_CREDENTIAL")
        authority = (quote(username, safe="") + ":" + quote(password, safe="") +
                     "@" + original.hostname + ":" + str(original.port or 5432))
        env["LMPS_OBSERVATION_ADMIN_DATABASE_URL"] = original._replace(netloc=authority).geturl()
    selected = urlsplit(env["LMPS_OBSERVATION_ADMIN_DATABASE_URL"])
    psql = shutil.which("psql")
    if not psql:
        print("Permission probe unavailable: psql is absent; worker will check database access.", flush=True)
        return
    query = """
        SELECT json_build_object(
          'processingSchema',has_schema_privilege(current_user,'fraud_processing','USAGE'),
          'ingestSchema',has_schema_privilege(current_user,'fraud_ingest','USAGE'),
          'policyBindings',has_table_privilege(current_user,'fraud_processing.shadow_rule_bindings','SELECT'),
          'policyDocuments',has_table_privilege(current_user,'fraud_processing.shadow_rule_policies','SELECT'),
          'observations',has_table_privilege(current_user,'fraud_ingest.observations','SELECT'),
          'identities',has_table_privilege(current_user,'fraud_ingest.identity_observations','SELECT'))
    """
    pg_env = {"PATH": env["PATH"], "PGHOST": selected.hostname or "",
              "PGPORT": str(selected.port or 5432),
              "PGDATABASE": unquote(selected.path.lstrip("/")),
              "PGUSER": unquote(selected.username or ""),
              "PGPASSWORD": unquote(selected.password or ""),
              "PGCONNECT_TIMEOUT": "5",
              "PGOPTIONS": "-c default_transaction_read_only=on -c statement_timeout=5000"}
    query_params = parse_qs(selected.query)
    for key, variable in (("sslmode", "PGSSLMODE"), ("sslrootcert", "PGSSLROOTCERT")):
        if key in query_params:
            pg_env[variable] = query_params[key][0]
    result = subprocess.run([psql, "-X", "-w", "-A", "-t", "-v", "ON_ERROR_STOP=1", "-c", query],
                            env=pg_env, capture_output=True, text=True, timeout=15)
    if result.returncode:
        detail = result.stderr.strip()
        for secret in (pg_env.get("PGPASSWORD", ""), env["LMPS_OBSERVATION_ADMIN_DATABASE_URL"]):
            if secret:
                detail = detail.replace(secret, "[hidden]")
        print("PostgreSQL diagnostic = " + detail[-2000:], flush=True)
        fail("HISTORY_READER_PERMISSION_PROBE_FAILED")
    permissions = json.loads(result.stdout)
    missing = [key for key, value in permissions.items() if value is not True]
    if missing:
        print("Missing direct read access = " + ", ".join(missing), flush=True)
        fail("HISTORY_READER_SELECT_REQUIRED_USE_EXISTING_AUTHORIZED_READER")
    print("Direct history-reader permissions verified.", flush=True)


PROGRESS_INTERVAL_SECONDS = 10
CONTROLLER_DIRECTORY = None


def progress(directory, message):
    line = "[" + utc_now() + "] " + message
    paths = {directory / "progress.log"}
    if CONTROLLER_DIRECTORY is not None:
        paths.add(CONTROLLER_DIRECTORY / "progress.log")
    for path in paths:
        with path.open("a") as output:
            output.write(line + "\n")
    print(line, flush=True)


def require_free_space(directory, minimum_bytes):
    if shutil.disk_usage(directory).free < minimum_bytes:
        fail("TRAINING_DISK_SPACE_LOW")


def stage(binary, config, action, env, directory, deadline, minimum_bytes=0):
    started = time.monotonic()
    if deadline <= started:
        fail("TRAINING_TIME_BUDGET_EXHAUSTED")
    progress(directory, "Starting " + action)
    stderr_path = directory / (action + ".stderr.log")
    with (directory / (action + ".stdout.json")).open("xb") as out, stderr_path.open("xb") as error:
        child = subprocess.Popen(
            [str(binary), "-observation-config", str(config), "-observation-action", action],
            env=env, cwd=directory, stdin=subprocess.DEVNULL, stdout=out, stderr=error)
        try:
            with stderr_path.open("rb") as reader:
                while True:
                    require_free_space(directory, minimum_bytes)
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise subprocess.TimeoutExpired(action, deadline - started)
                    try:
                        result = child.wait(timeout=min(PROGRESS_INTERVAL_SECONDS, remaining))
                        finished = True
                    except subprocess.TimeoutExpired:
                        finished = False
                    chunk = reader.read(65536)
                    while chunk:
                        detail = chunk.decode("utf-8", errors="replace").rstrip()
                        connection = env.get("LMPS_OBSERVATION_ADMIN_DATABASE_URL", "")
                        for secret in (connection, unquote(urlsplit(connection).password or "")):
                            if secret:
                                detail = detail.replace(secret, "[hidden]")
                        progress(directory, action + " | " + detail)
                        if not finished:
                            break
                        chunk = reader.read(65536)
                    if finished:
                        break
                    elapsed = int(time.monotonic() - started)
                    remaining = max(0, int(deadline - time.monotonic()))
                    features = directory / "features" / "features-historical.jsonl"
                    size = features.stat().st_size if features.exists() else 0
                    progress(directory, action + " pid=" + str(child.pid) +
                             " elapsed_seconds=" + str(elapsed) +
                             " remaining_seconds=" + str(remaining) +
                             " historical_feature_bytes=" + str(size))
        except BaseException:
            child.kill()
            child.wait()
            raise
    progress(directory, "Exited " + action + " exit_code=" + str(result) +
             " elapsed_seconds=" + str(int(time.monotonic() - started)))
    if result != 0:
        try:
            code = json.loads((directory / (action + ".stdout.json")).read_text()).get("code", "")
            if isinstance(code, str) and code and all(c in "ABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789" for c in code):
                progress(directory, "Worker error code = " + code[:128])
        except (OSError, ValueError, AttributeError):
            pass
        fail("WORKER_STAGE_FAILED_" + action.upper().replace("-", "_"))
    report = json.loads((directory / (action + ".stdout.json")).read_text())
    if report.get("code") != "CHECKS_PASSED" or report.get("action") != action:
        fail("WORKER_STAGE_REPORT_INVALID")
    return report



def training_worker_digest(path):
    if not path.is_absolute() or path.is_symlink():
        fail("ABSOLUTE_REGULAR_TRAINING_WORKER_REQUIRED")
    with path.open("rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode):
            fail("ABSOLUTE_REGULAR_TRAINING_WORKER_REQUIRED")
        header = source.read(20)
        if len(header) < 20 or header[:6] != bytes([127, 69, 76, 70, 2, 1]) or header[18:20] != bytes([62, 0]):
            fail("LINUX_X86_64_TRAINING_WORKER_REQUIRED")
        source.seek(0)
        digest_hash = hashlib.sha256()
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest_hash.update(chunk)
        digest = digest_hash.hexdigest()
    return digest

def run_history(proc, started, config, env, options, parent):
    directory = None
    manifest = {}
    try:
        require_free_space(parent, options.min_free_gib * (1 << 30))
        directory = Path(tempfile.mkdtemp(prefix="lmps-core-history-", dir=parent))
        print("Private training directory = " + str(directory), flush=True)
        manifest = {"status": "RUNNING", "startedAtUtc": utc_now(),
                    "requestedObservationLookbackDays": options.days,
                    "maxMinutes": options.max_minutes, "automaticActivation": False}
        manifest_path = directory / "run.json"
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
        progress(directory, "Run started; directory=" + str(directory) + "; lookback_days=" + str(options.days))
        print("Follow logs: sudo tail -n 30 -F " + str(directory / "progress.log"), flush=True)
        binary = directory / "fraud-worker-linux-amd64"
        # An open executable remains usable when its old release directory was deleted.
        source_path = Path(options.training_worker) if options.training_worker else proc / "exe"
        with source_path.open("rb") as source, binary.open("xb") as target:
            shutil.copyfileobj(source, target)
        binary.chmod(0o700)
        digest = hashlib.sha256(binary.read_bytes()).hexdigest()
        if options.training_worker:
            if training_worker_digest(binary) != options.training_worker_sha256 or digest != options.training_worker_sha256:
                fail("TRAINING_WORKER_CHECKSUM_MISMATCH")
        elif process_start(proc) != started:
            fail("WORKER_CHANGED_DURING_SNAPSHOT")
        manifest["workerSha256"] = digest
        manifest["workerSource"] = "EXPLICIT_TRAINING_WORKER" if options.training_worker else "RUNNING_WORKER"
        paths = {
            "LMPS_SHADOW_BASELINE_FILE": "shadow-baseline-v1.json.gz",
            "LMPS_SHADOW_SUMMARY_FILE": "core-training-summary.json",
            "LMPS_SHADOW_MERCHANTS_FILE": "merchant-candidates.json",
            "LMPS_SHADOW_FEATURES_DIR": "features",
            "LMPS_SHADOW_ML_MODEL_FILE": "core-iforest-model-v1.json.gz",
            "LMPS_SHADOW_ML_SUMMARY_FILE": "core-ml-summary.json",
        }
        env.update({key: str(directory / value) for key, value in paths.items()})
        env["LMPS_SHADOW_TRAIN_DAYS"] = str(options.days)
        deadline = time.monotonic() + options.max_minutes * 60
        baseline = stage(binary, config, "train-shadow-baseline", env, directory, deadline, options.min_free_gib * (1 << 30))
        summary = baseline.get("training", {})
        if summary.get("featureMethod") != "WAVE2_POINT_IN_TIME_V1":
            fail("CORE_TRAIN_WORKER_UPGRADE_REQUIRED")
        if summary.get("baselineReady") is not True or summary.get("trainedTransfers", 0) <= 0:
            fail("HISTORICAL_BASELINE_EMPTY_OR_UNAVAILABLE")
        if summary.get("featureSnapshots", 0) < 32:
            fail("FEWER_THAN_32_HISTORICAL_FEATURE_ROWS")
        disk_summary = json.loads((directory / "core-training-summary.json").read_text())
        if disk_summary != summary:
            fail("BASELINE_SUMMARY_MISMATCH")
        with gzip.open(directory / "shadow-baseline-v1.json.gz", "rb") as source:
            saved_baseline = json.load(source)
        if (saved_baseline.get("contract") != "lmps-core-baseline-v1" or
                saved_baseline.get("trainedTransfers") != summary["trainedTransfers"]):
            fail("BASELINE_ARTIFACT_MISMATCH")
        learned = stage(binary, config, "train-ai-model", env, directory, deadline, options.min_free_gib * (1 << 30)).get("ml", {})
        if learned.get("selectionMethod") != "LATEST_EVENT_TIME_V1":
            fail("CORE_TRAIN_SELECTION_METHOD_MISMATCH")
        if learned.get("ready") is not True or learned.get("trainingRows", 0) < 32:
            fail("ANOMALY_MODEL_UNAVAILABLE")
        if json.loads((directory / "core-ml-summary.json").read_text()) != learned:
            fail("ANOMALY_SUMMARY_MISMATCH")
        with gzip.open(directory / "core-iforest-model-v1.json.gz", "rb") as source:
            raw_model = source.read()
        if hashlib.sha256(raw_model).hexdigest() != learned.get("modelSha256"):
            fail("ANOMALY_ARTIFACT_DIGEST_MISMATCH")
        model = json.loads(raw_model)
        if (model.get("contract") != "lmps-core-iforest-v1" or
                model.get("modelVersion") != learned.get("modelVersion")):
            fail("ANOMALY_ARTIFACT_VERSION_MISMATCH")
        manifest.update(status="CANDIDATE_READY_FOR_REVIEW",
                        featureMethod=summary["featureMethod"],
                        selectionMethod=learned["selectionMethod"],
                        skippedLateTransfers=summary.get("skippedLateTransfers", 0),
                        skippedInvalidTransfers=summary.get("skippedInvalidTransfers", 0),
                        selectedRows=learned.get("selectedRows"),
                        selectedHistoricalRows=learned.get("selectedHistoricalRows"),
                        trainedTransfers=summary["trainedTransfers"],
                        daysCovered=summary.get("daysCovered"),
                        historicalFeatureRows=summary["featureSnapshots"],
                        modelTrainingRows=learned["trainingRows"],
                        modelVersion=learned["modelVersion"],
                        modelSha256=learned["modelSha256"], finishedAtUtc=utc_now())
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
        progress(directory, "CANDIDATE_READY_FOR_REVIEW trained_transfers=" + str(summary["trainedTransfers"]) +
                 " days_covered=" + str(summary.get("daysCovered")) +
                 " feature_rows=" + str(summary["featureSnapshots"]) +
                 " model_rows=" + str(learned["trainingRows"]))
        print("Report = " + str(manifest_path))
        return 0, directory
    except BaseException as error:
        if directory is not None:
            manifest.update(status="FAILED", finishedAtUtc=utc_now())
            try:
                (directory / "run.json").write_text(json.dumps(manifest, indent=2) + "\n")
            except OSError:
                pass
        if isinstance(error, RuntimeError):
            message = "ERROR " + str(error)
        elif isinstance(error, subprocess.TimeoutExpired):
            message = "ERROR TRAINING_TIME_BUDGET_EXHAUSTED"
        elif isinstance(error, KeyboardInterrupt):
            message = "ERROR TRAINING_INTERRUPTED"
        elif isinstance(error, BlockingIOError):
            message = "ERROR ANOTHER_HISTORY_TRAINING_RUN_IS_ACTIVE"
        else:
            message = "ERROR TRAINING_PREFLIGHT_OR_ARTIFACT_CHECK_FAILED"
        if directory is not None:
            try:
                progress(directory, message)
            except OSError:
                print(message, file=sys.stderr)
        else:
            print(message, file=sys.stderr)
        return (130 if isinstance(error, KeyboardInterrupt) else 1), directory


def stop_signal(_number, _frame):
    raise KeyboardInterrupt()


def run_loop(options, reader_url):
    global CONTROLLER_DIRECTORY
    CONTROLLER_DIRECTORY = Path(tempfile.mkdtemp(prefix="lmps-core-training-loop-", dir="/home/admin"))
    controller = CONTROLLER_DIRECTORY
    progress(controller, "Continuous trainer started; interval_hours=" + str(options.interval_hours))
    print("Follow: sudo tail -n 30 -F " + str(controller / "progress.log"), flush=True)
    print("Stop after current run: sudo touch " + str(controller / "STOP"), flush=True)
    cycle = 0
    state = {"status": "STARTING", "pid": os.getpid(), "startedAtUtc": utc_now(),
             "lookbackDays": options.days, "intervalHours": options.interval_hours,
             "minFreeGiB": options.min_free_gib, "automaticActivation": False}

    def save():
        temporary = controller / "status.json.tmp"
        temporary.write_text(json.dumps(state, indent=2) + "\n")
        temporary.replace(controller / "status.json")

    try:
        save()
        while not (controller / "STOP").exists():
            cycle += 1
            state.update(status="RUNNING", cycle=cycle, updatedAtUtc=utc_now())
            state.pop("nextRunAtUtc", None)
            save()
            progress(controller, "Cycle " + str(cycle) + " starting")
            try:
                require_free_space(controller, options.min_free_gib * (1 << 30))
                proc, started, config, env = discover()
                current = urlsplit(env["LMPS_OBSERVATION_ADMIN_DATABASE_URL"])
                selected = urlsplit(reader_url)
                if (current.hostname, current.port, current.path) != (selected.hostname, selected.port, selected.path):
                    fail("WORKER_DATABASE_ENDPOINT_CHANGED")
                env["LMPS_OBSERVATION_ADMIN_DATABASE_URL"] = reader_url
                reader_connection(env, False)
                code, directory = run_history(proc, started, config, env, options, controller)
            except KeyboardInterrupt:
                raise
            except Exception as error:
                code, directory = 1, None
                reason = str(error) if isinstance(error, RuntimeError) else "PREREQUISITE_UNAVAILABLE"
                progress(controller, "Cycle prerequisite failed: " + reason)
            state.update(lastExitCode=code, lastRunDirectory=str(directory) if directory else None)
            with (controller / "cycles.jsonl").open("a") as history:
                history.write(json.dumps({"cycle": cycle, "finishedAtUtc": utc_now(), "exitCode": code,
                                          "runDirectory": state["lastRunDirectory"]}) + "\n")
            save()
            if code == 130:
                raise KeyboardInterrupt()
            delay = options.interval_hours * 3600
            state.update(status="WAITING", nextRunAtUtc=datetime.fromtimestamp(
                time.time() + delay, timezone.utc).isoformat(), updatedAtUtc=utc_now())
            save()
            progress(controller, "Cycle " + str(cycle) + " finished exit_code=" + str(code) +
                     "; next_run_at=" + state["nextRunAtUtc"])
            until = time.monotonic() + delay
            while not (controller / "STOP").exists():
                remaining = until - time.monotonic()
                if remaining <= 0:
                    break
                time.sleep(min(30, remaining))
    except KeyboardInterrupt:
        progress(controller, "Continuous trainer interrupted")
    finally:
        state.update(status="STOPPED", updatedAtUtc=utc_now())
        state.pop("nextRunAtUtc", None)
        save()
        progress(controller, "Continuous trainer stopped")


parser = argparse.ArgumentParser(description="Train historical Core candidates on app01.")
parser.add_argument("--days", type=int, default=7, help="lookback in observation ingestion days, 1..60")
parser.add_argument("--max-minutes", type=int, default=30, help="total worker time budget per run, 1..55")
parser.add_argument("--check", action="store_true", help="inspect prerequisites and current worker only")
parser.add_argument("--reader-prompt", action="store_true", help="enter authorized PostgreSQL reader credentials privately")
parser.add_argument("--loop", action="store_true", help="repeat historical training until stopped")
parser.add_argument("--interval-hours", type=int, default=6, help="hours to wait after each run, 1..168")
parser.add_argument("--min-free-gib", type=int, default=5, help="free-disk floor during training, 1..1024")
parser.add_argument("--training-worker", help="absolute path to a separate Linux x86_64 training executable")
parser.add_argument("--training-worker-sha256", help="expected SHA256 of the separate executable")
options = parser.parse_args()
try:
    if (not 1 <= options.days <= 60 or not 1 <= options.max_minutes <= 55 or
            not 1 <= options.interval_hours <= 168 or not 1 <= options.min_free_gib <= 1024):
        fail("TRAINING_OPTIONS_OUT_OF_RANGE")
    if bool(options.training_worker) != bool(options.training_worker_sha256):
        fail("TRAINING_WORKER_AND_CHECKSUM_REQUIRED_TOGETHER")
    if options.training_worker:
        expected = options.training_worker_sha256
        if len(expected) != 64 or any(c not in "0123456789abcdef" for c in expected):
            fail("INVALID_TRAINING_WORKER_CHECKSUM")
        if training_worker_digest(Path(options.training_worker)) != expected:
            fail("TRAINING_WORKER_CHECKSUM_MISMATCH")
    if platform.system() != "Linux" or platform.machine() != "x86_64" or os.geteuid() != 0:
        fail("RUN_AS_ROOT_ON_LINUX_X86_64")
    if not shutil.which("tmux"):
        fail("TMUX_REQUIRED")
    os.umask(0o077)
    lock_fd = os.open("/run/lock/lmps-core-history-training.lock",
                      os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    lock = os.fdopen(lock_fd, "a")
    lock_stat = os.fstat(lock.fileno())
    if lock_stat.st_uid != 0 or not stat.S_ISREG(lock_stat.st_mode):
        fail("TRAINING_LOCK_OWNER_OR_TYPE_INVALID")
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    signal.signal(signal.SIGTERM, stop_signal)
    proc, started, config, env = discover()
    reader_connection(env, options.reader_prompt)
    print("Worker and configuration found. Requested lookback = " + str(options.days) + " days.", flush=True)
    if options.check:
        print("PREFLIGHT_OK; policy binding, row visibility and history are verified during training.")
    elif options.loop:
        run_loop(options, env["LMPS_OBSERVATION_ADMIN_DATABASE_URL"])
    else:
        code, _directory = run_history(proc, started, config, env, options, Path("/home/admin"))
        sys.exit(code)
except KeyboardInterrupt:
    print("ERROR TRAINING_INTERRUPTED", file=sys.stderr)
    sys.exit(130)
except Exception as error:
    if isinstance(error, BlockingIOError):
        message = "ANOTHER_HISTORY_TRAINING_RUN_IS_ACTIVE"
    elif isinstance(error, RuntimeError):
        message = str(error)
    else:
        message = "TRAINING_PREFLIGHT_FAILED"
    print("ERROR " + message, file=sys.stderr)
    sys.exit(1)
PY
