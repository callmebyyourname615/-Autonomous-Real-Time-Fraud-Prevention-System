#!/usr/bin/env python3
"""Compare a completed app01 candidate pair using synthetic transfer scenarios."""

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile


def require(condition, code):
    if not condition:
        raise ValueError(code)


def read_report(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
            and not info.st_mode & 0o077 and 0 < info.st_size <= 8 << 20,
            "UNSAFE_COMPARISON_REPORT")
    return json.loads(path.read_bytes())


def private_dir(path):
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
            and not info.st_mode & 0o077, "UNSAFE_COMPARISON_DIRECTORY")


def load_arm(comparison, name):
    arm = comparison / name
    private_dir(arm)
    status = read_report(arm / "status.json")
    require(status["status"] == "CANDIDATES_READY_FOR_REVIEW"
            and status["automaticActivation"] is False, "COMPARISON_ARM_NOT_READY")
    cycle = Path(status["directory"])
    require(cycle.parent == arm and cycle.name.startswith("cycle-"), "INVALID_COMPARISON_CYCLE")
    private_dir(cycle)
    manifest = read_report(cycle / "feature-inputs.json")
    training = read_report(cycle / "train-ai-model.stdout.json")
    require(manifest["contract"] == "lmps-core-candidate-feature-copy-v1"
            and training["action"] == "train-ai-model"
            and training["code"] == "CHECKS_PASSED"
            and training["configuration"] == manifest["configuration"]
            and training["ml"]["ready"] is True, "COMPARISON_MODEL_NOT_READY")
    digest = training["ml"]["modelSha256"]
    require(re.fullmatch(r"[0-9a-f]{64}", digest), "INVALID_CANDIDATE_MODEL_DIGEST")
    model = cycle / "core-iforest-model-v1.json.gz"
    info = model.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
            and not info.st_mode & 0o077 and 0 < info.st_size <= 32 << 20, "UNSAFE_CANDIDATE_MODEL")
    serving = [item for item in manifest["files"] if item["source"] == "serving"]
    historical = [item["name"] for item in manifest["files"] if item["source"] == "explicit-history"]
    expected_history = ["features-historical.jsonl"] if name == "live-plus-history" else []
    require(len(serving) == 6 and len(manifest["files"]) == 6 + len(historical)
            and historical == expected_history, "UNEXPECTED_COMPARISON_INPUTS")
    frozen = {item["name"]: item["sha256"] for item in serving}
    require(len(frozen) == len(serving)
            and all(re.fullmatch(r"[0-9a-f]{64}", value) for value in frozen.values()),
            "INVALID_COMPARISON_INPUT_DIGEST")
    return manifest["configuration"], frozen, model, digest


def synthetic_batch():
    start = datetime(2026, 12, 26, 12, tzinfo=timezone.utc)

    def row(source, at, sender, receiver, amount, case="", expected=""):
        return dict(sourceId=source, transactionAt=at.isoformat(),
                    fromMember="LDB", toMember="BCEL", sender="SIM-" + sender,
                    receiver="SIM-" + receiver, amountMinor=amount * 100,
                    result="OK", caseId=case, expected=expected)

    rows = [row(99, start - timedelta(days=1), "warmup", "warmup-payee", 430000)]
    for i in range(12):
        at = start + timedelta(seconds=55 * i)
        rows.append(row(i + 1, at, "payer", "recurring-payee", 430000,
                        "SIM-scheduled-payout", "ROUTINE"))
        rows.append(row(i + 101, at + timedelta(minutes=30), "burst", f"payee-{i}",
                        430000 + 100000 * i, "SIM-new-destinations", "REVIEW"))
    rows.append(row(300, start + timedelta(hours=2), "unknown", "payee", 120000,
                    "SIM-unknown", "UNKNOWN"))
    return json.dumps(dict(mode="SYNTHETIC", evaluationStart=start.isoformat(),
                           dailyReviewBudget=1, rows=rows)).encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--comparison-dir", type=Path, help="Completed lmps-d35-compare directory")
    parser.add_argument("--worker", type=Path, required=True)
    parser.add_argument("--policy", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    home = Path("/home/admin")
    comparison = args.comparison_dir
    if comparison is None:
        dirs = sorted(home.glob("lmps-d35-compare.*"))
        if len(dirs) != 1:
            for path in dirs:
                print(path)
            raise ValueError("EXPLICIT_COMPARISON_DIRECTORY_REQUIRED")
        comparison = dirs[0]
    require(comparison.parent == home and comparison.name.startswith("lmps-d35-compare."),
            "INVALID_COMPARISON_DIRECTORY")
    private_dir(comparison)
    a, b = (load_arm(comparison, name) for name in ("live-only", "live-plus-history"))
    require(a[:2] == b[:2], "FROZEN_LIVE_INPUTS_DIFFER")

    worker = args.worker.resolve(strict=True)
    policy = args.policy.resolve(strict=True)
    require(worker.is_file() and os.access(worker, os.X_OK)
            and policy.is_file() and 0 < policy.stat().st_size <= 65536, "INVALID_REPLAY_ARTIFACT")
    batch = synthetic_batch()
    folder = Path(tempfile.mkdtemp(prefix="lmps-d35-alert-replay.", dir=home))
    print("REPLAY_DIR", folder, flush=True)
    (folder / "input.json").write_bytes(batch)
    report_path = folder / "comparison.json"
    with report_path.open("xb") as output, (folder / "worker.stderr.log").open("xb") as error:
        process = subprocess.run(
            [worker, "-core-alert-replay", policy, a[2], b[2]], cwd=folder, env={},
            input=batch, stdout=output, stderr=error, timeout=180, check=False,
        )
    require(process.returncode == 0, "ALERT_REPLAY_WORKER_FAILED")
    report = read_report(report_path)
    require(report["contract"] == "lmps-core-alert-replay-v1"
            and report["scope"] == "SYNTHETIC_WAVE1_2_TRANSFER_IN_MEMORY"
            and report["inputSha256"] == hashlib.sha256(batch).hexdigest()
            and report["policySha256"] == hashlib.sha256(policy.read_bytes()).hexdigest()
            and report["reference"]["modelSha256"] == a[3]
            and report["candidate"]["modelSha256"] == b[3]
            and report["fraudAccuracyEstablished"] is False, "REPLAY_PROVENANCE_MISMATCH")
    metrics = {key: report[key] for key in (
        "evaluationRows", "dailyReviewBudget", "alertAddedRows", "alertRemovedRows",
        "scoreChangedRows", "firstAlertGainedCases", "firstAlertLostCases", "reference", "candidate",
        "fraudAccuracyEstablished",
    )}
    print("ALERT_REPLAY_RESULT", json.dumps(metrics, separators=(",", ":")))


if __name__ == "__main__":
    try:
        main()
    except subprocess.TimeoutExpired:
        raise SystemExit("ERROR ALERT_REPLAY_TIMEOUT") from None
    except (KeyError, OSError, TypeError, ValueError) as error:
        code = str(error)
        if not re.fullmatch(r"[A-Z][A-Z_]+", code):
            code = "ALERT_REPLAY_INPUT_OR_IO_ERROR"
        raise SystemExit("ERROR " + code) from None
