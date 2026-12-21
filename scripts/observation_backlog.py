"""Compare bounded read-only outbox diagnostics offline; never connect to a database."""

import argparse
from datetime import datetime
import json
from pathlib import Path
import sys


class SnapshotError(ValueError):
    pass


def closed_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise SnapshotError()
        result[key] = value
    return result


def invalid_constant(_):
    raise SnapshotError()


def timestamp(value):
    if not isinstance(value, str) or len(value) > 64:
        raise SnapshotError()
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.utcoffset() is None:
        raise SnapshotError()
    return parsed


def count(value, maximum=2**63 - 1):
    if type(value) is not int or not 0 <= value <= maximum:
        raise SnapshotError()
    return value


def load_snapshot(path):
    with Path(path).open("rb") as source:
        data = source.read(65537)
    if len(data) > 65536:
        raise SnapshotError()
    snapshot = json.loads(data, object_pairs_hook=closed_pairs, parse_constant=invalid_constant)
    if (snapshot["contract"] != "lmps-outbox-backlog-diagnostic-v1"
            or snapshot["database"] != "lapnet_eslip_db"
            or snapshot["productionReady"] is not False or snapshot["capacityAccepted"] is not False):
        raise SnapshotError()
    configuration = snapshot["configuration"]
    if (not isinstance(configuration, str) or len(configuration) != 64
            or any(c not in "0123456789abcdef" for c in configuration)):
        raise SnapshotError()
    for key in ("checkedAt", "postmasterStartedAt", "scopeExpiresAt"):
        timestamp(snapshot[key])
    prefix = snapshot["prefix"]
    if (prefix["limit"] != 100000 or type(prefix["limit"]) is not int
            or type(prefix["complete"]) is not bool
            or prefix["complete"] != (count(prefix["sampled"], 100000) < 100000)):
        raise SnapshotError()
    reasons = ("outsideOrMissingScope", "retryLimit", "futureAvailability", "activeLease",
               "unavailableMetadata", "eligibleLowerBound")
    if (sum(count(prefix[key], 100000) for key in reasons) != prefix["sampled"]
            or count(prefix["inScopePendingLowerBound"], 100000)
            != prefix["sampled"] - prefix["outsideOrMissingScope"]):
        raise SnapshotError()
    return snapshot


def compare(before, after):
    if timestamp(after["checkedAt"]) <= timestamp(before["checkedAt"]):
        raise SnapshotError()
    report = {"contract": "lmps-outbox-throughput-comparison-v1", "status": "UNAVAILABLE",
              "reason": None, "reportedAcceptedPerSecond": None, "reportedRetriedPerSecond": None,
              "acceptedDelta": None, "retriedDelta": None, "heartbeatSeconds": None,
              "pending": {"status": "INCOMPARABLE_WINDOW", "beforeLowerBound": None,
                          "afterLowerBound": None, "delta": None},
              "capacityAccepted": False, "productionReady": False}
    for sample in (before, after):
        if timestamp(sample["scopeExpiresAt"]) <= timestamp(sample["checkedAt"]):
            report["reason"] = "SCOPE_EXPIRED"
            return report
    if before["configuration"] != after["configuration"]:
        report["reason"] = "SCOPE_CHANGED"
        return report
    if timestamp(before["postmasterStartedAt"]) != timestamp(after["postmasterStartedAt"]):
        report["reason"] = "DATABASE_INSTANCE_CHANGED"
        return report
    pending = report["pending"]
    pending.update(beforeLowerBound=before["prefix"]["inScopePendingLowerBound"],
                   afterLowerBound=after["prefix"]["inScopePendingLowerBound"], status="CAPPED_SAMPLES_ONLY")
    if before["prefix"]["complete"] and after["prefix"]["complete"]:
        pending.update(status="EXACT_VISIBLE_PENDING_DELTA",
                       delta=pending["afterLowerBound"] - pending["beforeLowerBound"])
    runtimes = (before["runtime"], after["runtime"])
    for sample, runtime in zip((before, after), runtimes):
        if runtime is None or runtime["configurationMatches"] is not True:
            report["reason"] = "RUNTIME_SCOPE_UNAVAILABLE"
            return report
        if runtime["state"] not in ("READY", "DEGRADED", "STOPPED"):
            raise SnapshotError()
        age = (timestamp(sample["checkedAt"]) - timestamp(runtime["observedAt"])).total_seconds()
        if not 0 <= age <= 60:
            report["reason"] = "HEARTBEAT_STALE_OR_CLOCK_UNCERTAIN"
            return report
        for key in ("accepted", "retried"):
            count(runtime[key])
    elapsed = (timestamp(runtimes[1]["observedAt"]) - timestamp(runtimes[0]["observedAt"])).total_seconds()
    if elapsed <= 0:
        report["reason"] = "NO_ADVANCING_HEARTBEAT_WINDOW"
        return report
    deltas = [runtimes[1][key] - runtimes[0][key] for key in ("accepted", "retried")]
    if min(deltas) < 0:
        report["reason"] = "COUNTER_RESET_OR_REPLACEMENT"
        return report
    report.update(status="MEASURED_REPORTED_COMPLETIONS", reason="HEARTBEAT_COUNTER_WINDOW",
                  acceptedDelta=deltas[0], retriedDelta=deltas[1], heartbeatSeconds=elapsed,
                  reportedAcceptedPerSecond=deltas[0] / elapsed, reportedRetriedPerSecond=deltas[1] / elapsed)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--before", required=True, type=Path)
    parser.add_argument("--after", required=True, type=Path)
    args = parser.parse_args()
    try:
        report = compare(load_snapshot(args.before), load_snapshot(args.after))
    except (OSError, ValueError, TypeError, KeyError, OverflowError, RecursionError):
        print(json.dumps({"code": "INVALID_BACKLOG_SNAPSHOT"}), file=sys.stderr)
        return 1
    print(json.dumps(report, allow_nan=False, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
