#!/usr/bin/env python3
"""Private capture preparation and aggregate reporting; rules execute only in the existing Core worker."""
import collections
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

PRODUCER = "b71022c934f916da305b8fa297c4ce7c77faa0d0f6acc410c590ef8c47f86459"
CAPTURE = "lmps-sender-input-capture-v1"
QUERY = "lmps-r002-r014-query-v1"
REPORT = "lmps-r002-r014-sender-frequency-v1"
SUMMARY = "lmps-sender-input-summary-v1"


def require(ok, code="SENDER_INPUT_CONTRACT_INVALID"):
    if not ok:
        raise ValueError(code)


def closed_pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "SENDER_INPUT_DUPLICATE_JSON_FIELD")
        result[key] = value
    return result


def decode(data):
    return json.loads(data, object_pairs_hook=closed_pairs,
                      parse_constant=lambda _: require(False, "SENDER_INPUT_NONFINITE_JSON"))


def sha(data):
    return hashlib.sha256(data).hexdigest()


def instant(value):
    require(isinstance(value, str))
    parsed = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
    require(parsed.tzinfo is not None)
    return parsed


def private_read(path, limit):
    path = Path(path)
    info, parent = path.lstat(), path.parent.lstat()
    require(os.name == "posix" and stat.S_ISREG(info.st_mode) and stat.S_ISDIR(parent.st_mode)
            and not info.st_mode & 0o077 and not parent.st_mode & 0o077
            and info.st_size <= limit, "SENDER_INPUT_PRIVATE_FILE_REQUIRED")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        opened = os.fstat(stream.fileno())
        require((info.st_dev, info.st_ino) == (opened.st_dev, opened.st_ino), "SENDER_INPUT_FILE_CHANGED")
        data = stream.read(limit + 1)
    require(len(data) <= limit, "SENDER_INPUT_SIZE_LIMIT")
    return data


def publish(directory, name, data):
    directory = Path(directory)
    info = directory.lstat()
    require(os.name == "posix" and stat.S_ISDIR(info.st_mode) and not info.st_mode & 0o077,
            "SENDER_INPUT_PRIVATE_DIRECTORY_REQUIRED")
    final, partial = directory / name, directory / (name + ".partial")
    require(not final.exists(), "SENDER_INPUT_OUTPUT_EXISTS")
    with os.fdopen(os.open(partial, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600), "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    # Exclusive publication; retain the completed partial as private evidence rather than overwrite anything.
    os.link(partial, final)


def json_bytes(value):
    return (json.dumps(value, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")


def access_paths(config_path, policy):
    config = decode(private_read(config_path, 65536))
    require(isinstance(config.get("keys"), list) and 1 <= len(config["keys"]) <= 8, "SENDER_INPUT_KEY_PATH_INVALID")
    paths = ["/run/observer/intake.json"]
    for key in config["keys"]:
        name = key.get("file") if isinstance(key, dict) else None
        require(isinstance(name, str) and name not in ["", ".", ".."] and "\0" not in name
                and Path(name).name == name, "SENDER_INPUT_KEY_PATH_INVALID")
        paths.append("/run/observer/" + name)
    if policy:
        require(re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,80}\.json", policy), "SENDER_INPUT_POLICY_PATH_INVALID")
        paths.append("/run/observer/" + policy)
    return paths


def handoff_history(directory):
    directory = Path(directory)
    require(os.name == "posix" and os.geteuid() == 0 and directory.name.startswith("sender-input-evidence."),
            "SENDER_INPUT_NEW_CAPTURE_DIRECTORY_REQUIRED")
    query = decode(private_read(directory / "sender-query.json", 65536))
    history = private_read(directory / "source-history.ndjson", 16 * 1024 * 1024)
    require(sha(history) == query["inputSha256"], "SENDER_INPUT_HISTORY_HASH_MISMATCH")
    parent_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        parent = os.fstat(parent_fd)
        require(parent.st_uid == 0 and stat.S_IMODE(parent.st_mode) == 0o700, "SENDER_INPUT_NEW_CAPTURE_DIRECTORY_REQUIRED")
        history_fd = os.open("source-history.ndjson", os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent_fd)
        try:
            original = os.fstat(history_fd)
            partial = os.stat("source-history.ndjson.partial", dir_fd=parent_fd, follow_symlinks=False)
            require(stat.S_ISREG(original.st_mode) and stat.S_ISREG(partial.st_mode)
                    and (original.st_dev, original.st_ino) == (partial.st_dev, partial.st_ino)
                    and original.st_uid == 0 and original.st_nlink == 2 and stat.S_IMODE(original.st_mode) == 0o600,
                    "SENDER_INPUT_HISTORY_PUBLICATION_INVALID")
            # publish() retains two names for this one new inode; fchown changes both, never existing secrets.
            os.fchown(history_fd, 10001, 10001)
            updated = os.fstat(history_fd)
            require((updated.st_uid, updated.st_gid, stat.S_IMODE(updated.st_mode)) == (10001, 10001, 0o600),
                    "SENDER_INPUT_HISTORY_HANDOFF_FAILED")
        finally:
            os.close(history_fd)
        os.fchown(parent_fd, 10001, 10001)
        updated = os.fstat(parent_fd)
        require((updated.st_uid, updated.st_gid, stat.S_IMODE(updated.st_mode)) == (10001, 10001, 0o700),
                "SENDER_INPUT_DIRECTORY_HANDOFF_FAILED")
    finally:
        os.close(parent_fd)


def validate_capture(capture):
    require(isinstance(capture, dict) and set(capture) == {"contract", "evidenceJson", "evidenceSha256", "history", "query"})
    require(capture["contract"] == CAPTURE and isinstance(capture["evidenceJson"], str) and isinstance(capture["history"], str))
    evidence_bytes, history = capture["evidenceJson"].encode("utf-8"), capture["history"].encode("utf-8")
    require(len(evidence_bytes) <= 65536 and 0 < len(history) <= 16 * 1024 * 1024 and history.endswith(b"\n"))
    require(sha(evidence_bytes) == capture["evidenceSha256"], "SENDER_INPUT_PROVENANCE_HASH_MISMATCH")
    evidence = decode(evidence_bytes)
    require(evidence["contract"] == CAPTURE and evidence["coverage"] == "UNVERIFIED")
    require(evidence["producerSha256"] == PRODUCER and evidence["mode"] in ["SYNTHETIC", "OBSERVATION_SHADOW"])
    for name in ["configuration", "intakeSha256", "typedSha256", "scopeIndexSha256", "prefixIndexSha256", "sourceKeyIndexSha256", "recordsSha256"]:
        require(re.fullmatch("[0-9a-f]{64}", evidence[name]) is not None)
    lines = history.splitlines(keepends=True)
    require(1 <= len(lines) <= 1001 and sha(b"".join(lines[1:])) == evidence["recordsSha256"], "SENDER_INPUT_RECORD_HASH_MISMATCH")
    header, query = decode(lines[0]), capture["query"]
    require(header["schemaVersion"] == "lmps-source-history-ndjson-v1" and header["mode"] == evidence["mode"]
            and header["view"] == "SOURCE_REVISIONS_AT_KNOWLEDGE_CUTOFF" and header["coverage"] == "UNVERIFIED"
            and header["provenanceSha256"] == capture["evidenceSha256"] and header["sourceSchemaSha256"] == PRODUCER)
    require(set(query) == {"schemaVersion", "configuration", "inputSha256", "decisionAt", "coverage", "targets"})
    require(query["schemaVersion"] == QUERY and query["configuration"] == evidence["configuration"]
            and query["inputSha256"] == sha(history) and query["coverage"] == "UNVERIFIED", "SENDER_INPUT_QUERY_BINDING_MISMATCH")
    request = evidence["request"]
    require(header["start"] == request["eventFrom"] and header["holdoutEnd"] == request["eventTo"]
            and header["knowledgeCutoff"] == query["decisionAt"] == request["observedTo"])
    require(instant(header["start"]) < instant(header["trainingEnd"]) < instant(header["holdoutEnd"])
            <= instant(query["decisionAt"]) <= instant(evidence["snapshotAt"]))
    require(request["senderMember"] in header["members"] and 1 <= request["maxRevisions"] <= 1000 and 1 <= request["maxTargets"] <= 100)
    records = [decode(line) for line in lines[1:]]
    require(len(records) == evidence["capturedRevisions"] <= request["maxRevisions"])
    keys = set()
    for row in records:
        require(set(row) == {"sourceId", "sourceTxTime", "observedAt", "payload"} and type(row["sourceId"]) is int and row["sourceId"] > 0)
        require(instant(request["observedFrom"]) <= instant(row["observedAt"]) <= instant(query["decisionAt"]))
        keys.add((row["sourceId"], row["sourceTxTime"]))
    targets = query["targets"]
    require(len(targets) == evidence["selectedTargets"] <= request["maxTargets"] and len(keys) == evidence["distinctCapturedKeys"])
    selected = []
    for target in targets:
        require(set(target) == {"sourceId", "sourceTxTime"} and type(target["sourceId"]) is int)
        key = target["sourceId"], target["sourceTxTime"]
        require(key in keys and key not in selected)
        selected.append(key)
    require(0 <= evidence["globalScanned"] <= 1000 and evidence["capturedRevisions"] <= evidence["eventWindowMatching"]
            <= evidence["observedWindowMatching"] <= evidence["senderMemberMatching"] <= evidence["approvedPairMatching"] <= evidence["globalScanned"])
    return evidence, history, query


def collection_summary(evidence):
    gaps = ["GLOBAL_PREFIX_IS_NOT_SCOPED_HISTORY", "RETENTION_AND_PURGE_INVENTORY_UNAVAILABLE",
            "LATEST_REVISION_OUTSIDE_CAPTURE_UNVERIFIED", "LATE_ARRIVAL_CLOSURE_WATERMARK_UNAVAILABLE",
            "SENDER_EVENT_WINDOW_INDEX_OR_REVIEWED_HISTORY_PATH_UNVERIFIED",
            "RECEIPT_AND_ACK_AT_CAPTURE_NOT_HISTORICAL_KNOWLEDGE_PROOF"]
    for field, reason in [("globalPrefixCapped", "GLOBAL_PREFIX_CAPPED"), ("revisionCapReached", "REVISION_CAP_REACHED"),
                          ("targetCapReached", "TARGET_COHORT_CAPPED"), ("missingCurrentReceipt", "CURRENT_SCOPE_RECEIPT_GAPS"),
                          ("ackWithoutCurrentReceipt", "ACK_WITHOUT_CURRENT_SCOPE_RECEIPT"), ("receiptAcceptedAfterCutoff", "RECEIPT_AFTER_SELECTED_CUTOFF"),
                          ("missingSender", "MISSING_SENDER"), ("eventAfterKnowledge", "EVENT_AFTER_KNOWLEDGE")]:
        if evidence[field]:
            gaps.append(reason)
    freshness = {"basis": "SAMPLED_FRONTIERS_AT_CAPTURE_NOT_SLO_OR_FULL_SCOPE_PROGRESS"}
    for field, label in [("newestEventAt", "sourceEventAgeSeconds"), ("newestObservedAt", "sourceObservationAgeSeconds"), ("newestReceiptAt", "receiptAgeSeconds")]:
        freshness[label] = None if evidence[field] is None else (instant(evidence["snapshotAt"]) - instant(evidence[field])).total_seconds()
    return {"contract": SUMMARY, "state": "NO_TARGETS_UNAVAILABLE" if not evidence["selectedTargets"] else "CAPTURED_SAMPLE_ONLY",
            "configuration": evidence["configuration"], "snapshotAt": evidence["snapshotAt"], "request": evidence["request"],
            "selection": evidence["selection"], "coverage": "UNVERIFIED", "coverageGaps": gaps,
            "sampleFreshness": freshness,
            "collection": {key: evidence[key] for key in ["globalScanned", "globalPrefixCapped", "approvedPairMatching", "senderMemberMatching",
                "observedWindowMatching", "eventWindowMatching", "capturedRevisions", "revisionCapReached", "distinctCapturedKeys", "selectedTargets",
                "targetCapReached", "missingSender", "eventAfterKnowledge", "verifiedReceiptAndAckAtCapture", "missingCurrentReceipt",
                "ackWithoutCurrentReceipt", "receiptAcceptedAfterCutoff", "pending", "quarantined", "oldestEventAt", "newestEventAt", "newestObservedAt", "newestReceiptAt"]},
            "ruleReports": [], "authoritativeMatches": None, "noFraudConclusion": False,
            "scoringEnabled": False, "dispatchEnabled": False, "blockingEnabled": False, "productionReady": False,
            "nextCoverageStep": "Review one approved sender/300s pilot and source-key/window index+retention+late-arrival/receipt evidence; do not widen this prefix or declare COMPLETE."}


def summarize(capture, result):
    evidence, history, query = validate_capture(capture)
    require(result["contract"] == REPORT and result["configuration"] == query["configuration"] and result["inputSha256"] == sha(history)
            and result["sourceSchemaSha256"] == PRODUCER and result["provenanceSha256"] == capture["evidenceSha256"]
            and result["mode"] == evidence["mode"] and result["decisionAt"] == query["decisionAt"] and result["coverageAssertion"] == "UNVERIFIED"
            and result["eventClock"] == "TXTIME_LAOS_UTC_PLUS_07" and result["score"] is None, "SENDER_INPUT_EVALUATOR_BINDING_MISMATCH")
    require(all(result[k] is False for k in ["scoringEnabled", "dispatchEnabled", "blockingEnabled", "productionReady"])
            and result["truncated"] is False and len(result["results"]) == len(query["targets"]))
    summary = collection_summary(evidence)
    summary.update(state="EVALUATED_SAMPLE_ONLY_WITH_COVERAGE_GAPS", inputSha256=query["inputSha256"],
                   policyState=result["policyState"], policyVersion=result["policyVersion"], policySha256=result["policySha256"],
                   conflictingSourceKeys=result["conflictingSourceKeys"], futureRevisionsExcluded=result["futureRevisionsExcluded"])
    if result["conflictingSourceKeys"]:
        summary["coverageGaps"].append("CAPTURED_REVISION_AMBIGUITY")
    for rule_id, seconds in [("R002", 60), ("R014", 300)]:
        counts, comparisons, reasons, coverage, policies = [], [], collections.Counter(), collections.Counter(), collections.Counter()
        for index, target in enumerate(result["results"]):
            require(target["targetIndex"] == index and len(target["rules"]) == 2 and {v["id"] for v in target["rules"]} == {"R002", "R014"})
            rule = next(v for v in target["rules"] if v["id"] == rule_id)
            require(rule["windowSeconds"] == seconds and rule["count"] is None and rule["matchState"] == "UNAVAILABLE"
                    and rule["coverage"] in ["UNVERIFIED", "WARMING"], "SENDER_INPUT_UNEXPECTED_AUTHORITATIVE_RESULT")
            value = rule["sampleCount"]
            require(value is None or type(value) is int and 1 <= value <= len(history.splitlines()) - 1)
            if value is not None:
                counts.append(value)
            if rule["sampleAtOrAboveThreshold"] is not None:
                require(type(rule["sampleAtOrAboveThreshold"]) is bool and type(rule["minTransactions"]) is int and rule["minTransactions"] > 0)
                require(value is not None and rule["sampleAtOrAboveThreshold"] == (value >= rule["minTransactions"]))
                comparisons.append(rule["sampleAtOrAboveThreshold"])
            reasons[rule["reason"] or "UNSPECIFIED"] += 1
            coverage[rule["coverage"]] += 1
            policies[rule["policyState"]] += 1
        histogram = collections.Counter(counts)
        summary["ruleReports"].append({"id": rule_id, "windowSeconds": seconds, "requestedTargets": len(query["targets"]),
            "availableSampleCounts": len(counts), "unavailableSampleCounts": len(query["targets"]) - len(counts),
            "sampleCountDistribution": [{"count": value, "targets": histogram[value]} for value in sorted(histogram)],
            "observedCountCutPointsForReviewOnly": [{"count": value, "sampleTargetsAtOrAbove": sum(v >= value for v in counts)} for value in sorted(histogram)],
            "policyComparisons": {"availableTargets": len(comparisons), "sampleAtOrAboveConfiguredCandidate": sum(comparisons)},
            "coverageStates": dict(coverage), "policyStates": dict(policies), "reasons": dict(reasons),
            "authoritativeMatches": None, "falsePositiveRate": None, "fraudAccuracy": None, "recall": None})
    return summary


def main(argv):
    if len(argv) == 3 and argv[0] == "access-paths":
        for path in access_paths(argv[1], argv[2]):
            sys.stdout.buffer.write(path.encode("utf-8") + b"\0")
        return 0
    if len(argv) == 2 and argv[0] == "handoff-history":
        handoff_history(argv[1])
        print("SENDER_INPUT_NEW_HISTORY_READY_UID10001_GID10001")
        return 0
    if len(argv) == 2 and argv[0] == "image":
        packet = decode(Path(argv[1]).read_bytes())
        require(packet["contract"] == "lmps-sender-input-packet-v1" and re.fullmatch("[0-9a-f]{40}", packet["sourceCommit"]))
        require(packet["workerSha256"] == sha(Path("fraud-worker").read_bytes()), "SENDER_INPUT_PACKET_WORKER_MISMATCH")
        expected = "lmps-observation:sender-input-" + packet["sourceCommit"][:12]
        require(packet["image"] == expected)
        print(expected)
        return 0
    require(len(argv) in [3, 4], "SENDER_INPUT_USAGE")
    action, capture_path = argv[:2]
    capture = decode(private_read(capture_path, 24 * 1024 * 1024))
    evidence, history, query = validate_capture(capture)
    if action == "prepare" and len(argv) == 3:
        destination = argv[2]
        publish(destination, "collection-summary.json", json_bytes(collection_summary(evidence)))
        if not query["targets"]:
            print("SENDER_INPUT_NO_TARGETS_UNAVAILABLE")
            return 3
        publish(destination, "source-history.ndjson", history)
        publish(destination, "sender-query.json", json_bytes(query))
        print("SENDER_INPUT_PREPARED_PRIVATE_NO_COVERAGE_CLAIM")
        return 0
    require(action == "summarize" and len(argv) == 4, "SENDER_INPUT_USAGE")
    result = decode(private_read(argv[2], 2 * 1024 * 1024))
    summary = summarize(capture, result)
    publish(argv[3], "summary.json", json_bytes(summary))
    print(json.dumps(summary, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except Exception as error:
        code = str(error) if isinstance(error, ValueError) and re.fullmatch("SENDER_INPUT_[A-Z_]+", str(error)) else "SENDER_INPUT_FAILED_RETAIN_PRIVATE_PARTIALS"
        print(code, file=sys.stderr)
        sys.exit(1)
