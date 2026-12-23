#!/usr/bin/env python3
"""Private capture preparation and aggregate reporting; rules execute only in the existing Core worker."""
import collections
import datetime
import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path

PRODUCER = "b71022c934f916da305b8fa297c4ce7c77faa0d0f6acc410c590ef8c47f86459"
CAPTURE = "lmps-sender-input-capture-v1"
QUERY = "lmps-r002-r014-query-v1"
REPORT = "lmps-r002-r014-sender-frequency-v1"
SUMMARY = "lmps-sender-input-summary-v1"
WINDOW = "lmps-single-sender-window-v1"
WINDOW_REQUEST = "lmps-single-sender-window-request-v1"
RETAINED_REVIEW = "lmps-r002-r014-retained-review-v1"
RETAINED_BASIS = "AUTHENTICATED_RETAINED_SNAPSHOT_CURRENT_APPROVED_MEMBER_PAIRS_NOT_FULL_SOURCE"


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


def publish_policy(source, directory, name):
    require(os.name == "posix" and os.geteuid() == 0, "SENDER_INPUT_POLICY_OWNER_REQUIRED")
    require(isinstance(name, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,80}\.json", name),
            "SENDER_INPUT_POLICY_PATH_INVALID")
    data = private_read(source, 65536)
    policy = decode(data)
    require(isinstance(policy, dict) and policy.get("schemaVersion") == "lmps-r002-r014-candidate-policy-v1"
            and policy.get("purpose") == "CANDIDATE_REVIEW_ONLY", "SENDER_INPUT_POLICY_CONTRACT_INVALID")
    publish(directory, name, data)
    directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory_fd)
        try:
            original = os.fstat(fd)
            alias = os.stat(name + ".partial", dir_fd=directory_fd, follow_symlinks=False)
            require(stat.S_ISREG(original.st_mode) and stat.S_ISREG(alias.st_mode)
                    and (original.st_dev, original.st_ino) == (alias.st_dev, alias.st_ino)
                    and original.st_uid == 0 and original.st_nlink == 2 and stat.S_IMODE(original.st_mode) == 0o600
                    and os.read(fd, 65537) == data, "SENDER_INPUT_POLICY_PUBLICATION_INVALID")
            # Only this newly published inode and its expected partial alias transfer; never the private directory/keys.
            os.fchown(fd, 10001, 10001)
            updated = os.fstat(fd)
            require((updated.st_uid, updated.st_gid, stat.S_IMODE(updated.st_mode)) == (10001, 10001, 0o600),
                    "SENDER_INPUT_POLICY_HANDOFF_FAILED")
        finally:
            os.close(fd)
    finally:
        os.close(directory_fd)
    return {"state": "PRIVATE_CANDIDATE_POLICY_PUBLISHED_NOT_ACTIVATED", "sha256": sha(data), "bytes": len(data),
            "productionApproved": False, "scoringEnabled": False, "dispatchEnabled": False}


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
        names = ["source-history.ndjson"]
        if os.path.lexists(directory / "sender-window-evidence.json"):
            evidence = private_read(directory / "sender-window-evidence.json", 65536)
            require(decode(history.splitlines()[0])["provenanceSha256"] == sha(evidence), "SENDER_INPUT_WINDOW_EVIDENCE_HASH_MISMATCH")
            names.append("sender-window-evidence.json")
        for name in names:
            history_fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent_fd)
            try:
                original = os.fstat(history_fd)
                partial = os.stat(name + ".partial", dir_fd=parent_fd, follow_symlinks=False)
                require(stat.S_ISREG(original.st_mode) and stat.S_ISREG(partial.st_mode)
                        and (original.st_dev, original.st_ino) == (partial.st_dev, partial.st_ino)
                        and original.st_uid == 0 and original.st_nlink == 2 and stat.S_IMODE(original.st_mode) == 0o600,
                        "SENDER_INPUT_HISTORY_PUBLICATION_INVALID")
                # Only these newly published data/evidence inodes and their expected aliases transfer.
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
    if capture["contract"] == WINDOW:
        return validate_window_capture(capture)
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


def validate_window_capture(capture):
    evidence_bytes, history = capture["evidenceJson"].encode("utf-8"), capture["history"].encode("utf-8")
    require(0 < len(evidence_bytes) <= 65536 and 0 < len(history) <= 16 * 1024 * 1024 and history.endswith(b"\n"))
    require(sha(evidence_bytes) == capture["evidenceSha256"], "SENDER_INPUT_PROVENANCE_HASH_MISMATCH")
    envelope = decode(evidence_bytes)
    require(set(envelope) == {"body", "keyVersion", "mac"} and re.fullmatch("[0-9a-f]{64}", envelope["mac"]))
    evidence = decode(envelope["body"])
    require(evidence["contract"] == WINDOW and evidence["producerSha256"] == PRODUCER and evidence["mode"] in ["SYNTHETIC", "OBSERVATION_SHADOW"])
    lines = history.splitlines(keepends=True)
    require(len(lines) <= 1001 and sha(b"".join(lines[1:])) == evidence["recordsSha256"])
    header, query = decode(lines[0]), capture["query"]
    require(header["schemaVersion"] == "lmps-source-history-ndjson-v1" and header["view"] == "SOURCE_REVISIONS_AT_KNOWLEDGE_CUTOFF"
            and header["coverage"] == query["coverage"] == "UNVERIFIED" and header["provenanceSha256"] == capture["evidenceSha256"]
            and header["sourceSchemaSha256"] == PRODUCER and header["mode"] == evidence["mode"])
    require(set(query) == {"schemaVersion", "configuration", "inputSha256", "decisionAt", "coverage", "targets"})
    require(query["schemaVersion"] == QUERY and query["configuration"] == evidence["configuration"] and query["inputSha256"] == sha(history)
            and query["decisionAt"] == header["knowledgeCutoff"] == evidence["snapshotAt"])
    require(header["start"] == evidence["eventFrom"] and header["holdoutEnd"] == evidence["eventTo"]
            and instant(header["start"]) < instant(header["trainingEnd"]) < instant(header["holdoutEnd"]) <= instant(evidence["snapshotAt"]))
    require(len(lines) - 1 == evidence["capturedRevisions"] <= 1000 and 0 <= evidence["candidateRows"] <= 1001
            and 0 <= evidence["revisionRows"] <= 1001 and len(query["targets"]) <= 1)
    if query["targets"]:
        require(query["targets"] == [evidence["current"]])
    # Python prepares private bytes; only Core verifies the scoped collector HMAC and row/evidence semantics.
    evidence["selectedTargets"] = len(query["targets"])
    return evidence, history, query


def window_collection_summary(evidence):
    return {"contract": SUMMARY, "state": "NO_TARGETS_UNAVAILABLE" if not evidence["selectedTargets"] else "SINGLE_SENDER_EVIDENCE_PENDING_CORE_VERIFICATION",
            "configuration": evidence["configuration"], "snapshotAt": evidence["snapshotAt"], "selection": "EXACT_PRIVATE_SENDER_EVENT_INDEX_AND_AS_OF_SOURCE_KEY_REVISIONS",
            "coverage": "UNVERIFIED", "accessGate": evidence["gate"],
            "coverageGaps": ["RETENTION_AND_CAPTURE_CONTINUITY_UNVERIFIED", "LATE_ARRIVAL_CLOSURE_UNVERIFIED", "HISTORICAL_RECEIPT_KNOWLEDGE_UNVERIFIED", "OUTSIDE_APPROVED_MEMBER_PAIRS_UNAVAILABLE"],
            "collection": {k: evidence[k] for k in ["candidateRows", "candidateKeys", "candidateOverflow", "revisionRows", "revisionOverflow", "examinedKeys",
                "capturedRevisions", "selectedTargets", "conflictingKeys", "excludedSenderKeys", "excludedScopeKeys", "futureRows", "verifiedReceiptAndAckAtCapture", "missingCurrentReceipt"]},
            "indexInventory": [{"name": v["name"], "usable": v["usable"], "definitionSha256": sha(v["definition"].encode())} for v in evidence["indexes"]],
            "selectedIndex": evidence["selectedIndex"], "planSha256": evidence["planSha256"], "ruleReports": [],
            "authoritativeMatches": None, "noFraudConclusion": False, "scoringEnabled": False, "dispatchEnabled": False, "blockingEnabled": False, "productionReady": False,
            "nextCoverageStep": "Resolve explicit access/overflow/revision gaps, then independent retention/capture/late-arrival/historical-receipt evidence; no real COMPLETE declaration accepted."}


def collection_summary(evidence):
    if evidence["contract"] == WINDOW:
        return window_collection_summary(evidence)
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


def retained_review_artifact(capture, result, evidence, query):
    core = result.get("retainedReview")
    require(isinstance(core, dict) and core["contract"] == RETAINED_REVIEW, "SENDER_RETAINED_REVIEW_CORE_RESULT_REQUIRED")
    for key in ["configuration", "inputSha256", "provenanceSha256", "eventClock", "identity", "countBasis", "policyState", "policyVersion", "policySha256"]:
        require(core[key] == result[key], "SENDER_RETAINED_REVIEW_BINDING_MISMATCH")
    require(instant(core["decisionAt"]) == instant(query["decisionAt"])
            and instant(core["evaluatedAt"]) == instant(result["evaluatedAt"])
            and instant(core["knowledgeCutoff"]) == instant(result["extractKnowledgeCutoff"])
            and core["noFraudConclusion"] is False and isinstance(core["limitations"], list)
            and type(core["collectorAuthenticated"]) is bool and type(core["retainedQueryComplete"]) is bool)
    window = result.get("windowEvidence")
    if window is None:
        require(core["collectorAuthenticated"] is False and core["retainedQueryComplete"] is False
                and core["snapshotAt"] is None and not core["evidenceSha256"] and not core["planSha256"])
    else:
        require(core["collectorAuthenticated"] == window["collectorAuthenticated"]
                and core["retainedQueryComplete"] == window["retainedQueryComplete"]
                and core["evidenceSha256"] == capture["evidenceSha256"] == window["evidenceSha256"]
                and core["planSha256"] == evidence["planSha256"] == window["planSha256"]
                and instant(core["snapshotAt"]) == instant(window["snapshotAt"]))
    comparisons = core["comparisons"]
    require(isinstance(comparisons, list) and len(comparisons) == 2 * len(query["targets"]) <= 200)
    seen, review_ids, locators = set(), set(), []
    states, reasons = collections.Counter(), collections.Counter()
    for comparison in comparisons:
        index, rule_id = comparison["targetIndex"], comparison["ruleId"]
        require(type(index) is int and 0 <= index < len(query["targets"]) and rule_id in ["R002", "R014"]
                and (index, rule_id) not in seen and re.fullmatch("[0-9a-f]{64}", comparison["reviewId"])
                and comparison["reviewId"] not in review_ids)
        seen.add((index, rule_id))
        review_ids.add(comparison["reviewId"])
        target, source = result["results"][index], query["targets"][index]
        rule = next(v for v in target["rules"] if v["id"] == rule_id)
        require(type(comparison["sourceId"]) is int and comparison["sourceId"] == source["sourceId"] and instant(comparison["sourceTxTime"]) == instant(source["sourceTxTime"])
                and comparison["sender"] == target["sender"] and comparison["windowSeconds"] == rule["windowSeconds"]
                and comparison["startUtc"] == rule["startUtc"] and comparison["endUtc"] == rule["endUtc"]
                and comparison["policyState"] == rule["policyState"] and comparison["minTransactions"] == rule["minTransactions"],
                "SENDER_RETAINED_REVIEW_TARGET_RULE_MISMATCH")
        state, value = comparison["state"], comparison["retainedQueryCount"]
        require(state in ["UNAVAILABLE", "RETAINED_REVIEW_CANDIDATE", "RETAINED_BELOW_CANDIDATE_THRESHOLD"]
                and isinstance(comparison["reason"], str) and comparison["reason"])
        if value is not None:
            require(window is not None and core["collectorAuthenticated"] is True and core["retainedQueryComplete"] is True
                    and rule["inputState"] == "AVAILABLE" and target["sender"] is not None and type(value) is int and 1 <= value <= 1000
                    and comparison["dataBasis"] == RETAINED_BASIS
                    and value == rule["sampleCount"]
                    and value == next(v["retainedQueryCount"] for v in window["rules"] if v["id"] == rule_id))
        else:
            require(state == "UNAVAILABLE" and comparison["dataBasis"] == "UNAVAILABLE")
        if state != "UNAVAILABLE":
            require(value is not None and comparison["policyState"] == "CANDIDATE_CONFIGURED_NOT_PRODUCTION_APPROVED"
                    and core["policyState"] == comparison["policyState"] and core["policyVersion"]
                    and re.fullmatch("[0-9a-f]{64}", core["policySha256"]) and core["policyInputSha256"] == core["policySha256"]
                    and type(comparison["minTransactions"]) is int and comparison["minTransactions"] > 0)
            require(rule["sampleAtOrAboveThreshold"] is (state == "RETAINED_REVIEW_CANDIDATE"),
                    "SENDER_RETAINED_REVIEW_ELIGIBILITY_BINDING_MISMATCH")
        # Eligibility comes from Core; Python binds/serializes it and never runs a second threshold detector.
        if state == "RETAINED_REVIEW_CANDIDATE":
            locators.append({key: comparison[key] for key in ["reviewId", "targetIndex", "sourceId", "sourceTxTime", "ruleId"]})
        states[state] += 1
        reasons[comparison["reason"]] += 1
    available = states["RETAINED_REVIEW_CANDIDATE"] + states["RETAINED_BELOW_CANDIDATE_THRESHOLD"]
    aggregate = {"contract": RETAINED_REVIEW, "state": "RETAINED_COMPARISONS_AVAILABLE" if available == len(comparisons) else
                 ("PARTIAL_RETAINED_COMPARISONS" if available else "UNAVAILABLE"),
                 "requestedComparisons": len(comparisons), "availableComparisons": available,
                 "unavailableComparisons": states["UNAVAILABLE"], "candidateComparisons": len(locators) if available else None,
                 "belowCandidateThresholdComparisons": states["RETAINED_BELOW_CANDIDATE_THRESHOLD"] if available else None,
                 "states": dict(states), "reasons": dict(reasons), "authoritativeMatches": None, "noFraudConclusion": False}
    artifact = {"contract": "lmps-private-retained-review-candidates-v1", "coreReview": core, "candidateLocators": locators,
                "eligibility": aggregate, "fullSourceCoverage": "UNVERIFIED", "authoritativeMatches": None, "noFraudConclusion": False,
                "scoringEnabled": False, "dispatchEnabled": False, "blockingEnabled": False, "productionReady": False}
    require(len(json_bytes(artifact)) <= 2 * 1024 * 1024, "SENDER_RETAINED_REVIEW_ARTIFACT_TOO_LARGE")
    return artifact, aggregate


def summarize(capture, result):
    evidence, history, query = validate_capture(capture)
    require(result["contract"] == REPORT and result["configuration"] == query["configuration"] and result["inputSha256"] == sha(history)
            and result["sourceSchemaSha256"] == PRODUCER and result["provenanceSha256"] == capture["evidenceSha256"]
            and result["mode"] == evidence["mode"] and instant(result["decisionAt"]) == instant(query["decisionAt"]) and result["coverageAssertion"] == "UNVERIFIED"
            and result["eventClock"] == "TXTIME_LAOS_UTC_PLUS_07" and result["score"] is None, "SENDER_INPUT_EVALUATOR_BINDING_MISMATCH")
    require(all(result[k] is False for k in ["scoringEnabled", "dispatchEnabled", "blockingEnabled", "productionReady"])
            and result["truncated"] is False and len(result["results"]) == len(query["targets"]))
    summary = collection_summary(evidence)
    summary.update(state="EVALUATED_SAMPLE_ONLY_WITH_COVERAGE_GAPS", inputSha256=query["inputSha256"],
                   policyState=result["policyState"], policyVersion=result["policyVersion"], policySha256=result["policySha256"],
                   conflictingSourceKeys=result["conflictingSourceKeys"], futureRevisionsExcluded=result["futureRevisionsExcluded"])
    if result["conflictingSourceKeys"]:
        summary["coverageGaps"].append("CAPTURED_REVISION_AMBIGUITY")
    if evidence["contract"] == WINDOW:
        window = result.get("windowEvidence")
        require(window is not None and window["contract"] == WINDOW and window["collectorAuthenticated"] is True
                and window["evidenceSha256"] == capture["evidenceSha256"] and window["planSha256"] == evidence["planSha256"]
                and instant(window["snapshotAt"]) == instant(evidence["snapshotAt"]), "SENDER_INPUT_WINDOW_VERIFIER_REQUIRED")
        summary["windowEvidence"] = window
        summary["coverageGaps"] = window["missingWitnesses"]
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
    _, summary["retainedReview"] = retained_review_artifact(capture, result, evidence, query)
    return summary


def main(argv):
    if len(argv) == 4 and argv[0] == "publish-policy":
        result = publish_policy(argv[1], argv[2], argv[3])
        print(json.dumps(result, separators=(",", ":")))
        return 0
    if len(argv) == 4 and argv[0] == "select-window":
        capture = decode(private_read(argv[1], 24 * 1024 * 1024))
        evidence, history, query = validate_capture(capture)
        require(re.fullmatch(r"[0-9]{1,3}", argv[2]), "SENDER_INPUT_TARGET_INDEX_REQUIRED")
        index = int(argv[2])
        require(index < len(query["targets"]), "SENDER_INPUT_TARGET_INDEX_INVALID")
        target = query["targets"][index]
        records = [decode(line) for line in history.splitlines()[1:]]
        versions = [row for row in records if row["sourceId"] == target["sourceId"] and row["sourceTxTime"] == target["sourceTxTime"]
                    and instant(row["observedAt"]) <= instant(query["decisionAt"])]
        require(versions, "SENDER_INPUT_PRIVATE_TARGET_UNAVAILABLE")
        latest = max(instant(row["observedAt"]) for row in versions)
        newest = [row for row in versions if instant(row["observedAt"]) == latest]
        payloads = {json.dumps({k: v for k, v in row["payload"].items() if k != "operation"}, sort_keys=True) for row in newest}
        require(len(payloads) == 1, "SENDER_INPUT_PRIVATE_TARGET_AMBIGUOUS")
        payload = newest[0]["payload"]
        require(isinstance(payload.get("fromaccount"), str) and 0 < len(payload["fromaccount"].encode()) <= 1024
                and payload.get("frommember") in decode(history.splitlines()[0])["members"], "SENDER_INPUT_PRIVATE_SENDER_UNAVAILABLE")
        request = {"schemaVersion": WINDOW_REQUEST, "senderMember": payload["frommember"], "senderAccount": payload["fromaccount"],
                   "sourceId": target["sourceId"], "sourceTxTime": target["sourceTxTime"]}
        destination = Path(argv[3])
        require(destination.name.endswith(".json"), "SENDER_INPUT_PRIVATE_REQUEST_PATH_REQUIRED")
        publish(destination.parent, destination.name, json_bytes(request))
        print("SENDER_WINDOW_PRIVATE_REQUEST_CREATED_EXPLICIT_TARGET_NO_CONTENTS")
        return 0
    if len(argv) == 2 and argv[0] == "collection-summary":
        evidence, _, _ = validate_capture(decode(private_read(argv[1], 24 * 1024 * 1024)))
        print(json.dumps(collection_summary(evidence), separators=(",", ":")))
        return 0
    if len(argv) == 2 and argv[0] == "capture-action":
        request = decode(private_read(argv[1], 65536))
        actions = {"lmps-sender-input-request-v1": "collect-sender-input", WINDOW_REQUEST: "collect-sender-window"}
        require(request.get("schemaVersion") in actions, "SENDER_INPUT_REQUEST_CONTRACT_INVALID")
        print(actions[request["schemaVersion"]])
        return 0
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
        if evidence["contract"] == WINDOW:
            publish(destination, "sender-window-evidence.json", capture["evidenceJson"].encode("utf-8"))
        print("SENDER_INPUT_PREPARED_PRIVATE_NO_COVERAGE_CLAIM")
        return 0
    require(action == "summarize" and len(argv) == 4, "SENDER_INPUT_USAGE")
    result = decode(private_read(argv[2], 2 * 1024 * 1024))
    summary = summarize(capture, result)
    artifact, _ = retained_review_artifact(capture, result, evidence, query)
    publish(argv[3], "review-candidates.json", json_bytes(artifact))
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
