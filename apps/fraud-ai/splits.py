"""Chronological synthetic outcome splits; never trains or approves a model."""
import hashlib

from datasets import canonical, utc


def chronological_split(intake, *, train_start, train_end, validation_start, validation_end,
                        test_start, test_end, frozen_at):
    times = list(map(utc, (train_start, train_end, validation_start, validation_end, test_start, test_end, frozen_at)))
    if not (all(left < right for left, right in zip(times[:5], times[1:6])) and times[5] <= times[6]):
        raise ValueError("Ordered nonempty periods and explicit positive feedback gaps are required")
    train_start, train_end, validation_start, validation_end, test_start, test_end, frozen_at = times
    periods = [("train", train_start, train_end, validation_start),
               ("validation", validation_start, validation_end, test_start),
               ("test", test_start, test_end, frozen_at)]
    candidates = {}
    for index, (name, start, end, label_cutoff) in enumerate(periods):
        for row in intake.dataset(label_cutoff)["rows"]:
            transaction = intake.transactions[row["request_id"]]
            if start <= transaction.txn_at < end:
                candidates[row["request_id"]] = index, row

    parents = {request_id: request_id for request_id in candidates}

    def component(request_id):
        while parents[request_id] != request_id:
            parents[request_id] = parents[parents[request_id]]
            request_id = parents[request_id]
        return request_id

    first_case = {}
    for report in intake.reports.values():
        if report.known_at <= frozen_at and report.transaction_id in candidates:
            key = report.issuer, report.case_ref
            first = first_case.setdefault(key, report.transaction_id)
            parents[component(report.transaction_id)] = component(first)
    latest_period = {}
    for request_id, (index, _) in candidates.items():
        group = component(request_id)
        latest_period[group] = max(index, latest_period.get(group, index))

    rows = {name: [] for name, *_ in periods}
    purged = {name: [] for name, *_ in periods}
    for request_id, (index, row) in sorted(candidates.items()):
        name = periods[index][0]
        if index < latest_period[component(request_id)]:
            purged[name].append(request_id)
        else:
            rows[name].append(row)
    test_digest = hashlib.sha256(canonical(rows["test"])).hexdigest()
    result = {"mode": "SYNTHETIC", "schema_version": "synthetic-chronological-split-v1",
              "frozen_at": frozen_at.isoformat(), "periods": {
                  name: {"occurrence_start_inclusive": start.isoformat(), "occurrence_end_exclusive": end.isoformat(),
                         "label_cutoff_inclusive": cutoff.isoformat()}
                  for name, start, end, cutoff in periods},
              "rows": rows, "purged_for_reported_case_overlap": purged,
              "reported_case_keys": len(first_case), "candidate_case_components": len(latest_period),
              "independent_cases": None, "network_independence": "NOT_ASSESSED",
              "feature_point_in_time_validated": False, "test_sha256": test_digest,
              "limits": "Fixture delays only; no bank reporting-delay distribution, unseen-account/member evaluation, feature parity or model-selection access lock is established."}
    result["version"] = hashlib.sha256(canonical(result)).hexdigest()
    return result


def verify_locked_test(split, expected_sha256):
    if split.get("mode") != "SYNTHETIC" or split.get("schema_version") != "synthetic-chronological-split-v1":
        raise ValueError("Unsupported synthetic split")
    actual = hashlib.sha256(canonical(split["rows"]["test"])).hexdigest()
    if not isinstance(expected_sha256, str) or actual != expected_sha256 or split.get("test_sha256") != expected_sha256:
        raise ValueError("Frozen synthetic test rows changed")
