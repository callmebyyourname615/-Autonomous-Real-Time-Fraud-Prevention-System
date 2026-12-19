"""Bind a synthetic release to Plan evidence gaps; never issue GO or deploy."""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts import case_audit, core_review, release  # noqa: E402

PHASES = [f"P{number:02}" for number in range(12)]


def plan_snapshot(plan):
    names = ["README.md", "HANDOFF.md", "ACCEPTANCE.md", *(phase + ".md" for phase in PHASES)]
    sources = {name: (plan / name).read_bytes() for name in names}
    contents = {name: data.decode("utf-8") for name, data in sources.items()}
    claims = re.findall(r"^- \[([ xX])\] \*\*(P\d\d) DONE\*\*", contents["README.md"], re.M)
    if [phase for _, phase in claims] != PHASES:
        raise ValueError("Invalid Plan phase register")
    evidence = set()
    for line in contents["HANDOFF.md"].splitlines():
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) == 4 and all(cells) and re.fullmatch(r"P\d\d(?:\.\d\d)?", cells[0]):
            evidence.add(cells[0])
    phases, open_tasks, invalid, seen = [], [], [], set()
    for mark, phase in claims:
        body = contents[phase + ".md"]
        tasks = re.findall(r"^- \[([ xX])\] (P\d\d\.\d\d\.\d+) ", body, re.M)
        subs = re.findall(r"^- \[([ xX])\] \*\*(P\d\d\.\d\d) DONE\*\*", body, re.M)
        if not tasks or not subs or any(not key.startswith(phase + ".") or key in seen for _, key in [*tasks, *subs]):
            raise ValueError("Invalid Plan task/subphase register")
        keys = [key for _, key in [*tasks, *subs]]
        if len(keys) != len(set(keys)) or {key.rsplit('.', 1)[0] for _, key in tasks} != {key for _, key in subs}:
            raise ValueError("Invalid Plan task hierarchy")
        seen.update(keys)
        open_tasks.extend(key for state, key in tasks if state == " ")
        for state, sub in subs:
            if state.lower() == "x" and (sub not in evidence or any(
                    child_state == " " for child_state, key in tasks if key.rsplit('.', 1)[0] == sub)):
                invalid.append(sub)
        if mark.lower() == "x" and (phase not in evidence or any(state == " " for state, _ in subs)):
            invalid.append(phase)
        phases.append({"id": phase, "markedComplete": mark.lower() == "x",
                       "tasksComplete": sum(state.lower() == "x" for state, _ in tasks), "tasksTotal": len(tasks),
                       "subphasesComplete": sum(state.lower() == "x" for state, _ in subs), "subphasesTotal": len(subs)})
    tests = re.findall(r"^\| (T\d\d) \|", contents["ACCEPTANCE.md"], re.M)
    if tests != [f"T{number:02}" for number in range(1, 13)]:
        raise ValueError("Invalid UAT criteria register")
    return {"sourceSha256": {name: hashlib.sha256(data).hexdigest() for name, data in sources.items()},
            "phases": phases, "openTaskIds": open_tasks, "invalidCompletionClaims": invalid,
            "uat": [{"id": test, "status": "NOT_VERIFIED"} for test in tests]}


def build_report(bundle, public_key, expected_release_digest, plan, created_at=None, review_packet=None):
    created_at = created_at or case_audit.utc_now()
    case_audit.instant(created_at)
    if not isinstance(expected_release_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_release_digest):
        raise ValueError("Retained release manifest digest required")
    if release.digest(bundle / "manifest.json") != expected_release_digest:
        raise ValueError("Release target digest mismatch")
    manifest = release.verify(bundle, public_key)
    if release.digest(bundle / "manifest.json") != expected_release_digest:
        raise ValueError("Release changed during inspection")
    snapshot = plan_snapshot(plan)
    reasons = ["SYNTHETIC_RELEASE", "APPROVALS_NOT_VERIFIED"]
    if any(not phase["markedComplete"] for phase in snapshot["phases"]):
        reasons.append("OPEN_PHASES")
    if snapshot["openTaskIds"]:
        reasons.append("OPEN_TASKS")
    if snapshot["invalidCompletionClaims"]:
        reasons.append("INVALID_PLAN_COMPLETION_CLAIMS")
    if manifest.get("dirty") is not False:
        reasons.append("DIRTY_OR_UNATTESTED_SOURCE")
    report = {"schemaVersion": 1, "mode": "SYNTHETIC", "decision": "NO_GO", "enforcementEnabled": False,
            "createdAt": created_at,
            "release": {"manifestSha256": expected_release_digest, "commit": manifest.get("commit"),
                        "dirty": manifest.get("dirty"), "versions": release.VERSIONS.copy()},
            "plan": snapshot, "blockingReasons": reasons,
            "approvalVerification": "NOT_IMPLEMENTED", "scope": "LOCAL_EVIDENCE_GAP_REPORT_ONLY"}
    if review_packet is not None:
        report['schemaVersion'] = 2
        report['coreReview'] = core_review.snapshot(review_packet)
        report['blockingReasons'].append('CORE_REVIEW_ACCEPTANCE_NOT_VERIFIED')
    return report


def verify_report(report, bundle, public_key, expected_release_digest, plan, review_packet=None):
    if not isinstance(report, dict) or not isinstance(report.get("createdAt"), str):
        raise ValueError("Invalid readiness report")
    expected = build_report(bundle, public_key, expected_release_digest, plan, report["createdAt"], review_packet)
    if case_audit.encode(report) != case_audit.encode(expected):
        raise ValueError("Readiness report differs from current release/Plan or makes unsupported claims")
    return report


def write_report(path, report):
    temporary = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=path.parent,
                                         prefix='.readiness-', suffix='.tmp', delete=False) as output:
            temporary = Path(output.name)
            json.dump(report, output, indent=2, allow_nan=False)
            output.write('\n')
            output.flush()
            os.fsync(output.fileno())
        os.link(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("create", "verify"))
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--public-key", type=Path, required=True)
    parser.add_argument("--expected-release-sha256", required=True)
    parser.add_argument("--plan", type=Path, default=release.ROOT / "Plan")
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--review-packet", type=Path, help="Optional bounded CR15–CR19 declaration packet; never authorizes GO")
    args = parser.parse_args()
    try:
        if args.command == "create":
            if not args.report.resolve().is_relative_to((release.ROOT / "artifacts").resolve()):
                raise ValueError('Synthetic readiness reports must be under ignored artifacts')
            report = build_report(args.bundle, args.public_key, args.expected_release_sha256, args.plan, review_packet=args.review_packet)
            write_report(args.report, report)
        else:
            raw = case_audit.read(args.report, 1024 * 1024)
            report = verify_report(case_audit.decode(raw), args.bundle, args.public_key, args.expected_release_sha256, args.plan, args.review_packet)
    except FileExistsError:
        print(json.dumps({'code': 'READINESS_REPORT_EXISTS'}), file=sys.stderr)
        return 1
    except (ValueError, RuntimeError, OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
        print(json.dumps({'code': 'READINESS_INVALID_INPUT'}), file=sys.stderr)
        return 1
    print(f"NO_GO: {len(report['plan']['openTaskIds'])} open tasks; approvals/UAT remain unverified")
    return 0


if __name__ == '__main__':
    sys.exit(main())
