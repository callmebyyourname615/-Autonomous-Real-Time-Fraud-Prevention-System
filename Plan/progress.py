"""Read Markdown checklists without changing project status."""
import re
from pathlib import Path

root = Path(__file__).resolve().parent
read = lambda name: (root / name).read_text(encoding="utf-8")
evidence = set()
for line in read("HANDOFF.md").splitlines():
    cells = [c.strip() for c in line.strip("|").split("|")]
    if len(cells) == 4 and all(cells) and re.fullmatch(r"P\d\d(?:\.\d\d)?", cells[0]):
        evidence.add(cells[0])

errors = []
seen = set()
totals = [0, 0, 0, 0, 0, 0]
first = None
def check(key, marked, children):
    if not children:
        errors.append(f"{key} missing checklist")
    if marked and (not all(children) or key not in evidence):
        errors.append(f"{key} checked before children or HANDOFF evidence")
    return marked

phases = re.findall(r"^- \[([ xX])\] \*\*(P\d\d) DONE\*\*", read("README.md"), re.M)
if [p for _, p in phases] != [p.stem for p in sorted(root.glob("P[0-9][0-9].md"))] or not phases:
    errors.append("README phase list and phase files disagree")
for mark, phase in phases:
    body = read(phase + ".md")
    subs, tasks, current = [], [], []
    pending = []
    items = re.findall(r"^- \[([ xX])\] (.+)$", body, re.M)
    for state, label in items:
        done = state.lower() == "x"
        key = label.lstrip("*").split()[0]
        if key in seen or not key.startswith(phase + "."):
            errors.append("duplicate or invalid ID " + key)
        seen.add(key)
        if not done:
            pending.append(key)
        if label.startswith("**"):
            if not label.startswith("**" + key + " DONE**") or any(k.rsplit(".", 1)[0] != key for k, _ in current):
                errors.append("invalid subphase " + key)
            subs.append(check(key, done, [d for _, d in current]))
            current = []
        else:
            current.append((key, done))
            tasks.append(done)
    if current or len(items) != body.count("- ["):
        errors.append("check task syntax " + phase)
    closed = check(phase, mark.lower() == "x", subs)
    if not closed and not first:
        first = pending[0] if pending else phase + " DONE"
    if phase in ("P10", "P11") and any(tasks) and totals[0] < totals[1]:
        errors.append(phase + " started before preceding gates")
    counts = (int(closed), 1, sum(subs), len(subs), sum(tasks), len(tasks))
    totals = [a+b for a,b in zip(totals, counts)]
    print(f"{phase}  tasks {sum(tasks):2}/{len(tasks)}  subphases {sum(subs)}/{len(subs)}  " + ("DONE" if closed else "open " + (pending[0] if pending else "awaiting review")))
print("Total phases {}/{} | subphases {}/{} | tasks {}/{}".format(*totals))
if errors:
    raise SystemExit("\n".join(errors))
print("First open item in plan order " + (first or "none") + " · Read HANDOFF and verify the evidence before proceeding.")
