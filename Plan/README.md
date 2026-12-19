# LMPS Secure · Real-time fraud prevention implementation plan

Initial edition, 17 December 2026 · [Executive overview](index.html) · [Latest handoff and next steps](HANDOFF.md)

**Objective** Assess payments before they reach LMPSCore. Automatically reject high-risk transactions under a validated policy without waiting for manual review. Notify staff afterward and use verified outcomes to improve future models. A rule match, high score or block does not establish fraud.

## Start every session here

Start with the Current fraud capability BH11-BH15 section at the top of [HANDOFF.md](HANDOFF.md) for current implementation, verification, blockers and exact next steps. The older [profile handoff](HANDOFF.md#codex-profile-change-handoff) preserves supporting context and tools; its old next-task references are superseded by the current execution section.

1. Read the latest entry and blockers in [HANDOFF.md](HANDOFF.md), then check the phase list below. For the first session, start with [P00.01.1](P00.md) to appoint owners and prepare data requests.
2. Run `python3 progress.py` from this directory for a read-only summary of the Markdown checklists. Without Python, read the unchecked items directly.
3. Check the phase prerequisites and select the next eligible task. Keep existing IDs in commits, tickets and test reports. Assign new IDs to added work without renumbering delivered items.
4. Mark `[x]` only after completing and verifying a task. Update HANDOFF before ending the session and record the full next task ID. Leave blocked tasks unchecked and record BLOCKED with an owner and follow-up date.
5. Mark **Pxx.yy DONE** in the phase file after all child tasks and the stated acceptance criteria pass. Mark **Pxx DONE** below only after every subphase passes and the reviewer accepts the phase. Add an evidence row in HANDOFF for each DONE ID before checking it.
6. When reopening work, uncheck the affected tasks, subphases and phases. Log REOPENED, assess the effect on existing release approvals and rerun the checker before handoff.

## Phase checklist

- [ ] **P00 DONE** — [Project scope and member bank data](P00.md) · 4 subphases
- [ ] **P01 DONE** — [LMPSCore integration and payment contracts](P01.md) · 4 subphases
- [ ] **P02 DONE** — [Environments and security foundations](P02.md) · 4 subphases
- [ ] **P03 DONE** — [Fraud database and transaction integrity](P03.md) · 4 subphases
- [ ] **P04 DONE** — [Transaction history from 2022 onward and verified labels](P04.md) · 4 subphases
- [ ] **P05 DONE** — [Account behavior, relationships and risk signals](P05.md) · 4 subphases
- [ ] **P06 DONE** — [Model development and evaluation](P06.md) · 4 subphases
- [ ] **P07 DONE** — [Fraud Gateway and real-time decisions](P07.md) · 4 subphases
- [ ] **P08 DONE** — [Operations dashboard, alerts and feedback](P08.md) · 4 subphases
- [ ] **P09 DONE** — [Production readiness and acceptance testing](P09.md) · 5 subphases
- [ ] **P10 DONE** — [Automatic blocking pilot and rollout](P10.md) · 4 subphases
- [ ] **P11 DONE** — [Handover, closure and continuous improvement](P11.md) · 4 subphases

## Work that can proceed while data is pending

| Phases | Deliverables and dependencies |
|---|---|
| P00–P03 | Start data requests, confirm the LMPS contract and build an isolated simulation environment. Parallel work is permitted under each phase's prerequisites. |
| P04–P06 | Use approved history for replay, profiles, graph analysis and anomaly detection while awaiting bank outcomes. Leave supervised P06 tasks open if labels are insufficient. |
| P07–P09 | Build the gateway, dashboard and mock tests before the real model is ready. Run only authorized shadow tests. Simulations cannot authorize enforcement. |
| P10–P11 | Start with a limited cohort after P00–P09 and signed GO. Review actual outcomes before expansion. Close when the receiving team can operate the service. |

## Core implementation sequence

**BH11-BH15 are complete and verified (5/5); BH01-BH15 total 15/15 independent engineering increments.** The completed task list is in [BACKEND_HARDENING.md](BACKEND_HARDENING.md), with clean-source/runtime/CI evidence and the exact next gated task in [HANDOFF.md](HANDOFF.md). P00-P11 retain their original approval prerequisites; accepted progress remains 6/147 tasks and core closure remains 14/20. Live routing and enforcement stay disabled.


The owner-directed [20-step core roadmap](CORE_ROADMAP.md) tracks runnable engineering increments separately from the phase acceptance checklist. CR01–CR11 are locally verified and have undergone the [cross-phase implementation review](../docs/evidence/core-review-2026-12-18.md). CR12 durable outcomes, CR13 frozen datasets and CR14 complete local core operation are verified. CR15 (approved member/environment contract) and CR16 (authorized historical data) remain blocked; read the current handoff before resuming. These checks do not close production prerequisites.

## Reference documents

- [Recommended execution order](EXECUTION_ORDER.md) lists all phases, current eligible tasks and approval limits.

- [BASELINE](BASELINE.md) covers JAR and SQL observations, limitations and technical references.
- [MEMBER_DATA](MEMBER_DATA.md) contains the data request, sample file and outcome handling procedures.
- [DATA_MODEL](DATA_MODEL.md) describes architecture, data, keys, states and scaling.
- [FEATURES](FEATURES.md) maps proposed rules, behavior signals and data gaps.
- [ACCEPTANCE](ACCEPTANCE.md) defines test procedures, release criteria and stop conditions.
- [HANDOFF](HANDOFF.md) tracks dependencies, evidence and session handoffs.

## Reusable implementation prompt

> Open Plan/README.md and Plan/HANDOFF.md in this repository. Run progress.py, resume the latest eligible unfinished task under its phase prerequisites, test the change and record evidence. Update the checklist and next task ID. If data is pending, continue independent work only. Planning or local development authorization does not cover sending data externally, activating live payments or modifying production.
