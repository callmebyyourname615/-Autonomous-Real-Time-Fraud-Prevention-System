# Work log and next steps

[Master plan](README.md) · Use Asia/Vientiane time. Record only references that authorized reviewers can follow. Keep customer information, secrets, signatures and actual case evidence out of this folder.

This repository is an independent implementation. The first two log entries describe earlier work in the parent workspace. Keep subsequent project updates here.

## Session log

Append a new row at the end for every session.

| Date | Status | Work | Verification or reference | Next task | Owner and constraints |
|---|---|---|---|---|---|
| 2026-12-17 | PLANNED | Prepared the implementation plan and baseline | BASELINE.md | P00.01.1 | Development has not started. No requests have been sent and no live service has been activated. |
| 2026-12-17 | IN_PROGRESS | Local Git and Go project setup for P02.01.1 | Initial commit on main. Go tests, vet and build passed. Local HTTP checks returned 204 for GET /healthz and 404 for POST /transfer. | P00.01.1 | No remote or payment integration. Repository roles, reviewers and branch protection remain open. |
| 2026-12-17 | IN_PROGRESS | Bootstrapped the nested repository and local synthetic replay. Recorded P02.01.2 in docs/architecture.md. | Initial remote commit fd1a33a. Local Go, Python, TypeScript, HTTP, browser and isolated PostgreSQL checks passed. Docker Compose was not started. | P00.01.1 | No production access. P02.01.1 still needs roles, protection and reviewers. |

Use PLANNED / IN_PROGRESS / BLOCKED / REOPENED / DONE / CLOSED. Record the commit or release, passed and failed checks, changes, receiving owner and deadlines. Use separate rows for concurrent phases.

## Completion evidence

Add one row per completed subphase or phase. Use IDs such as P00.01 or P00 without the word DONE. Include a verifiable internal reference and a summary of measured results. The reviewer must have acceptance authority. Preserve past evidence when reopening work and append new evidence after retesting.

| ID | Date | Evidence and passing results | Reviewer |
|---|---|---|---|

## Open dependencies

| ID | Requirement | Affected work | Proposed owner | Status or due date |
|---|---|---|---|---|
| D01 | Access approval and history inventory from 2022 onward | P04 real data | DBA + Data Owner | Awaiting P00 confirmation |
| D02 | Fraud reports and verified legitimate outcomes linked by reference | P06 and P09 | Member Liaison | Not yet requested |
| D03 | Mule accounts, authority, effective dates, expiry and revocation | R001/R009 and network evidence | Fraud Risk | Not yet requested |
| D04 | Incident categories and definitions by bank | Evaluation by type | Fraud Analyst | Unavailable but can be requested |
| D05 | Actual release, routing and signing authority, rejection and reversal | P07/P09 | Switch Lead | Awaiting verification |
| D06 | Peak traffic, timeout, RTO/RPO and risk criteria | P09 | SRE + Risk | Awaiting approval |

## Decision log

| ID / date | Topic and alternatives | Choice and rationale | Impact and rollback | Approver / evidence |
|---|---|---|---|---|
| PLAN-01 / 2026-12-17 | Initial integration | Propose a gateway before /transfer because only the JAR is available | Use mocks and shadow mode until routing and signing are verified | Proposal pending P01 |

## Session handoff template

- Date and time, contributor, task ID and scope
- Changes, files, versions and reproduction steps
- Test commands, observed results, untested items and evidence links
- Blockers, owners, follow-up dates and independent work that can proceed
- Next task ID, prerequisites and features that must remain disabled
