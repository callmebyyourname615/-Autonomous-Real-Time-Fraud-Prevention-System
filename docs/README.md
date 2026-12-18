# Documentation map

Start with the question you need to answer. Current usage, contracts and operating procedures live here; phase status and approvals live in [Plan](../Plan/README.md). Historical test results remain dated evidence, rather than a second set of instructions.

| Question | Read |
|---|---|
| What runs where, and which component owns the behavior? | [Architecture](architecture/overview.md) |
| What tables, keys, permissions and migration order exist? | [Data model](architecture/data-model.md), [database operations](database/operations.md) |
| How are timestamps, expiry and business dates handled? | [Time contracts](architecture/time.md) |
| How do I build, test and troubleshoot the backend? | [Development guide](development/guide.md), [test catalogue](../tests/README.md) |
| What is the default replay API? | [Replay contract](api/replay.md) |
| How do I provision and call the durable payment core? | [Core API and operations](api/core.md) |
| How do authenticated operators manage cases? | [Case API and domain](api/cases.md) |
| How do payment decisions become durable cases? | [Notifications and case linkage](runtime/notifications.md) |
| What are the payment retry, signing and dispatch rules? | [Mock payment contract](runtime/payments.md) |
| Which features, labels and dataset cutoffs are implemented? | [Features](data/features.md), [outcomes and datasets](data/outcomes.md) |
| How do case storage, signed audit and restore work? | [Case storage and recovery](database/cases.md) |
| What was measured for partitions and query plans? | [Database performance](database/performance.md) |
| How do I investigate failures or perform restore/PITR drills? | [Recovery](operations/recovery.md) |
| How are release signatures, rollback and readiness checked? | [Release operations](operations/releases.md) |
| What are the current trust boundaries and missing approvals? | [Security](security/boundaries.md), [current handoff](../Plan/HANDOFF.md) |
| What passed in the current cross-phase review? | [CR01–CR11 review](evidence/core-review-2026-12-18.md) |
| What passed for the earlier source? | [17 December evidence](evidence/verification-2026-12-17.md) |

## Navigation rules

- One current guide per subject. Add a section to that guide when behavior changes; create a new guide only for a distinct responsibility.
- Keep commands executable from the repository root. Use repository-relative links, and check them after moving a file.
- Keep dated evidence separate from current instructions. A historical PASS applies only to its recorded source and environment.
- Keep original phase IDs and acceptance decisions in Plan. Do not duplicate their checklists in runtime guides.
- Store generated logs, reports, keys and datasets under ignored artifacts, never in documentation. Documentation records references and non-sensitive conclusions.

## Consolidated guides

The previous 36 flat documentation files are consolidated into 18 topic guides. Their detailed procedures and evidence have been retained under named sections.

| Guide | Previous subjects |
|---|---|
| api/core.md | core-runtime, core-operations |
| api/cases.md | case-runtime, cases |
| data/outcomes.md | outcomes, datasets, evaluation-splits |
| database/operations.md | database-access, database-upgrades |
| database/performance.md | partition-evaluation, query-plans |
| database/cases.md | case-storage, case-audit, case-recovery |
| operations/recovery.md | failure-handling, process-recovery, restore-drill, pitr-drill, encrypted-backup-drill |
| operations/releases.md | releases, release-rollback, readiness, release-blockers |
| development/guide.md | development, hosted-ci, uat-coverage |

The other guides retain a single original subject. Internal links and source references use the new paths. Retained old release artifacts and their historical source digests are not rewritten or relabeled.
