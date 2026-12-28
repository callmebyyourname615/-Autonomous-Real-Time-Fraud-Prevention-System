# Core alert and training upgrade

Owner direction on 27 December 2026 is to finish the independent Core alert work and deliver one package for one app01 rollout. Bank integration and bank outcome collection remain deferred. This closes the engineering items below; it does not complete the six-phase accuracy programme or establish a fraud detection percentage.

## Implemented scope

| Area | Result | Operational limit |
| --- | --- | --- |
| Historical feature parity | Historical scans evaluate each accepted event with the serving feature calculator before learning that event. Sampling follows state advancement. New method marker and excluded-row counts are recorded. | Regenerate legacy historical snapshots. The lookback filters observation ingestion time. |
| Recent training population | A bounded event-time selector merges live and historical files, deduplicates source identity and prefers serving snapshots. Model subsampling includes the newest endpoint. Graph and quality paths share selection and fail on corrupt input. | This is a recent retained feature window, not every payment ever processed. |
| Event order | Sort each claimed batch by event time; retain the original ingestion cursor. Excluded members cannot advance the event watermark. Regressions across batches/restarts enter an explicit deferred log instead of mutating rolling windows. | Deferred events require a separate replay review. They receive no live fraud verdict. Window state warms after restart. |
| Score fusion | Use the raw rule score before behavioral/model overlays. Omit unavailable anomaly, unpromoted supervised and unseeded graph sources from fusion. | Views can remain correlated. Existing weights and thresholds have no new real-case calibration. |
| Small final transfer | A005 considers existing 60-minute cumulative exposure as well as the triggering payment. | Existing LAK exposure threshold remains unchanged. |
| Episode escalation | Local and Redis identities agree for composites and critical rule escalation. A new restriction can escalate an earlier velocity episode; repeated restrictions still cool down. | Redis remains a bounded, fail-open cache. |
| Commit/retry integrity | Publish decision evidence after the authoritative cursor commit. Recover a pending audit only when its cursor committed. Set Redis cooldowns after commit. Skip baseline checkpoints containing uncommitted observations. | A crash can lose online updates since the preceding checkpoint and reset rolling windows. No exactly-once external delivery claim. |
| Inquiry alerts | Durable pending queue, independent identity/time, existing WAVE3 schema, unchanged transfer cursor, retry and idempotent alert/outbox insertion. No invented transfer amount or transaction link in WhatsApp. | Existing signal ingestion is used. No bank connector or new feed is activated. |
| Quality and recovery | Separate biased feature-store alert fraction from fresh same-configuration committed-batch population counters. Compare amount drift only using marked population samples. Surface failed backup/restore writes; validate expected backup type and loaded typed-model digest. | Latest committed batch is at most 200 scored rows. It is operational telemetry, not confirmed fraud accuracy. Old unmarked samples cannot establish population drift. |
| Explainable alert | Merge same-transaction/same-entity Wave2/Wave3 alerts and retain their rules. Flag conflicting facts. Authenticated, member-scoped decision endpoint includes all 66 catalog entries, missing sources, warm-up, scores and suppression state. Final training snapshots reflect both transfer evaluators. | The file contains the latest batch, not a permanent ledger of every decision. Inquiry-only and daily graph rules are not per-transfer checks. R030 explicitly lacks channel data. |

Live feature-write failure is logged, reported in `featureStoreState` and marks the worker degraded without undoing an already committed alert. A one-shot invocation reports failure. Baseline checkpoint failures are logged. Deferred-event logs rotate at 16 MiB with one retained predecessor; original observations remain in PostgreSQL.

`NO_MATCH` means the detector did not trigger for the available event and its preconditions. It does not prove complete history or a legitimate payment. `WARMING_UP`, `INSUFFICIENT_HISTORY`, `UNAVAILABLE`, `UNAVAILABLE_CHANNEL_DATA` and `NOT_APPLICABLE` are distinct. A matched rule takes precedence over these diagnostic states.

## Training without circular fraud claims

The existing online baseline continues learning accepted transactions after evaluation. The new automatic controller fits anomaly, graph and quality candidates from retained feature files every six hours after each attempt. It writes each cycle to a fresh private directory. It never replaces serving model files, changes policy or activates a candidate. Each stage has a 30-minute limit; the controller checks a 5-GiB free-space floor and retains its logs and outputs.

The older supervised routine uses entity feedback, restrictions, rule-derived positives and sampled assumed-normal negatives. Those are proxy targets, including when an account has been reviewed. It now uses one common event-time split and always remains a challenger. Reports identify `ENTITY_AND_RULE_PROXY`, `COMMON_EVENT_TIME_75_25` and `fraudAccuracyEstablished=false`. A diagnostic AUC is not a verified detection rate. Existing loaded legacy models remain explicitly unverified and their serving files are preserved by this rollout.

The synthetic `-core-training-replay` path supports independently specified outcomes, known-at cutoffs, chronological windows, case-overlap purging and equal daily review capacity with a versioned reference. It remains an offline experiment. Transaction-level labels, locked real holdout, approved calibration, promotion and real accuracy acceptance are pending. The bank workflow is still deferred.

For optional historical regeneration, the bundled `train-core-history-app01.sh` supports the existing hidden reader prompt, bounded lookback, follow logs, an exclusive controller lock and continuous rounds. It requires the corrected method markers. Its optional `--training-worker` and `--training-worker-sha256` allow an independently checksummed Linux executable without swapping a running worker. Existing folders88–91 are preserved historical exports.

## Actual app01 rollout

**28 December: installed through operations96.** The owner supplied actual output ending in `DEPLOY_STAGE running` and `CORE ALERT UPGRADE RUNNING`. All service-switch/readiness stages and root candidate-controller identity validation passed. The live release is `/home/admin/lmps-core-alerts.XP2fRq`; candidate state is `/home/admin/lmps_portal_state/core-candidates`. Independent Portal health is AVAILABLE/HIGH_RISK_ALERT_ONLY with the safety flags false. The first actual candidate cycle completed all three actions with exitCode0 and CANDIDATES_READY_FOR_REVIEW. Aggregate review shows14364 ML training rows,750454 graph nodes/742317 edges/209 risk seeds and0 eligible historical population-reference rows. Drift remains unavailable and supervised is proxy-only; no accuracy or adoption is established. Historical input availability/method and WhatsApp receipt remain to verify. See [current handoff](HANDOFF.md) and [actual rollout evidence](evidence/2026-12-28-delivery92-rollout-progress.json).

The unchanged Core92 archive was used with recorded operations94 trainer-hold and operations96 private-logging corrections. Operations95 had already explicitly renewed the same-member/key observation scope through2027-01-04T03:40:11.090011Z;96 did not renew it again. Old observation rows and checkpoints remain retained. Queries/training history remain configuration-scoped; do not claim automatic visibility of old-scope seven-day history.

The original95 installer attempt failed after holding the legacy trainer and successfully rolled back. Its exact failure was not recorded, and successful96 does not identify that cause. Preserve all prior packages/failed releases and protected records. Do not rerun the original archive installer, cancelled-sudo recovery94 or renewal95 now that the controlled installation succeeded. Existing gateway, tunnel, source container images, policies, owner frontend and serving model files were preserved.

The installer holds only the verified idle legacy trainer sleep child, retaining its waiting Bash and exact identities for rollback. Its original process snapshot/health guards and rollback remain in force. The new independent controller generates candidates; it does not activate them. Keep the held legacy session. A reboot invalidates its process-memory rollback path; no new reboot persistence or lease-renewal automation was installed.

Follow the candidate controller using the exact directory printed by the installer, normally:

```bash
sudo tail -n 30 -F /home/admin/lmps_portal_state/core-candidates/progress.log
sudo cat /home/admin/lmps_portal_state/core-candidates/status.json
sudo tmux capture-pane -pt core-candidate-trainer -S -40
```

A `STOP` marker in that controller directory finishes the current cycle then stops. SIGTERM interrupts, terminates/reaps its active child and records interruption. Candidate outputs accumulate for operator retention review. To roll back use the exact command printed during installation, which has this shape:

```bash
sudo bash /home/admin/lmps-core-alerts.REPLACE/install-core-alerts.sh --rollback /home/admin/lmps-core-alerts.REPLACE
```

Post-start health checks establish the existing alert-only safety envelope and live sessions. They cannot establish target throughput, new evidence completeness, candidate quality or a provider receipt. Existing enabled WhatsApp automation can resume normal sends when the Portal restarts. Provider delivery around an interrupted request retains the prior delivery-uncertainty limitation.

## Decision API

`GET /api/portal/v1/training/decisions` requires an existing Portal session. Missing/expired sessions return the existing 401 session errors. The response uses `lmps-core-decisions-v1`, filters records to either member endpoint in the actor's scope and excludes global population counters. Unreadable/malformed/oversized evidence returns `state=UNAVAILABLE` with no records. Available evidence carries `fresh`, `generatedAtUtc`, model versions and records. Freshness is a two-minute observation, not a delivery SLA. Existing local browser-persona authentication remains a development mechanism; real identity integration is still an acceptance gap.

`GET /api/portal/v1/training/quality` retains its existing fields and adds explicit proxy-metric provenance. A rollback is protected only when a fresh matching-configuration serving record acknowledges the restored model digests. Otherwise it remains `ROLLBACK_RESTORED_PENDING_RELOAD`; failed restores never become successful status.

## Verification and remaining target work

Native macOS loopback PostgreSQL and Redis traces exercised the actual worker loop, original unchanged `shadow_commit_batch` and outbox constraints. Fixture status/actor/claim functions and synthetic configuration were explicitly adapted; they do not certify production permissions. Checks covered ordering, exclusion, late-event retention, inquiry independence/replay/retry, cursor preservation, audit recovery, commit failure, no premature Redis cooldown or baseline checkpoint, feature capture failure, escalation, fusion, exposure and backup/loaded-model recovery.

Actual standalone Node HTTP and message traces covered session rejection, member scoping, safety/freshness, malformed evidence, rollback acknowledgement, the supplied ten-round transfer example, inquiry references and conflicting facts. A native executable trace completed all three isolated candidate stages and terminated/reaped an active child on controller interruption. Linux proc/tmux snapshot and trainer-hold behavior were checked with explicitly adapted fixtures. Actual app01 Linux installation and startup checks subsequently passed through operations96, as recorded above. First candidate cycle exits are now verified; its aggregate input/quality report review, target resource impact and WhatsApp receipt remain operator checks. The earlier local implementation traces did not access real source or connected services.

Existing Go observations/worker checks, relevant vet/build, backend TypeScript compilation, Bash/ShellCheck, syntax and whitespace checks are recorded in [the release evidence](evidence/2026-12-27-core-alert-upgrade.json). No permanent test suite or fixture was added. Repository master progress remains 6/147 tasks, 0/49 subphases and 0/12 phases. The authoritative Windows checklist was unavailable from this Mac.
