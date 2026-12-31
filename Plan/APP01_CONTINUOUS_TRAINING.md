# Continuous historical Core training on app01

**Current complete delivery.** Use [the integrated Core upgrade](CORE_ALERT_UPGRADE.md) for the corrected worker/helper and one rollout. Numbered folders88–91 below describe historical exports. The serving baseline learner and isolated file-based candidate loop have different roles; neither proves confirmed fraud accuracy.

The v4 helper repeats the existing historical baseline and Isolation Forest training in isolated run directories. It uses a sliding seven-day lookback and waits six hours after each finished attempt. Each round reads the currently retained observations again, including newly arrived data. Adjust the lookback with `--days 1..60` and the delay with `--interval-hours 1..168`.

The default interval and lookback are operator starting settings. Verified-case evaluation and the existing release procedure determine whether a trained candidate improves serving. Repeated fitting alone cannot establish precision, recall or avoided loss.

## Upload

Copy the script and checksum from Mac folder91 to the Windows Desktop, then upload.

```powershell
Set-Location C:\Users\Advice\Desktop
scp train-core-history-app01-v4.sh train-core-history-app01-v4.sh.sha256 admin@175.3.1.35:/home/admin/
ssh admin@175.3.1.35
```

On app01 verify the checksum.

```bash
cd /home/admin
sha256sum -c train-core-history-app01-v4.sh.sha256
```

## Start

Start the loop after the existing single history job has finished. The shared process lock reports `ANOTHER_HISTORY_TRAINING_RUN_IS_ACTIVE` if that job is still running.

```bash
sudo tmux new-session -s core-history-loop   'bash /home/admin/train-core-history-app01-v4.sh --reader-prompt --loop --days 7 --interval-hours 6 --max-minutes 30 --min-free-gib 5; exec bash'
```

Enter the authorized PostgreSQL username `lev` and its password once at the hidden prompts. The credentials remain in process memory and child environments. Restarting the process requires entering them again. tmux keeps the loop alive across SSH disconnections. Machine reboot or terminating tmux requires an operator restart.

Detach using Ctrl+B then D. Reattach using `sudo tmux attach-session -t core-history-loop`. An existing session can be reattached for inspection.

## Follow

The loop prints its root-only directory, similar to `/home/admin/lmps-core-training-loop-<suffix>`, and the exact follow command.

```bash
sudo tail -n 30 -F /home/admin/lmps-core-training-loop-REPLACE_WITH_PRINTED_SUFFIX/progress.log
```

The combined log covers every run and both training stages. Active-stage heartbeats appear every ten seconds with elapsed/remaining seconds, PID and historical feature bytes. Worker transfer counters are included when emitted. Every completed candidate records trained transfer count, days covered, historical feature rows and model training rows. A baseline count describes the scanned window, including data used in earlier rounds.

The controller's `status.json` records RUNNING, WAITING or STOPPED, the latest exit code/run directory and the next due time while waiting. `cycles.jsonl` records each attempt. Each round also retains its own `run.json`, original stdout/stderr, baseline, feature sample, merchant candidates, anomaly model and summaries.

## Stop and recovery

To finish the active round and stop before the next one, create the printed STOP marker.

```bash
sudo touch /home/admin/lmps-core-training-loop-REPLACE_WITH_PRINTED_SUFFIX/STOP
```

During a waiting period the marker is checked at most every 30 seconds. Ctrl+C or SIGTERM interrupts immediately and kills/reaps the active child before exit. A restart creates a new controller directory and asks for credentials again. Historical folders remain available.

At the start of every cycle the loop rediscovers the current worker, rechecks configuration/connection scope and verifies the reader through the available permission probe. Endpoint changes stop that attempt. Failed rounds retain their evidence and retry after the configured delay. An interrupted round ends the loop.

Each round retains the configured hard runtime budget, default 30 minutes. Available disk space is checked before creating its output directory and during active worker monitoring. The default floor is 5 GiB. Low space prevents a new round or interrupts an active one, then the loop waits before trying again. Stored artifacts accumulate, so operators must review storage usage and retain or remove historical candidates according to their retention needs.

## Serving boundary and prerequisites

The loop produces candidates for review in separate paths. The existing live worker and ai-trainer use their existing files. Candidate validation, confirmed-outcome comparison and serving adoption remain separate plan requirements.

Use the [historical helper guide](APP01_HISTORY_TRAINING.md) for the database schema, permissions, deterministic feature sample, statement/page limits and source coverage. Credentials must have the existing direct policy/history SELECT privileges. A seven-day filter applies to observation ingestion time for the current configuration. Actual history availability and the captured feature semantics determine what each round can learn.

## Verification

Local disposable executable traces passed for single-run candidate creation, failed-run preservation and a low-space failure before artifact creation. Adapted scheduler traces passed for retry after failure, graceful stop during waiting/after a cycle, interrupted cycle, credential reuse, endpoint-change rejection and cycle journaling. An active disposable child was killed/reaped when the disk-space guard fired. Bash parser, ShellCheck, Python CLI parsing and whitespace checks passed.

The owner's earlier target output confirms the seven-day baseline processed 5,075,779 transfers and created 50,919 feature snapshots. Final candidate status for that job and native Linux continuous-loop behavior remain unverified. Master acceptance counts remain unchanged.
