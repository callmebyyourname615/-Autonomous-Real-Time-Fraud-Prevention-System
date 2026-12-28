# app01 historical Core training

**Current complete delivery.** Use [the integrated Core upgrade](CORE_ALERT_UPGRADE.md) for the corrected worker/helper and one rollout. Numbered folders88–91 below describe historical exports. The serving baseline learner and isolated file-based candidate loop have different roles; neither proves confirmed fraud accuracy.

The helper uses the running worker's executable, private configuration and existing consumer database connection. It reads history through the existing `train-shadow-baseline` command, then trains the existing Isolation Forest through `train-ai-model`. This learns historical account behavior and anomalous patterns. Verified fraud accuracy still requires confirmed outcomes and a separate evaluation.

## Operator commands

Copy `train-core-history-app01-v3.sh` and its checksum companion to the Windows Desktop. In PowerShell run the upload, then enter app01.

```powershell
Set-Location C:\Users\Advice\Desktop
scp train-core-history-app01-v3.sh train-core-history-app01-v3.sh.sha256 admin@175.3.1.35:/home/admin/
ssh admin@175.3.1.35
```

On app01 verify the file and inspect prerequisites.

```bash
cd /home/admin
sha256sum -c train-core-history-app01-v3.sh.sha256
sudo bash /home/admin/train-core-history-app01-v3.sh --check --reader-prompt --days 7
```

The run automatically performs the permission probe when psql is installed. With an existing idle core-history-train shell, run the following directly. Enter the existing authorized database reader username and password at the hidden prompts. The endpoint and database come from the worker.

```bash
sudo bash /home/admin/train-core-history-app01-v3.sh --reader-prompt --days 7 --max-minutes 30
```

For a new terminal session only, use the following command.

```bash
sudo tmux new-session -s core-history-train 'bash /home/admin/train-core-history-app01-v3.sh --reader-prompt --days 7 --max-minutes 30; exec bash'
```

Detach with Ctrl+B then D. Reattach later with `sudo tmux attach-session -t core-history-train`. If that session already exists, attach and inspect it before starting another job. A process lock prevents concurrent runs of this helper.

## Inputs and scope

- Linux x86_64, root access to the root-owned tmux worker and proc files, Python 3.9+ and tmux.
- Exactly one live `shadow-worker` pane running `fraud-worker-linux-amd64` directly with absolute `-observation-config` and `-observation-action run-shadow-rules` arguments.
- The running worker supplies `LMPS_ENV=observation-shadow`, its existing database URL and member exclusions. The historical action receives the same database URL under its required `LMPS_OBSERVATION_ADMIN_DATABASE_URL` parameter. This retains the connection's existing database privileges. SELECT access to the policy binding and historical observations is required. The v2 helper can prompt for an existing authorized history reader through `--reader-prompt`. Credentials stay in child process environments and are absent from command arguments and operator output. Password punctuation is encoded automatically. When psql is available, a read-only metadata probe checks schema and table SELECT access before creating training artifacts. Without psql, worker errors remain the access check. Permission errors stop the run.
- The existing Core reads `fraud_ingest.observations` joined to `fraud_ingest.identity_observations` for the current configuration. Its SQL uses read-only transactions. The lookback filters ingestion time `observed_at`, starting N days before the scan. Coverage depends on records retained in that configuration and excludes unmatched identities.
- `--days` accepts 1–60. Begin with the default seven days. Review returned counts, storage and server load before increasing the window. The existing source label `HISTORICAL_PG_21D` is fixed text in the worker. Use the helper's requested lookback and measured counts to interpret the result.
- `--max-minutes` accepts 1–55, default 30, for the combined worker stages. It is a hard process time budget. Existing historical queries use pages of 25,000 and statement timeouts. Row volume and database load depend on the source and its indexes. Training reads through pages while new observations may arrive. A repeatable frozen dataset remains separate work.

## Outputs and interpretation

Each invocation creates a fresh root-only `/home/admin/lmps-core-history-<random>` directory. The helper overrides every baseline, merchant, feature and anomaly output path for the two selected actions. The active trainer and worker retain their own state paths.

The directory holds the copied executable, historical baseline, historical feature sample, merchant candidates, Isolation Forest artifact, summaries, private stdout/stderr logs and `run.json`. Worker process identity is checked before and after copying its executable, including when the old release working directory was deleted.

`CANDIDATE_READY_FOR_REVIEW` requires a nonempty baseline, at least 32 historical feature rows, matching saved summaries, a ready anomaly model and a matching model-content digest/version. The report gives requested lookback, trained transfer count, measured days covered, feature sample count, model training count and artifact hashes. Features are the existing deterministic historical 1% sample. Sample coverage and feature computation need evaluation before serving adoption.

`FAILED` means the run is incomplete or its artifacts failed verification. Retain the directory to inspect the private logs. A new attempt creates a new directory. Ctrl+C or timeout kills and waits for the child command. The process lock releases when the helper exits.

To inspect the report use the exact printed directory.

```bash
sudo cat /home/admin/lmps-core-history-REPLACE_WITH_PRINTED_SUFFIX/run.json
```

The helper's end state is a candidate for review. Serving adoption needs comparison with the active baseline, verified cases, feature parity and the existing release procedure. This helper contains only historical baseline and anomaly training actions. The approved operator run is the point where target history is accessed.

## Local verification

Bash parser and ShellCheck passed. Eight adapted Python control traces passed for success, empty baseline, child failure, mismatched digest, missing summary, preflight-only execution, exhausted budget and duplicate worker panes. One disposable executable trace exercised the real subprocess path successfully. These checks used temporary synthetic proc files and artifacts on macOS. Native Linux process discovery, source permissions, historical query load and actual model quality require the app01 run. The Windows master checklist was unavailable on this Mac.


## Folder 88 target failure and folder 89 correction

The owner reported `CORE_TRAIN_POLICY_UNAVAILABLE` in both baseline logs for `/home/admin/lmps-core-history-qoleedkk`. The original helper used the runtime consumer connection without verifying direct policy/table access. The serving worker obtains its binding through `shadow_get_binding`, whereas historical training directly selects the policy and observations tables. The reported code establishes that direct policy retrieval failed. It does not identify the exact database error or prove that the binding is missing.

The owner confirmed an existing database reader/DBA account is available. Folder 89 adds hidden credential prompts for that existing account, a metadata permission probe where psql exists, and sanitized worker error-code output. It also documents reuse of the existing `core-history-train` shell after the original command left it open. The helper uses existing privileges and performs read-only historical queries.

Seven focused correction traces passed for allowed permissions, missing permissions, connection failure, psql absence, prompted reader with punctuation in its password, invalid username and child error-code reporting. Native reader permissions and target success still require the owner run.


## Failed reader connection diagnosis

`HISTORY_READER_PERMISSION_PROBE_FAILED` means psql exited unsuccessfully. Authentication failure, a refused connection and missing schema can all lead here. The working helper now prints the PostgreSQL diagnostic with the entered password and connection URL removed, and uses psql `-w` to prevent a second prompt. Obtain this diagnostic before changing credentials or permissions. The operator's first folder89 failure has no underlying error text yet.


## Following an active run

Folder90 adds live console output and a single `progress.log` for subsequent runs. At startup the helper prints the exact follow command. Use a second SSH terminal.

```bash
sudo tail -n 30 -F /home/admin/lmps-core-history-REPLACE_WITH_PRINTED_SUFFIX/progress.log
```

The combined log includes UTC timestamps, stage start and exit codes, worker stderr progress and a heartbeat every ten seconds. Each heartbeat gives PID, elapsed and remaining seconds and the historical feature file size. Counts such as `trained_transfers` come from the worker itself. Elapsed time and observed days cannot establish a completion percentage without the eligible total. The combined log continues across baseline and anomaly training and records the final result or failure. Original per-stage stdout/stderr files remain available.

For the owner's already running v2 invocation, follow its existing stage files.

```bash
sudo tail -n 30 -F   /home/admin/lmps-core-history-kfwjaepz/train-shadow-baseline.stderr.log   /home/admin/lmps-core-history-kfwjaepz/train-shadow-baseline.stdout.json
```

Ctrl+C in this second terminal exits tail. The training command continues in its original terminal. The owner's screenshot confirms direct reader permission checks succeeded and baseline processing reached 4,512,266 transfers with six observed transaction days. Baseline completion, anomaly training completion and candidate readiness remain pending.

Local disposable subprocess traces verified heartbeat output, worker counters, two-stage log continuity, retained stdout/stderr files, diagnostic redaction, worker error codes and forced child cleanup on timeout. Bash parser and ShellCheck passed. No app01 process was replaced by these local edits.


## Continuous rounds

Use [the continuous training guide](APP01_CONTINUOUS_TRAINING.md) for folder91/v4 loop mode, its schedule, credential handling, storage checks and follow/stop commands.
