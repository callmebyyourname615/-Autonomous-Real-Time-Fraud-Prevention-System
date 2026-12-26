# Detailed Lao WhatsApp alerts — continuation handoff

Updated 26 December 2026. **Delivery 77 is running on app01. Core health and ALERT_ONLY checks passed.** The first live alert in the new WhatsApp format remains to be verified.

## Owner request and working source

The owner wants a detailed message separating the triggering transfer from account totals: amount, 60-minute counts/sums, bank counts, exact observed span, rule-specific explanations and member-bank review guidance, plus each observed round's time, amount, route and gap. Use observed facts; do not infer example values or call a risk signal confirmed fraud. Alerts remain advisory; score-based financial blocking stays disabled.

The implementation already exists in commit `5f6a3e0199b3e4b047b3b0fe99b5ee277812725f` on `core/mariadb-paged35`:

- `packages/observations/rules_wave2.go`: outgoing-round history.
- `packages/observations/core_alert_facts.go`: `S_ROUNDS`, `R_ROUNDS`, exact window spans and `BOT_*` cadence facts.
- `apps/fraud-api/src/portal/whatsapp-waha.ts`: detailed Lao message renderer.

This continuation did not rewrite that formatter, modify `apps/fraud-web/` or the companion Portal UI, migrate SQL, retrain models or activate payments. The Mac engineering worktree is `/private/tmp/lmps-mariadb-paged35`; `/Users/macbookpro/Documents/Security_project/LMPS_Secure/LMPS_Secure` is a separate older `main` worktree. An incoming profile should fetch/check out `core/mariadb-paged35`, not assume the older directory contains current deployed source.

## Immutable packets and actual verification

The owner's workflow is Mac Downloads -> Chrome Remote Desktop/Windows Desktop -> SCP to app01 -> manual server commands. Keep numbered packets unchanged:

| Folder | Meaning |
| --- | --- |
| `77` | Original application archive and checksum; already uploaded to app01 by the owner. |
| `78` | First operator helper. It failed before service stop; do not reuse it for the switch. |
| `79` | Corrective `deploy-whatsapp77-v2.sh`, checksum, README and local verification reports. No application rebuild. |

Archive: `lmps-portal-core-app01-5c5fd690459b.tar.gz`. SHA256: `bcde37d0d092bf49ab1ec93e52bb0976fc054fa696502f6b84c0ace932f80ad3`.

Local verification passed: archive hash, 153 internal checksums, safe regular archive entries, worker fact strings and actual packaged JavaScript rendering of the owner's supplied example (430,000 LAK transfer; 18,160,000 LAK total; ten supplied rounds; 495-second span; 55-second gaps). Legacy records without round facts did not invent those rounds or gaps. These values are owner-supplied examples, not independently verified bank history. Existing Go observation tests and fraud-api TypeScript checks passed earlier; no new permanent test suite was added.

## What actually happened on app01

The operator reported the following:

1. Helper 78 and application archive checksum checks passed. The helper then returned `ERROR: Unrecognized worker launcher; no service was stopped.` It did not reach the switch or final health acceptance.
2. A `display-message` diagnostic returned empty fields. Its derived `directory_exists=no` values were not proof of missing processes.
3. `tmux list-panes -a` provided usable metadata under tmux 3.4:

| Session | Pane / PID at observation | Current command | Working directory |
| --- | --- | --- | --- |
| `shadow-worker` | `%36` / `1166513` | `fraud-worker-linux-amd64` | `/home/admin/lmps-portal-core-app01-941aaf32043d (deleted)` |
| `portal-live` | `%43` / `1375854` | `node` | `/home/admin/lmps-portal-core-app01-d19ab2fab373` |
| `ai-trainer` | `%37` / `1166573` | `bash` | Same deleted cwd as worker. Preserve this session. |
| `cf-tunnel` | `%39` / `1196658` | `cloudflared` | `/home/admin`. Preserve this session. |

These pane IDs and PIDs are from before the switch. The old worker's deleted directory required the helper to save its running executable before replacing it.

4. The operator ran helper 79. The archive checksum passed, the helper saved the rollback executables and configuration, and the new release started. The final marker was `DELIVERY 77 RUNNING; Core health/ALERT_ONLY checks passed`. The result confirms startup and the health checks at rollout time.

   Release directory: `/home/admin/lmps-portal-core-app01-5c5fd690459b.deploy-v2.jlbEs1`.

   The helper printed this rollback command. Keep it available if a rollback is needed:

   ```bash
   sudo bash /home/admin/lmps-portal-core-app01-5c5fd690459b.deploy-v2.jlbEs1/.rollout/deploy-whatsapp77-v2.sh --rollback /home/admin/lmps-portal-core-app01-5c5fd690459b.deploy-v2.jlbEs1
   ```

## Corrective helper and its limits

Canonical source: [deploy/portal/deploy-whatsapp77-v2.sh](../deploy/portal/deploy-whatsapp77-v2.sh). Operator guide: [deploy/portal/README.md](../deploy/portal/README.md). Verification: [evidence/2026-12-26-whatsapp77-rollout.json](evidence/2026-12-26-whatsapp77-rollout.json).

The helper dynamically finds the two single-pane root tmux sessions using `list-panes`; validates the actual Linux executable/role and PID start time; and saves the running worker and Node executables from `/proc/PID/exe` before any stop. It copies existing Portal code/static assets, saves arguments and initial process environments, generates protected launchers and checks rollback binary/parser viability. A deleted worker cwd is supported; an unreadable binary/config, missing Portal assets, ambiguous pane, unsupported relative state paths, invalid environment or changed process fails before stopping services.

Snapshots live only inside a new root-owned 0700 release directory, with private environment files 0600. **Those environment files may contain credentials. Keep `.rollout/` private on app01; do not upload it, print it or commit it.** Shared live state is reused, not rolled back to an older content snapshot.

Only validated worker/Portal PIDs receive SIGTERM. The helper waits, removes only a dead target pane/session if necessary, and does not use broad `pkill`, force kill, `display-message`, or the deleted worker launcher path. It does not stop the trainer/tunnel or change gateway/SQL/cursor/rule policy. It preserves existing service environment and state paths while replacing the relevant code paths. Failure during the switch attempts the saved launchers and exits nonzero; an unresponsive process or failed recovery is reported as incomplete rather than claimed successful.

Bash parsing, ShellCheck, 12 command-control traces with local stubs and nine synthetic proc-file checks passed before deployment. The operator's app01 output confirms the live snapshot and successful startup checks. Sustained worker processing, live alert facts and WhatsApp receipt remain to be verified. The rollback command was saved and has not been run on app01.

## Verify the first live alert

1. Wait for a fresh eligible alert through the existing automation. Round history may need time to accumulate after startup. When more than ten rounds are available, the formatter shows the latest ten and reports the total.
2. Match the alert reference in the Portal and WhatsApp. Check the transfer amount, available 60-minute totals, rule explanations and bank guidance. When the alert contains per-round facts, compare the times, routes, amounts and gaps against the stored evidence.
3. Record a masked alert reference, the observation time and the verified fields in the handoff. Keep the original phase and production acceptance gates open until their own criteria are met.

Windows remote terminal/SSH/VPN setup was explicitly paused when the owner returned to this task. Prior checks showed Windows `sshd` stopped/manual and Windows Firewall disabled; no firewall, VPN connection or SSH key was changed. Do not resume that separate setup automatically. The authoritative Windows Plan was not accessible from this Mac and is not claimed updated.
