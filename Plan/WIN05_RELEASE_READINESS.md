# WIN-05: coherent Core alert upgrade readiness

**Target checkpoint, 31 December 2026:** Delivery 35 is running on app01. The operator observed `CORE_UPGRADE_VERIFIED` and verified Portal health in `HIGH_RISK_ALERT_ONLY` mode with blocking disabled. The first deployed candidate cycle and genuine WhatsApp receipt are the next checks. [Operational handoff](HANDOFF.md#delivery-35-on-app01--31-december-2026)

**Accepted engineering checkpoint, 30 December 2026:** source414e0deb72aa214fb4b0f53bca436e028692b16a has green hosted Ubuntu/Windows and full native Windows normal-clone development/audit checks. Native Windows delivery35 is verified; all17 reported payload hashes match independent Mac source/build output. The authoritative native Plan checkpoint preserved its complete original prefix and6/147,0/49,0/12. Both task branches/packet remain stable. Actual target preflight/deployment, capacity/provider receipt and fraud accuracy remain open. See [review evidence](evidence/2026-12-30-win05-readiness-review.json).

Owner continuation,29 December2026. Mac coordinates/reviews; the same two Windows profiles implement disjoint scopes from the exact Issue1 base. Read AGENTS, this brief and current Plan/HANDOFF. WIN01–04 source is accepted, not deployed. No target action or main merge is assigned.

## WINDOWS_A — CI repair

Branch `agent/windows-a-release-checks`. Inspect failed hosted Sandbox checks52434650237/52434645139. Both currently stop at gofmt in packages/observations/rules_wave1_backtest.go, rules_wave2_backtest.go, rules_wave3.go, rules_wave3_backtest.go and packages/sandbox/case_alert.go. Apply formatting without semantic changes, then run the existing relevant full checks to expose later blockers. Fix actual stale build/check inventory defects minimally; preserve immutable SQL and all validation. An earlier migration-count mismatch12/18 is a lead, not a diagnosis. Own these five Go files and necessary existing scripts/dev.py, scripts/release.py, tests/integration/migrations.py check repairs only. Request a precise additional file claim if needed. Never skip/disable/reduce CI, security or migration checks, relax expectations blindly, or add/expand suites/fixtures. Use disposable traces. Report exact tools/check results and any environmental limits. Do not edit B's files, workflow pins, frontend or shared Plan. Push source and post READY_FOR_REVIEW; coordinator checks hosted CI on the combined head.

## WINDOWS_B — repeatable package and upgrade of an existing Core92 installation

Branch `agent/windows-b-core-release`. Own deploy/core-alerts/ and a focused scripts/build-core-alerts.py if no existing applicable packager is found. Reuse the corrected current installer/process identity/rollback patterns (operations96 already incorporated); preserve historical recovery scripts/patches and previous bundles. Generic scripts/release.py is a separate signed synthetic Sandbox release, not permission to bypass provenance.

Current installer only handles first installation: it rejects existing core-candidate-trainer and expects an idle unheld ai-trainer. Last actual app01 has both an active candidate controller and held legacy trainer under Core92. Implement a guarded explicit upgrade path for that state, without a parallel deployment framework. Preflight must identify exact root worker/portal/controller processes, valid scope/config and serving inputs, current private state/checkpoint paths and safe health; snapshot old executables/backend/controller/arguments/environment and verify recoverability before any stop. Retain the already held legacy trainer and old rollback journal; do not resume/re-hold it or start another trainer. Refuse busy in-flight candidate work or wait with a bound; don't kill a cycle or race the shared state lock. Check target tool versions/disk/config lease/model paths and fail clearly before mutation. Preflight can create private verification snapshots but must not signal/restart services, change data/policy/config or contact the notification provider.

Apply and rollback must use identity checks and stop only verified processes. Candidate operations/state/settings must be preserved; failure restores all three prior launchers and exact previous configuration without releasing the legacy hold. Preserve serving models, existing frontend/infra, source images, gateway/tunnel, pending messages/idempotency and safety flags. No policy/threshold/cooldown/cursor/grant/schema changes, automatic activation, renewal or recovery replay. Existing enabled notifications may resume naturally when Portal restarts; never send a test message. Repeated/partial failure, cancellation, stale identity, missing/changed inputs, refused busy controller and explicit rollback need focused disposable runtime evidence. Claims about real Linux/app01 remain unverified unless actually observed; source work does not authorize target execution.

Create a repeatable coherent source-bound Linux amd64 worker/backend/candidate/replay operations packet, with exact source commit, artifact inventory/hashes, archive checksum companion and concise check/apply/follow/rollback commands. Compile accepted source; no stale binaries/retagged artifacts. Exclude frontend, infra/policy replacements, credentials, models, private state and raw inputs. Preserve Node runtime dependencies and launch entrypoint compatibility. Detect dirty/mixed source and unexpected/missing payloads. Verify a fresh extracted packet and executable/backend/controller compatibility. Windows delivery must be new under Desktop/LMPS-deliveries/<next unused>/, never overwrite. Initially build/rehearse your pinned source in a disposable location; final packet must be rebuilt from the Mac-integrated A+B accepted exact commit after coordinator review, not your pre-integration branch. Record actual packet path/checksum then; no upload/deploy yet. If existing Windows packet tooling is useful, inspect/reuse it without copying private inputs into GitHub.

## Coordination and acceptance

Post ACK on Issue1 immediately with exact base/branch/file claims. Protect unrelated dirty work and accepted task refs; isolated worktrees. Source/aggregates/fixed error codes only in public GitHub; no environment/process logs, configurations, raw records, models or credentials. Read native C:/Users/Advice/Desktop/Plan; shared Plan belongs to Mac, native HANDOFF checkpoint is A-only after acceptance. No new automated suites/fixtures; use existing checks and disposable synthetic traces outside source. Post actual READY SHA/checks/limits and hold. Mac reviews combined source, native behavior and hosted checks, then requests the final Windows packet and records concrete remaining operator steps. Engineering acceptance never changes6/147,0/49,0/12 or establishes real fraud accuracy. Historical reference0, finite scope and unverified target capacity/provider receipt remain explicit.

## Historical initial-review follow-ups —30 December2026

Neither initial submission is accepted. Read Issue1 comments8212347874 and8212395439 for exact corrective claims; see evidence/2026-12-30-win05-readiness-review.json. A additionally owns payment.go/control.go for the reproduced transaction-locking problem, existing query_plans.py/restore.py/pitr.py payload maintenance only, plus narrowly scoped .gitleaks.toml and explicit config-loading security.py companion from8179349205/8179397585. This supersedes the earlier temporary scanner-config hold only for seven independently verified exact benign metadata lines; preserve default rules and real negative detection. No whole-file/commit/rule exclusions or history rewriting. B must prove successive upgrades/legacy hold retention, actual rollback source recovery and supported target Node runtime. Preserve all prior scopes and evidence limits. The owner explicitly requested waiting while using the Windows screen; remote input must remain paused until fresh readiness. GitHub assignment publication is not proof that either profile has started a follow-up.


## Verified packet operator handoff

| Field | Accepted value |
| --- | --- |
| Source | `414e0deb72aa214fb4b0f53bca436e028692b16a` |
| Windows delivery | `C:/Users/Advice/Desktop/LMPS-deliveries/35` |
| Archive | `lmps-core-alerts-414e0deb72aa.tar.gz` |
| Companion | `lmps-core-alerts-414e0deb72aa.tar.gz.sha256` |
| Archive bytes | `5054240` |
| SHA-256 | `762e02fb17be2b3503ce72dcce9dd3f42fd6154c48ca8610d9db0cd4bb808764` |
| Payload | `17` code artifacts, `REVIEWED_DELIVERY`, `linux/amd64` |

These are prepared operator commands. This source task did not upload or execute them on app01. Keep the original releases, hold journal, private state, keys/configuration, serving inputs and assets required by [OPERATE.md](../deploy/core-alerts/OPERATE.md). Current target tool versions, scope lease, idle controller and capacity still require preflight evidence.

For an owner-requested transfer, run in local Windows PowerShell:

```powershell
$lmpsDelivery = Join-Path $env:USERPROFILE 'Desktop\LMPS-deliveries\35'
scp "$lmpsDelivery\lmps-core-alerts-414e0deb72aa.tar.gz" "$lmpsDelivery\lmps-core-alerts-414e0deb72aa.tar.gz.sha256" admin@175.3.1.35:/home/admin/
```

For the requested target preflight, run in the app01 shell. The block stops on an error and creates a new private extraction. The final check can save private rollback snapshots while keeping the current services running.

```bash
bash <<'EOF'
set -euo pipefail
cd /home/admin
lmps_archive=lmps-core-alerts-414e0deb72aa.tar.gz
sha256sum -c "$lmps_archive.sha256"
umask 077
lmps_review_dir="$(mktemp -d /home/admin/lmps-core-review.XXXXXX)"
tar -xzf "$lmps_archive" -C "$lmps_review_dir"
cd "$lmps_review_dir"
sha256sum -c SHA256SUMS
python3 -I -c 'import json; d=json.load(open("release.json")); assert (d["sourceCommit"], d["purpose"]) == ("414e0deb72aa214fb4b0f53bca436e028692b16a", "REVIEWED_DELIVERY")'
bash ./install-core-alerts.sh --verify-packet
printf 'Verified extraction directory: %s\n' "$lmps_review_dir"
sudo bash ./install-core-alerts.sh --upgrade-check
EOF
```

Retain the printed extraction and `UPGRADE_RECORD` paths. Review the actual preflight result before an operator launch decision. An authorized apply uses `sudo bash ./install-core-alerts.sh --upgrade` from that verified extraction and repeats preflight. Follow its printed record with `sudo tail -F "<UPGRADE_RECORD>/progress.log"`. Use the exact `--upgrade-rollback` command printed by that apply for its installed release; the controller must be idle for rollback. Keep the private journal/environment snapshots on app01 and report concise error codes.

Engineering checks and synthetic compatibility do not establish real fraud accuracy, target capacity or WhatsApp receipt. Earlier WSL timing/503 failures and original-log/source-measurement limitations remain in the review evidence. The native Plan checkpoint preserved its original prefix and unchanged master acceptance. Original member/UAT/phase approval and live model adoption remain separate.
