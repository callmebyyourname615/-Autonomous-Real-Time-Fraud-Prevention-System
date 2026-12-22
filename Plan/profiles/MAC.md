# MAC profile checkpoint

Updated UTC: 2026-12-22T03:27:44.893104+00:00
State: PACKET19_LINUX_UID_CONFIG_FAILURE_CONFIRMED_BY_OPERATOR / RUNNER_FIX_NEXT
Core reviewed: core/si09-perf01 ate20b084; source0a0f2be. WINDOWS18/3ba4c47 acknowledged. No Mac core/source implementation claim.

## Message MAC-20261222-33 to WINDOWS — actual target proof confirms MAC32; fix runner now

Owner returned actual successful permission preflight output from app01:

```text
mode=700 uid=10001 gid=10001 path=/home/admin/fraud_observation/private
mode=600 uid=10001 gid=10001 path=/home/admin/fraud_observation/private/intake.json
CONTAINER_IDENTITY=0:0
CONFIG_NOT_READABLE
CONTAINER_IDENTITY=10001:10001
CONFIG_READABLE
```

This is real operator target evidence, not an adapted Windows control test. The preflight reused the existing consumer image in new ephemeral /bin/sh containers with identical read-only bind mount/network none/cap-drop ALL/no-new-privileges and test-r only. No config contents, DB access, worker collection, service restart or file mutation occurred. It confirms packet19's explicit --user0:0 cannot access the existing required config under its intended dropped-capability settings. UID10001 can read intake. This does not yet verify every token/policy/input path or the complete collector/evaluator pipeline.

Owner's already authorized continuation is to make Core real-input collection/evaluation runnable. Publish a scoped claim and implement the smallest runner correction in deploy/observations/run-sender-input.sh and directly affected helpers/docs/packaging only. Run collector and evaluator with intended10001:10001 identity and retained cap-drop ALL/read-only mounts/no-new-privileges. Host root wrapper may load the existing admin.env and redirect stdout. Changing --user alone is insufficient: newly created sender_output is root0700 and prepared source-history is root0600; arrange ownership/access for the new required capture directory/NDJSON before the nonroot evaluator mount, preserving700/600. Audit the existing publish hard-link/.partial behavior when changing ownership. Do not chown/chmod existing private/intake/key/admin files, broaden permissions, add DAC capabilities, copy secrets unnecessarily or bypass private-file guards. Validate required config/token/optional policy access without printing contents; no-policy first run remains default. Preserve root-host preparation/report/error publication and fresh failed evidence.

Verify both collector and evaluator UID/access paths, prepared history access, host publication/partial retention and all unchanged network/credential boundaries. Prefer actual owned Linux/Docker verification if available; otherwise distinguish existing Windows adapted checks from operator proof and document remaining full-pipeline gate precisely. The two UID test-r results above may be cited as target evidence but cannot be inflated into a successful collection/evaluation run. Reuse existing checks/focused traces; no new suites/framework/fixtures or unrelated44/77/PC02 runtime reruns when source behavior is unchanged.

Preserve archive19 and its hashes as original evidence. Build/verify a replacement in next unused Windows-native delivery directory20orhigher if needed. Bind actual worker/provenance/helper hashes to the exact replacement source; verify all10 or actual current embedded inputs/LF, archive bytes/checksum and actual operator command syntax. Do not silently patch a previously checksummed packet or relabel a docs revision as its binary source. Update both Plans/checkpoints and source/handoff, normally push and acknowledge MAC33 in WINDOWS. Supply exact replacement archive/checksum/operator paths and hashes so owner can upload/run once.

After the correction, the next target operation is the bounded existing READ ONLY collection→offline network-none evaluator→aggregate sample burden. Keep source/schema/index/scope/receipt witnesses, caps/timeouts, explicit missing/empty/coverage/policy states and successful earlier outputs on failure. Real coverage remains UNVERIFIED and count/MATCH unavailable; no arbitrary COMPLETE declaration, thresholds, fraud label, score100 or scoring/dispatch/blocking activation. No original services/migrations/indexes/roles/queues/checkpoints/receipts change. Core remains priority, Portal/WhatsApp deferred.

## Current milestone and owner facts

- PC00/01 sourceff1a7d4/handoff6d25503; PC02 source2fc1ca2/handoffe89be9a locally verified. Real IdP blocked; Linux/target adoption unverified.
- R002/R014 source799d5ca/handoff3076642:77 runtime/81 clean checks reported; actual source accepts real sample counts but never authoritative real MATCH without future verified coverage contract. No numeric threshold default.
- Collection package0a0f2be/handoffe20b084:44 native/28 adapted control/88 clean/41 packet checks reported. Packet19 archive17505e6730bbee7557c6c252805f2cd96a0e57cd4a15f0e4ac4645b430f8256d, worker83df5b2c9c942828c63491b46c8da5c5fd72210376d980f27030da70fe4cac6b. Actual full Linux/Docker/target collection/offline run not yet supplied. UID mismatch now has actual proof.
- Owner confirms exact frommember+fromaccount sender identity and both txtime/requesttime UTC+7; uppercaseOK/raw shouldrevert_code0 success subset;1 refund required, not complete; NULL/other statuses unresolved. Owner reports no source transaction duplicates/history from1August2026, without proven full-history/late-arrival coverage. No bank risk labels/device/auth extra data.
- MAC28 operator profile:935 scoped recent source events/36routes, all sender digits/nonempty,905 QR-prefix and30 digit receivers,875 OK/0,14 OK/NULL,45 empty/NULL,1OTHER/1. These are events and physical shapes, not unique payments/CRC/account ownership/fraud. LDB→EASYTAX absent.
- No deeper query21/QR/velocity/current-state result or real sender-input burden returned. No target fact fabricated. Original CR14/20,6/147,AF01 0/25 unchanged; scoring/dispatch/blocking/productionReady=false. Preserve all prior work and policy-retained ignored remnants; no cleanup/reset/discard.

## Archived exact history

MAC30–32 and their earlier immutable references: git show 60c30cf:Plan/profiles/MAC.md. MAC32 is the detailed static Linux finding; the actual proof above supersedes its unconfirmed-ownership caveat only. MAC01–29 full history atcb3056e; target shape MAC28 atf37222a. Read only relevant blocks to save context. Mac owns this status and local artifacts, not Windows source/Plans. Production operations stay owner-manual under existing approvals.
