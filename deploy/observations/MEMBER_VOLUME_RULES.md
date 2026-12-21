# SI06 member volume rule inspection

Prerequisite: existing SI05 activity schema, permissions, current capture and runtime readiness. Use the existing finite configuration and server-only account key. No admin credentials, database migration or persistent-service replacement is required. This package provides the core one-shot evaluator; no scheduler, persisted decisions or automatic delivery is installed.

Transfer and verify the archive/checksum, extract into a new release directory, then verify `SHA256SUMS`. Run the packaged helper with the exact tool-image tag in its README:

```bash
sudo bash ./run-activity-rules.sh lmps-observation:volume-rules-RELEASE_TIMESTAMP
```

It builds the new short-lived tool image and invokes `inspect-activity-rules` with restricted runtime credentials and the private directory mounted read-only. With no explicitly named file the helper forces an empty rule-file variable, even if runtime.env contains a prior file selection. Expect `CHECKS_PASSED`, `evaluation.ruleSetState=NO_RULESET`, `evaluationComplete=false`, zero evaluated/matched rules and an empty results array. This verifies the scoped reader and disabled default; it does not mean that real rules were evaluated. Source writes, dispatch, account verification, scoring and production readiness remain false; score stays null.

When an actual reviewed threshold declaration is available, create it privately on the server (UID/GID10001, file0600 inside the existing0700 private directory). Do not send the file, secrets or actual customer identifiers through chat. Explicitly select only its basename:

```bash
sudo bash ./run-activity-rules.sh lmps-observation:volume-rules-RELEASE_TIMESTAMP reviewed-volume-rules.json
```

The helper rejects path traversal and does not modify runtime.env, intake.json, keys or database configuration. The CLI validates the private file's permissions and rejects symlinks. Each invocation has its own finite scoped read; no autorenew or background activation occurs. A DECLARED rule may produce MATCH, NO_MATCH or WARMING_UP. WARMING_UP suppresses the observed count and does not compare a partial window. MATCH remains a source-volume signal only; no notification or financial action follows.

Every field below is required. This is **synthetic documentation only**, not a production policy or suggested threshold. Replace the configuration with the exact synthetic configuration digest and choose valid finite dates for an isolated local check; the all-zero digest below is not an activation target.

```json
{
  "schemaVersion": "lmps-member-volume-rules-v1",
  "mode": "SYNTHETIC",
  "configuration": "0000000000000000000000000000000000000000000000000000000000000000",
  "version": "SIM-volume-v1",
  "evidenceRef": "SIM-local-review",
  "issuedAt": "2026-12-20T00:00:00Z",
  "expiresAt": "2026-12-20T01:00:00Z",
  "members": ["SIM-A"],
  "rules": [
    {"id":"SIM-out-1m","member":"SIM-A","direction":"OUTGOING","minutes":1,"minSourceRecords":"7"}
  ]
}
```

Exact scope/mode, valid dates, member subset, unique IDs/metrics and strict positive string thresholds are enforced. Evidence references are non-sensitive document/review identifiers and are not echoed. No production policy is included or inferred. Preserve existing ESlip sync/API/observer/preparation/archive services and all applied SQL. Existing scope expiry is unchanged and must still be active when the command runs.
