# Packet31: private request, then original preparation

Continue `FRAUD01.POLICY01.TARGET_PREPARE` from source36a6bf5/WINDOWS71. Packet31 staging and config-file preflight already passed. Use the owner's existing app01 terminal and exact release below. This profile has no authenticated SSH session; no SSH retry, upload, extraction, Go/worker build or old verification is needed.

The first block creates only a **deliberately invalid private draft**, using the shipped template and existing exclusive publisher. It does not choose numbers, approve a policy, load keys, query a database, build an image or collect anything. Existing private directory/config/keys/ownership remain unchanged. Request and `.partial` files remain private evidence; never delete or overwrite an earlier draft/output to retry.

```bash
cd -- '/home/admin/lmps-sender-policy-af838a4d536b.TAr4ve' && sudo python3 -B - <<'PY'
import datetime
import importlib.util
import os
from pathlib import Path
import secrets

os.umask(0o077)
spec = importlib.util.spec_from_file_location('sender_private', Path.cwd() / 'sender-input.py')
helper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helper)
helper.require(os.name == 'posix' and os.geteuid() == 0, 'MANUAL_OWNER_SESSION_REQUIRED')
private = Path('/home/admin/fraud_observation/private')
suffix = secrets.token_hex(12)
request = 'policy-request-' + suffix + '.json'
policy = 'candidate-policy-' + suffix + '.json'
helper.require(not any((private / name).exists() or (private / name).is_symlink()
                       for name in (policy, policy + '.partial')), 'NEW_POLICY_BASENAME_REQUIRED')
helper.publish(private, request, (Path.cwd() / 'sender-policy-request.example.json').read_bytes())
print('PRIVATE_DRAFT_CREATED_OWNER_INPUT_REQUIRED_NOT_PREPARED')
print('REQUEST_PATH=' + str(private / request))
print('REQUEST_BASENAME=' + request)
print('NEW_POLICY_BASENAME=' + policy)
print('UTC_REFERENCE_ONLY=' + datetime.datetime.now(datetime.timezone.utc).isoformat())
PY
```

If this fails, stop and preserve all private files/partials. There is no automatic retry, overwrite, permission repair or cleanup. If it succeeds, use the **actual printed path**:

```bash
sudo test -f /home/admin/fraud_observation/private/ACTUAL_REQUEST_BASENAME.json && \
sudo test ! -L /home/admin/fraud_observation/private/ACTUAL_REQUEST_BASENAME.json && \
sudoedit /home/admin/fraud_observation/private/ACTUAL_REQUEST_BASENAME.json
```

Privately replace the template's version/reference, both invalid dates, empty member array and both null counts with the owner's explicit reviewed values. Keep the exact eight-field request schema. For this existing pilot use only still-approved BCEL membership, positive signed-int64 R002/60s and R014/300s counts, and current UTC validity no longer than24h or the source configuration's actual expiry. No default counts, calibration or production approval is supplied. Do not paste the request, numbers, keys, accounts or private source data into chat/Git. Core will validate the actual loaded mode/key-bound configuration and original policy contract; do not insert a configuration hash or override source/event-clock fields.

Only after that explicit owner edit, invoke the **original** companion with the two actual printed basenames:

```bash
(
  cd -- '/home/admin/lmps-sender-policy-af838a4d536b.TAr4ve' || exit 1
  if sudo bash ./prepare-sender-policy.sh ACTUAL_REQUEST_BASENAME.json ACTUAL_NEW_POLICY_BASENAME.json; then
    policy_prepare_exit=0
  else
    policy_prepare_exit=$?
  fi
  printf 'POLICY_PREPARE_EXIT_CODE=%s\n' "$policy_prepare_exit"
  exit "$policy_prepare_exit"
)
```

The original companion internally verifies its manifest, builds/checks the pinned Docker image, verifies UID10001 private access, invokes network-none/read-only Core preparation without DB credentials and exclusively publishes only the new policy inode. That target image/access/Core/private-publication path has **not** yet been reported successful. This is not a Go/static-worker or archive rebuild; do not run a separate build/repack or patch the verified packet to bypass the companion's guards. If the owner's no-build constraint also forbids this original companion image step, stop after the private edit and resolve that constraint before invoking it.

Return only the actual request/policy **basenames**, fixed completion/error marker, actual prepare exit code, publication state/hash/byte count and evidence-directory path printed by the companion. Do not return private request/policy contents or raw logs. On failure retain its real logs/partials and fixed error; do not auto-renew scope, relax permissions, supply default thresholds or clean up/retry.

After an actual successful `SENDER_POLICY_PREPARED_NO_COLLECTION_OR_ACTIVATION` result, the next gate is a **new explicitly approved source transaction/window request**. No fresh key/request filename has been supplied yet. Never silently reuse ordinal0/the old20 convenience events as a fresh pilot. Once current selection is approved and the new policy is prepared, the existing next action is:

```bash
cd -- '/home/admin/lmps-sender-policy-af838a4d536b.TAr4ve' && sudo bash ./run-sender-input.sh ACTUAL_APPROVED_FRESH_WINDOW_REQUEST_BASENAME.json ACTUAL_NEW_POLICY_BASENAME.json
```

Do not execute this last command before both gates pass. Record actual collector authentication/retained-query completeness, counts, policy comparison availability/burden, source snapshot and limitations. Candidate is not fraud, below-threshold is not no fraud, and fresh retained analysis is not a live daemon/full-history proof. Existing financial mapping, coverage, labels/calibration/capacity/custody and production gates remain open. Scoring/dispatch/blocking/productionReady remain false. No SQL/ledger/queue/receipt/service/role/lev/config/key mutation or new transport/Portal work.
