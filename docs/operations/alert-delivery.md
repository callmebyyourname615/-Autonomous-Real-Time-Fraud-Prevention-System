# Destination alert delivery (synthetic core only)

The case recovery uses the existing CREATE reason SIM-REVIEW-REQUESTED; alert context remains separate immutable evidence. Migration 017 introduces destination jobs; 018 repairs lease expiry and exact receipt replay, and supplies the runtime version witness. Apply both through the checksum-verified synthetic migration mechanism. Preserve 001–017 and their ledger rows. This lineage belongs to `fraud_sandbox`, never to the shared producer15 observation database. An earlier 001–016 AF01 report does not verify this path.

Fresh `scripts/core_ops.py provision` installs `cases.sql`, `case_alerts.sql` and `case_alerts_recovery.sql` in the separate `fraud_cases` database. Its restricted local-maintenance ledger records both normalized case extension/recovery SHA256 values in the same transaction. For an existing owned lab, stop all clients and use the existing signed-release `core_ops upgrade` workflow with its exact release/configuration witnesses and mandatory full-cluster encrypted backup. It commits the sandbox migrations/ledger first, then the case extensions/ledger, and retains the upgrade journal until both complete. If interrupted after either commit, repeat with `--recover` and the same witnesses/backup: exact recorded case bytes are accepted without replay. Case failure rolls back that transaction and leaves the journal fencing normal startup. Abort is refused after the sandbox commit. An already present case extension without its ledger is rejected for explicit baseline review; it is never silently adopted. Do not delete the journal, reset ledger rows, replay `cases.sql`, or apply this synthetic lineage to the shared observation database. Restoration uses the existing verified backup workflow and remains read-only.

Defaults remain disabled. To exercise delivery in a disposable lab, configure signed candidate rules and `score100Alerts=true`, keep financial policy OFF, set core `externalOutbox=true` and `alertDeliveries=true`, and enable worker `score100Alerts`, `alertDeliveries` and explicit `alertDeliveryMembers`. The latter must equal the configured case transport members and the unexpired SQL principal scope. Case service `alertNotices=true` enables its separate receipt endpoints. Identities, pinned loopback TLS and existing excluded payment/operator signing keys remain mandatory. No provider transport exists; WHATSAPP destinations cannot be enabled.

Use the existing offline operations owner with the exact current configuration SHA256; do not grant this function to the publisher, sink or payment writer. Example PowerShell command (replace the owned lab path and witnesses with actual values):

```powershell
python scripts/core_ops.py alert-delivery --root artifacts/core-owned-lab --configuration-sha256 $configurationSha256 --operation-id SIM-REGISTER-CASE-A --intent artifacts/register-case-a.json
```

Intent examples (English synthetic reason codes only):

```json
{"action":"REGISTER","member":"SIM-BANK-A","destination":"SIM-CASE-A","channel":"CASE","expectedRevision":0,"reason":"SIM-LOCAL-REVIEW"}
```

```json
{"action":"RESUME","member":"SIM-BANK-A","destination":"SIM-CASE-A","expectedRevision":0,"reason":"SIM-LOCAL-REVIEW"}
```

SCOPE requires `members`, an explicit `expiresAt` within the next day, the current scope `expectedRevision`, and `reason`. Register starts PAUSED at revision 0; PAUSE/RESUME increment destination revision. RETRY/CANCEL require `eventId`, member, destination and the exact current job revision. A retry is allowed only for definitive FAILED/QUARANTINED work below the retained attempt/expiry limits. UNKNOWN/SENDING work is lookup-only and cannot be requeued or cancelled as if failure were established. Repeat the same operation ID and identical intent after a lost reply; a changed intent conflicts. Do not invent a new operation ID to bypass an uncertain result. The CLI rejects restored/read-only labs, stale configuration, active clients, out-of-scope members and configured financial policy.

Register destinations before new decisions. Enqueue binds only destinations created no later than the original decision; registration never backfills historical alerts. Pausing prevents new send claims; an already authorized in-flight send can still finish. Lookup continues while paused so a lost reply can reconcile. Resume releases retained QUEUED work subject to its existing expiry; it does not reset attempts or create a new identity. Review the signed bounded inquiry before resuming a queue.

The send claim commits before transport. Process loss, timeout, unreadable/mismatched replies or ambiguous errors leave SENDING/UNKNOWN for status lookup after lease/backoff. NOT_FOUND cannot prove a delayed send will never arrive. An expired owner cannot finish; a successor owns a new revision. A committed DELIVERED receipt accepts only an exact reference/proof replay. The case service deduplicates by member/delivery and member/event/destination and retains immutable payload/signature evidence. A local receipt proves the synthetic case transaction, not WhatsApp/provider delivery or exactly-once external display.

Readiness requires migration 018 and case recovery v2, exact unexpired publisher member scope and permissions, existing sink/outbox permissions, and case `/api/readyz` plus `/api/sandbox/cases/alerts/readyz`. Scope expiry or permission/dependency loss returns 503. Stop/drain the independent worker before maintenance; retain outstanding claims and reconcile them after restart. Never reset lease, history or ACK state to make readiness pass.

Signed `POST /sandbox/alerts/deliveries` uses the existing member RSA-PSS signature over the literal JSON body (`X-SIM-Signature`) and the existing `AlertQuery`: member, fresh requestedAt, from and until (maximum 24 hours). The response is signed and contains at most 50 jobs, at most 20 history entries per job, with explicit truncation. Narrow the time window when truncated; no completeness claim is implied. Invalid input returns 400, absent/invalid signature 401 and disabled/incompatible storage 503. Separate case transport endpoints are signed POST `/api/sandbox/cases/alerts` and `/api/sandbox/cases/alerts/status`, with fresh actor/requestedAt and closed envelopes. Case responses use fixed codes INVALID_INPUT, SIGNATURE_REQUIRED, ACCESS_DENIED, CONFLICT or CASE_UNAVAILABLE. No payment payload or credentials are exposed in inquiry or logs.

Release builds generate the API production SBOM from the lockfile inside the isolated runtime staging directory. The staged runtime uses locked npm ci with lifecycle scripts disabled; no frontend installation is required. Signatures, complete file inventory, binary source provenance and archived API dependency versions remain verified by the existing release verifier.
