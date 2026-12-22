# R002/R014 private collection to offline burden

This manually operated package captures real-source-shaped input for the existing standalone sender evaluator. Core fraud-pattern detection is the priority. Portal, WhatsApp, scoring, dispatch, blocking, service replacement and production activation remain deferred. A source push or verified packet does not mean the target has run it.

## What runs

The exact packaged worker adds `collect-sender-input` and retains `evaluate-sender-frequency`. Collection uses the approved existing owner connection/configuration, one repeatable-read READ ONLY snapshot,5s statements/1s locks/6s handler, and original producer15/intake1/typed2/scope/key/index/trigger witnesses. It validates the expected source owner, primary/database identity and existing event/source-key indexes; it does not install an index, grant a role or invoke intake/claim/ACK/checkpoint recovery.

Selection is explicit: read the newest1000 global event IDs plus one overflow sentinel, then filter approved member pairs, one approved sender member, observed interval and txtime event interval. At most1000 selected revisions/16MiB and100 distinct requested source-key targets are retained. Requested smaller revision/target caps have separate exclusions. Event-ID order is a deterministic cohort selector, not a commit-time or full-history guarantee. An unrelated global prefix can contain no approved sender records; that means unavailable input, not an empty sender history.

The owner selects all request fields using `infra/sender-capture-request.example.json`: actual approved senderMember, observedFrom<observedTo (at most1h), eventFrom<eventTo (1s–90days), eventTo<=observedTo<=capture snapshot, and explicit revision/target limits. All times are RFC3339 instants. Collection converts UTC event bounds to source txtime wall components using the owner-confirmed UTC+7 clock. No preparation/receipt/catch-up clock substitutes for event time. The source key's sourceTxTime remains its existing UTC-tagged wall-component carrier.

Raw retained revisions keep the authentic source keys, payloads and observed_at. Known receipt presence is checked against the original source digest/identity metadata and ACK; a present inconsistent receipt fails collection. Missing current-configuration receipts remain counted gaps. Receipt state/accepted-at is read at capture time and is not proof of historical ACK/knowledge at the earlier observedTo cutoff. The report distinguishes accepted-after-cutoff, missing current-scope receipt and ACK-without-current-scope-receipt; the latter need not imply missing receipts in every other configuration.

The collector emits a **private** capture with actual DB snapshot/instance, schema/index witnesses, selection/exclusion counts, source/receipt frontiers, NDJSON record digest and provenance digest. Existing NDJSON/query contracts are generated with exact configuration/input digests, actual observation cutoff and deterministic distinct source-key targets. The NDJSON trainingEnd midpoint only satisfies the existing closed header contract; no training/holdout analysis is performed or claimed. Coverage is always UNVERIFIED.

`sender-input.py prepare` validates the capture/hash chain and publishes private source-history.ndjson/sender-query.json without overwriting files. The runner then starts the **same verified worker** with network none, read-only mounts and no DB env-file/credential selection. It calls the existing evaluator, not a second detector. `sender-input.py summarize` validates the evaluator's input/provenance/configuration/gates and produces aggregate sample-count distributions, observed count cut points for review, configured candidate comparisons, missing-input states and coverage exclusions. It prints no account/QR/payload/source-key/token values.

No policy is selected by default. First run measures features. To compare an owner-selected candidate, supply an already reviewed private policy with actual explicit positive thresholds and all existing version/configuration/member/clock/expiry bindings. The package never generates production limits. Observed count cut points are descriptive choices for review, not calibrated thresholds or recommendations. Real authoritative counts/MATCH, accuracy, false-positive rate and recall remain null/unavailable; no score100, fraud label or automatic action is implied.

## Manual operator run

Independently verify the archive's actual outer checksum and all internal SHA256SUMS. Preserve old packets and failed evidence. Packet metadata pins the exact source commit, worker digest and image name. It includes the actual clean-source Linux ELF/provenance/source bindings; no docs-only revision is relabeled as worker provenance. The runner verifies the worker inside the newly built one-shot image before any private configuration is mounted. Linux/Docker/target runtime is unverified until an actual operator run returns evidence.

Use the existing `/home/admin/fraud_observation/admin.env` and private/intake.json/token files with their original scope/expiry/permissions. Place the reviewed request JSON (and optional explicitly selected policy JSON) in that private0700 directory as regular nonsymlink0600 files. Do not print credentials or copy raw customer data into this packet/Git. The optional LMPS_SENDER_OPERATOR_ROOT selects an explicitly approved existing operator directory for other owned environments; the default is the original location. It is resolved before fresh evidence is created.

```sh
# Only after independent packet/request/access review; original services remain running unchanged.
sudo bash ./run-sender-input.sh sender-request.json
# Optional subsequent owner-selected candidate, never an automatic default:
# sudo bash ./run-sender-input.sh sender-request.json sender-policy.json
```

The runner creates a new0700 sender-input-evidence.XXXXXX directory. Raw captures, keys/accounts/QR, prepared inputs, evaluator tokens and stderr remain private on-server. Only the validated aggregate report and evidence path are printed. Collection has network host solely for the existing loopback DB; evaluation has network none, no inherited admin/source/query database environment and no writable source/capture mounts. Containers are ephemeral one-shots; managed containers/services, migrations, roles, queues, leases and receipts are never modified.

Each command's .partial/.stderr is retained on failure, along with completed earlier results. No partial is promoted to complete after nonzero exit. Empty captures retain collection-summary.json with NO_TARGETS_UNAVAILABLE and exit3 before the zero-target evaluator; they are not no-fraud findings. Evaluator/report binding or activation-gate mismatch prevents publication of summary.json. Reruns create new evidence directories; do not delete failed captures or raise deadlines/limits to pass. Resolve the specific approved input/permission/witness/dependency issue, then repeat a bounded read.

## Remaining real coverage integration contract

The present package deliberately cannot assert complete real coverage. A future verifier must consume independently collected evidence tied to a single scoped as-of meaning, not an operator COMPLETE flag. Proposed required contract `lmps-sender-window-evidence-v1` is **not accepted/implemented by the evaluator**. It must bind:

| Required evidence | Meaning / rejection criteria |
|---|---|
| Configuration, mode, sender namespace/token-key version, exact private sender binding, selected current source key | Same approved sender identity as the evaluator; reject missing/mismatched/expired scope, receiver aliases or numeric account normalization. |
| Clock version, event start/end, decision knowledge cutoff K, source DB instance/snapshot and extraction/provenance hashes | Explicit txtime UTC+7 and half-open window/current-once semantics; reject future knowledge, source-clock contradictions, current-projection hindsight or mixed snapshots. |
| Reviewed bounded sender/event-window access path and actual plan/index witnesses | Must enumerate all relevant source keys/revisions through K for the pilot scope, not a latest global prefix. Reject cap/sentinel overflow, unexamined partitions, unsupported filters or a primary scan without reviewed budget. |
| Retention/partition/archive inventory, overlaps/gaps, source capture continuity and reconciliation boundary | Source transactions and revisions must remain provable over the complete window. An owner history start date, table existence or empty sample is insufficient. |
| Correction/late-arrival watermark and scoped as-of revision manifest | Latest unambiguous revision of every relevant key known<=K; deduplicate source revisions/current once. Reject unresolved ambiguity, unbounded lateness, missing revision history or hindsight substitution. |
| Receipt/source digest/typed identity/atomic ACK evidence with knowledge basis | Existing receipts and guards must match exact source/configuration; current ACK flags/accepted timestamps alone cannot prove historical visibility at K. No replay/reset/receipt rewrite may manufacture this evidence. |
| Actual completeness decision and reasons derived by the verifier | Reject incomplete/warming/expired/mismatched evidence; policy readiness remains a separate requirement. Never accept declaration-only completeness, synthetic complete assertions in real mode, or empty-as-zero. |

The smallest next measurement is one approved sender and one300s pilot window, with an independently reviewed source-window/index/retention/late-arrival/receipt evidence path and an actual bounded overflow check. The current verified indexes bound event/source-key reads; they do not establish a complete sender-event lookup. Existing receipt/entity history may help only when its event/knowledge coverage is proven. If this cannot be established within current bounds, retain the specific missing query/index/capture prerequisite for DBA/owner review; do not widen the writer scan or install an index automatically.

## Verification boundaries

See latest Plan/HANDOFF/evidence for actual native PostgreSQL collector → existing evaluator → Python report traces, denial/recovery/nonmutation, exact source/ELF/checksum/packet verification and runner failure-control checks. Windows native setup preserves the original Go/Python POSIX private-file rejection. Any mocked Docker/root/Windows I/O control adapters are explicitly identified; they do not establish Linux permissions, real Docker isolation or target execution. No new framework/suite/fixtures or unrelated sender77/PC02 runtime reruns are part of this delivery.
