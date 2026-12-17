# Synthetic replay feature catalog — P05 Group A prototype

The replay worker now computes the following exact, versioned fixture signals. They are additional analysis fields and do not change the existing sample scoring policy. The source is one approved synthetic replay cohort in LAK. Multi-member/currency live identity, real event/status mapping, Redis, TTL/failover policy and feature-owner review remain pending.

| Field | Definition, unit and source | Missing/retention behavior |
|---|---|---|
| `medianLak` | Integer historical median from the seven supplied synthetic daily values, keyed by sender | Missing/nonpositive profile rejects the batch; no zero-value substitute |
| `attempts5m` | Distinct fixture attempts in the five-minute window, with current intent once; existing model input | Exact lower boundary included; current request sequence orders same-time arrivals |
| `signals.attempts1m` | Same count over one minute; candidate R002 | Exact 60-second cutoff and one-second expiry tested |
| `signals.attempts10m` / `attempts1h` / `attempts24h` | Same distinct-intent count over 10 minutes, one hour and 24 hours | All five windows are exact, with zero approximation error; exact cutoff and one-second expiry tests cover every window |
| `signals.distinctRecipients5m` | Distinct directed recipient tokens among eligible sender attempts in five minutes; candidate R015 | Recipient multiplicities remove a token only after its last active attempt expires |
| `signals.attemptAmount5mLak` | Cumulative positive attempted value in the five-minute window, returned as an exact decimal string; candidate R019 | Signed 64-bit sum overflow rejects the batch; it does not wrap, clamp or imply settled value |

The new object declares `signals.version = synthetic-velocity-v1`. The existing feature/model/policy binding still names the original scoring inputs; optional analysis signals are not silently added to model inference. Actual model consumers need explicit compatibility validation before using them.

Retries with the same reference, financial fields and equivalent timestamp instant are counted once even if their offset representation differs. A reused reference with changed values conflicts. The current replay format has one synthetic namespace and implied LAK; its reference key must not be reused as a production multi-bank identity contract.

Distinct inputs must be chronological. The fixture event is considered known at its input sequence position. Future outcome fields do not exist in this stream. Late events are rejected rather than being backfilled into an earlier decision. Production occurred/observed timestamps and late corrections still need the approved P04 mapping.

Each sender retains a 24-hour sliding deque, five independent window cursors, recipient counts and an exact five-minute value sum. Cursors expire entries in amortized constant time and periodically compact expired storage. Batch-wide deduplication retains seen references for that batch. Live retry retention/rebuild is a separate durable-state/Redis design.

Tests cover all five window boundaries and one-second expiry, duplicate/timezone-equivalent retries, receiver distinctness, exact value sums, overflow rejection and a 5,000-event replay spanning multiple days/compactions. The golden 74-row decision distribution stays 61 ALLOW, 10 MONITOR and 3 BLOCK.

P05 remains open: actual member/currency/token scope, approved real data, Redis atomicity/eviction/failover, successful flows/reversals, 30/90-day baselines and independent feature/parity review are not demonstrated by these fixtures.
