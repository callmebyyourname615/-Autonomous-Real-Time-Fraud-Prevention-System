# Feature contracts

<a id="features"></a>

## Synthetic replay feature catalog — P05 Group A prototype

The replay worker now computes the following exact, versioned fixture signals. They are additional analysis fields and do not change the existing sample scoring policy. The source is one generated synthetic replay cohort in LAK. Multi-member/currency live identity, real event/status mapping, Redis, TTL/failover policy and feature-owner review remain pending.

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

### P05.01.1 source, time, age and ownership catalog

All owner names are pending. The roles below describe required review responsibilities only. Windows expire by event-time comparison on the next input for that sender; they have no wall-clock Redis TTL or approved live maximum age. Batch output is an immutable replay artifact, not a cache-freshness guarantee.

| Feature | Formula / unit | Source key and time | Retention / maximum age / missing policy | Owner roles, unassigned |
|---|---|---|---|---|
| `amountLak` | Current positive int64 whole-LAK attempt amount | Synthetic reference plus sender; transfer `time` and input sequence | Input value; invalid/nonpositive or conflicting retry rejects batch; no inferred settled value | Backend + Data |
| `medianLak` | Median of exactly seven supplied positive daily values; whole LAK | `database/seeds/history.csv` sender profile; daily observation dates/receipt times are absent | File loaded per run; no production TTL/maximum age can be established; missing/nonpositive profile rejects batch | Data + ML |
| `attempts5m` | Distinct intents in `[t-5m,t]`, current input once; count | Sender in one synthetic LAK namespace; event time and deterministic input sequence | Five-minute membership; backing deque retains 24h; batch-wide dedup keys last the batch; no live TTL | Backend + Data + Risk |
| `signals.attempts1m` | Same count over `[t-1m,t]` | Same source/time as `attempts5m` | One-minute membership, shared 24h backing deque; missing signal object means unavailable, not zero | Backend + Data + Risk |
| `signals.attempts10m` | Same count over `[t-10m,t]` | Same source/time as `attempts5m` | Ten-minute membership; same missing/TTL limitations | Backend + Data + Risk |
| `signals.attempts1h` | Same count over `[t-1h,t]` | Same source/time as `attempts5m` | One-hour membership; same missing/TTL limitations | Backend + Data + Risk |
| `signals.attempts24h` | Same count over `[t-24h,t]` | Same source/time as `attempts5m` | Twenty-four-hour membership; expired prefix is compacted; no scheduled inactive-account expiry | Backend + Data + Risk |
| `signals.distinctRecipients5m` | Cardinality of active receiver labels; count | Directed sender→receiver within five minutes | Receiver multiplicity expires with attempts; no account-type inference or successful-flow claim | Backend + Data + Risk |
| `signals.attemptAmount5mLak` | Sum of active positive attempted amounts; exact decimal string | Same five-minute sender window, LAK only | Overflow rejects batch; no cross-currency aggregation, settlement or projected balance inference | Backend + Data + Risk |

The mock database counter uses `(member, sender, currency)` and database observation time after signature validation; it is distinct from the replay's single-namespace/event-time fixture. The production identifier type, token version, outcome-known time, persistent event sequence, stale-cache policy and token-rotation mapping require approved P01/P04 definitions. Do not infer personal/merchant/unknown segmentation from a synthetic label.

The replay represents attempts and contains no success, failure, reversal or future outcome fields. It does not itself authenticate bank traffic. Real signed mock-handler tests authenticate before counting; storage-only compatibility/process fixtures intentionally bypass member authentication and cannot authorize real attempts. Attempt signals must not be relabeled as successful-payment or reversal-adjusted flow features.

R002/R014 attempt counts and R015/R019 recipient/value proxies have fixture inputs. R020 concurrent-in-flight payments is not the same feature as a time-window count and is not implemented. Incoming sender/member diversity, successful inflow/outflow ratios, new-recipient history, 7/30/90-day timestamped profiles, graph evidence, watchlists, device data and member limits remain unavailable. Missing sources remain unavailable, not false or zero.

### Input/output example

For one sender with median 100 LAK, suppose an attempt of 100 to SIM-R1 occurs at `02:00:00Z` and one of 200 to SIM-R2 occurs at `02:05:00Z`. Repeating either unchanged reference does not add another observation. The second snapshot includes the exact five-minute lower boundary:

```json
{
  "amountLak": 200,
  "medianLak": 100,
  "attempts5m": 2,
  "signals": {
    "version": "synthetic-velocity-v1",
    "attempts1m": 1,
    "attempts10m": 2,
    "attempts1h": 2,
    "attempts24h": 2,
    "distinctRecipients5m": 2,
    "attemptAmount5mLak": "300"
  }
}
```

This example specifies available fields, not an approved feature catalog or serving-age contract. Keep P05.01.1–3 open until event/status identity, actual source coverage, TTL/maximum-age policy and named owner acceptance are supplied.

### Shared synthetic scoring arithmetic — P05.04.2

For validated positive integer amount/median inputs, amount points are exactly `min(60, floor(6 × amount / median))`. Frequency points are `min(40, 14 × (attempts5m − 1))`; the implementation caps the attempt factor before multiplication. The sum remains 0–100. ALLOW is below 40, MONITOR is 40–79 and BLOCK starts at 80, in synthetic mode only. These are fixture policy weights/thresholds, not approved live limits or probabilities.

The original unreleased implementation used float64 for the amount ratio. A regression with amount 1,999,999,999,999,999,999, median 300,000,000,000,000,000 and four attempts produced 80/BLOCK instead of the exact 79/MONITOR. The shared scorer now uses a capped wide-integer multiply/divide, preserving the intended formula without overflow or floating-point rounding. An independent big-integer reference checks 5,009 fixed/random pairs, plus the exact action boundary. Both gateway and mock store already validate positive inputs before calling it.

Stored mock decisions are reused rather than rescored by this fix. The synthetic formula and API fields remain the same; actual artifacts still carry their build digest. Full R001–R050/C001–C008 rule versioning, correlated-signal grouping, real backtests and Fraud Risk acceptance remain pending.

### CR05/CR06 runtime features and decision evidence

The batch worker and signed core now share `packages/features.Window`; its five exact windows, recipient multiplicities, int64 overflow check and compaction logic are unchanged. The runtime rebuilds a window from committed request payloads and database observation times in `[decision time − 24h, decision time]` under the existing member/sender/currency advisory lock. It includes the current authenticated intent once. Idempotency lookup precedes profile, policy and feature evaluation, so retries return the retained snapshot rather than adding activity or rescoring. PostgreSQL is the durable source; a process restart requires no volatile cache rebuild job and does not reset counters.

The runtime streams at most 10,000 prior account rows, ordered by observation time/request ID, and rejects a larger history, invalid/missing source fields or cumulative int64 overflow before inserting a decision. The existing transaction deadline bounds lock/history work. This exact bounded replay is a local implementation, not a high-volume Redis serving design; an approved aggregate store is needed above the stated bound. Failed and blocked authenticated intents remain attempts. Outcomes, later case facts and labels are not consulted. Storage-only fixtures still bypass authentication intentionally.

New results declare feature version `synthetic-velocity-v1` and retain `evidence`: amount, profile median, complete velocity signals, amount/frequency contributions, fixed reason codes and signed policy digest/expiry. The original decision JSON is immutable to runtime roles; only derived financial state changes. Inquiry returns these same retained fields alongside current state/history. Old decisions without evidence retain their old versions and are not backfilled or rescored. SHADOW preserves a `wouldAction` while effective action is ALLOW; OFF records zero risk contributions with SIM-ENGINE-OFF. Scores remain synthetic points, not fraud probabilities. See [core policy/recovery operations](../api/core.md#core-operations).

Existing boundary/overflow/multi-day batch tests exercise the shared calculator. Real-process core checks cover first-intent values, retry/restart/profile-change evidence retention, signed policy versions/modes/expiry and current-intent deduplication; existing two-instance concurrency and process-recovery checks remain applicable. Actual event/status contracts, profile freshness, realistic hot-account capacity, Redis topology and Risk acceptance remain open.
