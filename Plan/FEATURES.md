# Risk signals for P05–P06

[Master plan](README.md) · These IDs refer to the proposed rules. Backtest each candidate before selection. A match alone cannot establish fraud.

## Implementation priorities

| Priority | Signals | Data and limitations |
|---|---|---|
| A | R002 transfer count in one minute, R014 count in five minutes, R015 distinct recipients, R019 cumulative amount, R020 concurrent payments | Separate authenticated attempts from retries and keep currencies distinct. |
| A | R004 distinct senders, R022 member count, R025 new sender ratio, R028 increase in incoming value | Use successful payments known by decision time. Account for merchants and cold starts. |
| A | R003 large transfer to new recipient, R005 unusual amount, R007 unusual frequency, R029 unusual time, R033 many new recipients, R038 small test followed by large transfer | Use 7/30/90-day profiles and directed account pairs with minimum sample requirements. |
| A | R006 rapid outflow, R021 outflow ratio, R023 consolidation, R024 distribution, R026 repeated turnover | Use observed transactions and the current request only. Separate projected and successful flows. |
| B | R016 frequent inquiries, R017 repeated failures, R018 regular timing, R046 inquiries across accounts, R047 recipient mismatch, R048 inquiry errors | Establish matching rules and identify bank outages. |
| B | R027 reactivation, R030 channel change, R031 first cross-border transfer, R032 currency change, R034 shift from receiving to sending | Verify history coverage and channel definitions per member. |
| B | R035 amounts near limits, R036 repeated amounts, R037 similar amounts from several senders, R039 splitting across members, R040 repeated splitting across days | Require applicable limits and appropriate business baselines. |
| B | R041 circular flow, R042 multi-hop movement, R044 unusual group transfers | Compute historical graph features off the payment path. Expose result age. |
| C | R001 destination blocklist, R009 source blocklist, R010 watchlist, R011 multiple reports, R012 open case, R013 prior suspension | Request member data. Distinguish effective blocking authority from unverified reports. |
| C | R008 fraud connections, R043 shared recipients, R045 links to multiple fraud networks | Require confirmed evidence and account for victims. Association alone is insufficient. |
| C | R049 new device, R050 authentication changes | Member data is unavailable. Keep these disabled until access and data quality are verified. |

Prototype group A first. Expand B as data quality allows. Group C depends on member input. Track each rule's owner, status, source, backtest results and rationale for inclusion or deferral.

## Composite regression scenarios

- C001 compares many senders, multiple banks and near-total outflow with a busy merchant.
- C002 compares a high amount, new recipient and unusual time against legitimate transfers in the same segment.
- C003 combines a small test, a large transfer and a watchlisted recipient. Verify effective dates.
- C004 covers rapid consolidation and forwarding to a risky network. Account for possible victims.
- C005 compares split amounts sent to many recipients with payroll.
- C006 checks timing for circular transfers of similar amounts and excludes reversals.
- C007 checks incoming funds and redistribution after long inactivity. Verify history coverage.
- C008 combines a new device, password change and high amount. Use fixtures until actual data is approved.

## Reproducible feature definitions

At time t, count distinct attempts in [t−60s,t), then consider the current request exactly once under the pinned definition. Use deterministic sequencing for simultaneous events. Test the exact 60-second boundary.

The standalone source-rule implementation for R002/R014 pins the owner-confirmed exact `(frommember,fromaccount)` sender identity and txtime at Laos UTC+7. It counts distinct source keys in [t−60s,t) / [t−300s,t), then the current source key once; other keys at exactly t are explicitly excluded. Source transactions are not inferred authenticated/economic attempts. Revision/knowledge cutoffs, real unverified coverage, candidate threshold configuration and per-rule states are documented in [sender frequency operations](../docs/operations/sender-frequency.md). No production threshold, fraud verdict or activation is approved by this implementation.

For rapid turnover, calculate (successful outflows in the window + requested amount) / successful inflows in the same window for the same account and currency. Return missing with a reason when the denominator is zero or absent. Values may exceed 1 and cannot prove that the same funds moved.

Use only observations with observed_at at or before decision time. Separate event time from the time an outcome became known. Do not backfill historical features with future labels or current blocklists.

## SI09.DOM01 local continuation evidence

[Real-source facts and preserved rule readiness](../docs/data/lmps-rule-readiness.md) and [bounded operator workflow](../deploy/observations/SOURCE_FACTS_PROFILE.md) now have focused local implementation evidence. Actual account/financial/time/units semantics, history coverage, approved calibration and original acceptance remain open. This does not replace the catalog, thresholds or any checkbox. See latest HANDOFF and evidence/2026-12-21-lmps-source-facts.json.
