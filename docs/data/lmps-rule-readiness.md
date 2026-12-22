# Preserved LMPS rule readiness mapping

This is the original R001-R050/C001-C008 catalog from Plan/FEATURES.md, with explicit source bindings and missing witnesses. SourceReadiness remains the registry. R002/R014 now report their runnable sender-frequency implementation and INPUT_POLICY_COVERAGE_REQUIRED; the other56 entries remain UNAVAILABLE/not implemented. [Standalone evaluation](../operations/sender-frequency.md) reports actual per-rule input/feature/policy/coverage/MATCH states. Real coverage, production calibration/approval and scoring remain unavailable/disabled. No default production thresholds or replacement IDs are introduced.

Every rule uses explicit event/knowledge cutoffs, exact per-currency arithmetic where required, bounded coverage and missing-value reasons. For R002/R014 the owner confirms exact frommember+fromaccount sender identity and both txtime/requesttime at Laos UTC+7; the implementation pins txtime. Other account roles/receiver namespaces and broader financial/history witnesses remain unresolved. TTL, maximum age, minimum sample/segment policy and named operational owners remain unapproved. Do not use FIRST_PREPARATION_UTC backlog catchup as event velocity.

| ID | Original meaning | Required capabilities |
|---|---|---|
| R001 | destination blocklist | lists, receiver |
| R002 | transfer count in one minute | distinct source key, owner-confirmed exact sender, txtime UTC+7, coverage and configured threshold |
| R003 | large transfer to new recipient | baseline, clock, history, money, receiver, sender |
| R004 | distinct senders | clock, history, receiver, sender, success |
| R005 | unusual amount | baseline, clock, history, money, sender |
| R006 | rapid outflow | clock, history, money, receiver, reversal, sender, success |
| R007 | unusual frequency | attempt, baseline, clock, history, sender |
| R008 | fraud connections | graph, labels, receiver, sender |
| R009 | source blocklist | lists, sender |
| R010 | watchlist | lists, receiver, sender |
| R011 | multiple reports | receiver, reports, sender |
| R012 | open case | cases, receiver, sender |
| R013 | prior suspension | receiver, sender, suspensions |
| R014 | transfer count in five minutes | distinct source key, owner-confirmed exact sender, txtime UTC+7, coverage and configured threshold |
| R015 | distinct recipients | attempt, clock, history, receiver, sender |
| R016 | frequent inquiries | clock, history, inquiry, sender |
| R017 | repeated failures | attempt, clock, failure, history, sender |
| R018 | regular timing | attempt, baseline, clock, history, sender |
| R019 | cumulative amount | attempt, clock, history, money, sender |
| R020 | concurrent payments | attempt, clock, history, lifecycle, sender |
| R021 | outflow ratio | clock, history, money, receiver, reversal, sender, success |
| R022 | member count | clock, history, receiver, sender, success |
| R023 | consolidation | clock, history, money, receiver, reversal, sender, success |
| R024 | distribution | clock, history, money, receiver, reversal, sender, success |
| R025 | new sender ratio | baseline, clock, history, receiver, sender, success |
| R026 | repeated turnover | clock, history, money, receiver, reversal, sender, success |
| R027 | reactivation | baseline, clock, history, sender |
| R028 | increase in incoming value | baseline, clock, history, money, receiver, success |
| R029 | unusual time | baseline, clock, history, sender |
| R030 | channel change | channel, clock, history, sender |
| R031 | first cross-border transfer | clock, country, history, receiver, sender |
| R032 | currency change | clock, history, money, sender |
| R033 | many new recipients | attempt, baseline, clock, history, receiver, sender |
| R034 | shift from receiving to sending | clock, history, receiver, sender, success |
| R035 | amounts near limits | clock, limits, money, sender |
| R036 | repeated amounts | attempt, baseline, clock, history, money, sender |
| R037 | similar amounts from several senders | baseline, clock, history, money, receiver, sender, success |
| R038 | small test followed by large transfer | baseline, clock, history, money, receiver, sender, success |
| R039 | splitting across members | baseline, clock, history, money, receiver, sender, success |
| R040 | repeated splitting across days | baseline, clock, history, money, receiver, sender, success |
| R041 | circular flow | clock, graph, history, money, receiver, reversal, sender, success |
| R042 | multi-hop movement | clock, graph, history, money, receiver, reversal, sender, success |
| R043 | shared recipients | graph, labels, receiver, sender |
| R044 | unusual group transfers | baseline, clock, graph, history, money, receiver, segment, sender, success |
| R045 | links to multiple fraud networks | graph, labels, receiver, sender |
| R046 | inquiries across accounts | clock, history, inquiry, receiver, sender |
| R047 | recipient mismatch | clock, inquiry, receiver |
| R048 | inquiry errors | clock, failure, history, inquiry, sender |
| R049 | new device | clock, device, history, sender |
| R050 | authentication changes | auth, clock, history, sender |
| C001 | many senders/multiple banks/near-total outflow versus busy merchant | clock, history, money, receiver, reversal, segment, sender, success |
| C002 | high amount/new recipient/unusual time versus legitimate segment | baseline, clock, history, labels, money, receiver, segment, sender |
| C003 | small test/large transfer/watchlisted recipient with effective dates | baseline, clock, history, lists, money, receiver, sender, success |
| C004 | rapid consolidation/forwarding to risky network; possible victims | clock, graph, history, labels, money, receiver, reversal, sender, success |
| C005 | split amounts/many recipients versus payroll | attempt, baseline, clock, history, money, receiver, segment, sender, success |
| C006 | timed circular similar amounts excluding reversals | attempt, baseline, clock, graph, history, money, receiver, reversal, sender, success |
| C007 | inflows/redistribution after inactivity with coverage | baseline, clock, history, money, receiver, reversal, sender, success |
| C008 | new device/password change/high amount | auth, baseline, clock, device, history, money, sender |

## Candidate source bindings and unresolved semantics

| Capability | Source / missing witness |
|---|---|
| attempt | transfer.(id,txtime)/reference/originalreference; source PK verified, economic attempt/retry identity UNAVAILABLE |
| auth | member password/authentication change events/history/received-at UNAVAILABLE |
| baseline | versioned per-account/currency 7/30/90-day coverage and cutoff/heldout minimum-sample policy UNAPPROVED |
| cases | bank source case ownership/status history UNAVAILABLE; observation signal cases are not fraud confirmation |
| channel | transfer.fromchannel/txtype; effective per-member channel dictionary UNAVAILABLE |
| clock | txtime/requesttime Laos UTC+7 OWNER_CONFIRMED; R002/R014 pin txtime; response/other rule clock selection and full event/knowledge coverage remain unresolved |
| country | transfer.frommember/tomember; authoritative member/corridor geography UNAVAILABLE; QR.58 is merchant country only |
| device | member authenticated device binding/history/received-at UNAVAILABLE |
| failure | transfer.result/receipt; confirmed failure classification/member outages UNAVAILABLE; inquiry outcome table UNVERIFIED |
| graph | verified account nodes/economic successful edges/event+knowledge cutoffs/graph snapshot UNAVAILABLE |
| history | transfer + transfer_hist/archives candidates; partition inventory/gaps/late-arrival completeness since 2022 UNVERIFIED |
| inquiry | inquiry candidate table/PK/time/account/response bindings UNVERIFIED; producer15 transfer-only |
| labels | confirmed bank outcomes with confirmed-at/received-at/effective-at UNAVAILABLE |
| lifecycle | transfer.requesttime/responsetime + revisions; authenticated pending/completion lifecycle UNVERIFIED |
| limits | bank applicable per-account/currency/channel/segment effective limits UNAVAILABLE |
| lists | bank effective-dated block/watchlist source/authority/received-at UNAVAILABLE |
| money | transfer.amount/ccy/fee; exact decimal retained; explicit per-currency units/context UNVERIFIED; QR.53/54 advertised only |
| receiver | transfer.tomember/totype/toaccount/qrtype; EMV MPM GUID+documented scheme receiver type; canonical account/ownership UNVERIFIED |
| reports | member fraud reports/corrections/provenance/known-at source UNAVAILABLE |
| reversal | transfer.shouldrevert_code/originalreference -> payload.shouldrevert/originalreference; reversal completion/link authority UNAVAILABLE |
| segment | verified merchant/business/payroll/customer segment source/effective history UNAVAILABLE; MCC is not inferred segment |
| sender | transfer.frommember/fromaccount; member+typed canonical account namespace/ownership UNVERIFIED |
| success | transfer.result/shouldrevert_code/isreconciled/issettled/receipt -> payload.shouldrevert; outcome authority/known-at/finality UNVERIFIED |
| suspensions | bank effective suspension authority/history/received-at UNAVAILABLE |

## Historical calibration and typology rationale

Bounded private profiling produces declared7/30/90-day source-record amount distributions and frozen train-P99/heldout exceedance counts by declared currency. Coverage stays UNVERIFIED; short input history is explicit, no canonical account behavior is inferred, and no numeric fraud threshold becomes policy. A current projection is hindsight and suppresses train/holdout proposals. Future observations and later corrections cannot rewrite earlier knowledge snapshots. Missing financial outcomes/labels prevent successful-flow ratios, victim/merchant classification, accuracy and recall claims. Original definitions, including half-open attempt windows/current request once and turnover denominators, remain in Plan/FEATURES.md.

The following primary sources justify investigation and contextual calibration, not Lao production limits or labels:

- [FATF/INTERPOL/Egmont2023, Annex A, printed63-64](https://www.fatf-gafi.org/content/dam/fatf-gafi/reports/Illicit-financial-flows-cyber-enabled-fraud.pdf#page=65): rapid onward movement, unusual activity relative to account purpose and small test payments followed by larger payments motivate R006/R021/R027/R028/R038 and C003/C007. A single indicator does not establish fraud; no numerical example is copied as an LMPS threshold.
- [FCA: proceeds of fraud and money mules](https://www.fca.org.uk/publications/multi-firm-reviews/proceeds-fraud-detecting-preventing-money-mules): inbound/outbound context, dormant accounts and customer history motivate R004/R006/R023-R028 and false-positive review for C001/C004/C007. Missing device/member data does not become an inferred feature.
- [FCA: NFD and mule detection tools](https://www.fca.org.uk/publications/multi-firm-reviews/firms-use-national-fraud-database-money-mule-account-detection-tools): calibration, effectiveness review and dispersal context motivate empirical burden reporting, cutoff-pinned comparisons and Risk review. Current lists/outcomes cannot leak into historical decisions.
- [FFIEC Appendix F](https://bsaaml.ffiec.gov/manual/Appendices/07): unusual transfer patterns, consolidation and customer-business context motivate R018/R023/R024/R036-R044 and C005/C006. Foreign currency/reporting-limit examples do not establish any LMPS threshold.

These sources do not supply approved financial finality, bank account ownership, applicable limits, merchant/payroll segments, labels, inquiry/device/auth sources or provider contracts. The next operator packet collects only bounded schema/aggregate facts; any approved historical account/graph analysis stays in the private analytics boundary. See ../../deploy/observations/SOURCE_FACTS_PROFILE.md for actual execution and failure/recovery limits.
