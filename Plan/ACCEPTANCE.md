# Testing and release criteria

[Master plan](README.md) · An unapproved criterion means NO-GO for ENFORCE. Record the approved value, approver, date and scope before activation.

## Release criteria register

Record the release digest, model, features, policy, contract, members, currencies, channels, time window, duty owner and evidence location in each approval. Assess differences before applying results from another release.

| Metric | Measurement or proposed target | Approval status and owner |
|---|---|---|
| Payment integrity | Zero blocked transfers reach the core. Retries never cause duplicate payment. All accepted requests have traces and can be reconciled. | Pending Switch and member approval |
| Added fraud latency | Measure from complete payload receipt to readiness for core forwarding or rejection response, including persistence and signing. Proposed p95 <15 ms and p99 <25 ms. Measure core time separately. | Pending SRE and actual timeout budget |
| Throughput | Start at 1,000 TPS for 30 minutes, a 3,000 TPS burst for 60 seconds and an eight-hour soak under realistic load. Add actual peak plus approved headroom. | Pending SRE |
| Availability | Evaluate 99.99% monthly. Define timeouts, error budget, RTO, RPO, lag and maximum age per feature. | Pending service owner |
| Legitimate customer impact | Set false positive rate and maximum daily false blocks per member, separately for business and personal accounts. | Pending Risk and members |
| Fraud detection | Define minimum precision, recall and amount recall. Compare against baseline at the same false block budget. | Pending Risk and ML |
| Statistical confidence | Set independent case counts, confidence intervals, label coverage and outcome maturity periods by cohort. | Pending validator |
| Operations | Set limits on UNKNOWN count and age, alert delivery, backlog, rejection spikes and time to disable enforcement. | Pending Switch and Operations |

Calculate precision = TP/(TP+FP), recall = TP/(TP+FN) and FPR = FP/(FP+TN) on eligible reviewed outcomes. Report UNKNOWN separately with coverage. Use N/A for a zero denominator. Amount recall is detected fraud value divided by all confirmed fraud value. Report by currency before combining with approved rates. Reviewing only alerts biases the results. Sample allowed traffic and report uncertainty. At 0.01% FPR, two million legitimate transactions would produce about 200 false positives per day.

## Required pilot tests

| ID | Scenario | Passing result |
|---|---|---|
| T01 | Valid and malformed JSON/ISO, invalid signature and member mismatch | Valid signed bytes reach the core unchanged. Reject invalid requests under the contract before counting activity. |
| T02 | Send the same request 100 times concurrently across instances and over midnight | One effective decision and one count. ALLOW dispatches once. BLOCK never dispatches. |
| T03 | Reuse an ID with a different payload and reuse a reference across members | Detect conflicts without returning another request’s result. Distinguish member identities. |
| T04 | Crash before or after commit, timeout after dispatch, late success and reversal | No speculative resends. Each UNKNOWN has an owner and can be reconciled. |
| T05 | High-risk payment, signer outage and subsequent member status check | BLOCK never reaches the core. Follow the response and follow-up contract without false success. |
| T06 | Reordered replay, duplicates, late data and day boundaries | Features match point-in-time definitions. No future information or duplicate monetary amounts. |
| T07 | Merchant and individual match the same rule, high model risk without a rule match, missing data | Reasons match policy. A rule match alone cannot trigger a block or generate a verified fraud label. |
| T08 | Redis, database or queue outage, incompatible model or expired key | Use documented fallback, alert and recover without automatic bypass. |
| T09 | Wrong role, cross-member export or self-approval | Deny the request, log the action and prevent disclosure. |
| T10 | Sustained load, bursts, soak, hot accounts and heavy reports | Meet agreed latency and error targets. Include timeouts in reporting. Drain queues successfully. |
| T11 | Failover, restore and policy or model rollback | Meet RTO/RPO, avoid simultaneous writers, preserve in-flight requests and reconcile after the drill. |
| T12 | Shadow → canary → emergency stop → recovery | Shadow leaves outcomes unchanged and never resends. Canary stays in scope. Staff can stop enforcement with evidence and notification. |

For every test, record ID, release, environment, fixture hash, execution steps, expected and actual results, pass/fail, time, redacted trace, reviewer and retest ticket. Store only evidence references in HANDOFF.

## Decision and failure handling

| Condition | Required response and drill |
|---|---|
| Authentication fails | Reject under the protocol. Do not forward or attribute the attempt to the account owner’s behavior. |
| SHADOW | Record would_action separately from the actual result. Never send a duplicate request through the test path. |
| ENFORCE with all prerequisites satisfied | Automatically evaluate the model, context and policy. Forward ALLOW/MONITOR once. BLOCK rejects the individual transaction and alerts staff afterward. No permanent account freeze. |
| Verified mandatory restrictions | Match identity, scope and effective dates. Apply separately from scoring. Keep mandatory controls active if ML stops. |
| Degraded data, missing Redis or failed model | Use approved fallback by member and risk category. Specify cache age, action, response code and owner. Do not impose a universal fail-open or fail-closed rule. |
| Cannot persist the decision or verify dispatch authority | Suspend unverified dispatch. Return the agreed error without labeling the transaction as confirmed fraud. |
| Unknown outcome after core dispatch | Keep UNKNOWN. Do not retry automatically. Reconcile against the authoritative source agreed in P01. |
| Alert delivery failure | Retain outbox entries and notify on-call staff through a backup channel. Pause expansion if the backlog exceeds limits. |

**Immediate stop conditions** include blocked payments reaching the core, duplicate payment, success returned for the wrong transaction, cross-member disclosure or unauthorized signing. Stop expansion, isolate affected routes, execute the approved rollback, preserve evidence and notify Switch and member teams. Reconcile payments and investigate root causes before restart. For KPI breaches, apply the cohort’s signed stop conditions without resending pending payments.
