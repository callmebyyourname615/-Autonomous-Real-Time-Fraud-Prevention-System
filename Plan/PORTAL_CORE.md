# Portal-support Core engineering increments

PC00-PC09 supplement the original P00-P11/CR/AF01 acceptance scopes; they do not replace or close them. Planning input: docs/monitorportal-core-plan-20261221 atbeb94dc. The existing Portal is not connected or modified here.

| Work package | Core implementation | Independent native runtime | HTTP/session | UI wiring | Target/business acceptance | Activated |
|---|---|---|---|---|---|---|
| PC00 contracts | Implemented executable Go DTOs, namespaces, capabilities/fact/mode registry and bounded query/error contracts | PASS within PC01 scenarios | PC02 pending | PC09 pending | Open | No |
| PC01 operational queries | Implemented scoped Transactions/current/detail/history, Overview and Health/source-receipt progress via existing Core worker/Go services and separate read-only SQL boundary |134+7 focused assertions PASS; fresh-clone34 checks/build/vet/existing worker tests PASS; sourceff1a7d4 | PC02 pending | PC09 pending | Open | No |

Implementation source: `ff1a7d4a18ce727a45b3bf7f23a53eb934d83825`; Linux/private-file CLI/target execution remains unverified. Both Plans retain the original acceptance gates.

Read [contracts](../docs/portal/CORE_QUERY_CONTRACT.md), [operations](../docs/operations/core-queries.md), newest HANDOFF and [actual evidence](evidence/2026-12-21-pc00-pc01.json). Real50/8 rules, authoritative outcomes/timezone/currency units/account mappings/retention, browser organization/persona/field policy, provider transport, capacity and production approvals remain unavailable or unaccepted. Source/account payloads are masked; no synthetic example is real evidence.

Next independent implementation package is PC02 when authorized: genuine session/IdP integration, server capability/member/organization binding and separately gated HTTP mapping. PC03 operational extensions, PC08 provider and PC09 UI retain their prerequisites. Batch18 target measurement remains independently owner-manual and is not a PC01 blocker or accepted capacity proof.

Original CR14/20,6/147 tasks,0/49 subphases,0/12 phases and AF01 0/25 remain unchanged. Score null; scoring/dispatch/productionReady=false. No approval-dependent checklist has been checked.
