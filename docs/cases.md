# Synthetic management case domain

`apps/fraud-api/src/cases.ts` provides independent P08.03.2 backend preparation. `SyntheticCases` is an in-memory domain fixture with no Nest controller, public endpoint or connection to the payment gateway, database, outbox, label store or model. Existing replay APIs and the owner's frontend contract are unchanged. P08 remains open.

A separate [durable PostgreSQL experiment](case-storage.md) now tests this domain's state/error contract, transactional history, login-bound member access, concurrency and restart retention. It is outside startup migrations and is not wired into this module or the deployed API.

## Identity and member scope

The trusted test process supplies `CaseActor`: `subject`, `member`, `role` and an absolute UTC expiry in Unix milliseconds. Subjects, members and evidence IDs must be synthetic `SIM-` identifiers. Every method checks role and expiry again. Access expires at the exact supplied boundary. Invalid/expired identities fail before case lookup. The fixture does not authenticate these actor objects: an application must obtain them from a verified server identity context before using a future case API. Never construct them from request roles, headers or a submitted member name.

| Synthetic role | Read own member's cases | Create/self-assign/investigate/resolve | Reopen | Add evidence |
|---|---|---|---|---|
| analyst | Yes | Yes; investigation/resolution require the assignee | No | Assigned investigator only |
| supervisor | Yes | Yes; same assignee checks | Yes | Any unresolved case in own member |
| auditor | Yes | No | No | No |
| ML, SRE, member, unknown roles | No | No | No | No |

This is a conservative fixture policy, not an approved operator role matrix. Actual SSO/MFA, issuer/audience/keys, role/member mapping, session revocation and named Security/Operations acceptance remain missing. Existing service mTLS is not operator SSO. No privileged HTTP route is exposed while that contract is pending.

Case keys include member and case ID. A missing case and a case belonging to another member both return `NOT_FOUND`; lists contain only the actor's member. The same synthetic case ID can exist independently in two members. A constructor-supplied evidence registry binds each request/account reference to a member and kind. A case must include a known request; it can link up to 50 distinct known requests/accounts within the same member. It never fetches raw account data, payment payloads or another member's evidence.

## Lifecycle and audit history

```mermaid
stateDiagram-v2
    [*] --> OPEN: Create
    OPEN --> ASSIGNED: Self-assign
    ASSIGNED --> INVESTIGATING: Assigned investigator
    INVESTIGATING --> RESOLVED: Assigned investigator
    RESOLVED --> REOPENED: Supervisor
    REOPENED --> ASSIGNED: Self-assign
```

Reopening clears the former assignment. Resolved cases cannot accept new evidence until reopened. Commands require the expected case revision and a synthetic reason code. Every successful creation/change/link increments the revision and appends an event with UTC time, actor, command, reason and before/after state, assignment and evidence IDs. Stale commands, invalid transitions, unauthorized changes, duplicate-only links and invalid evidence fail without changing case/history. Two synchronous commands for the same revision cannot both succeed in one fixture instance.

Returned details/lists/history and constructor evidence are copied. Mutating them cannot edit internal cases. This protects ordinary callers from accidental mutation; it is not a durable or cryptographically tamper-evident audit system. This in-memory module's cases disappear on restart, and its revisions do not coordinate separate processes. Runtime transactional storage integration, reliable request idempotency, evidence authorization, durable audit anchors, retention/legal holds and maker/approver enforcement remain pending. The separate PostgreSQL experiment tests persistence without changing this module.

## Module contract and example

There is no case HTTP request or response contract yet. The server-side module exports these operations:

| Method | Inputs | Result |
|---|---|---|
| `create` | Trusted actor, synthetic case ID, evidence IDs | Revision 1 OPEN snapshot |
| `get` / `list` | Trusted actor, optional case ID for get | Scoped copied snapshot(s) |
| `change` | Trusted actor, case ID, expected revision, allowlisted command, synthetic reason | New snapshot/history event |
| `link` | Trusted actor, case ID, expected revision, evidence IDs, synthetic reason | New snapshot/history event |

Example inside a trusted synthetic test process:

```typescript
const now = Date.parse("2026-12-17T10:00:00Z");
const actor = { subject: "SIM-ANALYST-A", member: "SIM-BANK-A",
  role: "analyst", expiresAt: now + 60_000 };
const cases = new SyntheticCases([
  { id: "SIM-REQUEST-1", member: "SIM-BANK-A", kind: "REQUEST" },
  { id: "SIM-ACCOUNT-1", member: "SIM-BANK-A", kind: "ACCOUNT" },
], () => now);
let result = cases.create(actor, "SIM-CASE-1", ["SIM-REQUEST-1", "SIM-ACCOUNT-1"]);
result = cases.change(actor, result.id, result.revision, "ASSIGN", "SIM-SELF-ASSIGN");
```

The resulting snapshot contains `id`, `member`, `state: ASSIGNED`, `assignee: SIM-ANALYST-A`, `revision: 2`, sorted `evidenceIds` and the two history events. It contains no fraud verdict, financial outcome or model update. Resolution means the investigation workflow closed; verified labels still require the separate [outcome provenance/correction process](outcomes.md). This module cannot replay or reverse a payment.

`CaseError.code` uses a bounded vocabulary, without raw evidence or role details:

| Code | Meaning |
|---|---|
| `ACCESS_DENIED` | Invalid/expired actor, denied role or evidence-edit permission |
| `NOT_FOUND` | Case unavailable within the authenticated member scope |
| `CONFLICT` | Case already exists or evidence link adds nothing |
| `INVALID_INPUT` | Invalid synthetic ID/reason/registry or unknown/oversized evidence set |
| `INVALID_TRANSITION` | Unsupported state order/command or actor is not the assigned investigator |
| `VERSION_CONFLICT` | Expected revision is stale; refetch before proposing a new change |

These are domain errors, not deployed HTTP status codes. The future authenticated/persistent API must preserve member scope and define its HTTP mapping before frontend integration.

## Verification

```sh
npm run build:core
node --test tests/cases.cjs
```

The main `python scripts/dev.py test` command now runs these tests after compilation. Six tests cover lifecycle/reopening, multiple references, cross-member lists/details/evidence, read-only/unknown roles, exact expiry, assignee restrictions, concurrent stale revisions, invalid transitions/control commands, defensive copies and unchanged history after failed edits. Only synthetic data is used. No new dependency, database migration, production route, staff notification or frontend change is required by this fixture.
