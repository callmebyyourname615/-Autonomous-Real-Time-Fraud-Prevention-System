# Synthetic database permissions — P02.02.2

Migration `004_mock_access.sql` applies only to a fresh isolated sandbox cluster. It provisions eight NOLOGIN group roles, changes sandbox ownership, revokes public database/schema/table/function access and grants explicit object or column privileges. It contains no passwords or production identities. PostgreSQL role names are cluster-wide; do not apply this fixture migration to a shared or production cluster.

See the [schema ERD, data dictionary and ownership map](database-schema.md) for table relationships, money/time/nullability contracts and migration dependencies.

## Permission matrix

| Group role | Allowed work | Restricted work |
|---|---|---|
| `lmps_sandbox_migrator` | Own sandbox schema/tables/views; perform explicitly selected schema migrations | No superuser, database creation, role creation, replication or RLS bypass attribute |
| `lmps_sandbox_writer` | Read/insert requests and events; update request `state`; read outbox and insert its `event_id` | Cannot edit stored decisions, financial fingerprints or signed bytes; cannot update/delete events, delete/truncate requests, or create schema objects |
| `lmps_sandbox_publisher` | Read event/outbox metadata; update delivery, lease, retry and quarantine columns | No request-table access, payment-state writes, event deletion, review-record insertion or receipt-sink writes |
| `lmps_sandbox_sink` | Read event IDs and receipts; insert consumer/event receipt IDs | No signed requests, payment-state writes, outbox updates or receipt update/delete |
| `lmps_sandbox_member_a` | SELECT `member_a_decisions`, filtered to `SIM-BANK-A` | No other member view, base tables, writes or role escalation |
| `lmps_sandbox_member_b` | SELECT `member_b_decisions`, filtered to `SIM-BANK-B` | No other member view, base tables, writes or role escalation |
| `lmps_sandbox_trainer` | SELECT `training_observations`: observation instant, currency, attempt count and synthetic score | No request IDs, members, account fields, signed bytes, labels, writes or model promotion |
| `lmps_sandbox_analyst` | SELECT `decision_totals`: decision date, action, state and count | No request/account IDs, signed bytes or writes |

The member views expose only request ID, service, observation instant, action, state and synthetic score. They have fixed member predicates and PostgreSQL security barriers. A caller changing a session variable such as `lmps.member` cannot change the filter. Neither readers nor trainers receive the raw decision JSON, which could gain additional fields later. Tests assert the exact view columns.

The writer is a trusted internal multi-member service, not a member-facing database credential. Its permissions allow required inserts and state transitions; database privileges do not independently prove that every inserted decision or permitted state update came from the correct business workflow. Existing constraints and server-side signing, validation, transaction and dispatch logic still apply. Writer compromise, aggregate reidentification and production tenant policy need security review.

The two member views are fixtures, not a general tenant-provisioning or row-level-security system. Actual member onboarding, per-member reader identities and trainer data approval remain pending. Synthetic scores and rule actions are not verified fraud labels.

## Ownership, credentials and review

Only a privileged bootstrap identity creates these group roles. Actual service credentials must be distinct, separately managed and granted only their required group. The disposable harness generates fresh SCRAM login credentials, authenticates independent connections and removes the entire cluster afterward. It never reads credentials for an existing database. The harness connection is plaintext on loopback only; this is not database TLS or managed-secret validation for UAT.

Normal payment tests now execute through the restricted writer. Notification publishing and receipt processing use separate publisher and sink connections. The fixture administrator retains fault-injection, test inspection and review privileges. The publisher's `RequeueNotice` transaction fails on review-record insertion and rolls back; the administrator performs the explicit fixture review afterward. The publisher can directly change its granted retry/quarantine columns, so this is not a database-enforced maker/approver workflow. No real approver identity, approval endpoint or production authority is provisioned.

Migration sessions must explicitly select `lmps_sandbox_migrator` when creating future objects. Table access stays private until explicitly granted. New functions owned by that role revoke the default public EXECUTE privilege globally for that role; a schema-only revoke would not remove the global PostgreSQL default. Tests create a future table/function under that role and verify runtime access stays denied.

Public CONNECT, temporary-object and schema-creation privileges on this sandbox database are revoked; only the listed groups receive CONNECT. Public schema CREATE is revoked. PostgreSQL system catalog visibility and access to other databases are not a production isolation guarantee. Use separate approved environments and network controls before real data.

## Examples and verification

An authenticated member-A fixture login can query:

```sql
SELECT request_id, action, state, observed_at
FROM sandbox.member_a_decisions;
```

That login cannot SELECT `sandbox.member_b_decisions` or `sandbox.mock_requests`, update the view, or SET ROLE to the writer/migrator. PostgreSQL returns SQLSTATE `42501` (`insufficient_privilege`). These database permissions do not change existing HTTP API contracts or provision an LMPS source-database reader.

Run:

```sh
python tests/migrations.py --pg-bin /path/to/postgresql/bin --race
```

The test first verifies its generated cluster identity. It exercises the full signed mock flow and notification recovery under restricted logins, then checks denied financial/audit edits, member separation despite spoofed session claims, read-only projections, DDL/TEMP/role escalation denial and future-object permissions. The migration also remains part of the Linux CI disposable-cluster job. Docker and hosted CI execution remain unverified locally.

Keep P02.02.2 open until actual identities, environment/network boundaries, LMPS reader permissions, deployer/approver separation and Security acceptance are supplied. No frontend, real payment routing or production enforcement is enabled by these roles.
