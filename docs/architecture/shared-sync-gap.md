# Shared-source database review — 20 December 2026

## Evidence and scope

The operator supplied read-only output from primary `lapnet_eslip_db` as login `lev`. This Mac's SSH connection to `175.3.1.35:22` timed out; no live inspection or migration was executed from this machine. The operator requested migration/structure review before further consumer implementation. This document records comparison, not activation or acceptance.

Producer migration `015_shared_fraud_feed.sql` is applied, with SHA256 `b71022c934f916da305b8fa297c4ce7c77faa0d0f6acc410c590ef8c47f86459`, matching the packaged shared-sync release. It is the current producer migration. The deployed ledger lists version 15, applied at `2026-12-20 00:42:55.476882+07`.

The observed `fraud_core` tables are exactly `reconcile_cursor`, `schema_migrations`, `source_heads`, `transfer_outbox` and `worker_runtime`. The expected `claim_changes(integer,uuid,integer)`, `ack_change(bigint,uuid)` and `retry_change(bigint,uuid,text)` functions exist. Their existence does not verify a designated consumer's effective grants or processing behavior.

## Comparison with the planned core

| Planned capability | Observed shared-source structure | Remaining integration |
|---|---|---|
| ESlip source projection | Existing daily `public.transfer`, 28 columns, primary key `(id,txtime)` | Preserve the existing API and partition lifecycle. |
| Durable source observation delivery | Outbox, source fingerprints, two reconciliation cursors, runtime heartbeat and lease/ACK/retry functions | Provision a separate restricted consumer and persist an idempotent processing receipt before ACK. A source fingerprint is not a scoring receipt. |
| Account identity and tokenization | Raw member/account fields in the source projection/private observation contract | Member-scoped canonical identity, versioned tokenization/key custody and rotation linkage are not configured. The owner requested a proposal/preparation; no real key was supplied or created. |
| Canonical transactions and corrections | Raw amount/currency/status/time/reversal fields | Approved status/reversal/time/currency mapping, known-at semantics and correction identity are still required. |
| Behavior/features and scoring | No such tables among the five observed producer tables | Integrate durable incoming/outgoing aggregates, profiles, immutable feature/decision evidence and rule/model versions under the real observation contract. |
| Alerts/cases/feedback | No such tables among the five observed producer tables | Connect alert-only qualification, delivery receipts, cases and verified feedback; no channel or enforcement activation is implied. |
| Retention and recovery | ESlip's existing partition/archive workflow; private outbox has no automatic purge | Agree fraud-specific lifecycle/capacity and backup recovery. The owner skipped database backup verification. |

The comparison is against `Plan/DATA_MODEL.md`, P03 and the current alert-first plan. The five producer tables fulfill the shared feed, not the full planned fraud database. Proposed production domain names in DATA_MODEL are a design; the current implemented core uses separate synthetic schemas. Neither matching names nor a higher migration number establishes integration.

## Existing local fraud migrations are a separate lineage

The existing `scripts.migrations.verified_sources` check passes for all 16 local fraud SQL files, latest `016_analysis_operations.sql`. This is an inventory/checksum check only; no SQL or test suite was executed.

These files provision `sandbox`, `outcome_store` and `dispatch_control`, synthetic member/identity contracts and restricted synthetic roles. They are different from the producer's `fraud_core` ledger. In particular, `004_mock_access.sql` revokes PUBLIC database privileges and is explicitly for fresh synthetic clusters. Do not apply this complete migration chain directly to the shared live ESlip database or treat producer version 15 as the predecessor of fraud-core version 16.

## Type and meaning gaps confirmed by metadata

- `amount` and `fee` are nullable `numeric`; preserve decimals and currency. The synthetic whole-LAK int64 contract cannot accept them through a truncating conversion.
- `result` is nullable `varchar(255)`, with no supplied comment or status CHECK/enum. Structure alone does not establish SUCCESS/FAILED/PENDING.
- Legacy `shouldrevert` is nullable smallint constrained to 0/1. `shouldrevert_code` is a separate nullable integer; the legacy boolean projection is not the authoritative reversal interpretation.
- Source-facing timestamps are without time zone, while outbox observation timestamps have a time zone. Confirm the source clock convention before assigning an offset or deriving decision-time features.
- `id` in the existing projection is integer and its key includes `txtime`; the MariaDB reference uses `(id,requesttime)`. Preserve explicit source/observation identity rather than deduplicating solely on reference, ID or a maximum outbox event ID.

## Next work

1. Complete the deployed source mapping/identity contract, preserving unknown values and exact decimals. Review the token/key proposal before real activation.
2. Prepare a separate, additive and checksummed real-observation consumer migration with scoped roles, durable deduplication/receipts and explicit correction/freshness semantics. Preserve producer migration 015 and the existing ESlip partitions/checkpoint.
3. Connect and verify observation processing and feature/decision retention before ACK or notifications. Keep financial routing/enforcement disabled; do not manufacture SIM identities for real records.

No production phase checkbox is closed by this review. The authoritative Windows Plan at `C:/Users/Advice/Desktop/Plan` is not mounted in this Mac session, so its copy has not been updated.

## Implementation follow-up

The typed-v2 candidate now adds a separate private migration 2 and immutable typed-observation metadata. New missing identities and declared QR receivers have no fabricated account UUID/token; prior receipts/aliases and source SQL are preserved. Nonsuperuser populated/fresh native upgrade and 85 focused checks passed; the target v2 upgrade is still pending. Old runtimes are fenced after the forward migration, and fresh v2 heartbeat evidence is required. This retention change does not establish canonical accounts, map financial outcomes or replay the old quarantine. See [the typed upgrade guide](../../deploy/observations/TYPED_V2.md).

SI01 now has a separate observation worker/migration with focused owned synthetic PostgreSQL 18.3 evidence and operator-reported target deployment/readiness/100-receipt continuity checks; see [the intake operating contract](../operations/source-observation-intake.md) and current Plan handoff. Producer migration 015 and existing ESlip partitions/checkpoint are preserved. Financial state remains UNKNOWN/UNMAPPED, with no history backfill/scoring/notification/dispatch. Current quarantine profiles and verified offline JAR QR routing show why raw `toaccount` tokens cannot yet be treated as canonical account identities; sender-account fallback is also unconfirmed. The original inventory comparison above is historical; these rollout facts do not close business-identity/capacity/recovery/production acceptance gaps.
