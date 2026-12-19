# Controlled owned database upgrades

Fresh owned provisioning records normalized migration filenames/checksums in the admin-only `fraud_sandbox.local_maintenance.migrations` ledger after applying the verified initial inventory. The owned profile records migration tracking. Runtime logins receive no schema/table grants. Earlier roots without this baseline are refused with `CORE_MIGRATION_BASELINE_REQUIRED`; never infer or fabricate their migration history. Runtime startup still never migrates a database.

```powershell
python -B scripts/core_ops.py upgrade --root <stopped-owned-root> --configuration-sha256 <retained-configuration-witness> --bundle <signed-target> --public <external-trust-key> --sha256 <retained-target-manifest-witness> --output <new-artifacts-backup-directory> --key <external-backup-key>
```

The current operator verifies the full schema-3 release, migration source checksums, loopback cluster identity, configuration witness, OFF policy, exclusive operation lock and absence of other SQL clients. The current ledger must be an exact prefix of the target inventory: modifying, removing or reordering applied files is refused. All source bytes are captured before database changes. At most 100 files/eight MiB of migration text are accepted.

A fresh encrypted whole-cluster/identity backup is created under the same operation lock before any migration. Keep its receipt/digest and external key outside the root. A bounded `.upgrade.json` journal binds the original configuration, target release, complete initial ledger and backup digest/path. Ordinary operations using the current operator refuse this journal with `CORE_UPGRADE_PENDING`.

All pending migrations and new ledger rows commit in a single PostgreSQL transaction under a database advisory lock. Existing outer BEGIN/COMMIT wrappers are removed; the admin role is restored after each reviewed file. A failed migration rolls back the entire pending batch and ledger. This is execution of trusted, signed, reviewed migration code, not an SQL sandbox. Unsupported transaction wrappers, separate transaction-control lines and direct ledger manipulation are refused. Existing statement/lock budgets remain in force. No database downgrade, automatic startup migration or restore promotion is provided.

After interruption or uncertain acknowledgment, repeat the command with `--recover` and the original configuration/target witnesses. Recovery verifies the retained backup, observes whether the whole batch committed and either applies the unchanged batch or completes its recorded result. It never reruns a committed migration or takes another backup. Keep the pending journal and backup after a failure.

If the target itself is invalid, `--abort` instead of `--recover` removes the journal only after independently reading an exact unchanged original ledger. A committed upgrade cannot be aborted. Supply the same target and original witnesses; no SQL rollback/downgrade is attempted. A successful target retry returns `UP_TO_DATE` without creating another backup. Configuration and business evidence remain retained; software compatibility still needs direct verification for the specific target.

Errors include `CORE_MIGRATION_BASELINE_REQUIRED`, `CORE_MIGRATION_HISTORY_MISMATCH`, `CORE_UPGRADE_PENDING`, `INVALID_CORE_UPGRADE`, `UNSUPPORTED_CORE_MIGRATION`, `CORE_UPGRADE_BACKUP_REQUIRED`, `CORE_UPGRADE_ALREADY_COMMITTED`, `CORE_UPGRADE_LIMIT`, witness/identity/lock errors and sanitized `CORE_OPERATION_FAILED`. Restored/read-only roots and active roots are refused.

Synthetic loopback operation only. Trusted local filesystem/admin custody, original approvals, actual release/migration acceptance, managed backup custody and host/power-loss durability remain separate requirements. Enforcement remains OFF.
