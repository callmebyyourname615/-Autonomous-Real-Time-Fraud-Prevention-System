# Disposable local credential rotation

`python -B scripts/core_ops.py rotate --root <owned-root> --configuration-sha256 <retained-current-witness>` explicitly replaces local RSA identities, gateway/case/worker certificates and runtime SQL passwords while preserving the owned cluster. Stop the owned runtime first. Only synthetic roots under ignored artifacts are accepted. Retain the returned new configuration witness outside the root before the next run or control call. Existing release signatures and the external mock-core certificate/trust are unchanged.

The operator takes its existing exclusive operation lock, verifies the retained configuration digest, refuses restored roots, signed policy configuration, already-running clusters and active clients, then generates a private replacement directory. It replaces each provisioned RSA key/public pair and renews the matching loopback certificate for one day. Every environment-bound restricted runtime login gets a fresh password. It does not change the local bootstrap administrator password, role membership/login state, member/permission scope, actor identity, authority expiry or enabled state. Expired or revoked principals remain denied. No payment, decision, outcome, case, pause or audit table is modified.

A bounded `.rotation.json` journal binds the old/new configuration digests and owned stage names before SQL changes. All password changes commit in one PostgreSQL transaction. The operator then publishes the new private directory and removes the previous private key material. Every normal operation using the current operator refuses a pending journal with `CORE_ROTATION_PENDING`.

If interrupted, use the original witness:

```powershell
python -B scripts/core_ops.py rotate --root <owned-root> --configuration-sha256 <original-witness> --recover
```

Recovery validates journal paths/digests, restores a missing directory from its known previous generation if needed, reapplies the same passwords transactionally and completes publication. It never generates another identity generation or accepts a changed stage. Retain the journal and stage after any error; do not manually remove the journal, start an older operator, restore old credentials or modify private files to bypass recovery. If a tool/permission/cleanup error persists, inspect the owned logs without publishing secrets. Error output is sanitized; no password, key or credential URL is returned.

Representative errors: `CORE_CONFIGURATION_WITNESS_MISMATCH`, `CORE_ROTATION_PENDING`, `INVALID_CORE_ROTATION`, `CORE_OPERATION_BUSY`, `CORE_DATABASE_ALREADY_RUNNING`, `CORE_DATABASE_HAS_ACTIVE_CLIENTS`, `RESTORED_CORE_IS_READ_ONLY`, `CORE_POLICY_MUST_REMAIN_OFF`, and sanitized `CORE_TOOL_FAILED`/`CORE_OPERATION_FAILED`.

This is an explicit offline local operation. It requires trusted local filesystem/administrator custody and serial use of the current operator. File fsync, transactional SQL and process-interruption recovery do not establish host/power-loss durability, directory persistence, HSM custody, separate OS identities, revocation of credentials copied to other systems or production rotation acceptance. Enforcement remains OFF.
