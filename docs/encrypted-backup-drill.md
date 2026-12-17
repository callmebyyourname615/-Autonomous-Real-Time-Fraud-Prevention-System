# Isolated encrypted backup recovery drill

P03.04.1 now exercises recovery from an encrypted synthetic physical backup and WAL bundle. `tests/backup_encryption.py` packages the verified base, archived WAL and its checksum witnesses; `tests/backup_crypto.cjs` uses the existing Node runtime's built-in AES-256-GCM. The `pitr` scenario authenticates, decrypts and verifies the bundle before starting a fresh loopback recovery instance. Existing snapshot, privilege, UNKNOWN, named-point and missing/corrupt-WAL assertions remain in place. No application imports the helper or exposes an encryption/restore endpoint.

## Scope and sequence

1. Take and verify the physical base backup and archive the named restore-point WAL using the [PITR fixture](pitr-drill.md). Package only `base`, `archive` and `wal-digests` into a gzip tar file. Reject source symlinks and retain the plaintext archive digest outside the bundle.
2. Generate a fresh 32-byte key with Python secrets in a separate disposable directory outside the entire source fixture root. Request mode 0600 for key files. Key bytes never enter the bundle, command arguments, report or log. Windows chmod is not proof of an accepted Windows DACL or managed key policy.
3. Encrypt with a fresh random 12-byte nonce, a 16-byte authentication tag and a fixed synthetic version header authenticated as additional data. This is a small test-only envelope containing header, nonce, tag and ciphertext; it is not a deployed backup format, key service or custom cipher implementation. No crypto dependency was added.
4. Retain the encrypted-file digest separately and remove the intermediate plaintext tar. Attempt decryption with changed ciphertext, another random key and a missing key. Each must fail without creating a plaintext destination or starting a recovery process. Intact decryption must subsequently succeed; the original encrypted file must remain unchanged.
5. Keep decipher output in memory until authentication completes. Write an exclusive staging file, synchronize it and publish through a non-overwriting hard link. Remove only staging created by this invocation. An existing destination or staging-name collision is preserved. The [Node crypto documentation](https://nodejs.org/docs/latest-v24.x/api/crypto.html#decipherfinaloutputencoding) explains why decrypted update bytes must not be accepted before final authentication.
6. Require the decrypted tar to match the independently retained plaintext digest. Validate all entries before creating the extraction destination: only files/directories in the three expected roots, canonical relative names, no traversal, aliases, links, devices, duplicates or Windows drive syntax. Apply Python's data extraction filter as well. Limits are 128 MiB per crypto input plus envelope overhead, 256 MiB of expanded entries and 10,000 entries. This bounded in-memory design is for fixtures only.
7. Remove the decrypted tar and disposable key directory. Run native pg_verifybackup on the decrypted base and require the original manifest digest. Create a separate newly owned recovery root using only the decrypted base/archive/witnesses, omit bundled WAL and recover through its own checked archive callbacks. The source cluster and original archives remain available for unchanged-data assertions.
8. Verify the named point, full six-table snapshots, two requests/three events/outbox, UNKNOWN/review/notice retention, later-request absence, identity, member filtering and SQL write denial. Stop without promotion and remove its owned root. Retain the existing native missing/corrupt required-WAL failure attempts, then let the outer harness stop and remove its source and remaining temporary files.

## Verification and reproduction

Seven real-crypto/filesystem tests cover fresh nonces, exact binary round-trip, header/nonce/tag/payload changes, truncation/appended bytes, wrong/missing/invalid-length keys, input limits/types, symlinks, invalid modes, destination preservation, staging-name collisions, witness mismatch, unsafe extraction and interrupted publication. Symlink tests explicitly skip where the platform denies fixture symlink creation; they passed here.

```sh
python -m unittest discover -s tests -p test_backup_encryption.py -v
python tests/migrations.py --pg-bin /path/to/postgresql/bin --race
```

Use the pinned Node version on PATH for both commands, including the standalone PITR scenario. The normal `scripts/dev.py test` command automatically discovers the new Python tests; no extra test runner was added. The full native harness still has nine scenarios. Go race checks apply to Go scenarios, not AES, filesystem or SQL assertions.

The ignored `artifacts/pitr-report.json` records encryption algorithm/tag size, retained digests, key separation/removal, three rejected decryption cases, authenticated plaintext publication and decrypted recovery-root cleanup alongside the existing PITR results. No secret key is retained in the report.

## Interrupted publication drills

Two tests preload fault shims into newly spawned Node children; the helper itself has no fault flags or extra production paths. Twelve cases cover encryption and decryption, failures during a real seven-byte staging write, file synchronization and publication, with both absent and already valid destinations. Checkpoint receipts prove that the intended operation ran. Handled errors return the fixed refusal, remove their own staging, preserve existing destination bytes and leave the key/source/original ciphertext unchanged. Retry after a failed new publication succeeds and its contents verify.

Six additional cases actually terminate the owned child using its Popen handle: after a partial write, after file synchronization before publication, and after the hard link before staging cleanup, in both directions. Tests wait for a bounded checkpoint and reap only that child, including on assertion failure. Before publication, the final destination is absent; truncated ciphertext cannot decrypt and partial plaintext fails its retained witness before extraction can create a restore directory. Complete synchronized staging is still unpublished and is not automatically selected as a backup.

After publication, a killed process can leave a complete valid destination despite a nonzero exit status. The test verifies the encrypted output by decryption, or the decrypted output by exact bytes, preserves it on a repeated write, and confirms that removing the owned staging hard link leaves the destination intact. Abrupt termination does not execute the child's finally block, so the parent validates the orphan's directory/symlink state before unlinking only that staging file. After pre-publication cleanup, a fresh attempt succeeds. No recovery process is started for a rejected partial file.

These tests exercise process loss and injected I/O exceptions on a running host. They do not demonstrate power-loss durability, directory-entry persistence after host failure, disk-full behavior of the target infrastructure or a general orphan-recovery service. Abrupt decryption can leave authenticated working plaintext in protected staging until owned cleanup; file removal is not secure erasure. No blanket staging scan/deletion or automatic promotion was added.

## Remaining gates

P03.04.1 remains unchecked. Encryption applies to a disposable bundle only: the source database, original base/archive, decrypted working copy, process memory and underlying filesystem are not encrypted by this change. Local key/witness separation is not KMS/HSM, independently controlled custody, ACL acceptance, WORM, offsite retention, key rotation or disaster key recovery. Cleanup removes files; it is not a secure-erasure guarantee. Production storage encryption, approved recovery targets/RTO/RPO, HA/fencing, operator procedures and Security/DBA/SRE acceptance remain pending. The owner retains the frontend; live routing and enforcement stay disabled.
