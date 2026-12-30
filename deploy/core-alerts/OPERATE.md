# Existing Core92 upgrade packet

Use a reviewed-delivery archive and its separately supplied checksum. Before unpacking, run `sha256sum -c <archive>.sha256` from the checksum directory. Extract into a fresh private directory, then run `sha256sum -c SHA256SUMS` inside it. Confirm `release.json` names the exact approved integration commit. The standalone Portal uses Node built-ins and the bundled compiled modules.

- Verify packet only with `bash install-core-alerts.sh --verify-packet`.
- Run the existing-Core92 preflight with `sudo bash install-core-alerts.sh --upgrade-check` from the verified extraction. The check can retain a private rollback snapshot. It does not signal or launch anything.
- After separate operator authorization, use `sudo bash install-core-alerts.sh --upgrade` from that verified extraction. It repeats preflight and refuses rehearsal packets.
- Follow the indicated private record with `sudo tail -F <record>/progress.log`. Role logs and the journal are private.
- For explicit rollback use the precise printed `--upgrade-rollback` command from the installed release. A busy candidate must reach idle first. If rollback is incomplete, retain the record and verify process identities before retrying the same command.

The upgrade requires Linux amd64 with pidfd support, root tmux, Python 3.11 or newer, Node 24.24.0 or newer within major version 24, a finite current observation lease, the original held legacy trainer, three verified live Core launchers and a writable candidate filesystem with at least 6 GiB free. Preflight checks the running Portal's own Node executable before any stop. The candidate controller must be in its inter-cycle sleep, at least two minutes ahead of the next scheduled cycle. An existing operator STOP marker blocks the upgrade. The installer uses its own temporary STOP marker and waits for cooperative exit before taking the state lock.

Each applied release records the original hold journal's path and verified digest so the next upgrade can check the same live hold. Keep that original journal and the prior release directories. Rollback runs the saved executables, backend modules and controller script after verifying their hashes. It retains the preceding working directories, configuration and keys, frontend and policy assets, candidate state, notification state, serving inputs and original worker binary used by the backend and controller. Keep those original paths and the private rollout snapshots in place. A rollback restores the immediately preceding verified context. Use the command for the release currently being rolled back.

A valid health response verifies the alert-only envelope. Provider receipt and target capacity require separate evidence.
