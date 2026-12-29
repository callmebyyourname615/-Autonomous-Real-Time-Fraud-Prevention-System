# Existing Core92 upgrade packet

Use a reviewed-delivery archive and its separately supplied checksum. Before unpacking, run `sha256sum -c <archive>.sha256` from the checksum directory. Extract into a fresh private directory, then run `sha256sum -c SHA256SUMS` inside it. Confirm `release.json` names the exact approved integration commit. The standalone Portal uses Node built-ins and the bundled compiled modules.

- Verify packet only with `bash install-core-alerts.sh --verify-packet`.
- Run the existing-Core92 preflight with `sudo bash install-core-alerts.sh --upgrade-check` from the verified extraction. The check can retain a private rollback snapshot. It does not signal or launch anything.
- After separate operator authorization, use `sudo bash install-core-alerts.sh --upgrade` from that verified extraction. It repeats preflight and refuses rehearsal packets.
- Follow the indicated private record with `sudo tail -F <record>/progress.log`. Role logs and the journal are private. Keep the old release and hold journal.
- For explicit rollback use the precise printed `--upgrade-rollback` command from the installed release. A busy candidate must reach idle first. If rollback is incomplete, retain the record and verify process identities before retrying the same command.

The upgrade requires Linux amd64 with pidfd support, root tmux, Python 3.11 or newer, Node 22 or newer, a finite current observation lease, the original held legacy trainer, three verified live Core92 launchers and a writable candidate filesystem with at least 6 GiB free. The candidate controller must be in its inter-cycle sleep, at least two minutes ahead of the next scheduled cycle. An existing operator STOP marker blocks the upgrade. The installer uses its own temporary STOP marker and waits for cooperative exit before taking the state lock. The attached application assets, live pathways, legacy hold, candidate state and serving artifacts are retained. A valid health response verifies the alert-only envelope. Provider receipt and target capacity require separate evidence.
