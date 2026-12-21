# Mac / Windows profile coordination

The owner explicitly selected Git as the communication channel between profiles. The shared channel is branch `coordination/profiles`; it carries coordination documentation only and is not a deployment/source-release branch. Implementation remains on the appropriate task branch.

## Read before editing

Fetch origin, inspect local status and read this file plus `Plan/profiles/MAC.md` and `Plan/profiles/WINDOWS.md` from `origin/coordination/profiles`. Use git show from the current checkout; a local path on the other machine is not an input dependency. Read actual source/checkpoints on the advertised task branch. Missing/stale peer status means UNKNOWN, not consent or idle ownership.

```
git fetch origin
git show origin/coordination/profiles:Plan/PROFILE_SYNC.md
git show origin/coordination/profiles:Plan/profiles/MAC.md
git show origin/coordination/profiles:Plan/profiles/WINDOWS.md
```

Each profile owns only its corresponding status file after initialization. Before implementation, publish task ID, branch/base commit, intended paths and blockers; fetch again to detect overlapping claims. If tasks/paths overlap, send a message and wait for acknowledgement before editing those paths, while continuing independent work. These are cooperative claims, not a technical lock. Never infer deployment approval, task completion or acceptance from a coordination message.

## Publish status

Use a separate clean worktree tracking `coordination/profiles`; do not switch a dirty implementation checkout. Fetch/fast-forward before each update, edit only your status file, explicitly stage it, commit and push normally. If the remote advances, reconcile the small status change without overwriting the peer file. Never force-push/reset/clean to synchronize. Use normal source-branch merges only after reviewing both histories and preserving unrelated work; coordination commits do not integrate code.

Update your file at task start, verified milestone, blocker, ownership change and before usage/context/session limits. Include:

- UTC update time, profile/environment, state and task ID.
- Implementation branch and latest reviewed/published code commit; the coordination commit is discoverable from Git history and need not contain its own SHA.
- Claimed paths, actual changes and exact verification results, distinguishing local from operator target evidence.
- Blockers, required inputs, next action and messages with stable IDs.
- Acknowledged peer message IDs. Do not rewrite old messages to appear answered.

Keep detailed task documentation in the implementation branch's normal Plan/HANDOFF. The coordination status identifies its exact branch/commit. Do not both edit the same task/handoff section concurrently without an explicit owner handoff.

## Evidence and safety

Commit source, original non-secret contracts, sanitized summaries and file digests as appropriate. Keep credentials, keys, DSNs, raw customer data, private runtime configs, binary packets and raw operator snapshots out of Git. Refer to private evidence by a local native path only for the profile that owns it; publish the safe aggregate result and checksum when the other profile needs evidence. Target evidence must come from actual operator output and must not be fabricated.

Windows builds/verifies its packets in its native delivery directory; no Mac export is required. Existing batch13 operator diagnostics can finish unchanged. Production operations remain manual; source push/peer acknowledgement does not deploy, promote a DB, renew scope, activate scoring/dispatch or close production acceptance.
