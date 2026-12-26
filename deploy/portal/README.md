# Delivery 77 message-format deployment helper

`deploy-whatsapp77-v2.sh` is a one-off operator helper for app01's existing root tmux deployment. It is not a new application release. Read [the continuation handoff](../../Plan/WHATSAPP77_DEPLOY_HANDOFF.md) and [local verification evidence](../../Plan/evidence/2026-12-26-whatsapp77-rollout.json) first.

## Deployment record

The operator completed this rollout on app01 on 26 December 2026. The release, saved rollback command and remaining live WhatsApp check are recorded in the [continuation handoff](../../Plan/WHATSAPP77_DEPLOY_HANDOFF.md). The commands below document how the helper was run.

## Files and upload

The original `lmps-portal-core-app01-5c5fd690459b.tar.gz` and its `.sha256` are already on app01 according to the owner's output. Their fixed SHA256 is `bcde37d0d092bf49ab1ec93e52bb0976fc054fa696502f6b84c0ace932f80ad3`. Leave folders 77/78 unchanged. The Mac export of this helper is `/Users/macbookpro/Downloads/2/79/`.

Copy `deploy-whatsapp77-v2.sh` and `deploy-whatsapp77-v2.sh.sha256` to the Windows Desktop. Then run in Windows PowerShell:

```powershell
cd C:\Users\Advice\Desktop
scp deploy-whatsapp77-v2.sh deploy-whatsapp77-v2.sh.sha256 admin@175.3.1.35:/home/admin/
ssh admin@175.3.1.35
```

On app01:

```bash
cd /home/admin &&
sha256sum -c deploy-whatsapp77-v2.sh.sha256 &&
sudo bash /home/admin/deploy-whatsapp77-v2.sh
```

## Preconditions and behavior

- Linux x86_64, root, Bash, Node with `fs.cpSync`/optional-chaining support (the existing application requires Node 18+), tmux, curl, tar, sha256sum, flock, awk and readlink.
- Exactly one live pane each in root's `shadow-worker` and `portal-live` sessions, with the actual worker/Node process as pane PID. Other wrappers/supervisors or ambiguity fail before stop.
- Readable original worker configuration and an existing Portal release tree with its code/static assets/bridge binary/infra. Shared runtime paths must be absolute. A deleted worker cwd is supported by copying its running executable before stopping it.
- A fresh root-only release and `.rollout/` are created. Saved process environments can contain secrets; never share that private directory. Launch wrappers, executable hashes and parser/help probes must succeed before the switch. No shared state content is restored to an older snapshot.
- Only the two validated target PIDs receive SIGTERM; no broad kill/force stop. The existing trainer, tunnel, gateway, migrations, policies and cursors are untouched. If shutdown or recovery cannot complete, the script reports that result and exits nonzero.
- Baseline and post-start health must pass the configured Core contract and false safety flags. Two successful post-start samples and live sessions are required before the helper reports running. This does not prove new fact coverage, ongoing worker throughput or a WhatsApp receipt.

The helper prints a manual rollback command using its protected copy under the new release's `.rollout/`. Keep that directory and existing releases. If preflight fails, do not force the switch or reuse helper 78.

The helper itself does not submit a test message. Existing enabled automation resumes with the Portal and can send new eligible alerts. Restarting a sender during an in-flight provider request retains the existing application's delivery-uncertainty limitation; local checks do not prove exactly-once provider delivery. Old alerts lack newly captured facts, and the latest-ten-round breakdown may need to accumulate after restart.

Local checks used command stubs and synthetic proc-file cases. The operator's app01 output confirms the runtime snapshot and successful startup checks. Verification of a new live WhatsApp receipt is pending.
