# Portable synthetic dispatch-history export

This read-only operator tool reuses signed POST /sandbox/dispatch/status and the existing Ed25519 artifact signer. It exports metadata and exact signed status exchanges for offline integrity/completeness review. It cannot pause/resume, dispatch/reconcile, change policy, appoint authorities or issue GO. Enforcement remains OFF.

Export while the witnessed owned runtime is running:

```powershell
python -B scripts/dispatch_audit.py export --root <owned-root> --configuration-sha256 <retained-configuration-witness> --actor SIM-DISPATCH-STOP-A --member SIM-BANK-A --bundle <new-artifacts-audit-directory> --key <external-exporter-private-key> --public <external-trusted-exporter-public-key> --expires-at <UTC-millisecond-Z-time>
```

The READ actor signs each fresh request with its witnessed dispatch identity. Existing service authentication, member/READ scope, expiry/revocation and response/request-digest checks apply on every page. The external export key is a separately held Ed25519 artifact identity, never a payment/control key or file inside the owned root/output. The externally supplied matching public key verifies the staged artifact before publication. Do not obtain trust from an artifact's own contents.

The first request captures historyThroughRevision; later requests retain that upper bound and advance from revision zero in exact fifty-receipt pages. No missing, duplicated or out-of-order revision is accepted. Concurrent commands after the captured bound are excluded. Each page retains its own current control/backlog observations; those live observations may advance and do not describe one historical financial snapshot or completed drain.

Bounds: at most 100 pages, 5000 historical receipts and eight MiB encoded payload. The fetch loop has a 120-second admission budget plus at most one already-started bounded control call. A limit, missing page, revoked authorization, configuration drift or failed signature rejects the export; it never publishes a truncated history as complete. No database is started and the running supervisor's exclusive lock is not acquired by this read-only tool.

The bundle has exactly audit.json, manifest.json and manifest.sig. Payload pages retain base64 exact status request/response bytes and their RSA-PSS signatures. The signed manifest binds actor/member/service, captured upper revision, configuration digest, payload digest, requester/responder public-key file digests and explicit creation/expiry metadata. Original command payload/signature records, payment/account bodies, passwords and private keys are excluded. Opaque actor/reason/operation IDs remain synthetic scoped audit metadata.

The complete staged bundle is verified before no-overwrite publication. Existing destinations are preserved. Signature is published last; missing/partial inventories never verify. Caught publication errors remove only files linked by that attempt. Process/host loss may leave an incomplete destination: retain it for diagnosis and use a new directory. File fsync/hard links do not prove host/power-loss durability or immutable custody.

Retain the returned manifestSha256 independently, together with separately trusted exporter, requester and gateway-response public keys. Preserve those public keys outside the root before credential rotation. Verify with no service or database running:

```powershell
python -B scripts/dispatch_audit.py verify --bundle <audit-directory> --public <trusted-exporter-public-key> --requester-public <retained-read-actor-public-key> --responder-public <retained-gateway-response-public-key> --sha256 <retained-manifest-digest> --member SIM-BANK-A
```

Verification checks the externally retained manifest digest and exporter signature, exact inventory/closed schemas, key fingerprints, every request/response signature and current-request digest, scope, cursor/upper-bound consistency, complete contiguous receipts, bounded backlog semantics and expiry. Expiry must be after creation and within one day; default verification time is current UTC. Publication metadata/local clocks and software signatures are not independently trusted timestamps or proof of historical SQL authorization, appointed authority, external custody or production acceptance. Historical signature validity does not renew a revoked identity or authorize another command.

Success returns small JSON containing SYNTHETIC mode, DISPATCH_HISTORY_TEST_ONLY use, member/throughRevision/pages/manifestSha256 for export, and enforcementEnabled:false. Failure returns nonzero and one sanitized code: DISPATCH_AUDIT_INVALID, DISPATCH_AUDIT_LIMIT, DISPATCH_AUDIT_EXISTS or the underlying sanitized owned-control error. Interrupted commands return 130 without success output. Nothing is sent to staff or another service beyond the existing loopback status API.
