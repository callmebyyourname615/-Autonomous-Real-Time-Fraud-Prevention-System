# Original shared-source contract

`015_shared_fraud_feed.sql` is a byte-identical copy of the existing shared ESlip producer migration, retained so any checkout, including Windows, can perform authentic local compatibility and claim/receipt/ACK verification without another workstation's filesystem.

SHA256: `b71022c934f916da305b8fa297c4ce7c77faa0d0f6acc410c590ef8c47f86459`.

This is a source contract for an owned disposable local database. It is deliberately outside `database/migrations/` and its synthetic001–016 manifest. It expects the original transfer/staging baseline. Do not execute it again on the already migrated live shared database or substitute a fabricated ledger/schema. No key, credential, DSN or customer row is included. Windows must verify the actual checked-out bytes; the exact path has LF checkout attributes to preserve its digest.

From Windows PowerShell at the repository root:

```powershell
$producer = Join-Path (Get-Location) "database/source-contracts/015_shared_fraud_feed.sql"
$expected = "b71022c934f916da305b8fa297c4ce7c77faa0d0f6acc410c590ef8c47f86459"
if ((Get-FileHash -LiteralPath $producer -Algorithm SHA256).Hash.ToLowerInvariant() -ne $expected) {
    throw "PRODUCER15_SOURCE_DIGEST_MISMATCH"
}
$producer
```

Availability of these bytes resolves the earlier Windows input-file blocker only. It does not retroactively validate the modeled diagnostic schema, supply target backlog/strategy/case-audit output, implement an optimized claim, or authorize production execution. Existing manual source-branch diagnostics are unchanged.
