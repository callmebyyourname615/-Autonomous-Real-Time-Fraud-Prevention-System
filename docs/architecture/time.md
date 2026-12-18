# Time contracts

<a id="time"></a>

## Time handling — P02.04.3 synthetic implementation

All work here is local and synthetic. Environment NTP configuration, member clock-skew limits, financial business-date rules and operational acceptance remain pending. No host clock settings are changed by the application or tests.

### Instants and decision dates

PostgreSQL timestamp columns use `timestamptz`, which records an instant independently of the session display zone. The disposable test cluster and Compose PostgreSQL configuration explicitly set `timezone=UTC` and `log_timezone=UTC`. JSON decision timestamps and gateway logs use UTC with a `Z` suffix. PostgreSQL has microsecond timestamp precision; unit tests also check the Go request-validation boundary at nanosecond precision.

The mock payment store uses the database's observation clock for `decidedAt`, attempt windows and durable decision ordering. It derives the additional `decisionBusinessDate` as the calendar date of that instant in the named `Asia/Vientiane` zone. The Go standard-library timezone database is embedded so the conversion also works on Windows and minimal images. For example:

| UTC instant | Decision business date |
|---|---|
| `2026-12-17T16:59:59.999999Z` | `2026-12-17` |
| `2026-12-17T17:00:00Z` | `2026-12-18` |
| `2026-12-31T17:00:00Z` | `2027-01-01` |

This date describes the mock decision. It is not an approved settlement date, a member-supplied financial business date or part of the retry identity. A retry retains the original decision time and date across midnight. The additive field is present on new mock decisions; older stored JSON may omit it. Existing replay API fields are unchanged.

Original signed request bytes retain their supplied timestamp representation. Normalizing those bytes before forwarding would invalidate the member signature. The same instant expressed with another offset has the same freshness result.

### Freshness and clock jumps

The mock handler compares the signed `requestedAt` instant with its own clock. Missing/zero timestamps or a missing clock value are rejected. Exactly two minutes in either direction is accepted; one nanosecond beyond either boundary is rejected with the existing HTTP 400 response. This is a fixture policy, not an approved member tolerance. A retry needs a newly signed current timestamp after the old request expires; changing its transport time does not change its financial fingerprint.

Tests inject forward and backward clock jumps without changing system time. Rejected signed requests leave request, event and outbox counts unchanged and never produce another mock core dispatch. Accepted boundary retries retain the original decision. Calendar conversion covers local midnight, year rollover, leap days and equivalent offsets. Database tests compare Go and PostgreSQL conversion under UTC, Asia/Vientiane and Pacific/Honolulu sessions.

Application deadlines and measured durations continue to use Go's monotonic clock through context timeouts and `time.Since`. Request freshness, certificate validity, database observation time and outbox leases depend on wall clocks. A host/database backward jump can affect attempt-window selection or lease scheduling; these tests do not provide distributed clock synchronization or authorize automatic replay of uncertain payments.

### Environment synchronization runbook — pending operational setup

SRE and Security must select trusted time sources, restrict time-service network access, agree maximum node/database offset and alert thresholds, and record owners before UAT. Synchronize application hosts, PostgreSQL and certificate/signing infrastructure. Keep display zones separate from stored instants. Enable the platform's managed NTP service and verify its state after startup and recovery. Changing the display timezone alone does not synchronize a clock.

Read-only evidence commands for the relevant platform:

```powershell
w32tm /query /status
w32tm /query /source
```

```sh
timedatectl status
timedatectl timesync-status
```

If Linux uses another managed time daemon, record that daemon's synchronization evidence. A service reporting a source does not prove every environment meets an agreed offset budget. Do not change the workstation clock to run skew tests. An operational drill must account for outstanding requests, credentials, attempt windows and outbox leases and require reconciliation for UNKNOWN/SENDING payments.

Reproduce the automated checks with `go test ./packages/sandbox` and `python -m tests.integration.migrations --pg-bin /path/to/postgresql/bin --race`. Docker execution, actual environment synchronization/offset monitoring and acceptance remain unverified. Keep P02.04.3 and P02.04 DONE unchecked until those requirements are satisfied.
