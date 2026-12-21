# Source mapping review — read-only operator checks

Run this on app01 (175.3.1.35) using the already deployed sync service's SELECT-only source credentials and existing target owner credentials. It installs nothing, changes no service/role/schema/data, and prints only server clock metadata plus approved-member/status buckets. Source/target passwords remain in the short-lived root shell environment and are not printed or placed on a command line. Do not paste environments, raw source results, accounts, references or QR values.

The MariaDB step reports a newly opened client's timezone, not independent proof of the Java application's JDBC session or historical settings. The PostgreSQL step examines at most the latest 1000 outbox event IDs, then filters the current approved scope and last hour. A limited sample and its frequencies do not establish transaction counts, complete coverage or final success/reversal semantics. Results outside the inspected public-code allowlist are masked as OTHER.

From the extracted review package directory, run:

```bash
sudo bash ./review-source.sh
```

Send only this metadata output. It supports contract review; it does not authorize a SUCCESS/FAILED dictionary or activate scoring. Do not restart/migrate/reconfigure the existing typed-v2 consumer for this review. Use the current principal/configuration expiry printed by the query. The original20 December scope was explicitly superseded by the operator's21 December seven-day renewal; this read-only helper performs no renewal.
