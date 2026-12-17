# Baseline evidence and limitations

[Master plan](README.md) · 17 December 2026 · Owner reports, static observations and design proposals are tracked separately.

## Project owner reports

- Only the JAR and database are available. History extends from 2022 to the present. Reported daily volume is 1.5–2 million transactions, averaging about 17.4–23.1 per second. Peak throughput remains unknown.
- Banks can identify transactions by reference. Routine fraud reports, confirmed mule account lists and incident types are unavailable and must be requested.
- The target is automatic real-time intervention before forwarding, followed by staff notification and learning from verified outcomes. Rule matches contribute evidence.

## Static baseline

Verify the SHA-256 digests of the original files in the external LMPS_SourceCode directory before relying on these observations.

| File | SHA-256 |
|---|---|
| LMPSCore.jar | `05b1dd6d35758667c1034fe9994854a0db1e868f59979939f236e738d5b067e2` |
| lmps_schema.sql | `446740c52ad188755d5751feaa2b92911efb2d13670c220eccc030e3822c5706` |

- The manifest and javap output show that com.lapnet.LMPSCore.start creates Javalin and registers multiple handlers in one application. Inspection covered 265 classes under com.lapnet. Deployment instance counts, network topology and runtime settings remain unknown.
- POST /inquiry → InquiryHandler, /transfer → TransferHandler, /confirm → ConfirmHandler and /issuccess → IsSuccessTransactionHandler. Status handling includes updates. Do not assume every status operation is read-only.
- AccessHandler calls rsaVerify and AfterHandler calls rsaSignToHex. Confirm signed bytes, key ownership and response contracts for JSON and ISO 20022 with the system owner.
- TransferHandler calls insertTransferRequest, updateTransferResponse and multiple connectors. processPushTransfer and resumePendingPushTransfers lead to PushForwarderWorker.process. Observing database changes after submission cannot guarantee timely prevention.
- The SQL dump contains 100 CREATE TABLE statements including historical tables. Relevant lines include check_transaction 259, crossborder_transfer 389, inquiry 814, member 1523, pushtransfer 1649, transfer 2030, transfer_hist 2164 and transfer_reference 2319.
- The transfer table uses PK (id,requesttime), UNIQUE (reference,requesttime) and time partitions. Do not assume a reference alone is unique across days or banks.
- The dump lacks the confirm table and transactionid_seq, check_transactionid_seq, pushtransfer_seq and finpass_log_seq referenced by the JAR. Compare pushtransfer.receipt and the DEBUG path's transfer.fromaccounttype and transfer.fromuserfullname with the deployed version before designing migrations.
- The SQL contains DROP TABLE statements. Do not use it to install the fraud database. The JAR and SQL were not executed and no live database was connected. The owner reported the 2022 start date. Historical coverage remains unverified.

## Design references

- [OWASP Transaction Authorization](https://cheatsheetseries.owasp.org/cheatsheets/Transaction_Authorization_Cheat_Sheet.html) covers pre-execution controls. [OWASP Logging](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html) addresses sensitive log data.
- [AWS Idempotent APIs](https://aws.amazon.com/builders-library/making-retries-safe-with-idempotent-APIs/) covers retries. [Transactional Outbox](https://docs.aws.amazon.com/prescriptive-guidance/latest/cloud-design-patterns/transactional-outbox.html) describes event publishing.
- Check [PostgreSQL Partitioning](https://www.postgresql.org/docs/current/ddl-partitioning.html) and [Redis Cluster](https://redis.io/docs/latest/operate/oss_and_stack/management/scaling/) against deployed versions before selecting keys and atomic operations.
- [Fraud Detection Handbook](https://fraud-detection-handbook.github.io/fraud-detection-handbook/Chapter_5_ModelValidationAndSelection/ValidationStrategies.html) covers temporal validation and label delay. [NIST AI RMF](https://www.nist.gov/itl/ai-risk-management-framework) provides model risk guidance.

Compliance must separately verify local requirements and actual member agreements.
