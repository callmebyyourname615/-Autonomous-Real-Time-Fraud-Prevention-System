# Member bank data requests and intake

[Master plan](README.md) · [P00](P00.md) · [P04](P04.md) · Draft for review. No external request has been sent.

## Draft message for the member liaison

**Subject — Request for verified transaction outcomes for LMPS fraud prevention**

Dear Fraud Prevention and Data Management teams,

To assess detection of risky transfers and reduce disruption to legitimate customers, please nominate a contact and confirm which data your bank is authorized to share with LAPNET for testing and model development. We propose starting with synthetic examples to verify the format before exchanging real records through a channel approved by both parties.

1. Please provide reviewed fraudulent and legitimate transactions with transaction references and the time the outcome became known. Include missed cases identified later and false alarms.
2. For confirmed mule accounts, please include current status, permitted uses, effective dates, revocations and any restrictions on using the information to reject payments.
3. Please describe your incident categories, how to correct previous outcomes, reporting frequency and typical time from transaction to confirmation.

Please confirm the historical period available. We propose an initial 90-day window with sufficiently complete outcomes. Specify member and service scope and how references may be reused. Mark unavailable fields as unknown. Please do not send full account numbers, personal identifiers or case files through ordinary email.

## Proposed sample file contract

Start with UTF-8 CSV including a header over an approved encrypted channel, or use an agreed API. For Excel, accept values only, disable macros and formula execution and quarantine files before conversion. Review PDF reports before assigning labels.

```csv
report_id,revision,member_code,service,reference,txn_at,amount,ccy,case_ref,label,fraud_type,reported_at,confirmed_at
DEMO-1,1,TEST_A,TRANSFER,SIM-0001,2026-07-01T09:00:00+07:00,500000.00,LAK,CASE-X,FRAUD,SCAM,2026-07-02T11:00:00+07:00,2026-07-04T10:00:00+07:00
DEMO-2,1,TEST_A,TRANSFER,SIM-0002,2026-07-01T09:01:00+07:00,400000.00,LAK,CASE-Y,LEGITIMATE,UNKNOWN,2026-07-02T12:00:00+07:00,2026-07-04T11:00:00+07:00
```

- Preserve leading zeros by treating references as text. Use ISO 8601 timestamps with offsets, decimal amounts and a separate currency field. Never use sender names as keys.
- Derive reporting_member from the authenticated sender independently of the originating member_code. Enforce approved scope. Use reporting_member + report_id + revision as the import key and always record LAPNET received_at.
- Use FRAUD, LEGITIMATE or UNKNOWN for unresolved cases. Confirmed outcomes require confirmed_at. Validate chronological order. Distinguish types such as SCAM, ACCOUNT_TAKEOVER, OTHER and UNKNOWN from channels such as QR and account roles such as MULE.
- Match using P01 identity rules and cross-check amount, currency and time. Queue zero or multiple matches for review. Never assign labels by similarity alone. Resolve conflicting bank reports before publishing a training set.
- Append revisions with reasons, reviewer and time known. Preserve prior values. Exclude withdrawn labels from future training and assess the impact on deployed models.
- Request a separate mule account file with list_entry_id, revision, member, identifier_type, agreed_account_token, status, evidence_ref, permitted_action, valid_from, valid_until and revoked_at. Agree on token matching without sharing secret keys. Separate WATCH from authority to BLOCK.
- For each batch, record sender, format, send time, checksum, counts received, matched, unmatched, duplicate, conflicting and incomplete, plus approver. Return error reports via approved channels.

## P04 test fixtures

Test repeated files, out-of-order revisions, reused references across members and days, missing confirmed_at, incorrect currency, multi-transaction cases, conflicting bank reports, list revocation after deployment and labels arriving after training. Verify none of these cases automatically becomes legitimate or causes an unauthorized block.
