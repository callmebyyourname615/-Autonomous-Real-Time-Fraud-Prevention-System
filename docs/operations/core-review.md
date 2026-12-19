# CR15–CR19 review packet

This is preparation for the remaining contract, data, model, UAT and shadow gates. It does not complete those phases. All actual appointments, member contracts, authorized history, trained/independently validated models and target-environment acceptance remain pending. Frontend implementation remains with the project owner.

Copy `infra/review.example.json` into a private review directory under ignored `artifacts/`. All owner fields start null, all scope lists empty and all evidence references null. The template records required decisions without inventing member identifiers, endpoints, bank protocol mappings, reporting delays, thresholds or acceptance results.

The existing `scripts/readiness.py` accepts optional `--review-packet`. Its default schema-1 report and library calls remain supported. Supplying a packet produces schema 2 with `coreReview`, containing the packet SHA-256, referenced-file hashes, missing roles/scope, and separate CR15–CR19 evidence/dependency lists. Every phase remains BLOCKED and acceptance NOT_VERIFIED. A filled declaration is never an authenticated approval. Owner names and evidence contents are not copied into the report; use opaque filenames and keep customer records, credentials, keys and actual case evidence outside review packets.

| Phase | Required review documents | Genuine closure dependency |
|---|---|---|
| CR15 | Ownership/RACI, pilot scope/coverage, member protocol, payment identity, financial states, reconciliation, environment identities | Named authorities and accepted member/Switch/Security/target contracts |
| CR16 | Data authorization, historical inventory, tokenization, currency/time mapping, source reconciliation, label maturity, dataset permissions | Authorized sources and independently accepted, mature, reconciled history |
| CR17 | Preregistered evaluation, dataset versions, independent-case assessment, baseline comparison, validation threshold selection, locked-test assessment, independent review | Approved data/feature contracts, usable labels and independent validation |
| CR18 | Model/feature/policy binding, predictor parity, degraded behavior, member UAT, capacity/recovery, security and receiving-owner acceptance | Selected validated model and accepted target-environment execution |
| CR19 | Shadow authorization, passive source, cohort limits, mature-outcome assessment, stop conditions, release decision and launch/stop authority | Authorized passive observation, independently reviewed outcomes and exact-release decision |

Owner roles are SWITCH, FRAUD_RISK, DATA, ML, SECURITY, SRE, MEMBER_BANKS, INDEPENDENT_VALIDATOR, LAUNCH_AUTHORITY and STOP_AUTHORITY. A non-null owner is a bounded name declaration only. Scope fields describe members, currencies, services, channels and routes; they do not configure connections or grant permissions. Actual names and scope must come from authorized reviewers.

An evidence slot is either null or an exact local reference:

```json
{"file":"evidence/member-protocol.md","sha256":"<independently retained 64-character lowercase SHA-256>"}
```

References are relative to the packet directory, use plain ASCII path labels, and accept only regular `.md`/`.json` metadata files. Absolute paths, traversal, alternate streams, symbolic links/junctions, raw CSV/dumps and key files are refused. Packet size is capped at 64 KiB; each reference at 64 KiB and all unique references together at 1 MiB. JSON duplicate keys, unknown/missing fields, non-finite numbers, invalid owner/scope types, changed packet bytes and hash mismatches fail validation. Matching a hash proves consistency with the declaration, not its truth, source authorization or reviewer identity.

```sh
# Verify the release using a trusted tool/key outside the candidate first.
# Replace placeholders with independently retained local release evidence.
python -B scripts/readiness.py create --bundle artifacts/releases/local --public-key artifacts/release.pub --expected-release-sha256 RETAINED_RELEASE_SHA256 --plan Plan --review-packet artifacts/review/packet.json --report artifacts/review/readiness.json
python -B scripts/readiness.py verify --bundle artifacts/releases/local --public-key artifacts/release.pub --expected-release-sha256 RETAINED_RELEASE_SHA256 --plan Plan --review-packet artifacts/review/packet.json --report artifacts/review/readiness.json
```

Verification recomputes release, Plan, packet and reference bindings. A schema-2 report requires the original packet argument; an embedded report cannot nominate a new trusted input. Changed documents, release/Plan substitutions, forged statuses/GO flags and stripped review context invalidate that report. References are read locally; no source, bank, approval service or real shadow feed is contacted.

New schema-3 releases include the checker, shared helpers, empty template and five phase review guides as one complete inventory extension. Existing releases without that extension remain verifiable. A partially supplied extension is rejected. For packaged use, supply `--plan` pointing to the current repository or authoritative external Plan and create reports under the package's `artifacts/` directory; approval checklists are not taken from a candidate's own declarations.

Successful CLI commands retain the existing `NO_GO: ...` summary. Input or publication failures after argument parsing return nonzero with one stderr JSON code: `READINESS_INVALID_INPUT` or `READINESS_REPORT_EXISTS`. No raw document, owner name, URL, tool diagnostic or credential is printed. Report creation uses an exclusive private stage, flush/fsync and non-overwriting publication; an existing report is preserved. A partial report cannot pass verification. This is an evidence-gap report, not a managed approval/custody system.

While prerequisites are absent, continue synthetic review preparation. Do not extract real history, fabricate labels or results, select/train a supervised candidate, install a speculative predictor, connect a live passive source or activate enforcement. Reuse the existing outcome/catalog, signed policy and recovery implementations when the corresponding contracts are accepted.
