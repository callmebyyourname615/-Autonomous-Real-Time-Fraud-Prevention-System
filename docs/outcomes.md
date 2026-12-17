# Synthetic member-outcome intake — P04 fixtures

`apps/fraud-ai/intake.py` implements the proposed UTF-8 CSV contract in `Plan/MEMBER_DATA.md` for test fixtures. This is a single-writer in-memory prototype. It has no live import endpoint, no real member authentication, no durable label database and no model-promotion capability. Every export is explicitly synthetic. Real imports and P04 completion remain blocked on authority, schema agreement, datasets and review.

The harness supplies the authenticated reporting identity, approved originating-member scope and receipt time. Those values are not accepted as CSV authentication claims. Only `SIM-`/`TEST_` member namespaces, synthetic references and synthetic report IDs are accepted. Transaction fixtures have immutable IDs, exact decimal amounts, currencies and offset-aware event timestamps.

Matching requires origin member, service, reference, exact transaction time, amount and currency. Zero or multiple matches are quarantined. References preserve their leading zeros. The parser rejects malformed/duplicate headers, unsupported labels/categories, missing confirmations, invalid chronology, out-of-scope members, nondecimal/invalid amounts and incomplete rows. Raw rejected rows are not copied into error logs; quarantine entries contain only checksum, line and review status.

FRAUD, LEGITIMATE and UNKNOWN remain distinct. A decision such as BLOCK/ALLOW is not a verified label and is rejected. Mule account status is a separate source. Known outcomes require confirmation time. Bank report/confirmation times and LAPNET receipt time are preserved separately; a historical confirmation received later cannot appear in an earlier LAPNET dataset.

The import key is reporting member + report ID + revision. Identical re-delivery is idempotent. Revisions append; higher versions need the optional `correction_reason` field. Out-of-order old revisions cannot replace a newer version. UNKNOWN retraction removes a source from later datasets while older dataset cutoffs remain reproducible.

Conflicting same-revision content is quarantined and excluded from training truth. Opposite outcomes from different reporters are also excluded. A later withdrawal does not silently clear a conflict; an actual reviewer workflow is still required. Reports sharing a case link are counted as reported case groups, which do not establish statistical independence.

Run the ten intake scenario tests plus the baseline test:

```sh
python -m unittest discover -s apps/fraud-ai -v
```

Covered fixtures include future-label cutoff, repeated batches, missing confirmation, unknown outcomes, rule decisions rejected as labels, exact decimal/currency/member/time matching, ambiguous matches, reused references on different days, multi-transaction cases, out-of-order corrections, withdrawal, cross-reporter conflict and corrupt re-delivery. These tests do not provide real label coverage, detection metrics or permission to train/enforce a production model.
