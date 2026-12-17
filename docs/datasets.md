# Synthetic dataset bundles — P04.04.3 fixture implementation

`apps/fraud-ai/datasets.py` builds and verifies in-memory JSON bundles from the existing synthetic outcome intake. It does not publish to a service, register a model, create real permissions or activate enforcement. Actual dataset access/publication and Data Owner acceptance remain pending.

`make_bundle(intake, cutoff, issued_at, expires_at)` records the mapping/schema version, cutoff, issue/expiry instants, row count, synthetic label-coverage report and permitted uses. Accepted uses are exactly SYNTHETIC_REPLAY and TESTS. The dataset contains only the existing confirmed consensus rows; UNKNOWN, unresolved opposite outcomes and reports received after cutoff cannot become confirmed labels. Statistical case independence remains unassessed.

The data digest is SHA-256 over Python JSON with sorted keys, compact separators, ASCII escaping and nonfinite values disallowed. The bundle version hashes both that dataset and its manifest, binding expiry, permissions and coverage as well as rows. This is the declared fixture serialization, not a claim of a general JSON canonicalization standard. Pretty-printing the outer JSON does not change the semantic version once parsed.

Consumers call `verify_bundle(bundle, expected_version=retained_version, now=aware_datetime, use="TESTS")`. The expected version must come from a trusted retained creation record, not be accepted blindly from the received bundle. Verification checks mode/schema/mapping, exact fields, hashes, issue/cutoff/expiry chronology, permitted use, unique synthetic request IDs, known-at cutoff, confirmed labels, provenance fields and label-coverage cohorts/totals. The exact expiry instant is rejected. Future-issued or naive clocks are rejected. Additional raw fields in dataset rows or coverage are rejected, even when a fixture recomputes hashes.

Hashes provide an integrity binding. Real artifacts still require a trusted signer and an authenticated distribution channel. Operational ownership must cover expiry, revocation, storage and access. Those services and real authorization are outside this fixture module. Synthetic identifiers are not a real-data anonymization service. No account numbers or raw CSV/case IDs are generated into the bundle; synthetic request/report provenance remains for traceability.

Later intake corrections produce a new version at a later cutoff; an already built bundle is not rewritten. Tests cover deterministic versions, metadata/data tampering, rehashed invalid/future/UNKNOWN/raw rows, coverage mismatch, expiry and prohibited production use, plus immutable earlier snapshots after a correction.

```python
from datasets import make_bundle, verify_bundle

# intake and clocks come from the synthetic test harness.
bundle = make_bundle(intake, cutoff, issued_at, expires_at)
retained_version = bundle["version"]  # Retain independently before distribution.
rows = verify_bundle(bundle, expected_version=retained_version, now=issued_at, use="TESTS")
```

Run `python -m unittest discover -s apps/fraud-ai -v`. P04.04.3 stays open for approved real datasets, actual publication/access/expiry enforcement and Data Owner review. No production training or blocking approval follows from a valid synthetic bundle.
