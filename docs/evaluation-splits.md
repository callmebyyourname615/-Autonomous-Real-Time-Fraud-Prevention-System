# Synthetic chronological evaluation splits — P06.01.2 fixture work

`apps/fraud-ai/splits.py` prepares reproducible outcome-row splits from the synthetic intake. It does not train, select, calibrate, register or approve a model. Actual reporting-delay distributions, usable real datasets, approved features and independent validation remain pending.

`chronological_split` requires explicit offset-aware training/validation/test boundaries and a freeze instant. Periods are nonempty and half-open, with positive feedback gaps between them. Training labels must be known by validation start; validation labels by test start; test labels by the freeze instant. A label received after its period's label cutoff is excluded even if the transaction occurred earlier. UNKNOWN and unresolved conflicting outcomes never become training labels.

Known reported case links are unioned transitively across candidate transactions, using issuer plus case reference from reports received by freeze. If a component spans periods, the latest period is retained and its earlier-period members are purged. This conservative offline curation can use case links known by freeze; those links are not injected into historical model features. Later reports/corrections after freeze do not rewrite the earlier split. Raw case references are not emitted.

The output records the schedule, cutoffs, rows, purged synthetic request IDs, case-component counts, a version digest and a test-row digest. `verify_locked_test` compares test rows with an independently retained expected digest and rejects changes. This is a local integrity check, not a model-selection access lock, authenticated registry, signature or permission workflow.

Case components are known reported links, not statistically independent cases or complete fraud networks. `independent_cases` remains null, network independence stays NOT_ASSESSED and `feature_point_in_time_validated` is false. Unseen-account/member holdouts, actual feature snapshots, bank-specific maturity delays, real prevalence and feature leakage validation are separate pending requirements. Empty/insufficient splits do not authorize model training or enforcement.

Five scenarios cover phase-specific label cutoffs, exact half-open boundaries/gaps, transitive multi-reporter case overlap, immutable freezes/test-digest rejection and invalid schedule clocks/order. Run `python -m unittest discover -s apps/fraud-ai -v`; all 26 AI tests currently pass.

Keep P06.01.2–3 and P06 DONE open until real distributions/data, feature/holdout validation and reviewer acceptance are supplied. Synthetic split checks cannot establish model quality or eligible blocking thresholds.
