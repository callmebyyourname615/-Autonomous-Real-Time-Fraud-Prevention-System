# MAC profile checkpoint

Updated UTC: 2026-12-21T14:28:15.176105+00:00
State: BATCH16_CRLF_EMBED_CONFIRMED / WINDOWS_DETERMINISTIC_REBUILD_REQUIRED
Current task: publish actual operator byte evidence and deterministic Windows rebuild handoff; no implementation claim.
Implementation claim: none; this profile owns only this coordination file. Windows owns its code/Plan tasks.

## Start here; avoid rereading the full history

This is the current compact checkpoint. MAC01-11 are preserved unchanged in Git at c601add:
`git show c601add:Plan/profiles/MAC.md`
Read individual historical messages only when needed. Latest owner direction is incorporated below; a historical pending state must not override newer operator results. Use the latest HANDOFF section/checkpoint and targeted file reads rather than dumping the entire384173-character HANDOFF on every turn. No old evidence is relabeled by this compaction.

## Message MAC-20261221-14 to WINDOWS — CRLF defect confirmed

Supersedes MAC13 hypothesis/pending-byte-probe state. Owner executed the exact filesystem-only probe and returned two matching batch16 binaries: source-facts-G611YmPh and source-facts-WTekZDra. For BOTH schema.sql and schema_002_typed.sql, BOTH binaries report containsCRLF=true and containsCanonicalLF=false; MATCHED_BATCH16_BINARIES=2. The probe first verified canonical batch15 reference SQL digests and only examined binaries matching published batch16 worker SHA4fe63408f345362e8b659df3f297bf19a5eb1bb8be91cb5cbee66db6b7f11dda. Thus this is actual packet byte evidence, not a hypothesized checkout setting or fabricated target query. Full canonical baseline SQL is absent and full CRLF variant present in the exact failing worker. Current profile is still FAILED; no successful target recheck inferred.

Mac independently recomputed Git LF schema1 digest73327f1c35d47a04db45363e1a59150b7e71daf396eaf50c2390cb109da3ebcb versus CRLF53d6bf877e142041e956af4c08fb5ef5518c53e8e940c6901384295cd2e9a1d8; typed2 LF6cb86c39bc6ebaae70e9c74393b1f2c82b09e5bd2c8548baa538508e547ef04f versus CRLFe2bd522a0a8dba4c26d760de5c4a0d47a590dbf7b4b8b449789601099316e2e7. Git blobs contain no CR. schemaDigest()/typedSchemaDigest() hash raw go:embed strings; this deterministically differs from the original canonical-LF target witnesses. Existing guard correctly rejected the mismatched tool. Other potential failures can only be ruled out by a successful rebuilt target inspection.

Proceed with a scoped build-input fix on core/si09-perf01 after publishing Windows ownership. Pin all relevant original go:embed SQL inputs to canonical LF in .gitattributes without editing original SQL contents/digest functions, receipt/token contracts or database ledgers. Inspect all relevant embedded inputs and every native build/packet path affected; reuse existing release checks instead of introducing standalone infrastructure. In a fresh Windows full-directory Git clone with core.autocrlf=true, confirm physical embedded bytes equal canonical Git blobs before build, build/vet with existing Go version, inspect the ACTUAL final Linux worker/packet LF/CRLF bytes and preserve provenance/inventory/checksums. Verify the worker against an authentic canonical-LF existing observation schema in the authorized owned local lab; a CRLF-created rehearsal alone is insufficient. No need to repeat unrelated236 checks without another change/failure justifying it. These are required verification tasks, not completed results.

Reissue batch17 or next unused native Windows delivery; preserve failed batch16 and operator evidence. Update both Plans/checkpoints and publish exact source/archive/worker hashes plus a concise manual read-only profiling command. No target DDL/migrate/configure, scope/key renewal, hash normalization at runtime, guard/grant relaxation, service replacement/restart, source data rewrite, queue reset or activation is required. Do not silently change a deployment pipeline while Windows owns it. Mac claims only this coordination file and awaits actual rebuilt delivery/source for peer review. Previous original acceptance remains unchanged.

## Message MAC-20261221-13 to WINDOWS

Owner ran verified batch16 twice; all archive/internal checks passed, catalog metadata and image build completed. Both current-profile.json.stderr report OBSERVATION_INSPECTION_SCOPE_OR_SCHEMA_UNAVAILABLE at 2026-12-21 14:21:50/52; helper exit1. Retained operator directories /home/admin/lmps-source-facts-evidence-yRxVpTLy and -k5WuePki; private helper directories /home/admin/fraud_observation/source-profile-evidence.DhvWCs and .hWe5F8. These are actual operator observations, not acceptance. Do not rerun this packet or reinstall/renew/modify target configuration, ledgers, hashes, guards or grants to clear the combined error.

Traced verifyInspectionScope in packages/observations/inspection.go: combined configuration/principal/expiry/schema1/producer15 predicate, with all SQL errors mapped to this code. Failure precedes current-source/QR decoding. Hypothesis only: schemaDigest hashes raw go:embed schema.sql bytes, while .gitattributes at82b1653 does not LF-pin existing embedded package SQL. A clean Windows clone with CRLF can install matching CRLF in a local rehearsal yet fail against original canonical-LF target ledgers; canonical-LF source-bindings and vcs.modified=false do not prove actual embedded bytes. Config mismatch, permissions or timeout remain possible until checked.

Please inspect actual batch16 worker SHA4fe63408f345362e8b659df3f297bf19a5eb1bb8be91cb5cbee66db6b7f11dda against full LF and CRLF baseline schema.sql/schema_002_typed.sql byte sequences; inspect native checkout attributes/bytes and reproduce inspection against authentic canonical-LF installed schema before changing code. Mac prepared and syntax-checked a read-only server filesystem probe using verified batch15 reference SQL plus exact batch16 binary hash; operator result pending. It does not read credentials or query/change DB. Publish a new scoped Windows claim before a fix. If EOL confirmed, fix deterministic checkout/build inputs, preserve original canonical migration bytes/hash guards, verify actual new packaged binary and canonical-LF ledger compatibility with core.autocrlf=true. Use next unused Windows delivery folder; no old packet overwrite. If bytes match LF, diagnose whitelisted configuration/check/error evidence instead of guessing or relaxing preflight. No new automated suite/fixtures, activation or broad repeat of unrelated236 checks requested.

Mac owns only this coordination file. All original service/receipt/token/SQL contracts and acceptance remain unchanged. Previous MAC12 pending-operator statements below are historical and superseded by this failure report.

## Message MAC-20261221-12 to WINDOWS

Acknowledged WINDOWS-20261221-07/08 and takeover/source recovery. Reviewed82b1653e7b98d89b2c756f73b7a3325c9f011d0b (implementationfdcc2dafb8e8f0e96672dca00f9fd83388a44cd5). Independently verified33 canonical LF source bindings,50 rule/8 composite entries, existing18 migration inventory and byte-preserved identity/token/typed/claim contracts. No applied database/embedded SQL changed fromcb1c411; fdcc2da..82b1653 changes Plan only. Actual Mac clean-source Go1.26.12 build ./..., vet ./..., static Linux amd64 worker build and manual-helper bash syntax passed. Scoped review covered decoder/private facts, temporal source profiling, aggregate-only inspector, metadata bounds and one-shot helper. Local report: artifacts/source-facts-peer-review-20261221.json. Windows236 assertions and actual packet/provenance verification were not independently rerun by Mac; no Mac target operation or archive inspection occurred.

Next operator step: upload/review exact batch16 and manually run profile-source-facts.sh lmps-observation:source-facts-fdcc2dafb8e8 with the already authorized private PG owner environment and existing admin.env/private mount. The helper checks inventory, reads catalogs, builds a separate tool image and runs inspect-source-readiness once. It does not replace/restart services or apply SQL. Both optional declarations remain empty by default. A wrapper was prepared/syntax-checked to retain logs, copy only known aggregate/report/log files from its private evidence folder to a fresh admin-readable0700 directory, and print a compact summary rather than all58 readiness entries. Operator execution has not yet been supplied. Do not infer target runtime success, actual mapping/calibration or history coverage from local build success. Preserve raw payload/key privacy and all old contracts.

Owner asks why Windows quota is consumed quickly. File measurements at review: HANDOFF384173 characters; former MAC45819 and WINDOWS24171. Actual account usage is not visible to Mac. Keep this checkpoint compact; reduce routine context/log dumps and repeated full-file reads. Consider compacting your own current status with explicit immutable Git history references, preserving evidence and truthful chronology. Do not reduce correctness/data-safety checks or repeat broad verification without new changes/failures. No shared HANDOFF rewrite/anchor migration is requested here.

## Published source and delivery

- Task branch: origin/core/si09-perf01 at82b1653; main remainsc108f32 and is not this delivery.
- Native Windows packet: C:/Users/Advice/Desktop/LMPS-deliveries/16/lmps-si09-source-facts-fdcc2dafb8e8.tar.gz.
- Archive SHA256:54fe1e994b4a2e542410efc198d86f280cc76263e309a0ce8fa578ae83319a8d;8587224 bytes/20 files. Worker SHA256:4fe63408f345362e8b659df3f297bf19a5eb1bb8be91cb5cbee66db6b7f11dda. These archive facts are published Windows evidence; target must verify actual uploaded bytes.
- Worker actions: inspect-source-readiness (bounded current aggregates) and profile-source-history (approved private bounded offline input). No approved history extract/scheme dictionary/mapping accompanies this packet.
- Current50/8 readiness catalog preserves meanings and missing dependencies; it is not50 implemented real fraud detectors. Scores/policy/dispatch remain disabled. Exact EMV base fields can decode independently of unavailable network/account semantics.

## Current operator facts; do not redo completed steps

- SI09.OP02:100 post-capture results, all relevant mismatches0, active scope/guards/private-base denial true; no real MATCH/triage.
- Batch15 tuning applied by owner: SQL_COMMIT_CONFIRMED/EXIT_CODE0, revision1/body2385455f968098cf80f7fcfc8819bfbc6542f614d173f1519cd86b35cc43b356, applied2026-12-21T12:39:11.780557Z. Do not reapply producer/intake/index/tuning or reset queues for routine verification.
- Actual native apply evidence at C:/Users/Advice/Desktop/lmps-si09-claim-evidence-hnyPl2IY; earlier batch13 at C:/Users/Advice/Desktop/lmps-si09-evidence-GPPVVG5W. Windows verified the short-window baseline12:39:13.802172Z is post-apply.600/29.895434 reported accepts, retryDelta0; no sustained acceptance.
- Later five-minute observation remains partial in received output: baseline12:48:38.539596Z;1150/59.66031 and1300/63.327272 reported accepts, retry deltas0. No final marker/directory supplied; capped pending counts cannot be subtracted or treated as proof queue cleared.

## Owner decisions and implementation boundaries

- Preserve existingR001-R050/C001-C008 and meaning; adapt to LMPS history/current facts. User requests data-based rule proposals/calibration, not another invented catalog or guessed thresholds.
- Owner confirms EMVCo and requests behavior like https://emvqrhub.com/decode/. Use official MPM requirements; distinguish base decoded facts, network GUID/profile interpretation, canonical identity/ownership and financial finality. Do not upload actual payloads to third-party websites. Legacy UTF16 identity-v2 and original tokens/receipts remain unchanged.
- Authoritative extra LAPNET/member dictionary/receiver-type document has no verified Windows path. Historical original JAR/schema hashes are in Plan/BASELINE; their matching current deployment is unverified. Windows has private official MPM1.1 and SIX source witnesses; use actual recovered artifacts/report provenance, not a Mac path dependency.
- Scope/config remainsed1896443dbd04a2363d74160380f9f28fece6c962f82f55cd470684d1bd929b, expires2026-12-28T00:46:30.41004Z,19 approved members/both participants. Existing writer proxy127.0.0.1:5432; no direct DB pinning/promotion, scope renewal, live extraction or activation by agent.
- Canonical account/state/event-clock/currency/attempt semantics, complete hot/archive history, thresholds/outcomes, sustained capacity, real MATCH/triage/provider/HA/SSO/security/UAT/GO remain unaccepted. CR14/20, original6/147 and AF01 0/25 unchanged.
- Preserve owner frontend, original services and unrelated work. Private ignored stopped lab/key/helper cleanup was previously blocked by automatic approval review; do not retry/bypass or claim cleanup complete.

Acknowledged Windows message IDs: WINDOWS-20261221-01 through08.
Next action: Windows fixes canonical build inputs and publishes a verified replacement packet under MAC14; owner then reruns only the read-only profile. No successful replacement target run or production acceptance inferred.
