\set ON_ERROR_STOP on
-- The strategy script first verifies the owner, writer, active scope, original lineages/index and known claim witness.
\ir inspect-outbox-due-strategies.sql
BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL search_path=pg_catalog;
SET LOCAL statement_timeout='6s';
SET LOCAL lock_timeout='1s';
DO $$
BEGIN
 IF NOT EXISTS(SELECT FROM fraud_ingest.claim_tuning_revisions WHERE revision=1
  AND body_sha256='2385455f968098cf80f7fcfc8819bfbc6542f614d173f1519cd86b35cc43b356') THEN
  RAISE EXCEPTION 'DUE_CLAIM_TUNING_REQUIRED';
 END IF;
END $$;
SELECT jsonb_build_object('contract','lmps-outbox-due-claim-audit-v1','checkedAt',clock_timestamp(),
 'revision',revision,'appliedAt',applied_at,'claimBodySha256',body_sha256,
 'productionReady',false,'capacityAccepted',false,'claimExecuted',false)
FROM fraud_ingest.claim_tuning_revisions;
COMMIT;
