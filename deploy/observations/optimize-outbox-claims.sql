\set ON_ERROR_STOP on
\pset pager off
SET search_path = pg_catalog;
SET lock_timeout = '30s';
SET statement_timeout = '10min';

DO $$
BEGIN
 -- Session lock also excludes existing observation configuration/migration transactions.
 IF NOT pg_try_advisory_lock(15701000) THEN RAISE EXCEPTION 'OBSERVATION_ADMIN_OPERATION_BUSY'; END IF;
 IF current_database()<>'lapnet_eslip_db' OR pg_is_in_recovery() THEN
  RAISE EXCEPTION 'CLAIM_INDEX_WRITER_DATABASE_REQUIRED';
 END IF;
 IF NOT EXISTS(SELECT FROM pg_class WHERE oid='fraud_core.transfer_outbox'::regclass
  AND relowner=(SELECT oid FROM pg_roles WHERE rolname=current_user)) THEN
  RAISE EXCEPTION 'CLAIM_INDEX_TABLE_OWNER_REQUIRED';
 END IF;
 IF (SELECT sha256 FROM fraud_core.schema_migrations WHERE version=15) IS DISTINCT FROM
  'b71022c934f916da305b8fa297c4ce7c77faa0d0f6acc410c590ef8c47f86459'
 OR (SELECT sha256 FROM fraud_ingest.schema_migrations WHERE version=1) IS DISTINCT FROM
  '73327f1c35d47a04db45363e1a59150b7e71daf396eaf50c2390cb109da3ebcb'
 OR (SELECT sha256 FROM fraud_ingest.schema_migrations WHERE version=2) IS DISTINCT FROM
  '6cb86c39bc6ebaae70e9c74393b1f2c82b09e5bd2c8548baa538508e547ef04f' THEN
  RAISE EXCEPTION 'CLAIM_INDEX_SOURCE_LINEAGE_MISMATCH';
 END IF;
END $$;

SELECT to_regclass('fraud_core.transfer_outbox_retry_limit_due') IS NOT NULL AS claim_index_exists \gset
\if :claim_index_exists
 \echo EXISTING_RETRY_INDEX_REQUIRES_MATCHING_VALIDITY_DEFINITION_AND_WITNESS
\else
 CREATE INDEX CONCURRENTLY transfer_outbox_retry_limit_due
 ON fraud_core.transfer_outbox (available_at,event_id)
 WHERE processed_at IS NULL AND quarantined_at IS NULL AND attempts=5;
 COMMENT ON INDEX fraud_core.transfer_outbox_retry_limit_due IS 'lmps-observation-retry-limit-index-v1';
\endif

DO $$
BEGIN
 IF pg_is_in_recovery() OR NOT EXISTS(
  SELECT FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid
  WHERE i.indexrelid=to_regclass('fraud_core.transfer_outbox_retry_limit_due')
   AND i.indrelid='fraud_core.transfer_outbox'::regclass
   AND i.indisvalid AND i.indisready AND i.indislive AND NOT i.indisunique
   AND c.relowner=(SELECT oid FROM pg_roles WHERE rolname=current_user)
   AND pg_get_indexdef(i.indexrelid)='CREATE INDEX transfer_outbox_retry_limit_due ON fraud_core.transfer_outbox USING btree (available_at, event_id) WHERE ((processed_at IS NULL) AND (quarantined_at IS NULL) AND (attempts = 5))'
   AND obj_description(i.indexrelid,'pg_class')='lmps-observation-retry-limit-index-v1'
 ) THEN RAISE EXCEPTION 'CLAIM_INDEX_INCOMPLETE_OR_UNWITNESSED_REVIEW_REQUIRED'; END IF;
END $$;

SELECT indexrelid::regclass AS index_name,indisvalid,indisready,
 pg_size_pretty(pg_relation_size(indexrelid)) AS index_size
FROM pg_index WHERE indexrelid='fraud_core.transfer_outbox_retry_limit_due'::regclass;
SELECT pg_advisory_unlock(15701000) AS claim_tuning_unlocked;
\echo CLAIM_RETRY_INDEX_READY_VERIFY_RUNTIME_AND_QUEUE_PLANS
