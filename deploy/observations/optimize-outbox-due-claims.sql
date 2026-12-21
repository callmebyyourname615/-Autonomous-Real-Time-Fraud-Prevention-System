\set ON_ERROR_STOP on
\pset pager off
-- Explicit reviewed forward-only tuning; no producer/intake ledger, source index, scope or receipt rewrites.
BEGIN;
SET LOCAL search_path=pg_catalog;
SET LOCAL lock_timeout='2s';
SET LOCAL statement_timeout='30s';
DO $guard$
DECLARE p pg_proc; index_digest text; current_digest text;
BEGIN
 IF current_database() NOT IN ('lapnet_eslip_db','fraud_observation_lab') OR pg_is_in_recovery() THEN
  RAISE EXCEPTION 'DUE_CLAIM_WRITER_DATABASE_REQUIRED';
 END IF;
 IF NOT pg_try_advisory_xact_lock(15701000) THEN RAISE EXCEPTION 'OBSERVATION_ADMIN_OPERATION_BUSY'; END IF;
 IF NOT EXISTS(SELECT FROM pg_class WHERE oid='fraud_core.transfer_outbox'::regclass
  AND relowner=(SELECT oid FROM pg_roles WHERE rolname=current_user)) THEN
  RAISE EXCEPTION 'DUE_CLAIM_TABLE_OWNER_REQUIRED';
 END IF;
 IF (SELECT sha256 FROM fraud_core.schema_migrations WHERE version=15) IS DISTINCT FROM
  'b71022c934f916da305b8fa297c4ce7c77faa0d0f6acc410c590ef8c47f86459'
 OR (SELECT sha256 FROM fraud_ingest.schema_migrations WHERE version=1) IS DISTINCT FROM
  '73327f1c35d47a04db45363e1a59150b7e71daf396eaf50c2390cb109da3ebcb'
 OR (SELECT sha256 FROM fraud_ingest.schema_migrations WHERE version=2) IS DISTINCT FROM
  '6cb86c39bc6ebaae70e9c74393b1f2c82b09e5bd2c8548baa538508e547ef04f'
 OR (SELECT count(*) FROM fraud_ingest.schema_migrations)<>2 THEN
  RAISE EXCEPTION 'DUE_CLAIM_SOURCE_LINEAGE_MISMATCH';
 END IF;
 SELECT encode(sha256(convert_to(pg_get_indexdef(indexrelid),'UTF8')),'hex') INTO index_digest
 FROM pg_index WHERE indexrelid=to_regclass('fraud_core.transfer_outbox_observation_scope_due')
  AND indisvalid AND indisready AND indislive AND indrelid='fraud_core.transfer_outbox'::regclass AND indnkeyatts=4
  AND obj_description(indexrelid,'pg_class')='lmps-observation-scope-v1:'||encode(sha256(convert_to(pg_get_indexdef(indexrelid),'UTF8')),'hex');
 IF index_digest IS NULL OR index_digest IS DISTINCT FROM
  (SELECT source_index_sha256 FROM fraud_ingest.schema_migrations WHERE version=1) OR index_digest IS DISTINCT FROM
  (SELECT source_index_sha256 FROM fraud_ingest.schema_migrations WHERE version=2) THEN
  RAISE EXCEPTION 'DUE_CLAIM_SCOPE_INDEX_WITNESS_MISMATCH';
 END IF;
 IF NOT EXISTS(SELECT FROM pg_index WHERE indexrelid=to_regclass('fraud_core.transfer_outbox_retry_limit_due')
  AND indisvalid AND indisready AND indislive AND indrelid='fraud_core.transfer_outbox'::regclass
  AND pg_get_indexdef(indexrelid)='CREATE INDEX transfer_outbox_retry_limit_due ON fraud_core.transfer_outbox USING btree (available_at, event_id) WHERE ((processed_at IS NULL) AND (quarantined_at IS NULL) AND (attempts = 5))'
  AND obj_description(indexrelid,'pg_class')='lmps-observation-retry-limit-index-v1') THEN
  RAISE EXCEPTION 'DUE_CLAIM_EXISTING_RETRY_INDEX_REQUIRED';
 END IF;
 SELECT * INTO p FROM pg_proc WHERE oid='fraud_ingest.claim_observation(text,uuid)'::regprocedure;
 IF NOT p.prosecdef OR p.proowner<>(SELECT oid FROM pg_roles WHERE rolname=current_user)
 OR p.proconfig IS DISTINCT FROM ARRAY['search_path=pg_catalog, fraud_ingest']::text[]
 OR EXISTS(SELECT FROM aclexplode(COALESCE(p.proacl,acldefault('f',p.proowner))) WHERE grantee=0 AND privilege_type='EXECUTE') THEN
  RAISE EXCEPTION 'DUE_CLAIM_FUNCTION_OWNER_OR_SECURITY_MISMATCH';
 END IF;
 current_digest:=encode(sha256(convert_to(p.prosrc,'UTF8')),'hex');
 PERFORM set_config('lmps.claim_tuning_apply','off',true);
 PERFORM set_config('lmps.claim_tuning_oid',p.oid::text,true);
 PERFORM set_config('lmps.claim_tuning_acl',COALESCE(p.proacl::text,'DEFAULT'),true);
 PERFORM set_config('lmps.claim_tuning_index',index_digest,true);
 IF to_regclass('fraud_ingest.claim_tuning_revisions') IS NULL THEN
  IF current_digest<>'37c147cc84847e0c99d70cde8b6295c9d386521d5d19311e32cb2cb2c9bf34f7' THEN
   RAISE EXCEPTION 'DUE_CLAIM_BASELINE_BODY_MISMATCH';
  END IF;
  PERFORM set_config('lmps.claim_tuning_apply','on',true);
 ELSE
  IF current_digest<>'2385455f968098cf80f7fcfc8819bfbc6542f614d173f1519cd86b35cc43b356' OR NOT EXISTS(
   SELECT FROM pg_class WHERE oid='fraud_ingest.claim_tuning_revisions'::regclass AND relowner=p.proowner
    AND obj_description(oid,'pg_class')='lmps-observation-due-claim-tuning-v1')
   OR NOT EXISTS(SELECT FROM pg_trigger WHERE tgrelid='fraud_ingest.claim_tuning_revisions'::regclass
    AND tgname='immutable_claim_tuning_revision' AND tgenabled='O' AND tgtype=27
    AND tgfoid='fraud_ingest.immutable_record()'::regprocedure) THEN
   RAISE EXCEPTION 'DUE_CLAIM_TUNING_WITNESS_MISMATCH';
  END IF;
  IF (SELECT count(*) FROM fraud_ingest.claim_tuning_revisions)<>1 OR NOT EXISTS(
   SELECT FROM fraud_ingest.claim_tuning_revisions WHERE revision=1
    AND previous_body_sha256='37c147cc84847e0c99d70cde8b6295c9d386521d5d19311e32cb2cb2c9bf34f7'
    AND body_sha256=current_digest AND source_index_sha256=index_digest
    AND function_oid=p.oid AND function_acl=COALESCE(p.proacl::text,'DEFAULT')) THEN
   RAISE EXCEPTION 'DUE_CLAIM_TUNING_WITNESS_MISMATCH';
  END IF;
 END IF;
END $guard$;
SELECT current_setting('lmps.claim_tuning_apply')='on' AS apply_due_claim_tuning \gset
\if :apply_due_claim_tuning
CREATE TABLE fraud_ingest.claim_tuning_revisions (
 revision integer PRIMARY KEY CHECK(revision=1),
 previous_body_sha256 text NOT NULL CHECK(previous_body_sha256 ~ '^[0-9a-f]{64}$'),
 body_sha256 text NOT NULL CHECK(body_sha256 ~ '^[0-9a-f]{64}$'),
 source_index_sha256 text NOT NULL CHECK(source_index_sha256 ~ '^[0-9a-f]{64}$'),
 function_oid oid NOT NULL,function_acl text NOT NULL,applied_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
REVOKE ALL ON fraud_ingest.claim_tuning_revisions FROM PUBLIC;
COMMENT ON TABLE fraud_ingest.claim_tuning_revisions IS 'lmps-observation-due-claim-tuning-v1';
CREATE TRIGGER immutable_claim_tuning_revision BEFORE UPDATE OR DELETE ON fraud_ingest.claim_tuning_revisions
 FOR EACH ROW EXECUTE FUNCTION fraud_ingest.immutable_record();
CREATE OR REPLACE FUNCTION fraud_ingest.claim_observation(p_witness text,p_token uuid)
RETURNS TABLE(event_id bigint,source_id bigint,source_txtime timestamp,observed_at timestamptz,payload jsonb,source_digest text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,fraud_ingest AS $$
DECLARE c fraud_ingest.configurations; candidate_id bigint; candidate_at timestamptz;
BEGIN
 c:=fraud_ingest.actor(p_witness);
 IF p_token IS NULL THEN RAISE EXCEPTION 'INVALID_OBSERVATION_LEASE'; END IF;
 UPDATE fraud_core.transfer_outbox e SET quarantined_at=clock_timestamp(),last_error_code='RETRY_LIMIT'
 WHERE e.event_id IN (SELECT q.event_id FROM fraud_core.transfer_outbox q
  WHERE q.processed_at IS NULL AND q.quarantined_at IS NULL AND q.attempts=5
  AND(q.lease_until IS NULL OR q.lease_until<=clock_timestamp())
  AND (q.payload->>'frommember') COLLATE "C"=ANY(c.members) AND (q.payload->>'tomember') COLLATE "C"=ANY(c.members)
  ORDER BY q.available_at,q.event_id LIMIT 1 FOR UPDATE SKIP LOCKED);
 -- Probe pair heads without locking unrelated candidates. A locked/changed global head uses the original ordered fallback.
 SELECT h.event_id,h.available_at INTO candidate_id,candidate_at
 FROM unnest(c.members) f(member) CROSS JOIN unnest(c.members) t(member)
 CROSS JOIN LATERAL (
  SELECT q.event_id,q.available_at FROM fraud_core.transfer_outbox q
  WHERE q.processed_at IS NULL AND q.quarantined_at IS NULL AND q.attempts<5
   AND q.available_at<=clock_timestamp() AND(q.lease_until IS NULL OR q.lease_until<=clock_timestamp())
   AND(q.payload->>'frommember') COLLATE "C"=f.member COLLATE "C"
   AND(q.payload->>'tomember') COLLATE "C"=t.member COLLATE "C"
  ORDER BY q.available_at,q.event_id LIMIT 1
 ) h ORDER BY h.available_at,h.event_id LIMIT 1;
 IF candidate_id IS NULL THEN RETURN; END IF;
 RETURN QUERY WITH due AS (
  SELECT q.event_id FROM fraud_core.transfer_outbox q
  WHERE q.event_id=candidate_id AND q.available_at=candidate_at
   AND q.processed_at IS NULL AND q.quarantined_at IS NULL AND q.attempts<5
   AND q.available_at<=clock_timestamp() AND(q.lease_until IS NULL OR q.lease_until<=clock_timestamp())
   AND(q.payload->>'frommember') COLLATE "C"=ANY(c.members) AND(q.payload->>'tomember') COLLATE "C"=ANY(c.members)
  FOR UPDATE SKIP LOCKED
 ) UPDATE fraud_core.transfer_outbox e SET attempts=e.attempts+1,lease_token=p_token,
  lease_until=clock_timestamp()+interval '60 seconds',claimed_by=session_user
 FROM due WHERE e.event_id=due.event_id
 RETURNING e.event_id,e.source_id,e.source_txtime,e.observed_at,
  CASE WHEN octet_length(e.payload::text)<=65536 THEN e.payload ELSE '{}'::jsonb END,
  encode(sha256(convert_to(e.payload::text,'UTF8')),'hex');
 IF FOUND THEN RETURN; END IF;
 RETURN QUERY WITH due AS (
  SELECT q.event_id FROM fraud_core.transfer_outbox q
  WHERE q.processed_at IS NULL AND q.quarantined_at IS NULL AND q.attempts<5
   AND q.available_at<=clock_timestamp() AND(q.lease_until IS NULL OR q.lease_until<=clock_timestamp())
   AND (q.payload->>'frommember') COLLATE "C"=ANY(c.members) AND (q.payload->>'tomember') COLLATE "C"=ANY(c.members)
  ORDER BY q.available_at,q.event_id LIMIT 1 FOR UPDATE SKIP LOCKED
 ) UPDATE fraud_core.transfer_outbox e SET attempts=e.attempts+1,lease_token=p_token,
  lease_until=clock_timestamp()+interval '60 seconds',claimed_by=session_user
 FROM due WHERE e.event_id=due.event_id
 RETURNING e.event_id,e.source_id,e.source_txtime,e.observed_at,
  CASE WHEN octet_length(e.payload::text)<=65536 THEN e.payload ELSE '{}'::jsonb END,
  encode(sha256(convert_to(e.payload::text,'UTF8')),'hex');
END $$;
INSERT INTO fraud_ingest.claim_tuning_revisions(revision,previous_body_sha256,body_sha256,source_index_sha256,function_oid,function_acl)
VALUES(1,'37c147cc84847e0c99d70cde8b6295c9d386521d5d19311e32cb2cb2c9bf34f7','2385455f968098cf80f7fcfc8819bfbc6542f614d173f1519cd86b35cc43b356',
 current_setting('lmps.claim_tuning_index'),current_setting('lmps.claim_tuning_oid')::oid,current_setting('lmps.claim_tuning_acl'));
\endif
DO $verify$
BEGIN
 IF NOT EXISTS(SELECT FROM pg_proc WHERE oid=current_setting('lmps.claim_tuning_oid')::oid
  AND oid='fraud_ingest.claim_observation(text,uuid)'::regprocedure
  AND prosecdef AND proowner=(SELECT oid FROM pg_roles WHERE rolname=current_user)
  AND proconfig=ARRAY['search_path=pg_catalog, fraud_ingest']::text[]
  AND COALESCE(proacl::text,'DEFAULT')=current_setting('lmps.claim_tuning_acl')
  AND encode(sha256(convert_to(prosrc,'UTF8')),'hex')='2385455f968098cf80f7fcfc8819bfbc6542f614d173f1519cd86b35cc43b356') THEN
  RAISE EXCEPTION 'DUE_CLAIM_PUBLICATION_WITNESS_FAILED';
 END IF;
END $verify$;
COMMIT;
\echo DUE_CLAIM_TUNING_V1_READY_REVIEW_ACTUAL_WORKER_AND_BACKLOG
