\set ON_ERROR_STOP on
-- Run guards and retain the aggregate backlog snapshot first; neither script claims work.
\ir inspect-outbox-backlog.sql
BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL search_path = pg_catalog;
SET LOCAL timezone = 'UTC';
SET LOCAL statement_timeout = '6s';
SET LOCAL lock_timeout = '1s';
SET LOCAL transaction_timeout = '30s';
SET LOCAL idle_in_transaction_session_timeout = '10s';
-- Literal-array SELECT plans can differ from the cached PL/pgSQL claim plan.
SET LOCAL plan_cache_mode = force_generic_plan;

DO $$
DECLARE body_digest text; fn pg_proc;
BEGIN
 SELECT * INTO fn FROM pg_proc WHERE oid='fraud_ingest.claim_observation(text,uuid)'::regprocedure;
 body_digest:=encode(sha256(convert_to(fn.prosrc,'UTF8')),'hex');
 IF NOT fn.prosecdef OR fn.proowner<>(SELECT relowner FROM pg_class WHERE oid='fraud_core.transfer_outbox'::regclass) THEN
  RAISE EXCEPTION 'DUE_DIAGNOSTIC_CLAIM_BODY_MISMATCH';
 END IF;
 IF to_regclass('fraud_ingest.claim_tuning_revisions') IS NULL THEN
  IF body_digest<>'37c147cc84847e0c99d70cde8b6295c9d386521d5d19311e32cb2cb2c9bf34f7' THEN
   RAISE EXCEPTION 'DUE_DIAGNOSTIC_CLAIM_BODY_MISMATCH';
  END IF;
 ELSE
  IF body_digest<>'2385455f968098cf80f7fcfc8819bfbc6542f614d173f1519cd86b35cc43b356'
   OR fn.proconfig IS DISTINCT FROM ARRAY['search_path=pg_catalog, fraud_ingest']::text[]
   OR NOT EXISTS(SELECT FROM pg_class WHERE oid='fraud_ingest.claim_tuning_revisions'::regclass
    AND relowner=fn.proowner AND obj_description(oid,'pg_class')='lmps-observation-due-claim-tuning-v1')
   OR NOT EXISTS(SELECT FROM pg_trigger WHERE tgrelid='fraud_ingest.claim_tuning_revisions'::regclass
    AND tgname='immutable_claim_tuning_revision' AND tgtype=27 AND tgenabled='O'
    AND tgfoid='fraud_ingest.immutable_record()'::regprocedure) THEN
   RAISE EXCEPTION 'DUE_DIAGNOSTIC_CLAIM_BODY_MISMATCH';
  END IF;
  IF (SELECT count(*) FROM fraud_ingest.claim_tuning_revisions)<>1 OR NOT EXISTS(
   SELECT FROM fraud_ingest.claim_tuning_revisions WHERE revision=1 AND function_oid=fn.oid
    AND previous_body_sha256='37c147cc84847e0c99d70cde8b6295c9d386521d5d19311e32cb2cb2c9bf34f7'
    AND body_sha256=body_digest AND function_acl=COALESCE(fn.proacl::text,'DEFAULT')
    AND source_index_sha256=(SELECT source_index_sha256 FROM fraud_ingest.schema_migrations WHERE version=1)) THEN
   RAISE EXCEPTION 'DUE_DIAGNOSTIC_CLAIM_BODY_MISMATCH';
  END IF;
 END IF;
 IF NOT EXISTS(SELECT FROM fraud_ingest.principals p
  JOIN fraud_ingest.configurations c ON c.id=p.configuration AND c.consumer=p.login
  WHERE p.login='lmps_observer' AND p.enabled AND c.expires_at>clock_timestamp()) THEN
  RAISE EXCEPTION 'DUE_DIAGNOSTIC_ACTIVE_SCOPE_REQUIRED';
 END IF;
END $$;

SELECT c.members::text AS due_diagnostic_members
FROM fraud_ingest.configurations c JOIN fraud_ingest.principals p ON p.configuration=c.id AND p.login=c.consumer
WHERE p.login='lmps_observer' AND p.enabled AND c.expires_at>transaction_timestamp()
\gset
SELECT jsonb_build_object('contract','lmps-outbox-due-strategy-diagnostic-v1',
 'checkedAt',transaction_timestamp(),'configuration',c.id,'memberPairs',cardinality(c.members)^2,
 'planMode','FORCED_GENERIC_SELECT_ONLY','productionReady',false)
FROM fraud_ingest.configurations c JOIN fraud_ingest.principals p ON p.configuration=c.id AND p.login=c.consumer
WHERE p.login='lmps_observer';

PREPARE lmps_due_original(text[]) AS
SELECT q.event_id FROM fraud_core.transfer_outbox q
WHERE q.processed_at IS NULL AND q.quarantined_at IS NULL AND q.attempts<5
 AND q.available_at<=clock_timestamp() AND(q.lease_until IS NULL OR q.lease_until<=clock_timestamp())
 AND(q.payload->>'frommember') COLLATE "C"=ANY($1)
 AND(q.payload->>'tomember') COLLATE "C"=ANY($1)
ORDER BY q.available_at,q.event_id LIMIT 1;

-- SELECT-only investigation, not a replacement for the claim's row-locking protocol.
PREPARE lmps_due_pairs(text[]) AS
SELECT candidate.event_id FROM unnest($1) f(member) CROSS JOIN unnest($1) t(member)
CROSS JOIN LATERAL (
 SELECT q.event_id,q.available_at FROM fraud_core.transfer_outbox q
 WHERE q.processed_at IS NULL AND q.quarantined_at IS NULL AND q.attempts<5
  AND q.available_at<=clock_timestamp() AND(q.lease_until IS NULL OR q.lease_until<=clock_timestamp())
  AND(q.payload->>'frommember') COLLATE "C"=f.member COLLATE "C"
  AND(q.payload->>'tomember') COLLATE "C"=t.member COLLATE "C"
 ORDER BY q.available_at,q.event_id LIMIT 1
) candidate
ORDER BY candidate.available_at,candidate.event_id LIMIT 1;

\echo ORIGINAL_DUE_FORCED_GENERIC_SELECT_ONLY
EXPLAIN(ANALYZE,BUFFERS,TIMING OFF) EXECUTE lmps_due_original(:'due_diagnostic_members'::text[]);
\echo MEMBER_PAIR_FORCED_GENERIC_SELECT_ONLY
EXPLAIN(ANALYZE,BUFFERS,TIMING OFF) EXECUTE lmps_due_pairs(:'due_diagnostic_members'::text[]);

-- Freeze the cutoff for parity: a lease can expire between the two EXPLAIN statements above.
WITH scope AS MATERIALIZED (SELECT :'due_diagnostic_members'::text[] AS members),
original AS MATERIALIZED (
 SELECT q.event_id FROM fraud_core.transfer_outbox q CROSS JOIN scope s
 WHERE q.processed_at IS NULL AND q.quarantined_at IS NULL AND q.attempts<5
  AND q.available_at<=transaction_timestamp() AND(q.lease_until IS NULL OR q.lease_until<=transaction_timestamp())
  AND(q.payload->>'frommember') COLLATE "C"=ANY(s.members)
  AND(q.payload->>'tomember') COLLATE "C"=ANY(s.members)
 ORDER BY q.available_at,q.event_id LIMIT 1
), paired AS MATERIALIZED (
 SELECT candidate.event_id FROM scope s CROSS JOIN unnest(s.members) f(member) CROSS JOIN unnest(s.members) t(member)
 CROSS JOIN LATERAL (
  SELECT q.event_id,q.available_at FROM fraud_core.transfer_outbox q
  WHERE q.processed_at IS NULL AND q.quarantined_at IS NULL AND q.attempts<5
   AND q.available_at<=transaction_timestamp() AND(q.lease_until IS NULL OR q.lease_until<=transaction_timestamp())
   AND(q.payload->>'frommember') COLLATE "C"=f.member COLLATE "C"
   AND(q.payload->>'tomember') COLLATE "C"=t.member COLLATE "C"
  ORDER BY q.available_at,q.event_id LIMIT 1
 ) candidate ORDER BY candidate.available_at,candidate.event_id LIMIT 1
)
SELECT jsonb_build_object('fixedCutoff',transaction_timestamp(),
 'sameOldestCandidate',NOT EXISTS((TABLE original EXCEPT TABLE paired) UNION ALL (TABLE paired EXCEPT TABLE original)),
 'originalCandidateCount',(SELECT count(*) FROM original),'pairedCandidateCount',(SELECT count(*) FROM paired));
DEALLOCATE lmps_due_original;
DEALLOCATE lmps_due_pairs;
COMMIT;
