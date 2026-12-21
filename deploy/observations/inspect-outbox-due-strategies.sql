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
BEGIN
 IF NOT EXISTS(SELECT FROM pg_proc p WHERE p.oid='fraud_ingest.claim_observation(text,uuid)'::regprocedure
  AND p.prosecdef AND p.proowner=(SELECT relowner FROM pg_class WHERE oid='fraud_core.transfer_outbox'::regclass)
  AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=
   '37c147cc84847e0c99d70cde8b6295c9d386521d5d19311e32cb2cb2c9bf34f7') THEN
  RAISE EXCEPTION 'DUE_DIAGNOSTIC_CLAIM_BODY_MISMATCH';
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
