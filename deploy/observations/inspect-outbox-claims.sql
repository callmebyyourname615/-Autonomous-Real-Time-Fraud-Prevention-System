\set ON_ERROR_STOP on
\pset pager off
BEGIN READ ONLY;
SET LOCAL statement_timeout='6s';
SET LOCAL lock_timeout='1s';
SELECT now() AS checked_at,inet_server_addr() AS backend_ip,pg_is_in_recovery() AS is_replica;
SELECT indexrelid::regclass AS index_name,indisvalid,indisready,
 pg_size_pretty(pg_relation_size(indexrelid)) AS index_size
FROM pg_index WHERE indexrelid=to_regclass('fraud_core.transfer_outbox_retry_limit_due');
SELECT members::text AS diagnostic_members
FROM fraud_ingest.configurations WHERE id=(SELECT configuration FROM fraud_ingest.principals WHERE login='lmps_observer')
\gset

\echo EXHAUSTED_RETRY_CANDIDATE_SELECT_ONLY
EXPLAIN(ANALYZE,BUFFERS,TIMING OFF)
SELECT q.event_id FROM fraud_core.transfer_outbox q
WHERE q.processed_at IS NULL AND q.quarantined_at IS NULL AND q.attempts=5
 AND(q.lease_until IS NULL OR q.lease_until<=clock_timestamp())
 AND(q.payload->>'frommember') COLLATE "C"=ANY(:'diagnostic_members'::text[])
 AND(q.payload->>'tomember') COLLATE "C"=ANY(:'diagnostic_members'::text[])
ORDER BY q.available_at,q.event_id LIMIT 1;

\echo DUE_CANDIDATE_SELECT_ONLY
EXPLAIN(ANALYZE,BUFFERS,TIMING OFF)
SELECT q.event_id FROM fraud_core.transfer_outbox q
WHERE q.processed_at IS NULL AND q.quarantined_at IS NULL AND q.attempts<5
 AND q.available_at<=clock_timestamp() AND(q.lease_until IS NULL OR q.lease_until<=clock_timestamp())
 AND(q.payload->>'frommember') COLLATE "C"=ANY(:'diagnostic_members'::text[])
 AND(q.payload->>'tomember') COLLATE "C"=ANY(:'diagnostic_members'::text[])
ORDER BY q.available_at,q.event_id LIMIT 1;
COMMIT;
