\set ON_ERROR_STOP on
\pset pager off
\pset format unaligned
\pset tuples_only on
BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL search_path = pg_catalog;
SET LOCAL timezone = 'UTC';
SET LOCAL statement_timeout = '6s';
SET LOCAL lock_timeout = '1s';
SET LOCAL idle_in_transaction_session_timeout = '10s';
SET LOCAL transaction_timeout = '30s';

DO $$
BEGIN
 IF current_database()<>'lapnet_eslip_db' OR pg_is_in_recovery() THEN
  RAISE EXCEPTION 'BACKLOG_WRITER_DATABASE_REQUIRED';
 END IF;
 IF current_user<>session_user OR NOT EXISTS(SELECT FROM pg_class r JOIN pg_namespace n ON n.oid=r.relnamespace
  WHERE n.nspname='fraud_core' AND r.relname='transfer_outbox'
   AND r.relowner=(SELECT oid FROM pg_roles WHERE rolname=current_user)) THEN
  RAISE EXCEPTION 'BACKLOG_TABLE_OWNER_REQUIRED';
 END IF;
 IF (SELECT sha256 FROM fraud_core.schema_migrations WHERE version=15) IS DISTINCT FROM
  'b71022c934f916da305b8fa297c4ce7c77faa0d0f6acc410c590ef8c47f86459'
 OR (SELECT sha256 FROM fraud_ingest.schema_migrations WHERE version=1) IS DISTINCT FROM
  '73327f1c35d47a04db45363e1a59150b7e71daf396eaf50c2390cb109da3ebcb'
 OR (SELECT sha256 FROM fraud_ingest.schema_migrations WHERE version=2) IS DISTINCT FROM
  '6cb86c39bc6ebaae70e9c74393b1f2c82b09e5bd2c8548baa538508e547ef04f' THEN
  RAISE EXCEPTION 'BACKLOG_SOURCE_LINEAGE_MISMATCH';
 END IF;
 IF NOT EXISTS(SELECT FROM fraud_ingest.principals p
  JOIN fraud_ingest.configurations c ON c.id=p.configuration AND c.consumer=p.login
  WHERE p.login='lmps_observer' AND p.enabled AND c.expires_at>clock_timestamp()) THEN
  RAISE EXCEPTION 'BACKLOG_ACTIVE_SCOPE_REQUIRED';
 END IF;
 IF NOT EXISTS(SELECT FROM pg_index
  WHERE indexrelid=to_regclass('fraud_core.transfer_outbox_observation_scope_due')
   AND indrelid='fraud_core.transfer_outbox'::regclass AND indisvalid AND indisready
   AND obj_description(indexrelid,'pg_class')='lmps-observation-scope-v1:'||
    encode(sha256(convert_to(pg_get_indexdef(indexrelid),'UTF8')),'hex')
   AND encode(sha256(convert_to(pg_get_indexdef(indexrelid),'UTF8')),'hex')=
    (SELECT source_index_sha256 FROM fraud_ingest.schema_migrations WHERE version=1)) THEN
  RAISE EXCEPTION 'BACKLOG_SCOPE_INDEX_WITNESS_REQUIRED';
 END IF;
END $$;

-- Each approved member pair has its own ordered prefix and one overflow sentinel.
-- shortcut: equal pair budgets can undercount a skewed backlog; use complete/truncated, never extrapolate.
WITH scope AS MATERIALIZED (
 SELECT c.* FROM fraud_ingest.configurations c
 JOIN fraud_ingest.principals p ON p.configuration=c.id AND p.login=c.consumer
 WHERE p.login='lmps_observer' AND p.enabled AND c.expires_at>transaction_timestamp()
), pairs AS MATERIALIZED (
 SELECT DISTINCT f.member COLLATE "C" AS from_member,t.member COLLATE "C" AS to_member
 FROM scope s CROSS JOIN LATERAL unnest(s.members) f(member)
 CROSS JOIN LATERAL unnest(s.members) t(member)
), budget AS MATERIALIZED (
 SELECT count(*)::integer AS pair_count,100000/count(*)::integer AS pair_limit FROM pairs
), samples AS MATERIALIZED (
 SELECT p.from_member,p.to_member,q.*,
  row_number() OVER(PARTITION BY p.from_member,p.to_member ORDER BY q.available_at,q.event_id) AS position
 FROM pairs p CROSS JOIN budget b CROSS JOIN LATERAL (
  SELECT e.event_id,e.available_at,e.observed_at,e.attempts,e.lease_until
  FROM fraud_core.transfer_outbox e
  WHERE e.processed_at IS NULL AND e.quarantined_at IS NULL
   AND (e.payload->>'frommember') COLLATE "C"=p.from_member
   AND (e.payload->>'tomember') COLLATE "C"=p.to_member
  ORDER BY e.available_at,e.event_id LIMIT b.pair_limit+1
 ) q
), classified AS MATERIALIZED (
 SELECT q.*,
  CASE WHEN q.attempts=5 THEN 'RETRY_LIMIT'
   WHEN q.available_at>transaction_timestamp() THEN 'FUTURE_AVAILABILITY'
   WHEN q.lease_until>transaction_timestamp() THEN 'ACTIVE_LEASE'
   WHEN q.attempts<5 AND q.available_at<=transaction_timestamp()
    AND (q.lease_until IS NULL OR q.lease_until<=transaction_timestamp()) THEN 'ELIGIBLE'
   ELSE 'UNAVAILABLE_METADATA' END AS reason
 FROM samples q CROSS JOIN budget b WHERE q.position<=b.pair_limit
)
SELECT jsonb_build_object(
 'contract','lmps-scoped-outbox-backlog-v1',
 'checkedAt',transaction_timestamp(),
 'database',current_database(),
 'postmasterStartedAt',pg_postmaster_start_time(),
 'configuration',(SELECT id FROM scope),
 'scopeExpiresAt',(SELECT expires_at FROM scope),
 'memberCount',(SELECT cardinality(members) FROM scope),
 'sampling',jsonb_build_object(
  'strategy','WITNESSED_MEMBER_PAIR_PREFIX',
  'pairCount',(SELECT pair_count FROM budget),
  'perPairLimit',(SELECT pair_limit FROM budget),
  'pendingRowLimit',(SELECT pair_count*pair_limit FROM budget),
  'maximumRowsIncludingSentinels',(SELECT pair_count*(pair_limit+1) FROM budget),
  'rowsRead',(SELECT count(*) FROM samples),
  'truncatedPairs',(SELECT count(*) FROM samples q CROSS JOIN budget b WHERE q.position>b.pair_limit),
  'complete',NOT EXISTS(SELECT FROM samples q CROSS JOIN budget b WHERE q.position>b.pair_limit)
 ),
 'pendingLowerBound',(SELECT count(*) FROM classified),
 'eligibleLowerBound',(SELECT count(*) FROM classified WHERE reason='ELIGIBLE'),
 'retryLimitLowerBound',(SELECT count(*) FROM classified WHERE reason='RETRY_LIMIT'),
 'futureAvailabilityLowerBound',(SELECT count(*) FROM classified WHERE reason='FUTURE_AVAILABILITY'),
 'activeLeaseLowerBound',(SELECT count(*) FROM classified WHERE reason='ACTIVE_LEASE'),
 'unavailableMetadataLowerBound',(SELECT count(*) FROM classified WHERE reason='UNAVAILABLE_METADATA'),
 'oldestSampledObservedAt',(SELECT min(observed_at) FROM classified),
 'oldestEligibleAvailableAt',(SELECT min(available_at) FROM classified WHERE reason='ELIGIBLE'),
 'runtime',(SELECT jsonb_build_object('state',r.state,'observedAt',r.observed_at,
  'lastSuccessAt',r.last_success_at,'configurationMatches',r.configuration=s.id,
  'accepted',r.accepted,'retried',r.retried)
  FROM fraud_ingest.worker_runtime r CROSS JOIN scope s WHERE r.login=s.consumer),
 'readOnly',true,'eta',NULL,'productionReady',false,'capacityAccepted',false
);
COMMIT;
