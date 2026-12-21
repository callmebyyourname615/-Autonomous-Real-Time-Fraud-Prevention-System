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

-- shortcut: first 100000 pending events and last 10000 retained event IDs; not whole-queue coverage.
WITH scope AS MATERIALIZED (
 SELECT c.* FROM fraud_ingest.configurations c
 JOIN fraud_ingest.principals p ON p.configuration=c.id AND p.login=c.consumer
 WHERE p.login='lmps_observer' AND p.enabled AND c.expires_at>transaction_timestamp()
), prefix AS MATERIALIZED (
 SELECT event_id,available_at,observed_at,attempts,lease_until,
  (payload->>'frommember') COLLATE "C" AS from_member,
  (payload->>'tomember') COLLATE "C" AS to_member
 FROM fraud_core.transfer_outbox
 WHERE processed_at IS NULL AND quarantined_at IS NULL
 ORDER BY available_at,event_id LIMIT 100000
), classified AS MATERIALIZED (
 SELECT q.*,row_number() OVER(ORDER BY q.available_at,q.event_id) AS position,
  (q.from_member=ANY(s.members) AND q.to_member=ANY(s.members)) IS TRUE AS in_scope,
  CASE
   WHEN (q.from_member=ANY(s.members) AND q.to_member=ANY(s.members)) IS NOT TRUE THEN 'OUTSIDE_OR_MISSING_SCOPE'
   WHEN q.attempts=5 THEN 'RETRY_LIMIT'
   WHEN q.available_at>transaction_timestamp() THEN 'FUTURE_AVAILABILITY'
   WHEN q.lease_until>transaction_timestamp() THEN 'ACTIVE_LEASE'
   WHEN q.attempts<5 AND q.available_at<=transaction_timestamp()
    AND (q.lease_until IS NULL OR q.lease_until<=transaction_timestamp()) THEN 'ELIGIBLE'
   ELSE 'UNAVAILABLE_METADATA'
  END AS reason
 FROM prefix q CROSS JOIN scope s
), recent AS MATERIALIZED (
 SELECT observed_at,processed_at,quarantined_at,
  (payload->>'frommember') COLLATE "C" AS from_member,
  (payload->>'tomember') COLLATE "C" AS to_member
 FROM fraud_core.transfer_outbox ORDER BY event_id DESC LIMIT 10000
), recent_scoped AS MATERIALIZED (
 SELECT q.* FROM recent q CROSS JOIN scope s
 WHERE (q.from_member=ANY(s.members) AND q.to_member=ANY(s.members)) IS TRUE
)
SELECT jsonb_build_object(
 'contract','lmps-outbox-backlog-diagnostic-v1',
 'checkedAt',transaction_timestamp(),
 'database',current_database(),
 'postmasterStartedAt',pg_postmaster_start_time(),
 'configuration',(SELECT id FROM scope),
 'scopeExpiresAt',(SELECT expires_at FROM scope),
 'memberCount',(SELECT cardinality(members) FROM scope),
 'prefix',jsonb_build_object(
  'limit',100000,'sampled',(SELECT count(*) FROM classified),
  'complete',(SELECT count(*)<100000 FROM classified),
  'inScopePendingLowerBound',(SELECT count(*) FROM classified WHERE in_scope),
  'eligibleLowerBound',(SELECT count(*) FROM classified WHERE reason='ELIGIBLE'),
  'firstEligiblePosition',(SELECT min(position) FROM classified WHERE reason='ELIGIBLE'),
  'outsideOrMissingScope',(SELECT count(*) FROM classified WHERE reason='OUTSIDE_OR_MISSING_SCOPE'),
  'retryLimit',(SELECT count(*) FROM classified WHERE reason='RETRY_LIMIT'),
  'futureAvailability',(SELECT count(*) FROM classified WHERE reason='FUTURE_AVAILABILITY'),
  'activeLease',(SELECT count(*) FROM classified WHERE reason='ACTIVE_LEASE'),
  'unavailableMetadata',(SELECT count(*) FROM classified WHERE reason='UNAVAILABLE_METADATA'),
  'oldestInScopeObservedAt',(SELECT min(observed_at) FROM classified WHERE in_scope),
  'oldestEligibleAvailableAt',(SELECT min(available_at) FROM classified WHERE reason='ELIGIBLE')
 ),
 'recent',jsonb_build_object(
  'limit',10000,'sampled',(SELECT count(*) FROM recent),
  'retainedSampleComplete',(SELECT count(*)<10000 FROM recent),
  'oldestObservedAt',(SELECT min(observed_at) FROM recent),
  'newestObservedAt',(SELECT max(observed_at) FROM recent),
  'inScope',(SELECT count(*) FROM recent_scoped),
  'inScopeArrivalsLast60sLowerBound',(SELECT count(*) FROM recent_scoped
   WHERE observed_at>=transaction_timestamp()-interval '60s' AND observed_at<=transaction_timestamp()),
  'inScopeSourceAcksLast60sLowerBound',(SELECT count(*) FROM recent_scoped
   WHERE processed_at>=transaction_timestamp()-interval '60s' AND processed_at<=transaction_timestamp()),
  'inScopeQuarantinedLowerBound',(SELECT count(*) FROM recent_scoped WHERE quarantined_at IS NOT NULL),
  'futureObservedCount',(SELECT count(*) FROM recent_scoped WHERE observed_at>transaction_timestamp())
 ),
 'runtime',(SELECT jsonb_build_object('state',r.state,'observedAt',r.observed_at,
  'lastSuccessAt',r.last_success_at,'configurationMatches',r.configuration=s.id,
  'accepted',r.accepted,'retried',r.retried)
  FROM fraud_ingest.worker_runtime r CROSS JOIN scope s WHERE r.login=s.consumer),
 'productionReady',false,'capacityAccepted',false
);
COMMIT;
