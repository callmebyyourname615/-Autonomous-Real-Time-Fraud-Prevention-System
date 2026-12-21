BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL statement_timeout='5s';
SET LOCAL lock_timeout='1s';
SELECT c.expires_at,p.enabled AND c.expires_at>clock_timestamp() AS scope_active,a.started_at AS capture_started_at
FROM fraud_ingest.configurations c JOIN fraud_ingest.principals p ON p.configuration=c.id
LEFT JOIN fraud_processing.activity_captures a ON a.consumer=c.consumer AND a.configuration=c.id
WHERE p.login='lmps_observer' AND c.consumer=p.login;

WITH scope AS (
 SELECT c.consumer,c.id,c.members,a.started_at FROM fraud_ingest.configurations c
 JOIN fraud_ingest.principals p ON p.configuration=c.id
 JOIN fraud_processing.activity_captures a ON a.consumer=c.consumer AND a.configuration=c.id
 WHERE p.login='lmps_observer' AND c.consumer=p.login AND p.enabled AND c.expires_at>clock_timestamp()
), sample AS MATERIALIZED (
 SELECT r.processed_at,r.financial_state,r.mapping_version,r.outcome,r.score,
  k.consumer,k.first_recorded_at,i.from_member,i.to_member,s.id AS configuration
 FROM fraud_processing.results r JOIN fraud_processing.source_keys k USING(consumer,source_id,source_txtime)
 JOIN fraud_ingest.identity_observations i USING(observed_at,event_id) CROSS JOIN scope s
 WHERE r.consumer=s.consumer AND r.processing_configuration=s.id
  AND r.observed_at>=transaction_timestamp()-interval '1 hour' AND k.first_recorded_at>=s.started_at
  AND r.observed_at=k.first_receipt_at AND r.event_id=k.first_receipt_event
  AND i.from_member=ANY(s.members) AND i.to_member=ANY(s.members)
 ORDER BY r.observed_at DESC,r.event_id DESC LIMIT 100
), grouped AS (
 SELECT date_trunc('minute',first_recorded_at AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' AS minute_at,
  consumer,configuration,from_member,to_member,count(*) AS sampled_keys
 FROM sample GROUP BY 1,2,3,4,5
)
SELECT (SELECT count(*) FROM sample) AS checked_new_source_keys,
 (SELECT max(processed_at) FROM sample) AS newest_prepared_at,
 count(*) AS sampled_route_minutes,
 count(*) FILTER(WHERE b.minute_at IS NULL) AS missing_buckets,
 count(*) FILTER(WHERE b.source_records<g.sampled_keys) AS below_sample_count,
 (SELECT count(*) FROM sample WHERE financial_state<>'UNKNOWN' OR mapping_version<>'UNMAPPED' OR outcome<>'BLOCKED' OR score IS NOT NULL) AS financial_state_mismatch
FROM grouped g LEFT JOIN fraud_processing.activity_minutes b USING(minute_at,consumer,configuration,from_member,to_member);
COMMIT;
