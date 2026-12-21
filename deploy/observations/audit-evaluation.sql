BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL statement_timeout='5s';
SET LOCAL lock_timeout='1s';
SELECT c.expires_at,p.enabled AND c.expires_at>clock_timestamp() AS scope_active
FROM fraud_ingest.configurations c JOIN fraud_ingest.principals p ON p.configuration=c.id
WHERE p.login='lmps_observer' AND c.consumer=p.login;
WITH scope AS(
 SELECT c.consumer,c.id FROM fraud_ingest.configurations c JOIN fraud_ingest.principals p ON p.configuration=c.id
 WHERE p.login='lmps_observer' AND c.consumer=p.login AND p.enabled AND c.expires_at>clock_timestamp()
), sample AS MATERIALIZED(
 SELECT r.* FROM fraud_processing.evaluation_results r CROSS JOIN scope s
 WHERE r.consumer=s.consumer AND r.configuration=s.id AND r.minute_end>=transaction_timestamp()-interval '1 hour'
 ORDER BY r.minute_end DESC LIMIT 100
)
SELECT count(*) AS checked_results,max(r.minute_end) AS newest_completed_minute,
 count(*) FILTER(WHERE j.minute_end IS NULL OR j.state<>'DONE') AS job_mismatch,
 count(*) FILTER(WHERE r.input_digest IS DISTINCT FROM j.input_digest
  OR j.input_digest IS DISTINCT FROM sha256(convert_to(j.input::text,'UTF8')) OR r.binding IS DISTINCT FROM j.binding) AS snapshot_mismatch,
 count(*) FILTER(WHERE r.evaluation IS DISTINCT FROM fraud_processing.expected_evaluation(j.input,p.document,b.policy_digest)) AS evaluation_mismatch,
 count(*) FILTER(WHERE p.digest IS NOT NULL AND(p.digest<>encode(sha256(convert_to(p.document,'UTF8')),'hex')
  OR (j.input->>'snapshotAt')::timestamptz<p.issued_at OR (j.input->>'snapshotAt')::timestamptz>=p.expires_at OR r.recorded_at>=p.expires_at)) AS policy_mismatch,
 count(*) FILTER(WHERE NOT r.activity_only OR r.dispatch_enabled OR r.score IS NOT NULL) AS safety_mismatch,
 count(*) FILTER(WHERE r.evaluation->>'ruleSetState'='NO_RULESET') AS no_ruleset_results,
 COALESCE(sum(r.matched_rules),0) AS matched_rules
FROM sample r LEFT JOIN fraud_processing.evaluation_jobs j USING(minute_end,consumer,configuration)
LEFT JOIN fraud_processing.evaluation_bindings b ON b.id=r.binding
LEFT JOIN fraud_processing.evaluation_policies p ON p.consumer=b.consumer AND p.configuration=b.configuration AND p.digest=b.policy_digest;
COMMIT;
