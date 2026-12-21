BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL statement_timeout='5s';
SET LOCAL lock_timeout='1s';
SELECT c.id AS configuration,c.expires_at,p.enabled AND c.expires_at>clock_timestamp() AS scope_active,
 x.started_at AS case_capture_started_at,fraud_processing.signal_case_guards() AS guards_enabled,
 NOT has_function_privilege(c.consumer,'fraud_processing._signal_complete_evaluation_base(text,timestamptz,uuid,text,jsonb)','EXECUTE') AS private_base_denied
FROM fraud_ingest.configurations c JOIN fraud_ingest.principals p ON p.configuration=c.id AND p.login=c.consumer
LEFT JOIN fraud_processing.signal_case_captures x ON x.consumer=c.consumer AND x.configuration=c.id
WHERE p.login='lmps_observer';
WITH scope AS(
 SELECT c.* FROM fraud_ingest.configurations c JOIN fraud_ingest.principals p ON p.configuration=c.id AND p.login=c.consumer
 WHERE p.login='lmps_observer' AND p.enabled AND c.expires_at>clock_timestamp()
), recent AS MATERIALIZED(
 SELECT r.* FROM fraud_processing.evaluation_results r JOIN scope s ON r.consumer=s.consumer AND r.configuration=s.id
 JOIN fraud_processing.signal_case_captures x ON x.consumer=s.consumer AND x.configuration=s.id
 WHERE r.recorded_at>=x.started_at ORDER BY r.minute_end DESC LIMIT 100
), matches AS MATERIALIZED(
 SELECT r.minute_end,r.consumer,r.configuration,j.value AS evidence FROM recent r
 CROSS JOIN LATERAL jsonb_array_elements(r.evaluation->'results') j WHERE j.value->>'state'='MATCH'
), sample AS MATERIALIZED(
 SELECT c.* FROM fraud_processing.signal_cases c JOIN scope s ON c.consumer=s.consumer AND c.member=ANY(s.members)
 ORDER BY c.created_at DESC,c.id DESC LIMIT 100
)
SELECT (SELECT count(*) FROM recent) AS checked_results,
 (SELECT count(*) FROM matches) AS expected_match_cases,
 (SELECT count(*) FROM matches m LEFT JOIN fraud_processing.signal_cases c
  ON c.minute_end=m.minute_end AND c.consumer=m.consumer AND c.configuration=m.configuration AND c.rule_id=m.evidence->>'id'
  WHERE c.id IS NULL OR c.evidence<>m.evidence) AS missing_or_wrong_cases,
 count(*) AS checked_cases,
 count(*) FILTER(WHERE r.minute_end IS NULL OR j.state<>'DONE' OR r.binding<>c.binding
  OR r.input_digest<>c.input_digest OR c.input_digest<>sha256(convert_to(j.input::text,'UTF8'))
  OR r.evaluation IS DISTINCT FROM fraud_processing.expected_evaluation(j.input,p.document,b.policy_digest)
  OR NOT EXISTS(SELECT FROM jsonb_array_elements(r.evaluation->'results') v WHERE v.value=c.evidence AND v.value->>'state'='MATCH')) AS evidence_mismatch,
 count(*) FILTER(WHERE p.digest IS NULL OR c.rule_sha256<>p.digest OR c.rule_version<>p.version
  OR p.digest<>encode(sha256(convert_to(p.document,'UTF8')),'hex')) AS policy_mismatch,
 count(*) FILTER(WHERE e.operation_id IS NULL OR e.after_state<>c.state
  OR(SELECT count(*) FROM fraud_processing.signal_case_events h WHERE h.case_id=c.id)<>c.revision
  OR(SELECT min(revision) FROM fraud_processing.signal_case_events h WHERE h.case_id=c.id)<>1) AS history_mismatch,
 count(*) FILTER(WHERE c.kind<>'MEMBER_VOLUME_SIGNAL' OR c.score IS NOT NULL OR c.dispatch_enabled) AS safety_mismatch
FROM sample c
LEFT JOIN fraud_processing.evaluation_results r USING(minute_end,consumer,configuration)
LEFT JOIN fraud_processing.evaluation_jobs j USING(minute_end,consumer,configuration)
LEFT JOIN fraud_processing.evaluation_bindings b ON b.id=c.binding
LEFT JOIN fraud_processing.evaluation_policies p ON p.consumer=b.consumer AND p.configuration=b.configuration AND p.digest=b.policy_digest
LEFT JOIN fraud_processing.signal_case_events e ON e.case_id=c.id AND e.revision=c.revision AND e.operation_id=c.last_operation;
COMMIT;
