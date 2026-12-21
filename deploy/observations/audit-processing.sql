BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL statement_timeout = '5s';
SET LOCAL lock_timeout = '1s';

SELECT c.expires_at,
       p.enabled AND c.expires_at > clock_timestamp() AS scope_active
FROM fraud_ingest.configurations c
JOIN fraud_ingest.principals p ON p.configuration = c.id
WHERE p.login = 'lmps_observer' AND c.consumer = p.login;

WITH scope AS (
  SELECT c.consumer, c.members
  FROM fraud_ingest.configurations c
  JOIN fraud_ingest.principals p ON p.configuration = c.id
  WHERE p.login = 'lmps_observer' AND c.consumer = p.login
    AND p.enabled AND c.expires_at > clock_timestamp()
), sample AS MATERIALIZED (
  SELECT j.* FROM fraud_processing.jobs j CROSS JOIN scope s
  WHERE j.consumer = s.consumer AND j.state = 'BLOCKED'
    AND j.observed_at >= transaction_timestamp() - interval '1 hour'
    AND j.from_member = ANY(s.members) AND j.to_member = ANY(s.members)
  ORDER BY j.observed_at DESC, j.event_id DESC LIMIT 100
)
SELECT count(*) AS checked_prepared_jobs,
       max(r.processed_at) AS newest_prepared_at,
       count(*) FILTER (WHERE o.event_id IS NULL OR i.event_id IS NULL) AS receipt_missing,
       count(*) FILTER (WHERE e.processed_at IS NULL) AS source_not_acked,
       count(*) FILTER (WHERE r.event_id IS NULL) AS result_missing,
       count(*) FILTER (WHERE k.source_id IS NULL) AS source_key_missing,
       count(*) FILTER (WHERE
         ROW(o.source_id,o.source_txtime,o.configuration) IS DISTINCT FROM ROW(j.source_id,j.source_txtime,j.configuration)
         OR ROW(e.source_id,e.source_txtime) IS DISTINCT FROM ROW(j.source_id,j.source_txtime)
         OR ROW(r.source_id,r.source_txtime,r.consumer) IS DISTINCT FROM ROW(j.source_id,j.source_txtime,j.consumer)
         OR ROW(i.from_member,i.to_member) IS DISTINCT FROM ROW(j.from_member,j.to_member)
         OR o.source_digest IS DISTINCT FROM sha256(convert_to(e.payload::text,'UTF8'))
         OR r.source_digest IS DISTINCT FROM o.source_digest
       ) AS evidence_mismatch,
       count(*) FILTER (WHERE
         o.financial_state IS DISTINCT FROM 'UNKNOWN' OR o.mapping_version IS DISTINCT FROM 'UNMAPPED'
         OR i.contract_version IS DISTINCT FROM 'lmps-source-identity-v2'
         OR i.mapping_status IS DISTINCT FROM 'UNMAPPED' OR i.account_verified IS DISTINCT FROM false
         OR r.financial_state IS DISTINCT FROM 'UNKNOWN' OR r.mapping_version IS DISTINCT FROM 'UNMAPPED'
         OR r.outcome IS DISTINCT FROM 'BLOCKED' OR r.score IS NOT NULL
         OR r.processor_version IS DISTINCT FROM 'lmps-source-preparation-v1'
         OR r.blockers IS DISTINCT FROM ARRAY['ACCOUNT_IDENTITY_UNVERIFIED','REAL_RULESET_NOT_CONFIGURED','SOURCE_MAPPING_UNAVAILABLE']
       ) AS state_mismatch
FROM sample j
LEFT JOIN fraud_ingest.observations o USING (observed_at,event_id)
LEFT JOIN fraud_ingest.identity_observations i USING (observed_at,event_id)
LEFT JOIN fraud_core.transfer_outbox e USING (observed_at,event_id)
LEFT JOIN fraud_processing.results r USING (observed_at,event_id)
LEFT JOIN fraud_processing.source_keys k
  ON k.consumer=j.consumer AND k.source_id=j.source_id AND k.source_txtime=j.source_txtime;
COMMIT;
