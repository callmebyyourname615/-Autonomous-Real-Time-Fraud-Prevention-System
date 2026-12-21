BEGIN READ ONLY;
SET LOCAL statement_timeout = '5s';
SET LOCAL lock_timeout = '1s';

SELECT c.expires_at,
       p.enabled AND c.expires_at > transaction_timestamp() AS scope_active
FROM fraud_ingest.configurations c
JOIN fraud_ingest.principals p ON p.configuration = c.id
WHERE p.login = 'lmps_observer' AND c.consumer = p.login;

-- shortcut: only the latest 1000 event IDs; use a reviewed wider window for coverage.
WITH latest AS MATERIALIZED (
  SELECT source_id, source_txtime, observed_at, payload
  FROM fraud_core.transfer_outbox
  ORDER BY event_id DESC LIMIT 1000
), scope AS MATERIALIZED (
  SELECT c.members
  FROM fraud_ingest.configurations c
  JOIN fraud_ingest.principals p ON p.configuration = c.id
  WHERE p.login = 'lmps_observer' AND c.consumer = p.login AND p.enabled
    AND c.expires_at > transaction_timestamp()
), keys AS MATERIALIZED (
  SELECT DISTINCT e.source_id, e.source_txtime
  FROM latest e CROSS JOIN scope s
  WHERE e.observed_at >= transaction_timestamp() - interval '1 hour'
    AND (e.payload->>'frommember') COLLATE "C" = ANY(s.members)
    AND (e.payload->>'tomember') COLLATE "C" = ANY(s.members)
    AND e.payload->>'result' IS NULL
    AND e.payload->>'shouldrevert' IS NULL
    AND COALESCE(e.payload->>'responsetime', '') = ''
)
SELECT CASE
         WHEN t.id IS NULL THEN 'PROJECTION_MISSING'
         WHEN NOT COALESCE(t.frommember COLLATE "C" = ANY(s.members)
                       AND t.tomember COLLATE "C" = ANY(s.members), false)
           THEN 'PROJECTION_OUT_OF_SCOPE'
         WHEN t.result IS NULL AND t.shouldrevert_code IS NULL
              AND t.responsetime IS NULL THEN 'NO_RESULT_NO_RESPONSE'
         WHEN t.result = 'OK' AND t.shouldrevert_code = 0
              AND t.responsetime IS NOT NULL THEN 'OK_ZERO_RESPONSE_PRESENT'
         WHEN t.result = 'OK' AND t.shouldrevert_code IS NULL
              AND t.responsetime IS NOT NULL THEN 'OK_NULL_RESPONSE_PRESENT'
         ELSE 'OTHER_COMBINATION'
       END AS current_projection_bucket,
       count(*) AS source_records
FROM keys k CROSS JOIN scope s
LEFT JOIN LATERAL (
  SELECT t.id, t.frommember, t.tomember, t.result,
         t.shouldrevert_code, t.responsetime
  FROM public.transfer t
  WHERE t.id = k.source_id AND t.txtime = k.source_txtime
  LIMIT 1
) t ON true
GROUP BY 1 ORDER BY 1;
COMMIT;
