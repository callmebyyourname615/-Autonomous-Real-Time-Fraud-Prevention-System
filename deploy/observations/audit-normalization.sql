BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL statement_timeout = '5s';
SET LOCAL lock_timeout = '1s';
SELECT c.expires_at,p.enabled AND c.expires_at>clock_timestamp() AS scope_active
FROM fraud_ingest.configurations c JOIN fraud_ingest.principals p ON p.configuration=c.id
WHERE p.login='lmps_observer' AND c.consumer=p.login;

WITH scope AS (
 SELECT c.consumer,c.members FROM fraud_ingest.configurations c
 JOIN fraud_ingest.principals p ON p.configuration=c.id
 WHERE p.login='lmps_observer' AND c.consumer=p.login AND p.enabled AND c.expires_at>clock_timestamp()
), sample AS MATERIALIZED (
 SELECT r.*,i.sender_kind,i.receiver_kind,i.qr_structure FROM fraud_processing.results r
 JOIN fraud_ingest.identity_observations i USING(observed_at,event_id)
 CROSS JOIN scope s CROSS JOIN fraud_processing.normalization_migrations v
 WHERE v.version=1 AND r.consumer=s.consumer AND r.observed_at>=transaction_timestamp()-interval '1 hour'
  AND r.processed_at>=v.applied_at AND i.from_member=ANY(s.members) AND i.to_member=ANY(s.members)
 ORDER BY r.observed_at DESC,r.event_id DESC LIMIT 100
)
SELECT count(*) AS checked_new_results,max(r.processed_at) AS newest_prepared_at,
 count(*) FILTER(WHERE r.normalization IS NULL) AS normalization_missing,
 count(*) FILTER(WHERE r.normalization->'sourceProjection'->>'mappingVersion'<>'UNMAPPED') AS declared_projections,
 count(*) FILTER(WHERE r.normalization->>'unavailableReason' IS NOT NULL) AS explicitly_unavailable,
 count(*) FILTER(WHERE r.normalization->>'schemaVersion' IS DISTINCT FROM 'lmps-runtime-normalization-v1'
  OR r.normalization->'declarationOnly' IS DISTINCT FROM 'true'::jsonb
  OR r.normalization->'accountVerified' IS DISTINCT FROM 'false'::jsonb
  OR r.normalization->>'senderKind' IS DISTINCT FROM r.sender_kind
  OR r.normalization->>'receiverKind' IS DISTINCT FROM r.receiver_kind
  OR r.normalization->>'qrStructure' IS DISTINCT FROM r.qr_structure
  OR r.normalization->'canonicalSender' IS DISTINCT FROM 'null'::jsonb
  OR r.normalization->'canonicalReceiver' IS DISTINCT FROM 'null'::jsonb
 ) AS envelope_mismatch,
 count(*) FILTER(WHERE (r.normalization->>'bindingId' IS NOT NULL AND(b.id IS NULL OR b.consumer<>r.consumer))
  OR r.normalization->>'selectedMappingSha256' IS DISTINCT FROM b.mapping_digest
  OR (r.normalization->'sourceProjection'->>'mappingVersion'<>'UNMAPPED' AND(
   b.configuration IS DISTINCT FROM r.processing_configuration
   OR r.normalization->'sourceProjection'->>'mappingVersion' IS DISTINCT FROM m.version
   OR r.normalization->'sourceProjection'->>'mappingSha256' IS DISTINCT FROM m.digest))
 ) AS binding_mismatch,
 count(*) FILTER(WHERE r.financial_state<>'UNKNOWN' OR r.mapping_version<>'UNMAPPED' OR r.outcome<>'BLOCKED' OR r.score IS NOT NULL
  OR r.normalization->'sourceProjection'->>'coreStatus' IS DISTINCT FROM 'BLOCKED'
  OR r.normalization->'sourceProjection'->'score' IS DISTINCT FROM 'null'::jsonb
  OR r.normalization->'sourceProjection'->>'schemaVersion' IS DISTINCT FROM 'lmps-source-normalization-v1'
 ) AS financial_state_mismatch
FROM sample r
LEFT JOIN fraud_processing.normalization_bindings b ON b.id::text=r.normalization->>'bindingId'
LEFT JOIN fraud_processing.source_mappings m ON m.consumer=b.consumer AND m.digest=b.mapping_digest;
COMMIT;
