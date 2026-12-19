-- Alert-only metadata and local receipts; no external messaging or payment privileges.
BEGIN;
SET LOCAL ROLE lmps_sandbox_migrator;
CREATE TABLE sandbox.score100_alerts (
 event_id text PRIMARY KEY REFERENCES sandbox.mock_events(event_id),
 request_id text NOT NULL UNIQUE REFERENCES sandbox.mock_requests(request_id),
 member text NOT NULL CHECK(member ~ '^SIM-[A-Z0-9_-]{1,60}$'),
 decided_at timestamptz NOT NULL CHECK(isfinite(decided_at)),
 context jsonb NOT NULL CHECK(jsonb_typeof(context)='object' AND octet_length(context::text)<=16384),
 message text NOT NULL CHECK(octet_length(message) BETWEEN 1 AND 8192)
);
CREATE INDEX score100_alert_member_time ON sandbox.score100_alerts(member,decided_at,event_id);
CREATE TABLE sandbox.score100_alert_receipts (
 event_id text PRIMARY KEY REFERENCES sandbox.score100_alerts(event_id),
 received_at timestamptz NOT NULL DEFAULT clock_timestamp() CHECK(isfinite(received_at)),
 context jsonb NOT NULL,
 message text NOT NULL
);

CREATE FUNCTION sandbox.guard_score100_alert() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,sandbox AS $$
DECLARE d jsonb; c jsonb; product text; reasons jsonb;
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'SCORE100_IMMUTABLE' USING ERRCODE='42501'; END IF;
 SELECT r.decision,r.service INTO d,product FROM sandbox.mock_requests r
 JOIN sandbox.mock_events e USING(request_id)
 WHERE r.request_id=NEW.request_id AND r.member=NEW.member AND r.observed_at=NEW.decided_at
 AND e.event_id=NEW.event_id AND e.event_id=r.request_id||':decision' AND e.kind='DECISION'
 FOR SHARE OF r,e;
 c:=d->'evidence'->'candidate';
 IF (d->>'mode'='SYNTHETIC' AND d->>'policyMode'='OFF' AND d->>'action'='ALLOW'
 AND c->>'schemaVersion'='synthetic-candidate-rules-v1'
 AND c->>'status'='COMPLETE' AND c->'score'='100'::jsonb AND c->'knownScore'='100'::jsonb
 AND c->>'wouldAction'='BLOCK' AND c->'asOf'=d->'decidedAt'
 AND c->>'sha256' ~ '^[0-9a-f]{64}$' AND c->>'version' ~ '^SIM-[A-Z0-9_-]{1,60}$'
 AND jsonb_typeof(c->'rules')='array'
 AND jsonb_array_length(c->'rules') BETWEEN 1 AND 64) IS NOT TRUE THEN
  RAISE EXCEPTION 'SCORE100_SOURCE_INVALID' USING ERRCODE='23514';
 END IF;
 SELECT jsonb_agg(rule->'id' ORDER BY ordinal) INTO reasons
 FROM jsonb_array_elements(c->'rules') WITH ORDINALITY AS entries(rule,ordinal)
 WHERE rule->'matched'='true'::jsonb AND rule->>'status'='AVAILABLE'
 AND rule->>'reason'='THRESHOLD_MET' AND (rule->>'points')::integer>0;
 IF reasons IS NULL OR NEW.context IS DISTINCT FROM jsonb_build_object(
  'schemaVersion','synthetic-score100-alert-v1','eventId',NEW.event_id,'requestId',NEW.request_id,
  'member',NEW.member,'service',product,'score',100,'ruleVersion',c->'version','ruleSha256',c->'sha256',
  'featureVersion',d->'featureVersion','modelVersion',d->'modelVersion',
  'decidedAt',d->'decidedAt','reasons',reasons) THEN
  RAISE EXCEPTION 'SCORE100_CONTEXT_INVALID' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER guard_score100_alert BEFORE INSERT OR UPDATE OR DELETE ON sandbox.score100_alerts
 FOR EACH ROW EXECUTE FUNCTION sandbox.guard_score100_alert();
CREATE FUNCTION sandbox.guard_score100_receipt() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN RAISE EXCEPTION 'SCORE100_RECEIPT_IMMUTABLE' USING ERRCODE='42501'; END $$;
CREATE TRIGGER guard_score100_receipt BEFORE UPDATE OR DELETE ON sandbox.score100_alert_receipts
 FOR EACH ROW EXECUTE FUNCTION sandbox.guard_score100_receipt();

CREATE FUNCTION sandbox.receive_score100_alert(id text,body jsonb,rendered text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,sandbox AS $$
BEGIN
 IF NOT pg_has_role(session_user,'lmps_sandbox_sink','USAGE') OR EXISTS(
  SELECT 1 FROM pg_roles WHERE rolname=session_user AND
  (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)) OR EXISTS(
  SELECT 1 FROM pg_roles WHERE rolname NOT IN(session_user,'lmps_sandbox_sink')
  AND pg_has_role(session_user,oid,'MEMBER')) THEN
  RAISE EXCEPTION 'SCORE100_RECEIPT_ACCESS_DENIED' USING ERRCODE='42501';
 END IF;
 INSERT INTO sandbox.score100_alert_receipts(event_id,context,message)
 SELECT a.event_id,a.context,a.message FROM sandbox.score100_alerts a
 WHERE a.event_id=id AND a.context=body AND a.message=rendered ON CONFLICT DO NOTHING;
 RETURN EXISTS(SELECT 1 FROM sandbox.score100_alert_receipts r
  WHERE r.event_id=id AND r.context=body AND r.message=rendered);
END $$;
REVOKE ALL ON FUNCTION sandbox.guard_score100_alert(),sandbox.guard_score100_receipt(),
 sandbox.receive_score100_alert(text,jsonb,text) FROM PUBLIC;
GRANT SELECT,INSERT ON sandbox.score100_alerts TO lmps_sandbox_writer;
GRANT SELECT ON sandbox.score100_alert_receipts TO lmps_sandbox_writer,lmps_sandbox_publisher;
GRANT SELECT ON sandbox.score100_alerts TO lmps_sandbox_publisher;
GRANT EXECUTE ON FUNCTION sandbox.receive_score100_alert(text,jsonb,text) TO lmps_sandbox_sink;
COMMIT;
