-- Forward-only repair; preserve the published 017 SQL and existing job/history identities.
BEGIN;
SET LOCAL ROLE lmps_sandbox_migrator;
CREATE OR REPLACE FUNCTION sandbox.claim_alert_delivery(token text,lookup boolean)
RETURNS TABLE(id text,event_id text,member text,destination text,revision bigint,context jsonb)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,sandbox AS $$
DECLARE allowed text[]; j sandbox.alert_deliveries;
BEGIN
 allowed:=sandbox.alert_delivery_actor();
 IF token IS NULL OR token !~ '^SIM-[A-Z0-9_-]{1,60}$' OR lookup IS NULL THEN RAISE EXCEPTION 'ALERT_DELIVERY_CLAIM_INVALID'; END IF;
 SELECT q.* INTO j FROM sandbox.alert_deliveries q JOIN sandbox.alert_destinations d ON d.member=q.member AND d.id=q.destination
 WHERE q.member=ANY(allowed) AND d.channel='CASE' AND (
  (NOT lookup AND d.enabled AND q.state='QUEUED') OR
  (lookup AND q.state IN('SENDING','SENT','UNKNOWN') AND(q.lease_until IS NULL OR q.lease_until<=clock_timestamp()) AND q.next_lookup_at<=clock_timestamp()))
 ORDER BY q.created_at,q.id FOR UPDATE OF q SKIP LOCKED LIMIT 1;
 IF NOT FOUND THEN RETURN; END IF;
 PERFORM sandbox.alert_delivery_actor();
 -- Serialize pause against a claim before returning authority to send.
 PERFORM 1 FROM sandbox.alert_destinations d WHERE d.member=j.member AND d.id=j.destination
  AND (lookup OR d.enabled) FOR SHARE;
 IF NOT FOUND THEN RETURN; END IF;
 IF NOT lookup AND(j.attempts>=5 OR j.expires_at<=clock_timestamp()) THEN
  UPDATE sandbox.alert_deliveries q SET state='QUARANTINED',revision=q.revision+1,updated_at=clock_timestamp(),code='SIM-LIMIT-OR-EXPIRY' WHERE q.id=j.id;
  RETURN;
 END IF;
 UPDATE sandbox.alert_deliveries q SET state=CASE WHEN lookup THEN 'UNKNOWN' ELSE 'SENDING' END,
  attempts=q.attempts+CASE WHEN lookup THEN 0 ELSE 1 END,owner=token,
  lease_until=clock_timestamp()+interval '10 seconds',next_lookup_at=clock_timestamp()+interval '30 seconds',
  revision=q.revision+1,updated_at=clock_timestamp(),code=CASE WHEN lookup THEN 'SIM-LOOKUP-ONLY' ELSE 'SIM-SEND-STARTED' END WHERE q.id=j.id;
 RETURN QUERY SELECT q.id,q.event_id,q.member,q.destination,q.revision,a.context FROM sandbox.alert_deliveries q
 JOIN sandbox.score100_alerts a ON a.event_id=q.event_id WHERE q.id=j.id;
END $$;
CREATE OR REPLACE FUNCTION sandbox.finish_alert_delivery(job text,token text,expected bigint,outcome text,ref text,proof text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,sandbox AS $$
DECLARE allowed text[]; j sandbox.alert_deliveries;
BEGIN
 allowed:=sandbox.alert_delivery_actor();
 SELECT * INTO j FROM sandbox.alert_deliveries q WHERE q.id=job AND q.member=ANY(allowed) FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'ALERT_DELIVERY_SCOPE_DENIED' USING ERRCODE='42501'; END IF;
 IF j.state='DELIVERED' AND outcome='DELIVERED' AND j.reference=ref AND j.receipt_sha256=proof
  AND ref IS NOT NULL AND proof IS NOT NULL THEN RETURN true; END IF;
 IF (outcome IN('DELIVERED','FAILED','UNKNOWN') AND token=j.owner AND expected=j.revision
  AND j.lease_until>clock_timestamp() AND token ~ '^SIM-[A-Z0-9_-]{1,60}$' AND j.state IN('SENDING','UNKNOWN') AND
  ((outcome='DELIVERED' AND ref ~ '^SIM-[A-Z0-9_-]{1,60}$' AND proof ~ '^[0-9a-f]{64}$')
   OR(outcome<>'DELIVERED' AND ref IS NULL AND proof IS NULL))) IS NOT TRUE THEN
  RAISE EXCEPTION 'ALERT_DELIVERY_LEASE_OR_RESULT_INVALID' USING ERRCODE='23514';
 END IF;
 PERFORM sandbox.alert_delivery_actor();
 IF j.lease_until<=clock_timestamp() THEN
  RAISE EXCEPTION 'ALERT_DELIVERY_LEASE_EXPIRED' USING ERRCODE='23514';
 END IF;
 UPDATE sandbox.alert_deliveries q SET state=CASE WHEN outcome='FAILED' AND q.attempts>=5 THEN 'QUARANTINED' ELSE outcome END,
  revision=q.revision+1,updated_at=clock_timestamp(),reference=ref,receipt_sha256=proof,owner=NULL,lease_until=NULL,
  next_lookup_at=clock_timestamp()+interval '30 seconds',code=CASE outcome WHEN 'DELIVERED' THEN 'SIM-CASE-RECEIPT'
   WHEN 'FAILED' THEN 'SIM-CASE-REJECTED' ELSE 'SIM-DELIVERY-UNCERTAIN' END WHERE q.id=job;
 RETURN true;
END $$;
CREATE OR REPLACE FUNCTION sandbox.alert_delivery_operation(operation text,intent jsonb) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,sandbox AS $$
DECLARE prior sandbox.alert_delivery_operations; d sandbox.alert_destinations; j sandbox.alert_deliveries;
 action text:=intent->>'action'; m text:=intent->>'member'; target text:=intent->>'destination';
 expected bigint; result jsonb; members_scope text[]; expiry timestamptz; current_revision bigint;
BEGIN
 IF (jsonb_typeof(intent)='object' AND action IN('SCOPE','REGISTER','PAUSE','RESUME','RETRY','CANCEL')
  AND jsonb_typeof(intent->'expectedRevision')='number' AND intent->>'expectedRevision' ~ '^[0-9]{1,18}$'
  AND jsonb_typeof(intent->'reason')='string' AND intent->>'reason' ~ '^SIM-[A-Z0-9_-]{1,60}$'
  AND CASE WHEN action='SCOPE' THEN jsonb_typeof(intent->'members')='array' AND jsonb_typeof(intent->'expiresAt')='string'
    AND intent-ARRAY['action','expectedRevision','reason','members','expiresAt']='{}'::jsonb
   WHEN action='REGISTER' THEN jsonb_typeof(intent->'channel')='string'
    AND intent-ARRAY['action','member','destination','channel','expectedRevision','reason']='{}'::jsonb
   WHEN action IN('RETRY','CANCEL') THEN jsonb_typeof(intent->'eventId')='string'
    AND intent->>'eventId' ~ '^SIM-[A-Z0-9_-]{1,60}:decision$'
    AND intent-ARRAY['action','member','destination','eventId','expectedRevision','reason']='{}'::jsonb
   ELSE intent-ARRAY['action','member','destination','expectedRevision','reason']='{}'::jsonb END) IS NOT TRUE THEN
  RAISE EXCEPTION 'ALERT_DELIVERY_OPERATION_INVALID' USING ERRCODE='23514';
 END IF;
IF (operation ~ '^SIM-[A-Z0-9_-]{1,60}$' AND jsonb_typeof(intent)='object' AND octet_length(intent::text)<=16384
  AND intent->>'reason' ~ '^SIM-[A-Z0-9_-]{1,60}$' AND jsonb_typeof(intent->'expectedRevision')='number'
  AND intent-ARRAY['action','member','destination','eventId','channel','expectedRevision','reason','members','expiresAt']='{}'::jsonb) IS NOT TRUE THEN
  RAISE EXCEPTION 'ALERT_DELIVERY_OPERATION_INVALID' USING ERRCODE='23514';
 END IF;
 expected:=(intent->>'expectedRevision')::bigint;
 IF expected<0 THEN RAISE EXCEPTION 'ALERT_DELIVERY_REVISION_INVALID'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('alert-operation:'||operation,24));
 SELECT * INTO prior FROM sandbox.alert_delivery_operations o WHERE o.operation_id=operation;
 IF FOUND THEN
  IF prior.intent<>intent THEN RAISE EXCEPTION 'ALERT_DELIVERY_OPERATION_CONFLICT' USING ERRCODE='23505'; END IF;
  RETURN prior.receipt;
 END IF;
 IF action='SCOPE' THEN
  SELECT array_agg(x ORDER BY x) INTO members_scope FROM jsonb_array_elements_text(intent->'members') x;
  expiry:=(intent->>'expiresAt')::timestamptz;
  IF (cardinality(members_scope) BETWEEN 1 AND 100 AND expiry>clock_timestamp() AND expiry<=clock_timestamp()+interval '1 day'
   AND isfinite(expiry)) IS NOT TRUE OR EXISTS(SELECT 1 FROM unnest(members_scope) x WHERE x !~ '^SIM-[A-Z0-9_-]{1,60}$')
   OR (SELECT count(DISTINCT x) FROM unnest(members_scope) x)<>cardinality(members_scope) THEN RAISE EXCEPTION 'ALERT_DELIVERY_SCOPE_INVALID'; END IF;
  PERFORM pg_advisory_xact_lock(524316,3);
  SELECT revision INTO current_revision FROM sandbox.alert_delivery_principals WHERE login='lmps_publisher' FOR UPDATE;
  IF NOT FOUND THEN current_revision:=0; END IF;
  IF current_revision<>expected THEN RAISE EXCEPTION 'ALERT_DELIVERY_REVISION_CONFLICT' USING ERRCODE='23514'; END IF;
  INSERT INTO sandbox.alert_delivery_principals(login,members,expires_at,revision) VALUES('lmps_publisher',members_scope,expiry,expected+1)
  ON CONFLICT(login) DO UPDATE SET members=EXCLUDED.members,expires_at=EXCLUDED.expires_at,enabled=true,revision=EXCLUDED.revision;
  result:=jsonb_build_object('state','SCOPE_CONFIGURED','revision',expected+1,'members',members_scope,'expiresAt',expiry);
 ELSE
  IF (m ~ '^SIM-[A-Z0-9_-]{1,60}$' AND target ~ '^SIM-[A-Z0-9_-]{1,60}$') IS NOT TRUE THEN RAISE EXCEPTION 'ALERT_DESTINATION_INVALID'; END IF;
  IF action IN('REGISTER','PAUSE','RESUME') THEN
   PERFORM pg_advisory_xact_lock(hashtextextended(m||':'||target,25));
   SELECT * INTO d FROM sandbox.alert_destinations q WHERE q.member=m AND q.id=target FOR UPDATE;
   IF action='REGISTER' THEN
    IF FOUND OR expected<>0 OR (intent->>'channel' IN('CASE','WHATSAPP')) IS NOT TRUE THEN RAISE EXCEPTION 'ALERT_DESTINATION_CONFLICT'; END IF;
    INSERT INTO sandbox.alert_destinations(member,id,channel) VALUES(m,target,intent->>'channel');
    result:=jsonb_build_object('state','PAUSED','revision',0,'channel',intent->>'channel');
   ELSE
    IF NOT FOUND OR d.revision<>expected OR(action='RESUME' AND d.channel<>'CASE') THEN RAISE EXCEPTION 'ALERT_DESTINATION_STATE_CONFLICT'; END IF;
    UPDATE sandbox.alert_destinations SET enabled=action='RESUME',revision=revision+1 WHERE member=m AND id=target;
    result:=jsonb_build_object('state',CASE WHEN action='RESUME' THEN 'ENABLED' ELSE 'PAUSED' END,'revision',expected+1);
   END IF;
  ELSIF action IN('RETRY','CANCEL') THEN
   SELECT * INTO j FROM sandbox.alert_deliveries q WHERE q.member=m AND q.destination=target AND q.event_id=intent->>'eventId' FOR UPDATE;
   IF NOT FOUND OR j.revision<>expected OR j.state NOT IN('QUEUED','FAILED','QUARANTINED','UNCONFIGURED')
    OR(action='RETRY' AND(j.state NOT IN('FAILED','QUARANTINED') OR j.attempts>=5 OR j.expires_at<=clock_timestamp())) THEN
    RAISE EXCEPTION 'ALERT_DELIVERY_REVIEW_CONFLICT' USING ERRCODE='23514'; END IF;
   UPDATE sandbox.alert_deliveries q SET state=CASE WHEN action='RETRY' THEN 'QUEUED' ELSE 'CANCELLED' END,
    revision=q.revision+1,updated_at=clock_timestamp(),code=CASE WHEN action='RETRY' THEN 'SIM-REVIEWED-RETRY' ELSE 'SIM-REVIEWED-CANCEL' END,
    owner=NULL,lease_until=NULL WHERE q.id=j.id;
   result:=jsonb_build_object('state',CASE WHEN action='RETRY' THEN 'QUEUED' ELSE 'CANCELLED' END,'revision',expected+1,'deliveryId',j.id);
  ELSE RAISE EXCEPTION 'ALERT_DELIVERY_ACTION_INVALID'; END IF;
 END IF;
 result:=result||jsonb_build_object('operationId',operation,'paymentDispatch',false);
 INSERT INTO sandbox.alert_delivery_operations(operation_id,intent,receipt) VALUES(operation,intent,result);
 RETURN result;
END $$;
CREATE FUNCTION sandbox.alert_delivery_version() RETURNS text
LANGUAGE sql IMMUTABLE SET search_path=pg_catalog AS $$ SELECT 'synthetic-alert-delivery-v2'::text $$;
REVOKE ALL ON FUNCTION sandbox.alert_delivery_version() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION sandbox.alert_delivery_version() TO lmps_sandbox_publisher,lmps_sandbox_writer;
COMMIT;
