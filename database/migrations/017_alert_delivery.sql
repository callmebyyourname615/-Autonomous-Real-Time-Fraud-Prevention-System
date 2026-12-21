-- Destination-specific alert delivery; no financial mutation or live provider adapter.
BEGIN;
SET LOCAL ROLE lmps_sandbox_migrator;
CREATE TABLE sandbox.alert_delivery_principals (
 login name PRIMARY KEY,members text[] NOT NULL CHECK(cardinality(members) BETWEEN 1 AND 100 AND array_position(members,NULL) IS NULL),
 expires_at timestamptz NOT NULL CHECK(isfinite(expires_at)),enabled boolean NOT NULL DEFAULT true,revision bigint NOT NULL DEFAULT 0
);
CREATE TABLE sandbox.alert_destinations (
 member text NOT NULL CHECK(member ~ '^SIM-[A-Z0-9_-]{1,60}$'),
 id text NOT NULL CHECK(id ~ '^SIM-[A-Z0-9_-]{1,60}$'),
 channel text NOT NULL CHECK(channel IN('CASE','WHATSAPP')),enabled boolean NOT NULL DEFAULT false,
 revision bigint NOT NULL DEFAULT 0 CHECK(revision>=0),created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(member,id),CHECK(channel='CASE' OR NOT enabled)
);
CREATE TABLE sandbox.alert_deliveries (
 id text PRIMARY KEY,event_id text NOT NULL REFERENCES sandbox.score100_alerts(event_id),member text NOT NULL,destination text NOT NULL,
 state text NOT NULL CHECK(state IN('QUEUED','SENDING','SENT','DELIVERED','FAILED','UNKNOWN','QUARANTINED','CANCELLED','UNCONFIGURED')),
 revision bigint NOT NULL DEFAULT 0 CHECK(revision>=0),attempts integer NOT NULL DEFAULT 0 CHECK(attempts BETWEEN 0 AND 5),
 owner text,lease_until timestamptz,next_lookup_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 reference text CHECK(reference ~ '^SIM-[A-Z0-9_-]{1,60}$'),receipt_sha256 text CHECK(receipt_sha256 ~ '^[0-9a-f]{64}$'),
 code text NOT NULL DEFAULT 'SIM-QUEUED' CHECK(code ~ '^SIM-[A-Z0-9_-]{1,60}$'),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 expires_at timestamptz NOT NULL CHECK(isfinite(expires_at)),
 UNIQUE(event_id,destination),FOREIGN KEY(member,destination) REFERENCES sandbox.alert_destinations(member,id)
);
CREATE INDEX alert_delivery_queue ON sandbox.alert_deliveries(created_at,id) WHERE state='QUEUED';
CREATE INDEX alert_delivery_unknown ON sandbox.alert_deliveries(next_lookup_at,id) WHERE state IN('SENDING','UNKNOWN','SENT');
CREATE INDEX alert_delivery_member ON sandbox.alert_deliveries(member,created_at,id);
CREATE TABLE sandbox.alert_delivery_history (
 delivery_id text NOT NULL REFERENCES sandbox.alert_deliveries(id),revision bigint NOT NULL,
 at timestamptz NOT NULL,state text NOT NULL,attempts integer NOT NULL,code text NOT NULL,reference text,receipt_sha256 text,
 PRIMARY KEY(delivery_id,revision)
);
CREATE TABLE sandbox.alert_delivery_operations (
 operation_id text PRIMARY KEY CHECK(operation_id ~ '^SIM-[A-Z0-9_-]{1,60}$'),
 intent jsonb NOT NULL,receipt jsonb NOT NULL,at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TRIGGER immutable_alert_delivery_history BEFORE UPDATE OR DELETE ON sandbox.alert_delivery_history
 FOR EACH ROW EXECUTE FUNCTION sandbox.immutable_account_attempt();
CREATE TRIGGER immutable_alert_delivery_operations BEFORE UPDATE OR DELETE ON sandbox.alert_delivery_operations
 FOR EACH ROW EXECUTE FUNCTION sandbox.immutable_account_attempt();
CREATE FUNCTION sandbox.record_alert_delivery() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,sandbox AS $$
BEGIN
 IF TG_OP='UPDATE' AND (NEW.id<>OLD.id OR NEW.event_id<>OLD.event_id OR NEW.member<>OLD.member OR NEW.destination<>OLD.destination
  OR NEW.created_at<>OLD.created_at OR NEW.expires_at<>OLD.expires_at OR NEW.revision<>OLD.revision+1) THEN
  RAISE EXCEPTION 'ALERT_DELIVERY_IDENTITY_OR_REVISION_INVALID' USING ERRCODE='23514';
 END IF;
 INSERT INTO sandbox.alert_delivery_history VALUES(NEW.id,NEW.revision,NEW.updated_at,NEW.state,NEW.attempts,NEW.code,NEW.reference,NEW.receipt_sha256);
 RETURN NEW;
END $$;
CREATE TRIGGER record_alert_delivery AFTER INSERT OR UPDATE ON sandbox.alert_deliveries
 FOR EACH ROW EXECUTE FUNCTION sandbox.record_alert_delivery();
CREATE FUNCTION sandbox.enqueue_alert_deliveries() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,sandbox AS $$
BEGIN
 INSERT INTO sandbox.alert_deliveries(id,event_id,member,destination,state,expires_at,code)
 SELECT NEW.event_id||'@'||d.id,NEW.event_id,NEW.member,d.id,
  CASE WHEN d.channel='CASE' THEN 'QUEUED' ELSE 'UNCONFIGURED' END,NEW.decided_at+interval '24 hours',
  CASE WHEN d.channel='CASE' THEN 'SIM-QUEUED' ELSE 'SIM-PROVIDER-UNCONFIGURED' END
 FROM sandbox.alert_destinations d WHERE d.member=NEW.member AND d.created_at<=NEW.decided_at;
 RETURN NEW;
END $$;
CREATE TRIGGER enqueue_alert_deliveries AFTER INSERT ON sandbox.score100_alerts
 FOR EACH ROW EXECUTE FUNCTION sandbox.enqueue_alert_deliveries();
CREATE FUNCTION sandbox.alert_delivery_actor() RETURNS text[]
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,sandbox AS $$
DECLARE p sandbox.alert_delivery_principals;
BEGIN
 IF current_setting('transaction_isolation')<>'read committed' OR NOT pg_has_role(session_user,'lmps_sandbox_publisher','USAGE')
 OR EXISTS(SELECT 1 FROM pg_roles WHERE rolname=session_user AND(rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls))
 OR EXISTS(SELECT 1 FROM pg_roles WHERE rolname NOT IN(session_user,'lmps_sandbox_publisher') AND pg_has_role(session_user,oid,'MEMBER')) THEN
  RAISE EXCEPTION 'ALERT_DELIVERY_ACCESS_DENIED' USING ERRCODE='42501';
 END IF;
 SELECT * INTO p FROM sandbox.alert_delivery_principals WHERE login=session_user AND enabled FOR SHARE;
 IF NOT FOUND OR p.expires_at<=clock_timestamp() OR EXISTS(SELECT 1 FROM unnest(p.members) m WHERE m !~ '^SIM-[A-Z0-9_-]{1,60}$') THEN
  RAISE EXCEPTION 'ALERT_DELIVERY_ACCESS_DENIED' USING ERRCODE='42501';
 END IF;
 RETURN p.members;
END $$;
CREATE FUNCTION sandbox.claim_alert_delivery(token text,lookup boolean)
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
CREATE FUNCTION sandbox.finish_alert_delivery(job text,token text,expected bigint,outcome text,ref text,proof text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,sandbox AS $$
DECLARE allowed text[]; j sandbox.alert_deliveries;
BEGIN
 allowed:=sandbox.alert_delivery_actor();
 SELECT * INTO j FROM sandbox.alert_deliveries q WHERE q.id=job AND q.member=ANY(allowed) FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'ALERT_DELIVERY_SCOPE_DENIED' USING ERRCODE='42501'; END IF;
 IF j.state='DELIVERED' AND outcome='DELIVERED' AND j.reference=ref THEN RETURN true; END IF;
 IF (outcome IN('DELIVERED','FAILED','UNKNOWN') AND token=j.owner AND expected=j.revision
  AND j.state IN('SENDING','UNKNOWN') AND
  ((outcome='DELIVERED' AND ref ~ '^SIM-[A-Z0-9_-]{1,60}$' AND proof ~ '^[0-9a-f]{64}$')
   OR(outcome<>'DELIVERED' AND ref IS NULL AND proof IS NULL))) IS NOT TRUE THEN
  RAISE EXCEPTION 'ALERT_DELIVERY_LEASE_OR_RESULT_INVALID' USING ERRCODE='23514';
 END IF;
 PERFORM sandbox.alert_delivery_actor();
 UPDATE sandbox.alert_deliveries q SET state=CASE WHEN outcome='FAILED' AND q.attempts>=5 THEN 'QUARANTINED' ELSE outcome END,
  revision=q.revision+1,updated_at=clock_timestamp(),reference=ref,receipt_sha256=proof,owner=NULL,lease_until=NULL,
  next_lookup_at=clock_timestamp()+interval '30 seconds',code=CASE outcome WHEN 'DELIVERED' THEN 'SIM-CASE-RECEIPT'
   WHEN 'FAILED' THEN 'SIM-CASE-REJECTED' ELSE 'SIM-DELIVERY-UNCERTAIN' END WHERE q.id=job;
 RETURN true;
END $$;

CREATE FUNCTION sandbox.alert_delivery_operation(operation text,intent jsonb) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,sandbox AS $$
DECLARE prior sandbox.alert_delivery_operations; d sandbox.alert_destinations; j sandbox.alert_deliveries;
 action text:=intent->>'action'; m text:=intent->>'member'; target text:=intent->>'destination';
 expected bigint; result jsonb; members_scope text[]; expiry timestamptz; current_revision bigint;
BEGIN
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

CREATE FUNCTION sandbox.alert_delivery_inquiry(m text,start_at timestamptz,end_at timestamptz) RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,sandbox AS $$
DECLARE result jsonb;
BEGIN
 IF (m ~ '^SIM-[A-Z0-9_-]{1,60}$' AND isfinite(start_at) AND isfinite(end_at) AND end_at>start_at AND end_at-start_at<=interval '24 hours') IS NOT TRUE THEN
  RAISE EXCEPTION 'ALERT_DELIVERY_QUERY_INVALID'; END IF;
 WITH bounded AS MATERIALIZED(SELECT q.*,d.channel FROM sandbox.alert_deliveries q JOIN sandbox.alert_destinations d
  ON d.member=q.member AND d.id=q.destination WHERE q.member=m AND q.created_at>=start_at AND q.created_at<end_at ORDER BY q.created_at,q.id LIMIT 51),
 items AS(SELECT b.*,COALESCE((SELECT jsonb_agg(to_jsonb(h)-'delivery_id' ORDER BY h.revision) FROM
  (SELECT * FROM sandbox.alert_delivery_history x WHERE x.delivery_id=b.id ORDER BY x.revision DESC LIMIT 20) h),'[]') AS history,
  (SELECT count(*)>20 FROM(SELECT 1 FROM sandbox.alert_delivery_history x WHERE x.delivery_id=b.id LIMIT 21) h) AS history_truncated
  FROM bounded b ORDER BY b.created_at,b.id LIMIT 50)
 SELECT jsonb_build_object('items',COALESCE(jsonb_agg(jsonb_build_object('deliveryId',id,'eventId',event_id,'destination',destination,
  'channel',channel,'state',state,'revision',revision,'attempts',attempts,'caseId',reference,'code',code,'createdAt',created_at,
  'updatedAt',updated_at,'expiresAt',expires_at,'history',history,'historyTruncated',history_truncated) ORDER BY created_at,id),'[]'),
  'truncated',(SELECT count(*)>50 FROM bounded),'limit',50) INTO result FROM items;
 RETURN result;
END $$;
REVOKE ALL ON FUNCTION sandbox.record_alert_delivery(),sandbox.enqueue_alert_deliveries(),sandbox.alert_delivery_actor(),
 sandbox.claim_alert_delivery(text,boolean),sandbox.finish_alert_delivery(text,text,bigint,text,text,text),
 sandbox.alert_delivery_operation(text,jsonb),sandbox.alert_delivery_inquiry(text,timestamptz,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION sandbox.alert_delivery_actor(),sandbox.claim_alert_delivery(text,boolean),
 sandbox.finish_alert_delivery(text,text,bigint,text,text,text) TO lmps_sandbox_publisher;
GRANT EXECUTE ON FUNCTION sandbox.alert_delivery_inquiry(text,timestamptz,timestamptz) TO lmps_sandbox_writer;
COMMIT;
