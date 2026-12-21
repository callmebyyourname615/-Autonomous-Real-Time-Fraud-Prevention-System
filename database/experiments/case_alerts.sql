-- Explicit extension to the existing synthetic case database; contains no payment access.
BEGIN;
SET LOCAL ROLE lmps_case_owner;
CREATE TABLE case_lab.alert_receipts (
 member text NOT NULL,delivery_id text NOT NULL,event_id text NOT NULL,destination text NOT NULL,request_id text NOT NULL,
 case_id text NOT NULL,envelope jsonb NOT NULL,payload bytea NOT NULL CHECK(octet_length(payload) BETWEEN 1 AND 8192),
 signature bytea NOT NULL CHECK(octet_length(signature) BETWEEN 256 AND 1024),actor text NOT NULL,
 received_at timestamptz NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(member,delivery_id),
 UNIQUE(member,event_id,destination),FOREIGN KEY(member,request_id) REFERENCES case_lab.notice_cases(member,request_id),
 FOREIGN KEY(member,case_id) REFERENCES case_lab.cases(member,id)
);
CREATE FUNCTION case_lab.immutable_alert_receipt() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN RAISE EXCEPTION 'ALERT_RECEIPT_IMMUTABLE' USING ERRCODE='42501'; END $$;
CREATE TRIGGER immutable_alert_receipt BEFORE UPDATE OR DELETE ON case_lab.alert_receipts
 FOR EACH ROW EXECUTE FUNCTION case_lab.immutable_alert_receipt();
CREATE FUNCTION case_lab.consume_alert(subject text,envelope jsonb,payload bytea,signature bytea) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,case_lab AS $$
DECLARE actor case_lab.actors:=case_lab._consumer(subject); a jsonb:=envelope->'alert';
 request text:=a->>'requestId'; delivery text:=envelope->>'deliveryId'; destination text:=envelope->>'destination';
 retained case_lab.alert_receipts; item text;
BEGIN
 IF actor.member IS DISTINCT FROM a->>'member' THEN RAISE EXCEPTION 'ACCESS_DENIED' USING ERRCODE='42501'; END IF;
 IF (jsonb_typeof(envelope)='object' AND envelope-ARRAY['deliveryId','destination','alert']='{}'::jsonb
  AND octet_length(payload) BETWEEN 1 AND 8192 AND octet_length(signature) BETWEEN 256 AND 1024
  AND convert_from(payload,'UTF8')::jsonb-'actor'-'requestedAt'=envelope
  AND convert_from(payload,'UTF8')::jsonb->>'actor'=subject
  AND (convert_from(payload,'UTF8')::jsonb->>'requestedAt')::timestamptz BETWEEN clock_timestamp()-interval '60 seconds' AND clock_timestamp()+interval '60 seconds'
  AND request ~ '^SIM-[A-Z0-9_-]{1,60}$' AND destination ~ '^SIM-[A-Z0-9_-]{1,60}$'
  AND a->>'eventId'=request||':decision' AND delivery=a->>'eventId'||'@'||destination
  AND jsonb_typeof(a)='object' AND a-ARRAY['schemaVersion','eventId','requestId','member','service','score','ruleVersion','ruleSha256','featureVersion','modelVersion','decidedAt','reasons']='{}'::jsonb
  AND a->>'schemaVersion'='synthetic-score100-alert-v1' AND a->>'service'='SIM-TRANSFER' AND a->'score'='100'::jsonb
  AND a->>'ruleVersion' ~ '^SIM-[A-Z0-9_-]{1,60}$' AND a->>'ruleSha256' ~ '^[0-9a-f]{64}$'
  AND a->>'featureVersion'='synthetic-velocity-v1' AND a->>'modelVersion'='synthetic-median-v1'
  AND isfinite((a->>'decidedAt')::timestamptz) AND (a->>'decidedAt')::timestamptz<=clock_timestamp()+interval '60 seconds'
  AND jsonb_typeof(a->'reasons')='array' AND jsonb_array_length(a->'reasons') BETWEEN 1 AND 64) IS NOT TRUE
  OR EXISTS(SELECT 1 FROM jsonb_array_elements(a->'reasons') x WHERE jsonb_typeof(x)<>'string' OR (x#>>'{}') !~ '^SIM-[A-Z0-9_-]{1,60}$')
  OR (SELECT count(DISTINCT x) FROM jsonb_array_elements(a->'reasons') x)<>jsonb_array_length(a->'reasons') THEN
  RAISE EXCEPTION 'INVALID_INPUT' USING ERRCODE='22023';
 END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(actor.member||':'||request,0));
 IF actor IS DISTINCT FROM case_lab._consumer(subject) THEN RAISE EXCEPTION 'ACCESS_DENIED' USING ERRCODE='42501'; END IF;
 SELECT * INTO retained FROM case_lab.alert_receipts r WHERE r.member=actor.member AND r.delivery_id=delivery;
 IF FOUND THEN
  IF retained.envelope<>envelope THEN RAISE EXCEPTION 'CONFLICT' USING ERRCODE='23505'; END IF;
  item:=retained.case_id;
 ELSE
  SELECT case_id INTO item FROM case_lab.notice_cases WHERE member=actor.member AND request_id=request;
  IF NOT FOUND THEN
   INSERT INTO case_lab.evidence VALUES(actor.member,request,'REQUEST') ON CONFLICT DO NOTHING;
   IF NOT EXISTS(SELECT 1 FROM case_lab.evidence WHERE member=actor.member AND id=request AND kind='REQUEST') THEN
    RAISE EXCEPTION 'INVALID_INPUT' USING ERRCODE='22023'; END IF;
   item:='SIM-CASE-'||upper(replace(gen_random_uuid()::text,'-',''));
   PERFORM case_lab.write_case(item,0,'CREATE',ARRAY[request],'SIM-HIGH-RISK-ALERT');
   INSERT INTO case_lab.notice_cases VALUES(actor.member,request,item);
  END IF;
  INSERT INTO case_lab.alert_receipts VALUES(actor.member,delivery,a->>'eventId',destination,request,item,envelope,payload,signature,actor.subject,clock_timestamp());
 END IF;
 IF actor IS DISTINCT FROM case_lab._consumer(subject) THEN RAISE EXCEPTION 'ACCESS_DENIED' USING ERRCODE='42501'; END IF;
 RETURN jsonb_build_object('mode','SYNTHETIC','state','DELIVERED','member',actor.member,'eventId',a->>'eventId','deliveryId',delivery,'caseId',item);
END $$;
CREATE FUNCTION case_lab.alert_status(subject text,m text,delivery text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,case_lab AS $$
DECLARE actor case_lab.actors:=case_lab._consumer(subject); r case_lab.alert_receipts;
BEGIN
 IF m IS DISTINCT FROM actor.member OR delivery IS NULL OR length(delivery)>160 THEN RAISE EXCEPTION 'ACCESS_DENIED' USING ERRCODE='42501'; END IF;
 SELECT * INTO r FROM case_lab.alert_receipts a WHERE a.member=m AND a.delivery_id=delivery;
 IF NOT FOUND THEN RETURN jsonb_build_object('mode','SYNTHETIC','state','NOT_FOUND','member',m,'deliveryId',delivery); END IF;
 IF actor IS DISTINCT FROM case_lab._consumer(subject) THEN RAISE EXCEPTION 'ACCESS_DENIED' USING ERRCODE='42501'; END IF;
 RETURN jsonb_build_object('mode','SYNTHETIC','state','DELIVERED','member',m,'eventId',r.event_id,'deliveryId',delivery,'caseId',r.case_id);
END $$;
CREATE FUNCTION case_lab.alert_consumer_ready(subject text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,case_lab AS $$
DECLARE actor case_lab.actors:=case_lab._consumer(subject);
BEGIN PERFORM 1 FROM case_lab.alert_receipts LIMIT 0; RETURN jsonb_build_object('mode','SYNTHETIC','member',actor.member); END $$;
CREATE OR REPLACE FUNCTION case_lab._snapshot(p_member text,p_id text) RETURNS jsonb
LANGUAGE sql STABLE SET search_path=pg_catalog,case_lab AS $$
 SELECT case_lab._fields(p_member,p_id)||jsonb_build_object('id',c.id,'member',c.member,'revision',c.revision,
 'history',COALESCE((SELECT jsonb_agg(jsonb_build_object('revision',e.revision,'at',to_char(e.at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
  'actor',e.actor,'operation',e.operation,'reason',e.reason,'before',e.before_fields,'after',e.after_fields) ORDER BY e.revision)
  FROM case_lab.events e WHERE e.member=p_member AND e.case_id=p_id),'[]'::jsonb),
 'alerts',COALESCE((SELECT jsonb_agg(r.envelope||jsonb_build_object('receivedAt',r.received_at) ORDER BY r.received_at,r.delivery_id) FROM
  (SELECT * FROM case_lab.alert_receipts a WHERE a.member=p_member AND a.case_id=p_id ORDER BY a.received_at,a.delivery_id LIMIT 50) r),'[]'::jsonb),
 'alertsTruncated',(SELECT count(*)>50 FROM(SELECT 1 FROM case_lab.alert_receipts a WHERE a.member=p_member AND a.case_id=p_id LIMIT 51) r))
 FROM case_lab.cases c WHERE c.member=p_member AND c.id=p_id
$$;
REVOKE ALL ON FUNCTION case_lab.immutable_alert_receipt(),case_lab.consume_alert(text,jsonb,bytea,bytea),
 case_lab.alert_status(text,text,text),case_lab.alert_consumer_ready(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION case_lab.consume_alert(text,jsonb,bytea,bytea),case_lab.alert_status(text,text,text),case_lab.alert_consumer_ready(text) TO lmps_case_consumer;
COMMIT;
