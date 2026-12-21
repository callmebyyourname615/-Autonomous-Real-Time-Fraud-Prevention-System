-- Forward-only compatibility repair for the published case-alert extension.
BEGIN;
SET LOCAL ROLE lmps_case_owner;
CREATE OR REPLACE FUNCTION case_lab.consume_alert(subject text,envelope jsonb,payload bytea,signature bytea) RETURNS jsonb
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
   PERFORM case_lab.write_case(item,0,'CREATE',ARRAY[request],'SIM-REVIEW-REQUESTED');
   INSERT INTO case_lab.notice_cases VALUES(actor.member,request,item);
  END IF;
  INSERT INTO case_lab.alert_receipts VALUES(actor.member,delivery,a->>'eventId',destination,request,item,envelope,payload,signature,actor.subject,clock_timestamp());
 END IF;
 IF actor IS DISTINCT FROM case_lab._consumer(subject) THEN RAISE EXCEPTION 'ACCESS_DENIED' USING ERRCODE='42501'; END IF;
 RETURN jsonb_build_object('mode','SYNTHETIC','state','DELIVERED','member',actor.member,'eventId',a->>'eventId','deliveryId',delivery,'caseId',item);
END $$;
CREATE FUNCTION case_lab.alert_delivery_version() RETURNS text
LANGUAGE sql IMMUTABLE SET search_path=pg_catalog AS $$ SELECT 'synthetic-case-alert-v2'::text $$;
REVOKE ALL ON FUNCTION case_lab.alert_delivery_version() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION case_lab.alert_delivery_version() TO lmps_case_consumer;
COMMIT;
