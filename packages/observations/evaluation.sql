-- Separate durable activity-signal lineage. No source/financial tables or applied SQL are rewritten.
CREATE TABLE fraud_processing.evaluation_migrations (
 version integer PRIMARY KEY CHECK(version=1),sha256 text NOT NULL CHECK(sha256 ~ '^[0-9a-f]{64}$'),
 applied_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE fraud_processing.evaluation_policies (
 consumer name NOT NULL,configuration text NOT NULL REFERENCES fraud_ingest.configurations(id),
 digest text NOT NULL CHECK(digest ~ '^[0-9a-f]{64}$'),version text NOT NULL,
 document text NOT NULL CHECK(octet_length(document)<=65536 AND encode(sha256(convert_to(document,'UTF8')),'hex')=digest),
 issued_at timestamptz NOT NULL,expires_at timestamptz NOT NULL,
 registered_at timestamptz NOT NULL DEFAULT clock_timestamp(),registered_by name NOT NULL DEFAULT session_user,
 PRIMARY KEY(consumer,configuration,digest),UNIQUE(consumer,configuration,version),
 CHECK(issued_at<expires_at AND expires_at-issued_at<=interval '24 hours')
);
CREATE TABLE fraud_processing.evaluation_bindings (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),consumer name NOT NULL,
 configuration text NOT NULL REFERENCES fraud_ingest.configurations(id),policy_digest text,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),created_by name NOT NULL DEFAULT session_user,
 UNIQUE(id,consumer,configuration),
 FOREIGN KEY(consumer,configuration,policy_digest) REFERENCES fraud_processing.evaluation_policies(consumer,configuration,digest)
);
CREATE TABLE fraud_processing.evaluation_principals (
 consumer name PRIMARY KEY,binding uuid NOT NULL REFERENCES fraud_processing.evaluation_bindings(id)
);
CREATE TABLE fraud_processing.evaluation_cursors (
 consumer name NOT NULL,configuration text NOT NULL REFERENCES fraud_ingest.configurations(id),
 last_minute timestamptz NOT NULL,created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(consumer,configuration),
 CHECK(isfinite(last_minute) AND last_minute=date_trunc('minute',last_minute AT TIME ZONE 'UTC') AT TIME ZONE 'UTC')
);
CREATE TABLE fraud_processing.evaluation_gaps (
 consumer name NOT NULL,configuration text NOT NULL REFERENCES fraud_ingest.configurations(id),
 from_minute timestamptz NOT NULL,to_minute timestamptz NOT NULL,
 reason text NOT NULL DEFAULT 'MISSED_SCHEDULE' CHECK(reason='MISSED_SCHEDULE'),
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(consumer,configuration,from_minute),
 CHECK(isfinite(from_minute) AND isfinite(to_minute) AND from_minute<to_minute)
);
CREATE TABLE fraud_processing.evaluation_jobs (
 minute_end timestamptz NOT NULL CHECK(isfinite(minute_end) AND minute_end=date_trunc('minute',minute_end AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'),consumer name NOT NULL,configuration text NOT NULL,
 binding uuid NOT NULL,created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 input jsonb,input_digest bytea,
 state text NOT NULL DEFAULT 'READY' CHECK(state IN ('READY','LEASED','DONE','SKIPPED','QUARANTINED')),
 attempts integer NOT NULL DEFAULT 0 CHECK(attempts BETWEEN 0 AND 5),available_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 lease_token uuid,lease_until timestamptz,recovery uuid,last_error_code text NOT NULL DEFAULT '' CHECK(last_error_code IN
  ('','EVALUATION_INPUT_INVALID','EVALUATION_POLICY_INVALID','EVALUATION_STORAGE_UNAVAILABLE','RETRY_LIMIT','POLICY_EXPIRED','BINDING_SUPERSEDED')),
 terminal_at timestamptz,
 PRIMARY KEY(minute_end,consumer,configuration),
 FOREIGN KEY(binding,consumer,configuration) REFERENCES fraud_processing.evaluation_bindings(id,consumer,configuration),
 CHECK((input IS NULL AND input_digest IS NULL AND state='SKIPPED') OR
  (input IS NOT NULL AND jsonb_typeof(input)='object' AND octet_length(input::text)<=1048576 AND
   input_digest IS NOT NULL AND input_digest=sha256(convert_to(input::text,'UTF8')))),
 CHECK((state='LEASED' AND lease_token IS NOT NULL AND lease_until IS NOT NULL) OR
  (state<>'LEASED' AND lease_token IS NULL AND lease_until IS NULL)),
 CHECK((state IN ('DONE','SKIPPED','QUARANTINED'))=(terminal_at IS NOT NULL))
) PARTITION BY RANGE(minute_end);
CREATE INDEX evaluation_due ON fraud_processing.evaluation_jobs(consumer,configuration,available_at,minute_end)
 WHERE state IN ('READY','LEASED');
CREATE TABLE fraud_processing.evaluation_results (
 minute_end timestamptz NOT NULL,consumer name NOT NULL,configuration text NOT NULL,binding uuid NOT NULL,
 lease_token uuid NOT NULL,input_digest bytea NOT NULL CHECK(octet_length(input_digest)=32),
 evaluation jsonb NOT NULL CHECK(jsonb_typeof(evaluation)='object' AND octet_length(evaluation::text)<=262144),
 matched_rules integer GENERATED ALWAYS AS ((evaluation->>'matchedRules')::integer) STORED CHECK(matched_rules BETWEEN 0 AND 100),
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 activity_only boolean NOT NULL DEFAULT true CHECK(activity_only),
 dispatch_enabled boolean NOT NULL DEFAULT false CHECK(NOT dispatch_enabled),score integer CHECK(score IS NULL),
 PRIMARY KEY(minute_end,consumer,configuration),
 FOREIGN KEY(minute_end,consumer,configuration) REFERENCES fraud_processing.evaluation_jobs(minute_end,consumer,configuration),
 FOREIGN KEY(binding,consumer,configuration) REFERENCES fraud_processing.evaluation_bindings(id,consumer,configuration)
) PARTITION BY RANGE(minute_end);
CREATE INDEX evaluation_matches ON fraud_processing.evaluation_results(consumer,configuration,minute_end) WHERE matched_rules>0;
CREATE TABLE fraud_processing.evaluation_recoveries (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),minute_end timestamptz NOT NULL,consumer name NOT NULL,configuration text NOT NULL,
 previous_recovery uuid REFERENCES fraud_processing.evaluation_recoveries(id),previous_attempts integer NOT NULL CHECK(previous_attempts=5),
 previous_error text NOT NULL CHECK(previous_error='RETRY_LIMIT'),review_ref text NOT NULL CHECK(length(review_ref) BETWEEN 1 AND 256),
 requested_at timestamptz NOT NULL DEFAULT clock_timestamp(),requested_by name NOT NULL DEFAULT session_user,
 FOREIGN KEY(minute_end,consumer,configuration) REFERENCES fraud_processing.evaluation_jobs(minute_end,consumer,configuration),
 UNIQUE(minute_end,consumer,configuration,review_ref)
);
ALTER TABLE fraud_processing.evaluation_jobs ADD FOREIGN KEY(recovery) REFERENCES fraud_processing.evaluation_recoveries(id);
CREATE TABLE fraud_processing.evaluation_runtime (
 consumer name NOT NULL,instance uuid NOT NULL,configuration text NOT NULL REFERENCES fraud_ingest.configurations(id),
 state text NOT NULL CHECK(state IN ('READY','DEGRADED','STOPPED')),observed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 last_success_at timestamptz,reported_completed bigint NOT NULL DEFAULT 0,reported_retried bigint NOT NULL DEFAULT 0,
 PRIMARY KEY(consumer,instance)
);
CREATE TRIGGER immutable_evaluation_policy BEFORE UPDATE OR DELETE ON fraud_processing.evaluation_policies
 FOR EACH ROW EXECUTE FUNCTION fraud_ingest.immutable_record();
CREATE TRIGGER immutable_evaluation_binding BEFORE UPDATE OR DELETE ON fraud_processing.evaluation_bindings
 FOR EACH ROW EXECUTE FUNCTION fraud_ingest.immutable_record();
CREATE TRIGGER immutable_evaluation_gap BEFORE UPDATE OR DELETE ON fraud_processing.evaluation_gaps
 FOR EACH ROW EXECUTE FUNCTION fraud_ingest.immutable_record();
CREATE TRIGGER immutable_evaluation_result BEFORE UPDATE OR DELETE ON fraud_processing.evaluation_results
 FOR EACH ROW EXECUTE FUNCTION fraud_ingest.immutable_record();
CREATE TRIGGER immutable_evaluation_recovery BEFORE UPDATE OR DELETE ON fraud_processing.evaluation_recoveries
 FOR EACH ROW EXECUTE FUNCTION fraud_ingest.immutable_record();

CREATE FUNCTION fraud_processing.guard_evaluation_job() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'EVALUATION_JOB_RETAINED'; END IF;
 IF OLD.state IN ('DONE','SKIPPED') OR
  ROW(NEW.minute_end,NEW.consumer,NEW.configuration,NEW.binding,NEW.created_at,NEW.input,NEW.input_digest)
  IS DISTINCT FROM ROW(OLD.minute_end,OLD.consumer,OLD.configuration,OLD.binding,OLD.created_at,OLD.input,OLD.input_digest)
 THEN RAISE EXCEPTION 'IMMUTABLE_EVALUATION_JOB'; END IF;
 IF OLD.state='QUARANTINED' THEN
  IF session_user<>pg_get_userbyid((SELECT relowner FROM pg_class WHERE oid='fraud_processing.evaluation_jobs'::regclass))
   OR NEW.state<>'READY' OR NEW.attempts<>0 OR NEW.terminal_at IS NOT NULL OR NEW.last_error_code<>''
   OR NEW.recovery IS NOT DISTINCT FROM OLD.recovery OR NOT EXISTS(SELECT FROM fraud_processing.evaluation_recoveries r
    WHERE r.id=NEW.recovery AND r.minute_end=OLD.minute_end AND r.consumer=OLD.consumer AND r.configuration=OLD.configuration
     AND r.previous_recovery IS NOT DISTINCT FROM OLD.recovery AND r.previous_attempts=OLD.attempts
     AND r.previous_error=OLD.last_error_code AND r.requested_by=session_user AND r.requested_at>=OLD.terminal_at)
  THEN RAISE EXCEPTION 'EVALUATION_REVIEWED_OWNER_RECOVERY_REQUIRED'; END IF;
 ELSIF NEW.recovery IS DISTINCT FROM OLD.recovery THEN RAISE EXCEPTION 'IMMUTABLE_EVALUATION_RECOVERY_LINK'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER guard_evaluation_job BEFORE UPDATE OR DELETE ON fraud_processing.evaluation_jobs
 FOR EACH ROW EXECUTE FUNCTION fraud_processing.guard_evaluation_job();
CREATE FUNCTION fraud_processing.guard_evaluation_cursor() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'EVALUATION_CURSOR_RETAINED'; END IF;
 IF ROW(NEW.consumer,NEW.configuration,NEW.created_at) IS DISTINCT FROM ROW(OLD.consumer,OLD.configuration,OLD.created_at)
  OR NEW.last_minute<OLD.last_minute THEN RAISE EXCEPTION 'EVALUATION_CURSOR_REGRESSION'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER guard_evaluation_cursor BEFORE UPDATE OR DELETE ON fraud_processing.evaluation_cursors
 FOR EACH ROW EXECUTE FUNCTION fraud_processing.guard_evaluation_cursor();

CREATE FUNCTION fraud_processing.evaluation_guards() RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT NOT EXISTS(SELECT FROM (VALUES
  ('evaluation_policies','immutable_evaluation_policy','fraud_ingest.immutable_record()'),
  ('evaluation_bindings','immutable_evaluation_binding','fraud_ingest.immutable_record()'),
  ('evaluation_gaps','immutable_evaluation_gap','fraud_ingest.immutable_record()'),
  ('evaluation_recoveries','immutable_evaluation_recovery','fraud_ingest.immutable_record()'),
  ('evaluation_results','immutable_evaluation_result','fraud_ingest.immutable_record()'),
  ('evaluation_jobs','guard_evaluation_job','fraud_processing.guard_evaluation_job()'),
  ('evaluation_cursors','guard_evaluation_cursor','fraud_processing.guard_evaluation_cursor()')) r(rel,tg,fn)
  WHERE NOT EXISTS(SELECT FROM pg_trigger t WHERE t.tgrelid=to_regclass('fraud_processing.'||r.rel)
   AND t.tgname=r.tg AND t.tgfoid=to_regprocedure(r.fn) AND t.tgenabled='O'))
 AND NOT EXISTS(SELECT FROM pg_trigger t JOIN pg_class r ON r.oid=t.tgrelid JOIN pg_namespace n ON n.oid=r.relnamespace
  WHERE n.nspname='fraud_processing' AND t.tgname IN
   ('immutable_evaluation_policy','immutable_evaluation_binding','immutable_evaluation_gap','immutable_evaluation_result','immutable_evaluation_recovery','guard_evaluation_job','guard_evaluation_cursor')
  AND t.tgenabled<>'O')
 AND NOT EXISTS(SELECT FROM pg_inherits i WHERE i.inhparent IN ('fraud_processing.evaluation_jobs'::regclass,'fraud_processing.evaluation_results'::regclass)
  AND NOT EXISTS(SELECT FROM pg_trigger t WHERE t.tgrelid=i.inhrelid AND t.tgenabled='O' AND
   ((i.inhparent='fraud_processing.evaluation_jobs'::regclass AND t.tgname='guard_evaluation_job' AND t.tgfoid='fraud_processing.guard_evaluation_job()'::regprocedure)
    OR(i.inhparent='fraud_processing.evaluation_results'::regclass AND t.tgname='immutable_evaluation_result' AND t.tgfoid='fraud_ingest.immutable_record()'::regprocedure))));
$$;
CREATE FUNCTION fraud_processing.evaluation_actor(p_witness text) RETURNS fraud_ingest.configurations
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE c fraud_ingest.configurations;a jsonb;
BEGIN
 c:=fraud_processing.actor(p_witness);a:=fraud_processing.activity_status(p_witness);
 IF (fraud_processing.evaluation_guards()
  AND a->>'schemaSha256'='0a1b455e60e70351a806903cea6e2ef71cbf47773d11347e254de1913b5a8770'
  AND a#>>'{normalization,schemaSha256}'='3aa1733dee9400f9d3513609826379ff7e82654b101be340015453f7cd7abb71'
  AND a#>>'{normalization,processing,schemaSha256}'='17a589467b4e60b259e1c99b376acab6e6f9c6aacf42ed18859187cab56e19e1'
  AND a#>>'{normalization,processing,intake,schemaSha256}'='73327f1c35d47a04db45363e1a59150b7e71daf396eaf50c2390cb109da3ebcb'
  AND a#>>'{normalization,processing,intake,producerSha256}'='b71022c934f916da305b8fa297c4ce7c77faa0d0f6acc410c590ef8c47f86459'
  AND a#>>'{normalization,processing,intake,identitySchemaSha256}'='6cb86c39bc6ebaae70e9c74393b1f2c82b09e5bd2c8548baa538508e547ef04f'
  AND (a->>'activityGuardsEnabled')::boolean AND (a#>>'{normalization,normalizationGuardsEnabled}')::boolean
  AND (a#>>'{normalization,processing,captureGuardsEnabled}')::boolean
  AND (a#>>'{normalization,processing,intake,sourceGuardsEnabled}')::boolean
  AND (a#>>'{normalization,processing,intake,identityGuardsEnabled}')::boolean) IS DISTINCT FROM true
 THEN RAISE EXCEPTION 'EVALUATION_STORAGE_GUARD_UNAVAILABLE' USING ERRCODE='42501'; END IF;
 RETURN c;
END $$;
CREATE FUNCTION fraud_processing.ensure_evaluation_partitions(p_at timestamptz) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET timezone='UTC' AS $$
DECLARE day_start timestamptz;kind text;child text;
BEGIN
 IF p_at IS NULL OR NOT isfinite(p_at) THEN RAISE EXCEPTION 'INVALID_EVALUATION_PARTITION'; END IF;
 day_start:=date_trunc('day',p_at);
 IF to_regclass('fraud_processing.evaluation_jobs_'||to_char(day_start,'YYYY_MM_DD')) IS NOT NULL
  AND to_regclass('fraud_processing.evaluation_results_'||to_char(day_start,'YYYY_MM_DD')) IS NOT NULL THEN RETURN; END IF;
 PERFORM pg_advisory_xact_lock(15705001);
 FOREACH kind IN ARRAY ARRAY['evaluation_jobs','evaluation_results'] LOOP
  child:=kind||'_'||to_char(day_start,'YYYY_MM_DD');
  IF to_regclass('fraud_processing.'||child) IS NULL THEN
   EXECUTE format('CREATE TABLE fraud_processing.%I PARTITION OF fraud_processing.%I FOR VALUES FROM (%L) TO (%L)',child,kind,day_start,day_start+interval '1 day');
   EXECUTE format('REVOKE ALL ON fraud_processing.%I FROM PUBLIC',child);
  END IF;
 END LOOP;
END $$;

CREATE FUNCTION fraud_processing.schedule_evaluation(p_witness text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET timezone='UTC' AS $$
DECLARE c fraud_ingest.configurations;b fraud_processing.evaluation_bindings;p fraud_processing.evaluation_policies;
 previous timestamptz;cutoff timestamptz:=date_trunc('minute',statement_timestamp());snapshot jsonb;reason text;
BEGIN
 c:=fraud_processing.evaluation_actor(p_witness);
 SELECT v.* INTO STRICT b FROM fraud_processing.evaluation_bindings v JOIN fraud_processing.evaluation_principals x ON x.binding=v.id
 WHERE x.consumer=c.consumer AND v.consumer=c.consumer AND v.configuration=c.id FOR SHARE OF x;
 SELECT last_minute INTO previous FROM fraud_processing.evaluation_cursors WHERE consumer=c.consumer AND configuration=c.id FOR UPDATE SKIP LOCKED;
 IF NOT FOUND THEN RETURN false; END IF;
 IF cutoff<previous THEN RAISE EXCEPTION 'EVALUATION_CLOCK_REGRESSION'; END IF;
 IF cutoff=previous THEN RETURN false; END IF;
 IF b.policy_digest IS NOT NULL THEN
  SELECT * INTO STRICT p FROM fraud_processing.evaluation_policies WHERE consumer=c.consumer AND configuration=c.id AND digest=b.policy_digest;
  IF p.issued_at>clock_timestamp() OR p.expires_at<=clock_timestamp() OR p.expires_at>c.expires_at THEN reason:='POLICY_EXPIRED'; END IF;
 END IF;
 IF reason IS NULL THEN
  snapshot:=fraud_processing.inspect_activity(p_witness)||jsonb_build_object('configuration',c.id,'snapshotAt',statement_timestamp());
  IF (snapshot#>>'{runtime,normalization,processing,intake,intakeReady}')::boolean IS DISTINCT FROM true
  THEN RAISE EXCEPTION 'EVALUATION_INTAKE_NOT_READY'; END IF;
 END IF;
 PERFORM fraud_processing.ensure_evaluation_partitions(cutoff);
 IF cutoff>previous+interval '1 minute' THEN
  INSERT INTO fraud_processing.evaluation_gaps(consumer,configuration,from_minute,to_minute)
  VALUES(c.consumer,c.id,previous+interval '1 minute',cutoff);
 END IF;
 INSERT INTO fraud_processing.evaluation_jobs(minute_end,consumer,configuration,binding,input,input_digest,state,last_error_code,terminal_at)
 VALUES(cutoff,c.consumer,c.id,b.id,snapshot,CASE WHEN snapshot IS NOT NULL THEN sha256(convert_to(snapshot::text,'UTF8')) END,
  CASE WHEN reason IS NULL THEN 'READY' ELSE 'SKIPPED' END,COALESCE(reason,''),CASE WHEN reason IS NOT NULL THEN clock_timestamp() END);
 UPDATE fraud_processing.evaluation_cursors SET last_minute=cutoff WHERE consumer=c.consumer AND configuration=c.id;
 IF c.expires_at<=clock_timestamp() THEN RAISE EXCEPTION 'EVALUATION_SCOPE_EXPIRED'; END IF;
 RETURN true;
END $$;
CREATE FUNCTION fraud_processing.claim_evaluation(p_witness text,p_token uuid)
RETURNS TABLE(minute_end timestamptz,input jsonb,input_digest text,document text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE c fraud_ingest.configurations;b fraud_processing.evaluation_bindings;j fraud_processing.evaluation_jobs;
BEGIN
 c:=fraud_processing.evaluation_actor(p_witness);
 IF p_token IS NULL THEN RAISE EXCEPTION 'INVALID_EVALUATION_LEASE'; END IF;
 SELECT v.* INTO STRICT b FROM fraud_processing.evaluation_bindings v JOIN fraud_processing.evaluation_principals x ON x.binding=v.id
 WHERE x.consumer=c.consumer AND v.consumer=c.consumer AND v.configuration=c.id FOR SHARE OF x;
 WITH due AS(SELECT q.minute_end,q.consumer,q.configuration,q.binding,q.attempts,
  q.binding<>b.id AS superseded,EXISTS(SELECT FROM fraud_processing.evaluation_bindings v JOIN fraud_processing.evaluation_policies p
    ON p.consumer=v.consumer AND p.configuration=v.configuration AND p.digest=v.policy_digest
   WHERE v.id=q.binding AND(p.issued_at>clock_timestamp() OR p.expires_at<=clock_timestamp() OR p.expires_at>c.expires_at)) AS expired
  FROM fraud_processing.evaluation_jobs q WHERE q.consumer=c.consumer AND q.configuration=c.id AND q.state IN ('READY','LEASED')
   AND(q.binding<>b.id OR q.available_at<=clock_timestamp()) ORDER BY q.minute_end LIMIT 50 FOR UPDATE SKIP LOCKED)
 UPDATE fraud_processing.evaluation_jobs q SET state=CASE WHEN d.superseded OR d.expired THEN 'SKIPPED' ELSE 'QUARANTINED' END,
  last_error_code=CASE WHEN d.superseded THEN 'BINDING_SUPERSEDED' WHEN d.expired THEN 'POLICY_EXPIRED' ELSE 'RETRY_LIMIT' END,
  terminal_at=clock_timestamp(),lease_token=NULL,lease_until=NULL
 FROM due d WHERE q.minute_end=d.minute_end AND q.consumer=d.consumer AND q.configuration=d.configuration
  AND(d.superseded OR d.expired OR d.attempts=5);
 IF b.policy_digest IS NOT NULL AND EXISTS(SELECT FROM fraud_processing.evaluation_policies p WHERE p.consumer=c.consumer
  AND p.configuration=c.id AND p.digest=b.policy_digest AND(p.issued_at>clock_timestamp() OR p.expires_at<=clock_timestamp() OR p.expires_at>c.expires_at))
 THEN RETURN; END IF;
 SELECT * INTO j FROM fraud_processing.evaluation_jobs q WHERE q.consumer=c.consumer AND q.configuration=c.id
  AND q.binding=b.id AND q.state IN ('READY','LEASED') AND q.attempts<5 AND q.available_at<=clock_timestamp()
 ORDER BY q.minute_end LIMIT 1 FOR UPDATE SKIP LOCKED;
 IF NOT FOUND THEN RETURN; END IF;
 UPDATE fraud_processing.evaluation_jobs q SET state='LEASED',attempts=q.attempts+1,lease_token=p_token,
  lease_until=clock_timestamp()+interval '60 seconds',available_at=clock_timestamp()+interval '60 seconds'
 WHERE q.minute_end=j.minute_end AND q.consumer=c.consumer AND q.configuration=c.id;
 RETURN QUERY SELECT j.minute_end,j.input,encode(j.input_digest,'hex'),p.document FROM(VALUES(1))s(n)
 LEFT JOIN fraud_processing.evaluation_policies p ON p.consumer=c.consumer AND p.configuration=c.id AND p.digest=b.policy_digest;
END $$;

CREATE FUNCTION fraud_processing.evaluation_utc_text(p_at timestamptz) RETURNS text
LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $$
 SELECT to_char(p_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS')||
  CASE WHEN to_char(p_at AT TIME ZONE 'UTC','US')='000000' THEN '' ELSE '.'||rtrim(to_char(p_at AT TIME ZONE 'UTC','US'),'0') END||'Z';
$$;
-- Independently verify the Go result against protected, immutable input/policy before retaining any signal.
CREATE FUNCTION fraud_processing.expected_evaluation(p_input jsonb,p_document text,p_digest text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE result jsonb;d jsonb;rule jsonb;w jsonb;m jsonb;items jsonb:='[]';item jsonb;
 evaluated integer:=0;warming integer:=0;matches integer:=0;value text;state text;
BEGIN
 result:=jsonb_build_object('activityRulesContract','lmps-member-volume-rules-v1','ruleSetState','NO_RULESET',
  'configuration',p_input->>'configuration','evaluatedAt',fraud_processing.evaluation_utc_text((p_input->>'snapshotAt')::timestamptz),
  'windowBasis','COMPLETED_UTC_MINUTES','countBasis','DISTINCT_DATABASE_SOURCE_KEY','timeBasis','FIRST_PREPARATION_UTC',
  'coverage','NEW_SOURCE_KEYS_AFTER_CAPTURE','evaluationComplete',false,'evaluatedRules',0,'warmingRules',0,'matchedRules',0,'results',items);
 IF p_document IS NULL THEN RETURN result; END IF;
 d:=p_document::jsonb;
 FOR rule IN SELECT r.value FROM jsonb_array_elements(d->'rules') r LOOP
  SELECT x.value INTO STRICT w FROM jsonb_array_elements(p_input->'windows') x WHERE x.value->>'minutes'=rule->>'minutes';
  state:='WARMING_UP';value:=NULL;
  IF (w->>'captureCoversWindow')::boolean THEN
   SELECT x.value INTO STRICT m FROM jsonb_array_elements(w->'members') x WHERE x.value->>'member'=rule->>'member';
   value:=CASE WHEN rule->>'direction'='INCOMING' THEN m->>'incomingSourceRecords' ELSE m->>'outgoingSourceRecords' END;
   state:=CASE WHEN value::numeric>=(rule->>'minSourceRecords')::numeric THEN 'MATCH' ELSE 'NO_MATCH' END;
   evaluated:=evaluated+1;IF state='MATCH' THEN matches:=matches+1; END IF;
  ELSE warming:=warming+1; END IF;
  item:=jsonb_build_object('id',rule->>'id','member',rule->>'member','direction',rule->>'direction','minutes',(rule->>'minutes')::integer,
   'startUtc',fraud_processing.evaluation_utc_text((w->>'startUtc')::timestamptz),'endUtc',fraud_processing.evaluation_utc_text((w->>'endUtc')::timestamptz),
   'state',state,'sourceRecords',value,'minSourceRecords',rule->>'minSourceRecords');
  items:=items||jsonb_build_array(item);
 END LOOP;
 RETURN result||jsonb_build_object('ruleSetState','DECLARED','ruleVersion',d->>'version','ruleSha256',p_digest,
  'evaluationComplete',warming=0,'evaluatedRules',evaluated,'warmingRules',warming,'matchedRules',matches,'results',items);
END $$;
CREATE FUNCTION fraud_processing.complete_evaluation(p_witness text,p_minute timestamptz,p_token uuid,p_digest text,p_result jsonb) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE c fraud_ingest.configurations;b fraud_processing.evaluation_bindings;p fraud_processing.evaluation_policies;j fraud_processing.evaluation_jobs;expected jsonb;
BEGIN
 c:=fraud_processing.evaluation_actor(p_witness);
 SELECT v.* INTO STRICT b FROM fraud_processing.evaluation_bindings v JOIN fraud_processing.evaluation_principals x ON x.binding=v.id
 WHERE x.consumer=c.consumer AND v.consumer=c.consumer AND v.configuration=c.id FOR SHARE OF x;
 SELECT * INTO j FROM fraud_processing.evaluation_jobs WHERE minute_end=p_minute AND consumer=c.consumer AND configuration=c.id FOR UPDATE;
 IF NOT FOUND OR p_token IS NULL THEN RETURN false; END IF;
 IF j.state='DONE' THEN RETURN EXISTS(SELECT FROM fraud_processing.evaluation_results r WHERE r.minute_end=p_minute AND r.consumer=c.consumer
  AND r.configuration=c.id AND r.lease_token=p_token AND encode(r.input_digest,'hex')=p_digest AND r.evaluation=p_result); END IF;
 IF j.state<>'LEASED' OR j.lease_token IS DISTINCT FROM p_token OR j.lease_until<=clock_timestamp() OR encode(j.input_digest,'hex') IS DISTINCT FROM p_digest THEN RETURN false; END IF;
 SELECT * INTO p FROM fraud_processing.evaluation_policies WHERE consumer=c.consumer AND configuration=c.id AND digest=b.policy_digest;
 IF b.id<>j.binding OR(b.policy_digest IS NOT NULL AND(p.issued_at>clock_timestamp() OR p.expires_at<=clock_timestamp() OR p.expires_at>c.expires_at)) THEN
  UPDATE fraud_processing.evaluation_jobs SET state='SKIPPED',lease_token=NULL,lease_until=NULL,terminal_at=clock_timestamp(),
   last_error_code=CASE WHEN b.id<>j.binding THEN 'BINDING_SUPERSEDED' ELSE 'POLICY_EXPIRED' END
  WHERE minute_end=p_minute AND consumer=c.consumer AND configuration=c.id;
  RETURN false;
 END IF;
 IF p_result IS NULL OR octet_length(p_result::text)>262144 THEN RAISE EXCEPTION 'INVALID_EVALUATION_RESULT'; END IF;
 expected:=fraud_processing.expected_evaluation(j.input,p.document,b.policy_digest);
 IF p_result IS DISTINCT FROM expected THEN RAISE EXCEPTION 'EVALUATION_RESULT_MISMATCH'; END IF;
 INSERT INTO fraud_processing.evaluation_results(minute_end,consumer,configuration,binding,lease_token,input_digest,evaluation)
 VALUES(p_minute,c.consumer,c.id,b.id,p_token,j.input_digest,p_result);
 IF c.expires_at<=clock_timestamp() OR j.lease_until<=clock_timestamp() OR(p.expires_at IS NOT NULL AND p.expires_at<=clock_timestamp())
 THEN RAISE EXCEPTION 'EVALUATION_SCOPE_POLICY_OR_LEASE_EXPIRED'; END IF;
 UPDATE fraud_processing.evaluation_jobs SET state='DONE',lease_token=NULL,lease_until=NULL,terminal_at=clock_timestamp(),last_error_code=''
 WHERE minute_end=p_minute AND consumer=c.consumer AND configuration=c.id;
 RETURN true;
END $$;
CREATE FUNCTION fraud_processing.retry_evaluation(p_witness text,p_minute timestamptz,p_token uuid,p_code text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE c fraud_ingest.configurations;changed integer;
BEGIN
 c:=fraud_processing.evaluation_actor(p_witness);
 IF p_code IS NULL OR p_code NOT IN ('EVALUATION_INPUT_INVALID','EVALUATION_POLICY_INVALID','EVALUATION_STORAGE_UNAVAILABLE')
 THEN RAISE EXCEPTION 'INVALID_EVALUATION_ERROR_CODE'; END IF;
 UPDATE fraud_processing.evaluation_jobs SET state=CASE WHEN attempts=5 THEN 'QUARANTINED' ELSE 'READY' END,
  last_error_code=CASE WHEN attempts=5 THEN 'RETRY_LIMIT' ELSE p_code END,
  terminal_at=CASE WHEN attempts=5 THEN clock_timestamp() END,available_at=clock_timestamp()+make_interval(secs=>LEAST(300,2^attempts)::integer),
  lease_token=NULL,lease_until=NULL
 WHERE minute_end=p_minute AND consumer=c.consumer AND configuration=c.id AND state='LEASED' AND lease_token=p_token AND lease_until>clock_timestamp();
 GET DIAGNOSTICS changed=ROW_COUNT;RETURN changed=1;
END $$;
CREATE FUNCTION fraud_processing.heartbeat_evaluation(p_witness text,p_instance uuid,p_state text,p_done integer,p_retry integer) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE c fraud_ingest.configurations;
BEGIN
 c:=fraud_processing.actor(p_witness);
 IF (p_instance IS NOT NULL AND p_state IN ('READY','DEGRADED','STOPPED') AND p_done BETWEEN 0 AND 50 AND p_retry BETWEEN 0 AND 50) IS DISTINCT FROM true
 THEN RAISE EXCEPTION 'INVALID_EVALUATION_HEARTBEAT'; END IF;
 INSERT INTO fraud_processing.evaluation_runtime(consumer,instance,configuration,state,last_success_at,reported_completed,reported_retried)
 VALUES(c.consumer,p_instance,c.id,p_state,CASE WHEN p_state='READY' THEN clock_timestamp() END,p_done,p_retry)
 ON CONFLICT(consumer,instance) DO UPDATE SET configuration=EXCLUDED.configuration,state=EXCLUDED.state,observed_at=clock_timestamp(),
  last_success_at=CASE WHEN EXCLUDED.state='READY' THEN clock_timestamp() WHEN evaluation_runtime.configuration<>c.id THEN NULL ELSE evaluation_runtime.last_success_at END,
  reported_completed=evaluation_runtime.reported_completed+p_done,reported_retried=evaluation_runtime.reported_retried+p_retry;
END $$;
CREATE FUNCTION fraud_processing.recover_evaluation(p_witness text,p_minute timestamptz,p_review text) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE c fraud_ingest.configurations;j fraud_processing.evaluation_jobs;b fraud_processing.evaluation_bindings;p fraud_processing.evaluation_policies;recovery_id uuid;
BEGIN
 IF session_user<>pg_get_userbyid((SELECT relowner FROM pg_class WHERE oid='fraud_processing.evaluation_jobs'::regclass))
 THEN RAISE EXCEPTION 'EVALUATION_OWNER_RECOVERY_REQUIRED' USING ERRCODE='42501'; END IF;
 IF p_review IS NULL OR length(p_review) NOT BETWEEN 1 AND 256 OR btrim(p_review)='' OR p_review~'[[:cntrl:]]'
 THEN RAISE EXCEPTION 'EVALUATION_REVIEW_REFERENCE_REQUIRED'; END IF;
 SELECT v.* INTO STRICT c FROM fraud_ingest.configurations v JOIN fraud_ingest.principals x ON x.configuration=v.id
 WHERE v.id=p_witness AND v.consumer=x.login AND x.enabled AND v.expires_at>clock_timestamp() FOR SHARE OF x;
 IF c.mode='SYNTHETIC' AND left(p_review,4)<>'SIM-' THEN RAISE EXCEPTION 'SYNTHETIC_EVALUATION_REVIEW_REQUIRED'; END IF;
 SELECT v.* INTO STRICT b FROM fraud_processing.evaluation_bindings v JOIN fraud_processing.evaluation_principals x ON x.binding=v.id
 WHERE x.consumer=c.consumer AND v.consumer=c.consumer AND v.configuration=c.id FOR SHARE OF x;
 SELECT * INTO STRICT j FROM fraud_processing.evaluation_jobs WHERE minute_end=p_minute AND consumer=c.consumer AND configuration=c.id FOR UPDATE;
 SELECT id INTO recovery_id FROM fraud_processing.evaluation_recoveries
 WHERE minute_end=p_minute AND consumer=c.consumer AND configuration=c.id AND review_ref=p_review;
 IF FOUND THEN RETURN recovery_id; END IF;
 SELECT * INTO p FROM fraud_processing.evaluation_policies WHERE consumer=c.consumer AND configuration=c.id AND digest=b.policy_digest;
 IF j.state<>'QUARANTINED' OR j.attempts<>5 OR j.binding<>b.id OR NOT fraud_processing.evaluation_guards()
  OR(b.policy_digest IS NOT NULL AND(p.issued_at>clock_timestamp() OR p.expires_at<=clock_timestamp() OR p.expires_at>c.expires_at))
 THEN RAISE EXCEPTION 'EVALUATION_NOT_RECOVERABLE_UNDER_CURRENT_APPROVAL'; END IF;
 INSERT INTO fraud_processing.evaluation_recoveries(minute_end,consumer,configuration,previous_recovery,previous_attempts,previous_error,review_ref)
 VALUES(p_minute,c.consumer,c.id,j.recovery,j.attempts,j.last_error_code,p_review) RETURNING id INTO recovery_id;
 UPDATE fraud_processing.evaluation_jobs SET state='READY',attempts=0,last_error_code='',terminal_at=NULL,
  available_at=clock_timestamp(),recovery=recovery_id WHERE minute_end=p_minute AND consumer=c.consumer AND configuration=c.id;
 IF c.expires_at<=clock_timestamp() OR(p.expires_at IS NOT NULL AND p.expires_at<=clock_timestamp()) THEN RAISE EXCEPTION 'EVALUATION_RECOVERY_APPROVAL_EXPIRED'; END IF;
 RETURN recovery_id;
END $$;
CREATE FUNCTION fraud_processing.evaluation_status(p_witness text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE c fraud_ingest.configurations;a jsonb;b fraud_processing.evaluation_bindings;p fraud_processing.evaluation_policies;mode text;ready boolean;counts jsonb;sample_size integer;
BEGIN
 c:=fraud_processing.evaluation_actor(p_witness);a:=fraud_processing.activity_status(p_witness);
 SELECT v.* INTO b FROM fraud_processing.evaluation_bindings v JOIN fraud_processing.evaluation_principals x ON x.binding=v.id
 WHERE x.consumer=c.consumer AND v.consumer=c.consumer AND v.configuration=c.id;
 IF b.id IS NULL THEN mode:='UNCONFIGURED';ELSIF b.policy_digest IS NULL THEN mode:='NO_RULESET';
 ELSE
  SELECT * INTO STRICT p FROM fraud_processing.evaluation_policies WHERE consumer=c.consumer AND configuration=c.id AND digest=b.policy_digest;
  mode:=CASE WHEN p.issued_at<=clock_timestamp() AND p.expires_at>clock_timestamp() AND p.expires_at<=c.expires_at THEN 'DECLARED' ELSE 'EXPIRED' END;
 END IF;
 ready:=b.id IS NOT NULL AND EXISTS(SELECT FROM fraud_processing.evaluation_cursors WHERE consumer=c.consumer AND configuration=c.id)
  AND (a->>'activityReady')::boolean AND (a#>>'{normalization,processing,intake,intakeReady}')::boolean AND EXISTS(
  SELECT FROM fraud_processing.evaluation_runtime WHERE consumer=c.consumer AND configuration=c.id AND state='READY'
   AND observed_at>=clock_timestamp()-interval '60 seconds' AND last_success_at>=clock_timestamp()-interval '60 seconds');
 WITH sample AS MATERIALIZED(SELECT state FROM fraud_processing.evaluation_jobs WHERE consumer=c.consumer AND configuration=c.id AND state<>'DONE'
   ORDER BY minute_end DESC LIMIT 1001),grouped AS(SELECT state,count(*) n FROM(SELECT * FROM sample LIMIT 1000)s GROUP BY state)
 SELECT COALESCE((SELECT jsonb_object_agg(state,n) FROM grouped),'{}'::jsonb),(SELECT count(*) FROM sample) INTO counts,sample_size;
 RETURN jsonb_build_object('evaluationContract','lmps-durable-volume-evaluation-v1','evaluatorReady',COALESCE(ready,false),
  'schemaSha256',(SELECT sha256 FROM fraud_processing.evaluation_migrations WHERE version=1),
  'schemaVersionSupported',(SELECT count(*)=1 AND max(version)=1 FROM fraud_processing.evaluation_migrations),
  'evaluationGuardsEnabled',fraud_processing.evaluation_guards(),'bindingId',b.id,'ruleSetState',mode,'ruleVersion',p.version,'policyExpiresAt',p.expires_at,
  'ruleExecutionConfigured',mode='DECLARED',
  'lastScheduledMinute',(SELECT last_minute FROM fraud_processing.evaluation_cursors WHERE consumer=c.consumer AND configuration=c.id),
  'lastCompletedMinute',(SELECT max(minute_end) FROM fraud_processing.evaluation_results WHERE consumer=c.consumer AND configuration=c.id),
  'openJobSample',counts,'openJobSampleLimit',1000,'openJobSampleTruncated',sample_size>1000,
  'activity',a,'coreStatus','BLOCKED','score',NULL,'scoringEnabled',false,'dispatchEnabled',false);
END $$;
CREATE FUNCTION fraud_processing.inspect_evaluations(p_witness text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE c fraud_ingest.configurations;runtime jsonb;items jsonb;gaps jsonb;
BEGIN
 c:=fraud_processing.evaluation_actor(p_witness);runtime:=fraud_processing.evaluation_status(p_witness);
 SELECT COALESCE(jsonb_agg(to_jsonb(s) ORDER BY s.minute_end DESC),'[]'::jsonb) INTO items FROM(
  SELECT j.minute_end,j.state,j.attempts,j.last_error_code AS error_code,j.terminal_at,
   p.version AS rule_version,r.evaluation->>'ruleSetState' AS evaluated_rule_set_state,r.matched_rules,r.recorded_at,
   encode(j.input_digest,'hex') AS input_digest,j.recovery IS NOT NULL AS owner_recovered
  FROM fraud_processing.evaluation_jobs j JOIN fraud_processing.evaluation_bindings b ON b.id=j.binding
  LEFT JOIN fraud_processing.evaluation_policies p ON p.consumer=b.consumer AND p.configuration=b.configuration AND p.digest=b.policy_digest
  LEFT JOIN fraud_processing.evaluation_results r ON r.minute_end=j.minute_end AND r.consumer=j.consumer AND r.configuration=j.configuration
  WHERE j.consumer=c.consumer AND j.configuration=c.id ORDER BY j.minute_end DESC LIMIT 60)s;
 SELECT COALESCE(jsonb_agg(to_jsonb(s) ORDER BY s.from_minute DESC),'[]'::jsonb) INTO gaps FROM(
  SELECT from_minute,to_minute,reason FROM fraud_processing.evaluation_gaps WHERE consumer=c.consumer AND configuration=c.id ORDER BY from_minute DESC LIMIT 20)s;
 RETURN jsonb_build_object('runtime',runtime,'recentJobs',items,'jobLimit',60,'recentGaps',gaps,'gapLimit',20,
  'scopeExpiresAt',c.expires_at,'coreStatus','BLOCKED','score',NULL,'scoringEnabled',false,'dispatchEnabled',false);
END $$;
REVOKE ALL ON fraud_processing.evaluation_migrations,fraud_processing.evaluation_policies,fraud_processing.evaluation_bindings,
 fraud_processing.evaluation_principals,fraud_processing.evaluation_cursors,fraud_processing.evaluation_gaps,
 fraud_processing.evaluation_jobs,fraud_processing.evaluation_results,fraud_processing.evaluation_recoveries,fraud_processing.evaluation_runtime FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION fraud_processing.guard_evaluation_job(),fraud_processing.guard_evaluation_cursor(),fraud_processing.evaluation_guards(),
 fraud_processing.evaluation_actor(text),fraud_processing.ensure_evaluation_partitions(timestamptz),fraud_processing.schedule_evaluation(text),
 fraud_processing.claim_evaluation(text,uuid),fraud_processing.evaluation_utc_text(timestamptz),fraud_processing.expected_evaluation(jsonb,text,text),
 fraud_processing.complete_evaluation(text,timestamptz,uuid,text,jsonb),fraud_processing.retry_evaluation(text,timestamptz,uuid,text),
 fraud_processing.heartbeat_evaluation(text,uuid,text,integer,integer),fraud_processing.recover_evaluation(text,timestamptz,text),
 fraud_processing.evaluation_status(text),fraud_processing.inspect_evaluations(text) FROM PUBLIC;
