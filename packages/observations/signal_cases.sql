-- Independent case1 layer; preserve the completion API and its original verified implementation.
CREATE TABLE fraud_processing.signal_case_migrations (
 version integer PRIMARY KEY CHECK(version=1),sha256 text NOT NULL,
 base_body_sha256 text NOT NULL,wrapper_body_sha256 text NOT NULL,
 installed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 CHECK(sha256 ~ '^[0-9a-f]{64}$' AND base_body_sha256 ~ '^[0-9a-f]{64}$' AND wrapper_body_sha256 ~ '^[0-9a-f]{64}$')
);
CREATE TABLE fraud_processing.signal_case_captures (
 consumer name NOT NULL,configuration text NOT NULL REFERENCES fraud_ingest.configurations(id),
 started_at timestamptz NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(consumer,configuration)
);
CREATE TABLE fraud_processing.signal_cases (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),consumer name NOT NULL,configuration text NOT NULL,
 minute_end timestamptz NOT NULL,binding uuid NOT NULL,rule_id text NOT NULL,
 member text COLLATE "C" NOT NULL,evidence jsonb NOT NULL,input_digest bytea NOT NULL,
 rule_sha256 text NOT NULL,rule_version text NOT NULL,
 kind text NOT NULL DEFAULT 'MEMBER_VOLUME_SIGNAL' CHECK(kind='MEMBER_VOLUME_SIGNAL'),
 state text NOT NULL DEFAULT 'OPEN' CHECK(state IN('OPEN','ACKNOWLEDGED','RESOLVED')),
 revision integer NOT NULL DEFAULT 1 CHECK(revision BETWEEN 1 AND 3),last_operation uuid NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp() CHECK(isfinite(created_at)),
 score integer CHECK(score IS NULL),dispatch_enabled boolean NOT NULL DEFAULT false CHECK(NOT dispatch_enabled),
 UNIQUE(minute_end,consumer,configuration,rule_id),
 FOREIGN KEY(minute_end,consumer,configuration) REFERENCES fraud_processing.evaluation_results(minute_end,consumer,configuration),
 FOREIGN KEY(binding,consumer,configuration) REFERENCES fraud_processing.evaluation_bindings(id,consumer,configuration),
 CHECK((state='OPEN' AND revision=1) OR(state='ACKNOWLEDGED' AND revision=2) OR(state='RESOLVED' AND revision=3)),
 CHECK(octet_length(input_digest)=32 AND rule_sha256 ~ '^[0-9a-f]{64}$' AND jsonb_typeof(evidence)='object'
  AND evidence ?& ARRAY['state','id','member']
  AND octet_length(evidence::text)<=8192 AND evidence->>'state'='MATCH' AND evidence->>'id'=rule_id AND evidence->>'member'=member)
);
CREATE INDEX signal_cases_scope_page ON fraud_processing.signal_cases(consumer,created_at,id);
CREATE INDEX signal_cases_scope_state ON fraud_processing.signal_cases(consumer,state,created_at,id);
CREATE TABLE fraud_processing.signal_case_events (
 operation_id uuid PRIMARY KEY,case_id uuid NOT NULL REFERENCES fraud_processing.signal_cases(id),
 revision integer NOT NULL CHECK(revision BETWEEN 1 AND 3),expected_revision integer NOT NULL,
 command text NOT NULL CHECK(command IN('CREATE','ACKNOWLEDGE','RESOLVE')),
 before_state text,after_state text NOT NULL,actor name NOT NULL DEFAULT session_user,
 authorization_configuration text NOT NULL REFERENCES fraud_ingest.configurations(id),
 review_ref text,occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 UNIQUE(case_id,revision),UNIQUE(case_id,revision,operation_id),
 CHECK((command='CREATE' AND revision=1 AND expected_revision=0 AND before_state IS NULL AND after_state='OPEN' AND review_ref IS NULL)
 OR(command='ACKNOWLEDGE' AND revision=2 AND expected_revision=1 AND before_state IS NOT NULL AND before_state='OPEN' AND after_state='ACKNOWLEDGED'
  AND review_ref IS NOT NULL AND length(btrim(review_ref)) BETWEEN 1 AND 256 AND review_ref !~ '[[:cntrl:]]')
 OR(command='RESOLVE' AND revision=3 AND expected_revision=2 AND before_state IS NOT NULL AND before_state='ACKNOWLEDGED' AND after_state='RESOLVED'
  AND review_ref IS NOT NULL AND length(btrim(review_ref)) BETWEEN 1 AND 256 AND review_ref !~ '[[:cntrl:]]'))
);
ALTER TABLE fraud_processing.signal_cases ADD FOREIGN KEY(id,revision,last_operation)
 REFERENCES fraud_processing.signal_case_events(case_id,revision,operation_id) DEFERRABLE INITIALLY DEFERRED;
CREATE TRIGGER immutable_signal_migration BEFORE UPDATE OR DELETE ON fraud_processing.signal_case_migrations
 FOR EACH ROW EXECUTE FUNCTION fraud_ingest.immutable_record();
CREATE TRIGGER immutable_signal_capture BEFORE UPDATE OR DELETE ON fraud_processing.signal_case_captures
 FOR EACH ROW EXECUTE FUNCTION fraud_ingest.immutable_record();
CREATE TRIGGER immutable_signal_event BEFORE UPDATE OR DELETE ON fraud_processing.signal_case_events
 FOR EACH ROW EXECUTE FUNCTION fraud_ingest.immutable_record();
CREATE FUNCTION fraud_processing.guard_signal_case() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'SIGNAL_CASE_RETAINED'; END IF;
 IF (to_jsonb(NEW)-ARRAY['state','revision','last_operation']) IS DISTINCT FROM
  (to_jsonb(OLD)-ARRAY['state','revision','last_operation']) OR NEW.revision<>OLD.revision+1
  OR NOT EXISTS(SELECT FROM fraud_processing.signal_case_events e WHERE e.case_id=OLD.id AND e.operation_id=NEW.last_operation
   AND e.revision=NEW.revision AND e.expected_revision=OLD.revision AND e.before_state=OLD.state
   AND e.after_state=NEW.state AND e.actor=session_user
   AND((e.command='ACKNOWLEDGE' AND OLD.state='OPEN' AND NEW.state='ACKNOWLEDGED')
    OR(e.command='RESOLVE' AND OLD.state='ACKNOWLEDGED' AND NEW.state='RESOLVED')))
 THEN RAISE EXCEPTION 'INVALID_OR_UNAUDITED_SIGNAL_CASE_CHANGE'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER guard_signal_case BEFORE UPDATE OR DELETE ON fraud_processing.signal_cases
 FOR EACH ROW EXECUTE FUNCTION fraud_processing.guard_signal_case();

ALTER FUNCTION fraud_processing.complete_evaluation(text,timestamptz,uuid,text,jsonb) RENAME TO _signal_complete_evaluation_base;
CREATE FUNCTION fraud_processing.signal_case_guards() RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT EXISTS(SELECT FROM fraud_processing.signal_case_migrations m
  JOIN pg_proc b ON b.oid=to_regprocedure('fraud_processing._signal_complete_evaluation_base(text,timestamptz,uuid,text,jsonb)')
  JOIN pg_proc w ON w.oid=to_regprocedure('fraud_processing.complete_evaluation(text,timestamptz,uuid,text,jsonb)')
  WHERE m.version=1 AND b.prosecdef AND w.prosecdef AND b.proowner=w.proowner
   AND b.proconfig=ARRAY['search_path=pg_catalog, pg_temp']::text[] AND w.proconfig=b.proconfig
   AND encode(sha256(convert_to(b.prosrc,'UTF8')),'hex')=m.base_body_sha256
   AND encode(sha256(convert_to(w.prosrc,'UTF8')),'hex')=m.wrapper_body_sha256)
 AND NOT EXISTS(SELECT FROM(VALUES
 ('signal_case_migrations','immutable_signal_migration','fraud_ingest.immutable_record()'),
 ('signal_case_captures','immutable_signal_capture','fraud_ingest.immutable_record()'),
 ('signal_case_events','immutable_signal_event','fraud_ingest.immutable_record()'),
 ('signal_cases','guard_signal_case','fraud_processing.guard_signal_case()')) x(rel,tg,fn)
 WHERE NOT EXISTS(SELECT FROM pg_trigger t WHERE t.tgrelid=to_regclass('fraud_processing.'||x.rel)
  AND t.tgname=x.tg AND t.tgfoid=to_regprocedure(x.fn) AND t.tgenabled='O'));
$$;

CREATE FUNCTION fraud_processing.complete_evaluation(p_witness text,p_minute timestamptz,p_token uuid,p_digest text,p_result jsonb) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE c fraud_ingest.configurations;r fraud_processing.evaluation_results;p fraud_processing.evaluation_policies;
 activated timestamptz;matched jsonb;new_case uuid;op uuid;existing fraud_processing.signal_cases;was_existing boolean;
BEGIN
 c:=fraud_processing.evaluation_actor(p_witness);
 LOCK TABLE fraud_processing.signal_cases,fraud_processing.signal_case_events IN ROW EXCLUSIVE MODE;
 IF NOT fraud_processing.signal_case_guards() OR has_function_privilege(session_user,
  'fraud_processing._signal_complete_evaluation_base(text,timestamptz,uuid,text,jsonb)','EXECUTE')
 THEN RAISE EXCEPTION 'SIGNAL_CASE_GUARD_OR_BASE_PRIVILEGE_INVALID'; END IF;
 SELECT started_at INTO activated FROM fraud_processing.signal_case_captures WHERE consumer=c.consumer AND configuration=c.id;
 IF activated IS NULL THEN RAISE EXCEPTION 'SIGNAL_CASE_CAPTURE_REQUIRED'; END IF;
 SELECT EXISTS(SELECT FROM fraud_processing.evaluation_results WHERE consumer=c.consumer AND configuration=c.id AND minute_end=p_minute) INTO was_existing;
 IF NOT fraud_processing._signal_complete_evaluation_base(p_witness,p_minute,p_token,p_digest,p_result) THEN RETURN false; END IF;
 SELECT * INTO STRICT r FROM fraud_processing.evaluation_results WHERE consumer=c.consumer AND configuration=c.id AND minute_end=p_minute;
 -- Existing pre-activation results are retained, never silently backfilled into operational cases.
 IF r.recorded_at<activated THEN
  IF was_existing THEN RETURN true; END IF;
  RAISE EXCEPTION 'SIGNAL_CASE_CLOCK_REGRESSION';
 END IF;
 IF r.matched_rules>0 THEN
  SELECT v.* INTO STRICT p FROM fraud_processing.evaluation_policies v
  JOIN fraud_processing.evaluation_bindings b ON b.consumer=v.consumer AND b.configuration=v.configuration AND b.policy_digest=v.digest
  WHERE b.id=r.binding;
  FOR matched IN SELECT value FROM jsonb_array_elements(r.evaluation->'results') WHERE value->>'state'='MATCH' LOOP
   IF NOT((matched->>'member')=ANY(c.members)) THEN RAISE EXCEPTION 'SIGNAL_CASE_MEMBER_OUT_OF_SCOPE'; END IF;
   new_case:=NULL;op:=gen_random_uuid();
   INSERT INTO fraud_processing.signal_cases(consumer,configuration,minute_end,binding,rule_id,member,evidence,input_digest,rule_sha256,rule_version,last_operation)
   VALUES(c.consumer,c.id,p_minute,r.binding,matched->>'id',matched->>'member',matched,r.input_digest,p.digest,p.version,op)
   ON CONFLICT(minute_end,consumer,configuration,rule_id) DO NOTHING RETURNING id INTO new_case;
   IF new_case IS NOT NULL THEN
    INSERT INTO fraud_processing.signal_case_events(operation_id,case_id,revision,expected_revision,command,after_state,authorization_configuration)
    VALUES(op,new_case,1,0,'CREATE','OPEN',c.id);
   ELSE
    SELECT * INTO STRICT existing FROM fraud_processing.signal_cases WHERE minute_end=p_minute AND consumer=c.consumer AND configuration=c.id AND rule_id=matched->>'id';
    IF existing.evidence<>matched OR existing.input_digest<>r.input_digest OR existing.binding<>r.binding
     OR existing.rule_sha256<>p.digest OR existing.rule_version<>p.version THEN RAISE EXCEPTION 'SIGNAL_CASE_EVIDENCE_CONFLICT'; END IF;
   END IF;
  END LOOP;
  IF (SELECT count(*) FROM fraud_processing.signal_cases WHERE minute_end=p_minute AND consumer=c.consumer AND configuration=c.id)<>r.matched_rules
  THEN RAISE EXCEPTION 'SIGNAL_CASE_MATCH_COUNT_MISMATCH'; END IF;
 END IF;
 IF c.expires_at<=clock_timestamp() THEN RAISE EXCEPTION 'SIGNAL_CASE_SCOPE_EXPIRED'; END IF;
 RETURN true;
END $$;

CREATE FUNCTION fraud_processing.signal_case_owner(p_witness text) RETURNS fraud_ingest.configurations
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE c fraud_ingest.configurations;
BEGIN
 IF session_user<>pg_get_userbyid((SELECT relowner FROM pg_class WHERE oid='fraud_processing.signal_cases'::regclass))
 THEN RAISE EXCEPTION 'SIGNAL_CASE_OWNER_REQUIRED' USING ERRCODE='42501'; END IF;
 SELECT v.* INTO c FROM fraud_ingest.configurations v JOIN fraud_ingest.principals p ON p.configuration=v.id
 WHERE v.id=p_witness AND p.login=v.consumer AND p.enabled AND v.expires_at>clock_timestamp();
 IF NOT FOUND OR NOT fraud_processing.signal_case_guards() THEN RAISE EXCEPTION 'SIGNAL_CASE_SCOPE_OR_GUARD_UNAVAILABLE'; END IF;
 RETURN c;
END $$;
CREATE FUNCTION fraud_processing.list_signal_cases(p_witness text,p_state text,p_after timestamptz,p_id uuid) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE c fraud_ingest.configurations;
BEGIN
 c:=fraud_processing.signal_case_owner(p_witness);
 IF p_state IS NULL OR p_state NOT IN('OPEN','ACKNOWLEDGED','RESOLVED','ALL') OR (p_after IS NULL)<>(p_id IS NULL)
 THEN RAISE EXCEPTION 'INVALID_SIGNAL_CASE_QUERY'; END IF;
 RETURN(SELECT COALESCE(jsonb_agg(to_jsonb(s) ORDER BY s.created_at,s.id),'[]'::jsonb) FROM(
  SELECT id,created_at,configuration AS source_configuration,minute_end,member,rule_id,rule_version,kind,state,revision
  FROM fraud_processing.signal_cases WHERE consumer=c.consumer AND member=ANY(c.members)
   AND(p_state='ALL' OR state=p_state) AND(p_after IS NULL OR(created_at,id)>(p_after,p_id)) ORDER BY created_at,id LIMIT 51)s);
END $$;
CREATE FUNCTION fraud_processing.inspect_signal_case(p_witness text,p_id uuid) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE c fraud_ingest.configurations;item fraud_processing.signal_cases;history jsonb;
BEGIN
 c:=fraud_processing.signal_case_owner(p_witness);
 SELECT * INTO item FROM fraud_processing.signal_cases WHERE id=p_id AND consumer=c.consumer AND member=ANY(c.members);
 IF NOT FOUND THEN RAISE EXCEPTION 'SIGNAL_CASE_NOT_FOUND'; END IF;
 SELECT jsonb_agg(jsonb_build_object('operationId',operation_id,'revision',revision,'command',command,'beforeState',before_state,
  'afterState',after_state,'databaseActor',actor,'authorizedConfiguration',authorization_configuration,'occurredAt',occurred_at,
  'reviewReferencePresent',review_ref IS NOT NULL) ORDER BY revision) INTO history FROM fraud_processing.signal_case_events WHERE case_id=p_id;
 RETURN(to_jsonb(item)-'last_operation'-'input_digest')||jsonb_build_object('inputSha256',encode(item.input_digest,'hex'),'history',history);
END $$;
CREATE FUNCTION fraud_processing.change_signal_case(p_witness text,p_id uuid,p_revision integer,p_operation uuid,p_command text,p_reference text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE c fraud_ingest.configurations;item fraud_processing.signal_cases;e fraud_processing.signal_case_events;next_state text;
BEGIN
 c:=fraud_processing.signal_case_owner(p_witness);
 IF p_operation IS NULL OR p_command IS NULL OR p_command NOT IN('ACKNOWLEDGE','RESOLVE') OR p_revision IS NULL OR p_revision NOT IN(1,2)
  OR p_reference IS NULL OR length(btrim(p_reference)) NOT BETWEEN 1 AND 256 OR p_reference~'[[:cntrl:]]'
  OR(c.mode='SYNTHETIC' AND left(p_reference,4)<>'SIM-') THEN RAISE EXCEPTION 'INVALID_SIGNAL_CASE_COMMAND'; END IF;
 PERFORM 1 FROM fraud_ingest.principals WHERE login=c.consumer AND configuration=c.id AND enabled FOR SHARE;
 IF NOT FOUND THEN RAISE EXCEPTION 'SIGNAL_CASE_SCOPE_CHANGED'; END IF;
 LOCK TABLE fraud_processing.signal_cases,fraud_processing.signal_case_events IN ROW EXCLUSIVE MODE;
 SELECT * INTO item FROM fraud_processing.signal_cases WHERE id=p_id AND consumer=c.consumer AND member=ANY(c.members) FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'SIGNAL_CASE_NOT_FOUND'; END IF;
 IF NOT fraud_processing.signal_case_guards() THEN RAISE EXCEPTION 'SIGNAL_CASE_GUARD_UNAVAILABLE'; END IF;
 SELECT * INTO e FROM fraud_processing.signal_case_events WHERE operation_id=p_operation;
 IF FOUND THEN
  IF e.case_id<>p_id OR e.expected_revision<>p_revision OR e.command<>p_command OR e.review_ref IS DISTINCT FROM p_reference
   OR e.actor<>session_user OR e.authorization_configuration<>c.id THEN RAISE EXCEPTION 'SIGNAL_CASE_OPERATION_CONFLICT'; END IF;
 ELSE
  IF item.revision<>p_revision THEN RAISE EXCEPTION 'SIGNAL_CASE_VERSION_CONFLICT'; END IF;
  IF p_command='ACKNOWLEDGE' AND item.state='OPEN' THEN next_state:='ACKNOWLEDGED';
  ELSIF p_command='RESOLVE' AND item.state='ACKNOWLEDGED' THEN next_state:='RESOLVED';
  ELSE RAISE EXCEPTION 'INVALID_SIGNAL_CASE_TRANSITION'; END IF;
  INSERT INTO fraud_processing.signal_case_events(operation_id,case_id,revision,expected_revision,command,before_state,after_state,authorization_configuration,review_ref)
  VALUES(p_operation,p_id,p_revision+1,p_revision,p_command,item.state,next_state,c.id,p_reference) RETURNING * INTO e;
  UPDATE fraud_processing.signal_cases SET state=next_state,revision=p_revision+1,last_operation=p_operation WHERE id=p_id;
 END IF;
 IF c.expires_at<=clock_timestamp() THEN RAISE EXCEPTION 'SIGNAL_CASE_SCOPE_EXPIRED'; END IF;
 RETURN jsonb_build_object('caseId',e.case_id,'operationId',e.operation_id,'revision',e.revision,'state',e.after_state,'occurredAt',e.occurred_at,'databaseActor',e.actor);
END $$;
CREATE FUNCTION fraud_processing.signal_case_status(p_witness text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE c fraud_ingest.configurations;activated timestamptz;a jsonb;
BEGIN
 c:=fraud_processing.evaluation_actor(p_witness);
 SELECT started_at INTO activated FROM fraud_processing.signal_case_captures WHERE consumer=c.consumer AND configuration=c.id;
 a:=fraud_processing.evaluation_status(p_witness);
 RETURN jsonb_build_object('signalCasesContract','lmps-member-signal-cases-v1',
  'schemaSha256',(SELECT sha256 FROM fraud_processing.signal_case_migrations WHERE version=1),
  'schemaVersionSupported',(SELECT count(*)=1 AND max(version)=1 FROM fraud_processing.signal_case_migrations),
  'guardsEnabled',fraud_processing.signal_case_guards(),'captureStartedAt',activated,
  'privateBaseDenied',NOT has_function_privilege(session_user,'fraud_processing._signal_complete_evaluation_base(text,timestamptz,uuid,text,jsonb)','EXECUTE'),
  'evaluation',a,'coverage','NEW_RESULTS_AFTER_CASE_CAPTURE','score',NULL,'dispatchEnabled',false);
END $$;
REVOKE ALL ON fraud_processing.signal_case_migrations,fraud_processing.signal_case_captures,
 fraud_processing.signal_cases,fraud_processing.signal_case_events FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION fraud_processing.guard_signal_case(),fraud_processing.signal_case_guards(),
 fraud_processing._signal_complete_evaluation_base(text,timestamptz,uuid,text,jsonb),
 fraud_processing.complete_evaluation(text,timestamptz,uuid,text,jsonb),fraud_processing.signal_case_owner(text),
 fraud_processing.list_signal_cases(text,text,timestamptz,uuid),fraud_processing.inspect_signal_case(text,uuid),
 fraud_processing.change_signal_case(text,uuid,integer,uuid,text,text),fraud_processing.signal_case_status(text) FROM PUBLIC;
