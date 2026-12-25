-- Additive Live Shadow 41-Rule Engine layer (Wave 1+2 transfer + Wave 3 inquiry/graph).
-- Never alters applied fraud_ingest, fraud_core, or prior fraud_processing tables/witnesses.
-- Strictly HIGH_RISK_ALERT_ONLY (Score == 100), Zero-PII, blockingEnabled=false, outbox HELD_SHADOW.

CREATE TABLE fraud_processing.shadow_rule_migrations (
 version integer PRIMARY KEY CHECK(version=1),
 sha256 text NOT NULL CHECK(sha256 ~ '^[0-9a-f]{64}$'),
 installed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE fraud_processing.shadow_rule_policies (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 consumer name NOT NULL,
 configuration text NOT NULL REFERENCES fraud_ingest.configurations(id),
 version text NOT NULL CHECK(length(btrim(version)) BETWEEN 1 AND 64),
 wave2_sha256 text NOT NULL CHECK(wave2_sha256 ~ '^[0-9a-f]{64}$'),
 wave3_sha256 text NOT NULL CHECK(wave3_sha256 ~ '^[0-9a-f]{64}$'),
 wave2_document jsonb NOT NULL CHECK(jsonb_typeof(wave2_document)='object'),
 wave3_document jsonb NOT NULL CHECK(jsonb_typeof(wave3_document)='object'),
 total_rules integer NOT NULL DEFAULT 41 CHECK(total_rules=41),
 registered_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 UNIQUE(consumer,configuration,version),
 UNIQUE(consumer,configuration,wave2_sha256,wave3_sha256)
);

CREATE TABLE fraud_processing.shadow_rule_bindings (
 consumer name PRIMARY KEY,
 configuration text NOT NULL REFERENCES fraud_ingest.configurations(id),
 policy_id uuid NOT NULL REFERENCES fraud_processing.shadow_rule_policies(id),
 bound_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE fraud_processing.shadow_rule_cursors (
 consumer name NOT NULL,
 configuration text NOT NULL REFERENCES fraud_ingest.configurations(id),
 last_observed_at timestamptz NOT NULL CHECK(isfinite(last_observed_at)),
 last_event_id bigint NOT NULL CHECK(last_event_id >= 0),
 evaluated_total bigint NOT NULL DEFAULT 0 CHECK(evaluated_total >= 0),
 alerts_total bigint NOT NULL DEFAULT 0 CHECK(alerts_total >= 0),
 suppressed_total bigint NOT NULL DEFAULT 0 CHECK(suppressed_total >= 0),
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(consumer,configuration)
);

CREATE TABLE fraud_processing.shadow_rule_alerts (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 consumer name NOT NULL,
 configuration text NOT NULL REFERENCES fraud_ingest.configurations(id),
 policy_id uuid NOT NULL REFERENCES fraud_processing.shadow_rule_policies(id),
 observed_at timestamptz NOT NULL CHECK(isfinite(observed_at)),
 event_id bigint NOT NULL CHECK(event_id >= 0),
 source_id bigint NOT NULL CHECK(source_id >= 0),
 source_txtime timestamp NOT NULL CHECK(isfinite(source_txtime)),
 from_member text COLLATE "C" NOT NULL,
 to_member text COLLATE "C" NOT NULL,
 currency text NOT NULL DEFAULT '',
 amount_minor bigint NOT NULL DEFAULT 0 CHECK(amount_minor >= 0),
 score integer NOT NULL CHECK(score=100),
 alert_action text NOT NULL DEFAULT 'HIGH_RISK_ALERT_ONLY' CHECK(alert_action='HIGH_RISK_ALERT_ONLY'),
 alert_entity_hash text NOT NULL CHECK(alert_entity_hash ~ '^[0-9a-f]{64}$'),
 matched_rules text[] NOT NULL CHECK(cardinality(matched_rules) >= 1),
 reason_codes text[] NOT NULL CHECK(cardinality(reason_codes) >= 1),
 engine_wave text NOT NULL CHECK(engine_wave IN ('WAVE1_2','WAVE3','OFFPATH_GRAPH')),
 state text NOT NULL DEFAULT 'OPEN' CHECK(state IN ('OPEN','ACKNOWLEDGED','RESOLVED','FALSE_POSITIVE')),
 revision integer NOT NULL DEFAULT 1 CHECK(revision BETWEEN 1 AND 3),
 review_ref text,
 reviewed_at timestamptz,
 reviewed_by name,
 blocking_enabled boolean NOT NULL DEFAULT false CHECK(NOT blocking_enabled),
 production_ready boolean NOT NULL DEFAULT false CHECK(NOT production_ready),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp() CHECK(isfinite(created_at)),
 UNIQUE(consumer,configuration,observed_at,event_id,engine_wave,alert_entity_hash),
 CHECK((state='OPEN' AND revision=1 AND review_ref IS NULL AND reviewed_at IS NULL)
  OR (state='ACKNOWLEDGED' AND revision=2 AND review_ref IS NOT NULL AND reviewed_at IS NOT NULL)
  OR (state IN ('RESOLVED','FALSE_POSITIVE') AND revision IN (2,3) AND review_ref IS NOT NULL AND reviewed_at IS NOT NULL))
);
CREATE INDEX shadow_rule_alerts_scope_idx ON fraud_processing.shadow_rule_alerts(consumer,state,created_at DESC,id);

-- AF01 WhatsApp ALERT_ONLY outbox queue: defaults strictly to HELD_SHADOW (dispatchEnabled=false).
CREATE TABLE fraud_processing.shadow_alert_outbox (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 alert_id uuid NOT NULL UNIQUE REFERENCES fraud_processing.shadow_rule_alerts(id),
 channel text NOT NULL DEFAULT 'WHATSAPP' CHECK(channel='WHATSAPP'),
 member text COLLATE "C" NOT NULL,
 severity text NOT NULL DEFAULT 'CRITICAL' CHECK(severity='CRITICAL'),
 payload jsonb NOT NULL CHECK(jsonb_typeof(payload)='object' AND octet_length(payload::text) <= 8192
  AND payload->>'alertMode'='HIGH_RISK_ALERT_ONLY' AND (payload->>'blockingEnabled')::boolean=false),
 state text NOT NULL DEFAULT 'HELD_SHADOW' CHECK(state IN ('HELD_SHADOW','PENDING','SENDING','SENT','FAILED','SUPPRESSED')),
 attempts integer NOT NULL DEFAULT 0 CHECK(attempts >= 0),
 last_error text NOT NULL DEFAULT '',
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX shadow_alert_outbox_state_idx ON fraud_processing.shadow_alert_outbox(state,created_at);

CREATE TABLE fraud_processing.shadow_worker_runtime (
 consumer name NOT NULL,
 instance uuid NOT NULL,
 configuration text NOT NULL REFERENCES fraud_ingest.configurations(id),
 state text NOT NULL CHECK(state IN ('READY','DEGRADED','STOPPED')),
 observed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 last_success_at timestamptz,
 reported_evaluated bigint NOT NULL DEFAULT 0,
 reported_alerts bigint NOT NULL DEFAULT 0,
 PRIMARY KEY(consumer,instance)
);

REVOKE ALL ON TABLE fraud_processing.shadow_rule_migrations,
 fraud_processing.shadow_rule_policies,
 fraud_processing.shadow_rule_bindings,
 fraud_processing.shadow_rule_cursors,
 fraud_processing.shadow_rule_alerts,
 fraud_processing.shadow_alert_outbox,
 fraud_processing.shadow_worker_runtime FROM PUBLIC;

CREATE TRIGGER immutable_shadow_migration BEFORE UPDATE OR DELETE ON fraud_processing.shadow_rule_migrations
 FOR EACH ROW EXECUTE FUNCTION fraud_ingest.immutable_record();
CREATE TRIGGER immutable_shadow_policy BEFORE UPDATE OR DELETE ON fraud_processing.shadow_rule_policies
 FOR EACH ROW EXECUTE FUNCTION fraud_ingest.immutable_record();

CREATE FUNCTION fraud_processing.guard_shadow_alert() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'SHADOW_ALERT_RETAINED'; END IF;
 IF (to_jsonb(NEW)-ARRAY['state','revision','review_ref','reviewed_at','reviewed_by']) IS DISTINCT FROM
    (to_jsonb(OLD)-ARRAY['state','revision','review_ref','reviewed_at','reviewed_by'])
  OR NEW.revision <> OLD.revision + 1
  OR NOT ((OLD.state='OPEN' AND NEW.state IN ('ACKNOWLEDGED','RESOLVED','FALSE_POSITIVE'))
       OR (OLD.state='ACKNOWLEDGED' AND NEW.state IN ('RESOLVED','FALSE_POSITIVE')))
 THEN RAISE EXCEPTION 'INVALID_SHADOW_ALERT_TRANSITION'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER guard_shadow_alert BEFORE UPDATE OR DELETE ON fraud_processing.shadow_rule_alerts
 FOR EACH ROW EXECUTE FUNCTION fraud_processing.guard_shadow_alert();

CREATE FUNCTION fraud_processing.shadow_guards() RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT EXISTS(SELECT FROM fraud_processing.shadow_rule_migrations WHERE version=1)
 AND NOT EXISTS(SELECT FROM (VALUES
  ('shadow_rule_migrations','immutable_shadow_migration','fraud_ingest.immutable_record()'),
  ('shadow_rule_policies','immutable_shadow_policy','fraud_ingest.immutable_record()'),
  ('shadow_rule_alerts','guard_shadow_alert','fraud_processing.guard_shadow_alert()')) x(rel,tg,fn)
  WHERE NOT EXISTS(SELECT FROM pg_trigger t WHERE t.tgrelid=to_regclass('fraud_processing.'||x.rel)
   AND t.tgname=x.tg AND t.tgfoid=to_regprocedure(x.fn) AND t.tgenabled='O'));
$$;

CREATE FUNCTION fraud_processing.shadow_actor(p_witness text) RETURNS fraud_ingest.configurations
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,fraud_processing,pg_temp AS $$
DECLARE c fraud_ingest.configurations;
BEGIN
 c:=fraud_processing.actor(p_witness);
 IF NOT fraud_processing.shadow_guards() THEN
  RAISE EXCEPTION 'SHADOW_RULES_GUARDS_UNAVAILABLE';
 END IF;
 RETURN c;
END $$;

CREATE FUNCTION fraud_processing.shadow_owner(p_witness text) RETURNS fraud_ingest.configurations
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,fraud_processing,pg_temp AS $$
DECLARE c fraud_ingest.configurations;
BEGIN
 IF session_user<>pg_get_userbyid((SELECT relowner FROM pg_class WHERE oid='fraud_processing.shadow_rule_alerts'::regclass))
 THEN RAISE EXCEPTION 'SHADOW_RULES_OWNER_REQUIRED' USING ERRCODE='42501'; END IF;
 SELECT v.* INTO c FROM fraud_ingest.configurations v JOIN fraud_ingest.principals p ON p.configuration=v.id
 WHERE v.id=p_witness AND p.login=v.consumer AND p.enabled AND v.expires_at>clock_timestamp();
 IF NOT FOUND OR NOT fraud_processing.shadow_guards() THEN
  RAISE EXCEPTION 'SHADOW_RULES_SCOPE_OR_GUARD_UNAVAILABLE';
 END IF;
 RETURN c;
END $$;

CREATE FUNCTION fraud_processing.shadow_status(p_witness text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,fraud_processing,pg_temp AS $$
DECLARE c fraud_ingest.configurations; m fraud_processing.shadow_rule_migrations;
 b fraud_processing.shadow_rule_bindings; p fraud_processing.shadow_rule_policies;
 cur fraud_processing.shadow_rule_cursors;
 open_alerts bigint; held_outbox bigint;
BEGIN
 c:=fraud_processing.shadow_actor(p_witness);
 SELECT * INTO STRICT m FROM fraud_processing.shadow_rule_migrations WHERE version=1;
 SELECT * INTO b FROM fraud_processing.shadow_rule_bindings WHERE consumer=c.consumer AND configuration=c.id;
 IF FOUND THEN
  SELECT * INTO p FROM fraud_processing.shadow_rule_policies WHERE id=b.policy_id;
 END IF;
 SELECT * INTO cur FROM fraud_processing.shadow_rule_cursors WHERE consumer=c.consumer AND configuration=c.id;
 SELECT count(*) INTO open_alerts FROM fraud_processing.shadow_rule_alerts WHERE consumer=c.consumer AND configuration=c.id AND state='OPEN';
 SELECT count(*) INTO held_outbox FROM fraud_processing.shadow_alert_outbox o JOIN fraud_processing.shadow_rule_alerts a ON a.id=o.alert_id
  WHERE a.consumer=c.consumer AND a.configuration=c.id AND o.state='HELD_SHADOW';
 RETURN jsonb_build_object(
  'shadowRulesContract','lmps-shadow-rules-41-v1',
  'schemaSha256',m.sha256,
  'guardsEnabled',fraud_processing.shadow_guards(),
  'ready',(b.policy_id IS NOT NULL AND cur.last_observed_at IS NOT NULL),
  'policyId',b.policy_id,
  'policyVersion',p.version,
  'wave2Sha256',p.wave2_sha256,
  'wave3Sha256',p.wave3_sha256,
  'totalRules',COALESCE(p.total_rules,0),
  'lastObservedAt',cur.last_observed_at,
  'lastEventId',COALESCE(cur.last_event_id,0),
  'evaluatedTotal',COALESCE(cur.evaluated_total,0),
  'alertsTotal',COALESCE(cur.alerts_total,0),
  'suppressedTotal',COALESCE(cur.suppressed_total,0),
  'openAlerts',open_alerts,
  'heldOutboxAlerts',held_outbox,
  'alertMode','HIGH_RISK_ALERT_ONLY',
  'scoringEnabled',false,
  'dispatchEnabled',false,
  'blockingEnabled',false,
  'productionReady',false
 );
END $$;

CREATE FUNCTION fraud_processing.shadow_get_binding(p_witness text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,fraud_processing,pg_temp AS $$
DECLARE c fraud_ingest.configurations; b fraud_processing.shadow_rule_bindings;
 p fraud_processing.shadow_rule_policies; cur fraud_processing.shadow_rule_cursors;
BEGIN
 c:=fraud_processing.shadow_actor(p_witness);
 SELECT * INTO STRICT b FROM fraud_processing.shadow_rule_bindings WHERE consumer=c.consumer AND configuration=c.id;
 SELECT * INTO STRICT p FROM fraud_processing.shadow_rule_policies WHERE id=b.policy_id;
 SELECT * INTO STRICT cur FROM fraud_processing.shadow_rule_cursors WHERE consumer=c.consumer AND configuration=c.id;
 RETURN jsonb_build_object(
  'policyId',p.id,
  'version',p.version,
  'wave2Sha256',p.wave2_sha256,
  'wave3Sha256',p.wave3_sha256,
  'wave2Document',p.wave2_document,
  'wave3Document',p.wave3_document,
  'lastObservedAt',cur.last_observed_at,
  'lastEventId',cur.last_event_id
 );
END $$;

-- Streams chronological observations strictly Zero-PII: tokenized sender/receiver UUIDs or SHA-256 QR hash, SHA-256 ref hash.
CREATE FUNCTION fraud_processing.shadow_claim_batch(p_witness text,p_limit integer)
RETURNS TABLE(
 observed_at timestamptz,event_id bigint,source_id bigint,
 source_txtime text,source_requesttime text,source_responsetime text,
 from_member text,to_member text,
 sender_key text,receiver_key text,
 amount_text text,currency text,source_result text,
 source_qr_type text,should_revert boolean,
 ref_hash text,has_original_reference boolean
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,fraud_processing,pg_temp AS $$
DECLARE c fraud_ingest.configurations; cur fraud_processing.shadow_rule_cursors; lim integer;
BEGIN
 c:=fraud_processing.shadow_actor(p_witness);
 SELECT * INTO STRICT cur FROM fraud_processing.shadow_rule_cursors WHERE consumer=c.consumer AND configuration=c.id;
 lim:=LEAST(GREATEST(COALESCE(p_limit,200),1),500);
 RETURN QUERY
 SELECT
  o.observed_at,o.event_id,o.source_id,
  to_char(o.source_txtime,'YYYY-MM-DD HH24:MI:SS.US'),
  COALESCE(to_char(o.source_requesttime,'YYYY-MM-DD HH24:MI:SS.US'),''),
  COALESCE(to_char(o.source_responsetime,'YYYY-MM-DD HH24:MI:SS.US'),''),
  i.from_member,i.to_member,
  COALESCE(o.sender::text,''),
  COALESCE(
   o.receiver::text,
   CASE WHEN COALESCE(e.payload->>'toaccount','')<>''
    THEN 'qr:'||encode(sha256(convert_to(i.to_member||'|'||(e.payload->>'toaccount'),'UTF8')),'hex')
    ELSE '' END
  ),
  COALESCE(o.amount::text,''),
  COALESCE(o.currency,''),
  COALESCE(o.source_result,''),
  COALESCE(i.source_qr_type,''),
  (COALESCE(o.reversal_code,0)=1),
  CASE WHEN COALESCE(o.source_reference,'')<>'' THEN encode(sha256(convert_to(o.source_reference,'UTF8')),'hex') ELSE '' END,
  (COALESCE(o.source_original_reference,'')<>'')
 FROM fraud_ingest.observations o
 JOIN fraud_ingest.identity_observations i ON i.observed_at=o.observed_at AND i.event_id=o.event_id
 LEFT JOIN fraud_core.transfer_outbox e ON e.observed_at=o.observed_at AND e.event_id=o.event_id
 WHERE o.configuration=c.id
  AND i.from_member=ANY(c.members) AND i.to_member=ANY(c.members)
  AND (o.observed_at,o.event_id) > (cur.last_observed_at,cur.last_event_id)
 ORDER BY o.observed_at ASC,o.event_id ASC
 LIMIT lim;
END $$;

-- Atomically persists Score==100 alerts (Zero-PII), creates HELD_SHADOW WhatsApp outbox items, and advances cursor.
CREATE FUNCTION fraud_processing.shadow_commit_batch(
 p_witness text,p_policy_id uuid,p_last_observed_at timestamptz,p_last_event_id bigint,
 p_alerts jsonb,p_evaluated integer,p_suppressed integer
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,fraud_processing,pg_temp AS $$
DECLARE c fraud_ingest.configurations; b fraud_processing.shadow_rule_bindings;
 cur fraud_processing.shadow_rule_cursors; item jsonb; new_alert_id uuid;
 inserted_cnt integer:=0; outbox_payload jsonb; rules_arr text[]; reasons_arr text[];
BEGIN
 c:=fraud_processing.shadow_actor(p_witness);
 SELECT * INTO STRICT b FROM fraud_processing.shadow_rule_bindings WHERE consumer=c.consumer AND configuration=c.id;
 IF b.policy_id<>p_policy_id THEN RAISE EXCEPTION 'SHADOW_RULES_POLICY_CHANGED'; END IF;
 SELECT * INTO STRICT cur FROM fraud_processing.shadow_rule_cursors WHERE consumer=c.consumer AND configuration=c.id FOR UPDATE;
 IF p_last_observed_at IS NULL OR NOT isfinite(p_last_observed_at) OR p_last_event_id < 0
  OR (p_last_observed_at,p_last_event_id) < (cur.last_observed_at,cur.last_event_id) THEN
  RAISE EXCEPTION 'SHADOW_RULES_CURSOR_REGRESSION';
 END IF;
 IF p_alerts IS NOT NULL AND jsonb_typeof(p_alerts)='array' THEN
  FOR item IN SELECT value FROM jsonb_array_elements(p_alerts) LOOP
   SELECT array_agg(x) INTO rules_arr FROM jsonb_array_elements_text(item->'matchedRules') x;
   SELECT array_agg(x) INTO reasons_arr FROM jsonb_array_elements_text(item->'reasonCodes') x;
   new_alert_id:=NULL;
   INSERT INTO fraud_processing.shadow_rule_alerts(
    consumer,configuration,policy_id,observed_at,event_id,source_id,source_txtime,
    from_member,to_member,currency,amount_minor,score,alert_entity_hash,
    matched_rules,reason_codes,engine_wave
   ) VALUES (
    c.consumer,c.id,p_policy_id,(item->>'observedAt')::timestamptz,(item->>'eventId')::bigint,
    (item->>'sourceId')::bigint,(item->>'sourceTxtime')::timestamp,
    item->>'fromMember',item->>'toMember',COALESCE(item->>'currency',''),
    COALESCE((item->>'amountMinor')::bigint,0),100,item->>'alertEntityHash',
    rules_arr,reasons_arr,item->>'engineWave'
   ) ON CONFLICT(consumer,configuration,observed_at,event_id,engine_wave,alert_entity_hash) DO NOTHING
   RETURNING id INTO new_alert_id;
   IF new_alert_id IS NOT NULL THEN
    inserted_cnt:=inserted_cnt+1;
    outbox_payload:=jsonb_build_object(
     'contract','lmps-whatsapp-shadow-alert-v1',
     'alertId',new_alert_id,
     'member',item->>'fromMember',
     'toMember',item->>'toMember',
     'entityHashPrefix12',left(item->>'alertEntityHash',12),
     'score',100,
     'engineWave',item->>'engineWave',
     'matchedRules',item->'matchedRules',
     'reasonCodes',item->'reasonCodes',
     'currency',COALESCE(item->>'currency',''),
     'amountMinor',COALESCE((item->>'amountMinor')::bigint,0),
     'txTimeLao',item->>'sourceTxtime',
     'alertMode','HIGH_RISK_ALERT_ONLY',
     'blockingEnabled',false,
     'productionReady',false
    );
    INSERT INTO fraud_processing.shadow_alert_outbox(alert_id,channel,member,severity,payload,state)
    VALUES(new_alert_id,'WHATSAPP',item->>'fromMember','CRITICAL',outbox_payload,'HELD_SHADOW')
    ON CONFLICT(alert_id) DO NOTHING;
   END IF;
  END LOOP;
 END IF;
 UPDATE fraud_processing.shadow_rule_cursors SET
  last_observed_at=p_last_observed_at,
  last_event_id=p_last_event_id,
  evaluated_total=evaluated_total+GREATEST(COALESCE(p_evaluated,0),0),
  alerts_total=alerts_total+inserted_cnt,
  suppressed_total=suppressed_total+GREATEST(COALESCE(p_suppressed,0),0),
  updated_at=clock_timestamp()
 WHERE consumer=c.consumer AND configuration=c.id;
 RETURN jsonb_build_object('insertedAlerts',inserted_cnt,'lastObservedAt',p_last_observed_at,'lastEventId',p_last_event_id);
END $$;

CREATE FUNCTION fraud_processing.heartbeat_shadow(p_witness text,p_instance uuid,p_state text,p_evaluated integer,p_alerts integer) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,fraud_processing,pg_temp AS $$
DECLARE c fraud_ingest.configurations;
BEGIN
 c:=fraud_processing.shadow_actor(p_witness);
 IF p_instance IS NULL OR p_state NOT IN ('READY','DEGRADED','STOPPED') THEN
  RAISE EXCEPTION 'INVALID_SHADOW_HEARTBEAT';
 END IF;
 INSERT INTO fraud_processing.shadow_worker_runtime(consumer,instance,configuration,state,observed_at,last_success_at,reported_evaluated,reported_alerts)
 VALUES(c.consumer,p_instance,c.id,p_state,clock_timestamp(),CASE WHEN p_state='READY' THEN clock_timestamp() ELSE NULL END,
  GREATEST(COALESCE(p_evaluated,0),0),GREATEST(COALESCE(p_alerts,0),0))
 ON CONFLICT(consumer,instance) DO UPDATE SET
  configuration=EXCLUDED.configuration,state=EXCLUDED.state,observed_at=clock_timestamp(),
  last_success_at=COALESCE(EXCLUDED.last_success_at,fraud_processing.shadow_worker_runtime.last_success_at),
  reported_evaluated=fraud_processing.shadow_worker_runtime.reported_evaluated+EXCLUDED.reported_evaluated,
  reported_alerts=fraud_processing.shadow_worker_runtime.reported_alerts+EXCLUDED.reported_alerts;
END $$;

CREATE FUNCTION fraud_processing.shadow_reader(p_witness text) RETURNS fraud_ingest.configurations
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,fraud_processing,pg_temp AS $$
DECLARE c fraud_ingest.configurations;
BEGIN
 IF p_witness IS NULL OR p_witness !~ '^[0-9a-f]{64}$' THEN RAISE EXCEPTION 'INVALID_SHADOW_WITNESS'; END IF;
 SELECT * INTO c FROM fraud_ingest.configurations WHERE id=p_witness;
 IF NOT FOUND THEN RAISE EXCEPTION 'SHADOW_CONFIGURATION_NOT_FOUND'; END IF;
 IF c.consumer = session_user THEN
  RETURN fraud_processing.shadow_actor(p_witness);
 END IF;
 RETURN fraud_processing.shadow_owner(p_witness);
END $$;

CREATE FUNCTION fraud_processing.list_shadow_alerts(p_witness text,p_state text,p_limit integer) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,fraud_processing,pg_temp AS $$
DECLARE c fraud_ingest.configurations; lim integer;
BEGIN
 c:=fraud_processing.shadow_reader(p_witness);
 IF p_state IS NULL OR p_state NOT IN ('ALL','OPEN','ACKNOWLEDGED','RESOLVED','FALSE_POSITIVE') THEN
  RAISE EXCEPTION 'INVALID_SHADOW_ALERT_QUERY';
 END IF;
 lim:=LEAST(GREATEST(COALESCE(p_limit,50),1),200);
 RETURN (SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY r.created_at DESC,r.id),'[]'::jsonb) FROM (
  SELECT a.id,a.created_at,a.observed_at,a.event_id,a.source_id,a.source_txtime,
   a.from_member,a.to_member,a.currency,a.amount_minor,a.score,a.alert_action,
   left(a.alert_entity_hash,12) AS entity_hash_prefix12,a.matched_rules,a.reason_codes,
   a.engine_wave,a.state,a.revision,a.review_ref,a.reviewed_at,
   o.id AS outbox_id,o.channel AS outbox_channel,o.state AS outbox_state
  FROM fraud_processing.shadow_rule_alerts a
  LEFT JOIN fraud_processing.shadow_alert_outbox o ON o.alert_id=a.id
  WHERE a.consumer=c.consumer AND a.configuration=c.id
   AND (p_state='ALL' OR a.state=p_state)
  ORDER BY a.created_at DESC,a.id
  LIMIT lim
 ) r);
END $$;

CREATE FUNCTION fraud_processing.shadow_recent_observations(p_witness text,p_limit integer) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,fraud_processing,pg_temp AS $$
DECLARE c fraud_ingest.configurations; lim integer;
BEGIN
 c:=fraud_processing.shadow_reader(p_witness);
 lim:=LEAST(GREATEST(COALESCE(p_limit,100),1),200);
 RETURN (SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY r."observedAt" DESC,r."eventId" DESC),'[]'::jsonb) FROM (
  SELECT
   o.event_id AS "eventId",
   o.source_id AS "sourceId",
   o.observed_at AS "observedAt",
   to_char(o.source_txtime,'YYYY-MM-DD HH24:MI:SS') AS "txtime",
   COALESCE(to_char(o.source_requesttime,'YYYY-MM-DD HH24:MI:SS'),'') AS "requesttime",
   COALESCE(to_char(o.source_responsetime,'YYYY-MM-DD HH24:MI:SS'),'') AS "responsetime",
   CASE WHEN o.source_requesttime IS NOT NULL AND o.source_responsetime IS NOT NULL
    THEN GREATEST(0, ROUND(EXTRACT(EPOCH FROM (o.source_responsetime - o.source_requesttime)) * 1000))::bigint
    ELSE NULL END AS "latencyMs",
   i.from_member AS "fromMember",
   i.to_member AS "toMember",
   COALESCE(left(o.sender::text, 12), '') AS "senderHash",
   COALESCE(left(o.receiver::text, 12), '') AS "receiverHash",
   COALESCE(o.amount, 0)::double precision AS "amount",
   COALESCE(o.currency, 'LAK') AS "currency",
   COALESCE(o.source_result, 'UNKNOWN') AS "sourceResult",
   (COALESCE(o.reversal_code, 0) = 1) AS "shouldRevert",
   COALESCE(i.source_qr_type, '') AS "qrType",
   ('OBS-' || o.source_id::text) AS "reference"
  FROM fraud_ingest.observations o
  JOIN fraud_ingest.identity_observations i ON i.observed_at=o.observed_at AND i.event_id=o.event_id
  WHERE o.configuration=c.id
   AND i.from_member=ANY(c.members) AND i.to_member=ANY(c.members)
  ORDER BY o.observed_at DESC, o.event_id DESC
  LIMIT lim
 ) r);
END $$;

CREATE FUNCTION fraud_processing.review_shadow_alert(p_witness text,p_alert_id uuid,p_next_state text,p_review_ref text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,fraud_processing,pg_temp AS $$
DECLARE c fraud_ingest.configurations; a fraud_processing.shadow_rule_alerts;
BEGIN
 c:=fraud_processing.shadow_owner(p_witness);
 IF p_alert_id IS NULL OR p_next_state NOT IN ('ACKNOWLEDGED','RESOLVED','FALSE_POSITIVE')
  OR p_review_ref IS NULL OR length(btrim(p_review_ref)) NOT BETWEEN 1 AND 256 OR p_review_ref ~ '[[:cntrl:]]' THEN
  RAISE EXCEPTION 'INVALID_SHADOW_ALERT_REVIEW';
 END IF;
 SELECT * INTO a FROM fraud_processing.shadow_rule_alerts
  WHERE id=p_alert_id AND consumer=c.consumer AND configuration=c.id FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'SHADOW_ALERT_NOT_FOUND'; END IF;
 UPDATE fraud_processing.shadow_rule_alerts SET
  state=p_next_state,revision=revision+1,review_ref=p_review_ref,reviewed_at=clock_timestamp(),reviewed_by=session_user
 WHERE id=p_alert_id RETURNING * INTO a;
 IF p_next_state='FALSE_POSITIVE' THEN
  UPDATE fraud_processing.shadow_alert_outbox SET state='SUPPRESSED',updated_at=clock_timestamp()
  WHERE alert_id=p_alert_id AND state IN ('HELD_SHADOW','PENDING');
 END IF;
 RETURN jsonb_build_object('alertId',a.id,'state',a.state,'revision',a.revision,'reviewedAt',a.reviewed_at,'reviewedBy',a.reviewed_by);
END $$;
