-- Independent preparation lineage; never alter applied intake/producer migrations or financial facts.
CREATE SCHEMA fraud_processing;
REVOKE ALL ON SCHEMA fraud_processing FROM PUBLIC;
CREATE TABLE fraud_processing.schema_migrations (
 version integer PRIMARY KEY CHECK(version=1),sha256 text NOT NULL CHECK(sha256 ~ '^[0-9a-f]{64}$'),
 applied_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE fraud_processing.jobs (
 observed_at timestamptz NOT NULL CHECK(isfinite(observed_at)),event_id bigint NOT NULL,
 source_id bigint NOT NULL,source_txtime timestamp NOT NULL,
 configuration text NOT NULL REFERENCES fraud_ingest.configurations(id),consumer name NOT NULL,
 from_member text COLLATE "C" NOT NULL,to_member text COLLATE "C" NOT NULL,
 state text NOT NULL DEFAULT 'READY' CHECK(state IN ('READY','LEASED','BLOCKED','QUARANTINED')),
 attempts integer NOT NULL DEFAULT 0 CHECK(attempts BETWEEN 0 AND 5),
 available_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 lease_token uuid,lease_until timestamptz,claimed_by name,claimed_configuration text REFERENCES fraud_ingest.configurations(id),
 last_error_code text NOT NULL DEFAULT '' CHECK(last_error_code IN ('','INVALID_PROCESSING_OBSERVATION','PROCESSING_STORAGE_UNAVAILABLE','RETRY_LIMIT')),
 terminal_at timestamptz,
 PRIMARY KEY(observed_at,event_id),
 FOREIGN KEY(observed_at,event_id) REFERENCES fraud_ingest.identity_observations(observed_at,event_id),
 CHECK((state='LEASED' AND lease_token IS NOT NULL AND lease_until IS NOT NULL AND claimed_by IS NOT NULL AND claimed_configuration IS NOT NULL)
  OR(state<>'LEASED' AND lease_token IS NULL AND lease_until IS NULL AND claimed_by IS NULL AND claimed_configuration IS NULL)),
 CHECK((state IN ('BLOCKED','QUARANTINED'))=(terminal_at IS NOT NULL))
) PARTITION BY RANGE(observed_at);
CREATE INDEX processing_due ON fraud_processing.jobs(consumer,state,available_at,observed_at,event_id) WHERE state<>'BLOCKED';
-- A compact global identity set needs cross-day uniqueness; payload/evidence remain in daily partitions.
CREATE TABLE fraud_processing.source_keys (
 consumer name NOT NULL,source_id bigint NOT NULL,source_txtime timestamp NOT NULL,
 first_recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 first_receipt_at timestamptz NOT NULL,first_receipt_event bigint NOT NULL,
 PRIMARY KEY(consumer,source_id,source_txtime),
 FOREIGN KEY(first_receipt_at,first_receipt_event) REFERENCES fraud_ingest.identity_observations(observed_at,event_id)
);
CREATE TABLE fraud_processing.results (
 observed_at timestamptz NOT NULL,event_id bigint NOT NULL,consumer name NOT NULL,
 source_id bigint NOT NULL,source_txtime timestamp NOT NULL,
 processing_configuration text NOT NULL REFERENCES fraud_ingest.configurations(id),lease_token uuid NOT NULL,
 source_digest bytea NOT NULL CHECK(octet_length(source_digest)=32),
 processor_version text NOT NULL DEFAULT 'lmps-source-preparation-v1' CHECK(processor_version='lmps-source-preparation-v1'),
 processed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 financial_state text NOT NULL DEFAULT 'UNKNOWN' CHECK(financial_state='UNKNOWN'),
 mapping_version text NOT NULL DEFAULT 'UNMAPPED' CHECK(mapping_version='UNMAPPED'),
 outcome text NOT NULL DEFAULT 'BLOCKED' CHECK(outcome='BLOCKED'),score integer CHECK(score IS NULL),
 blockers text[] NOT NULL DEFAULT ARRAY['ACCOUNT_IDENTITY_UNVERIFIED','REAL_RULESET_NOT_CONFIGURED','SOURCE_MAPPING_UNAVAILABLE']
  CHECK(blockers=ARRAY['ACCOUNT_IDENTITY_UNVERIFIED','REAL_RULESET_NOT_CONFIGURED','SOURCE_MAPPING_UNAVAILABLE']),
 PRIMARY KEY(observed_at,event_id),FOREIGN KEY(observed_at,event_id) REFERENCES fraud_processing.jobs(observed_at,event_id),
 FOREIGN KEY(consumer,source_id,source_txtime) REFERENCES fraud_processing.source_keys(consumer,source_id,source_txtime)
) PARTITION BY RANGE(observed_at);
CREATE TABLE fraud_processing.worker_runtime (
 consumer name NOT NULL,instance uuid NOT NULL,configuration text NOT NULL REFERENCES fraud_ingest.configurations(id),
 state text NOT NULL CHECK(state IN ('READY','DEGRADED','STOPPED')),
 observed_at timestamptz NOT NULL DEFAULT clock_timestamp(),last_success_at timestamptz,
 reported_prepared bigint NOT NULL DEFAULT 0,reported_retried bigint NOT NULL DEFAULT 0,
 PRIMARY KEY(consumer,instance)
);

CREATE FUNCTION fraud_processing.guard_job() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'PROCESSING_JOB_RETAINED'; END IF;
 IF OLD.state IN ('BLOCKED','QUARANTINED') OR
  ROW(NEW.observed_at,NEW.event_id,NEW.source_id,NEW.source_txtime,NEW.configuration,NEW.consumer,NEW.from_member,NEW.to_member)
  IS DISTINCT FROM ROW(OLD.observed_at,OLD.event_id,OLD.source_id,OLD.source_txtime,OLD.configuration,OLD.consumer,OLD.from_member,OLD.to_member)
 THEN RAISE EXCEPTION 'IMMUTABLE_PROCESSING_JOB'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER guard_processing_job BEFORE UPDATE OR DELETE ON fraud_processing.jobs
 FOR EACH ROW EXECUTE FUNCTION fraud_processing.guard_job();
CREATE TRIGGER immutable_processing_result BEFORE UPDATE OR DELETE ON fraud_processing.results
 FOR EACH ROW EXECUTE FUNCTION fraud_ingest.immutable_record();
CREATE TRIGGER immutable_processing_source_key BEFORE UPDATE OR DELETE ON fraud_processing.source_keys
 FOR EACH ROW EXECUTE FUNCTION fraud_ingest.immutable_record();

CREATE FUNCTION fraud_processing.ensure_partitions(p_at timestamptz) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET timezone='UTC' AS $$
DECLARE start_at timestamptz;kind text;child text;
BEGIN
 IF p_at IS NULL OR NOT isfinite(p_at) THEN RAISE EXCEPTION 'INVALID_PROCESSING_PARTITION'; END IF;
 start_at:=date_trunc('day',p_at);
 IF to_regclass(format('fraud_processing.%I','jobs_'||to_char(start_at,'YYYY_MM_DD'))) IS NOT NULL
  AND to_regclass(format('fraud_processing.%I','results_'||to_char(start_at,'YYYY_MM_DD'))) IS NOT NULL THEN RETURN; END IF;
 PERFORM pg_advisory_xact_lock(15702001);
 FOREACH kind IN ARRAY ARRAY['jobs','results'] LOOP
  child:=kind||'_'||to_char(start_at,'YYYY_MM_DD');
  IF to_regclass(format('fraud_processing.%I',child)) IS NULL THEN
   EXECUTE format('CREATE TABLE fraud_processing.%I PARTITION OF fraud_processing.%I FOR VALUES FROM (%L) TO (%L)',
    child,kind,start_at,start_at+interval '1 day');
   EXECUTE format('REVOKE ALL ON fraud_processing.%I FROM PUBLIC',child);
  END IF;
 END LOOP;
END $$;

CREATE FUNCTION fraud_processing.enqueue_receipt() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,fraud_processing,pg_temp AS $$
DECLARE o fraud_ingest.observations;owner_login name;
BEGIN
 SELECT * INTO STRICT o FROM fraud_ingest.observations WHERE observed_at=NEW.observed_at AND event_id=NEW.event_id;
 SELECT consumer INTO STRICT owner_login FROM fraud_ingest.configurations WHERE id=o.configuration;
 IF NEW.contract_version<>'lmps-source-identity-v2' OR NEW.mapping_status<>'UNMAPPED' OR NEW.account_verified
 THEN RAISE EXCEPTION 'INVALID_PROCESSING_RECEIPT'; END IF;
 PERFORM fraud_processing.ensure_partitions(NEW.observed_at);
 INSERT INTO fraud_processing.jobs(observed_at,event_id,source_id,source_txtime,configuration,consumer,from_member,to_member)
 VALUES(o.observed_at,o.event_id,o.source_id,o.source_txtime,o.configuration,owner_login,NEW.from_member,NEW.to_member);
 RETURN NEW;
END $$;
-- This hook commits or rolls back with typed metadata, the receipt and the producer ACK.
CREATE TRIGGER enqueue_processing_job AFTER INSERT ON fraud_ingest.identity_observations
 FOR EACH ROW EXECUTE FUNCTION fraud_processing.enqueue_receipt();

CREATE FUNCTION fraud_processing.actor(p_witness text) RETURNS fraud_ingest.configurations
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE c fraud_ingest.configurations;
BEGIN
 c:=fraud_ingest.actor(p_witness);
 IF has_schema_privilege(session_user,'fraud_processing','CREATE') OR
  EXISTS(SELECT FROM pg_class r JOIN pg_namespace n ON n.oid=r.relnamespace WHERE n.nspname='fraud_processing'
   AND r.relkind IN ('r','p') AND has_table_privilege(session_user,r.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE'))
 THEN RAISE EXCEPTION 'PROCESSING_RUNTIME_PRIVILEGE_UNAVAILABLE' USING ERRCODE='42501'; END IF;
 RETURN c;
END $$;

CREATE FUNCTION fraud_processing.claim_job(p_witness text,p_token uuid)
RETURNS TABLE(observed_at timestamptz,event_id bigint,source_id bigint,source_txtime timestamp,payload jsonb,source_digest text,
 sender_kind text,receiver_kind text,qr_structure text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,fraud_processing,pg_temp AS $$
DECLARE c fraud_ingest.configurations;j fraud_processing.jobs;
BEGIN
 c:=fraud_processing.actor(p_witness);
 IF p_token IS NULL THEN RAISE EXCEPTION 'INVALID_PROCESSING_LEASE'; END IF;
 UPDATE fraud_processing.jobs q SET state='QUARANTINED',terminal_at=clock_timestamp(),last_error_code='RETRY_LIMIT',
  lease_token=NULL,lease_until=NULL,claimed_by=NULL,claimed_configuration=NULL
 WHERE (q.observed_at,q.event_id) IN(SELECT x.observed_at,x.event_id FROM fraud_processing.jobs x
  WHERE x.consumer=session_user AND x.state IN ('READY','LEASED') AND x.attempts=5
   AND x.available_at<=clock_timestamp() AND x.from_member=ANY(c.members) AND x.to_member=ANY(c.members)
  ORDER BY x.available_at,x.observed_at,x.event_id LIMIT 50 FOR UPDATE SKIP LOCKED);
 SELECT * INTO j FROM fraud_processing.jobs q
 WHERE q.consumer=session_user AND q.state IN ('READY','LEASED') AND q.attempts<5 AND q.available_at<=clock_timestamp()
  AND q.from_member=ANY(c.members) AND q.to_member=ANY(c.members)
 ORDER BY q.available_at,q.observed_at,q.event_id LIMIT 1 FOR UPDATE SKIP LOCKED;
 IF NOT FOUND THEN RETURN; END IF;
 IF c.expires_at<=clock_timestamp() THEN RAISE EXCEPTION 'PROCESSING_SCOPE_EXPIRED'; END IF;
 UPDATE fraud_processing.jobs q SET state='LEASED',attempts=q.attempts+1,lease_token=p_token,
  lease_until=clock_timestamp()+interval '60 seconds',available_at=clock_timestamp()+interval '60 seconds',
  claimed_by=session_user,claimed_configuration=c.id WHERE q.observed_at=j.observed_at AND q.event_id=j.event_id;
 RETURN QUERY SELECT j.observed_at,j.event_id,j.source_id,j.source_txtime,
  CASE WHEN octet_length(e.payload::text)<=65536 THEN e.payload ELSE '{}'::jsonb END,
  encode(o.source_digest,'hex'),i.sender_kind,i.receiver_kind,i.qr_structure
 FROM fraud_ingest.observations o JOIN fraud_ingest.identity_observations i USING(observed_at,event_id)
 LEFT JOIN fraud_core.transfer_outbox e ON e.observed_at=o.observed_at AND e.event_id=o.event_id
 WHERE o.observed_at=j.observed_at AND o.event_id=j.event_id;
END $$;

CREATE FUNCTION fraud_processing.complete_job(p_witness text,p_at timestamptz,p_event bigint,p_token uuid,p_digest text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,fraud_processing,pg_temp AS $$
DECLARE c fraud_ingest.configurations;j fraud_processing.jobs;valid boolean;
BEGIN
 c:=fraud_processing.actor(p_witness);
 SELECT * INTO j FROM fraud_processing.jobs WHERE observed_at=p_at AND event_id=p_event FOR UPDATE;
 IF NOT FOUND OR c.expires_at<=clock_timestamp() OR j.consumer<>session_user
  OR NOT(j.from_member=ANY(c.members) AND j.to_member=ANY(c.members)) THEN RETURN false; END IF;
 IF j.state='BLOCKED' THEN
  RETURN EXISTS(SELECT FROM fraud_processing.results r WHERE r.observed_at=p_at AND r.event_id=p_event
   AND r.lease_token=p_token AND r.processing_configuration=c.id AND encode(r.source_digest,'hex')=p_digest);
 END IF;
 IF j.state<>'LEASED' OR p_token IS NULL OR j.lease_token IS DISTINCT FROM p_token OR j.claimed_by IS DISTINCT FROM session_user
  OR j.claimed_configuration IS DISTINCT FROM c.id OR j.lease_until<=clock_timestamp() OR c.expires_at<=clock_timestamp() THEN RETURN false; END IF;
 SELECT e.processed_at IS NOT NULL AND e.source_id=j.source_id AND e.source_txtime=j.source_txtime
  AND e.payload->>'frommember'=j.from_member AND e.payload->>'tomember'=j.to_member
  AND o.configuration=j.configuration AND o.source_id=j.source_id AND o.source_txtime=j.source_txtime
  AND o.financial_state='UNKNOWN' AND o.mapping_version='UNMAPPED'
  AND encode(o.source_digest,'hex')=p_digest AND o.source_digest=sha256(convert_to(e.payload::text,'UTF8'))
  AND i.contract_version='lmps-source-identity-v2' AND i.mapping_status='UNMAPPED' AND NOT i.account_verified
  AND i.from_member=j.from_member AND i.to_member=j.to_member
 INTO valid FROM fraud_ingest.observations o JOIN fraud_ingest.identity_observations i USING(observed_at,event_id)
 JOIN fraud_core.transfer_outbox e ON e.observed_at=o.observed_at AND e.event_id=o.event_id
 WHERE o.observed_at=p_at AND o.event_id=p_event;
 IF valid IS DISTINCT FROM true THEN RAISE EXCEPTION 'PROCESSING_RECEIPT_CONTRACT_MISMATCH'; END IF;
 INSERT INTO fraud_processing.source_keys(consumer,source_id,source_txtime,first_receipt_at,first_receipt_event)
 VALUES(session_user,j.source_id,j.source_txtime,p_at,p_event) ON CONFLICT DO NOTHING;
 INSERT INTO fraud_processing.results(observed_at,event_id,consumer,source_id,source_txtime,processing_configuration,lease_token,source_digest)
 VALUES(p_at,p_event,session_user,j.source_id,j.source_txtime,c.id,p_token,decode(p_digest,'hex'));
 IF c.expires_at<=clock_timestamp() OR j.lease_until<=clock_timestamp()
 THEN RAISE EXCEPTION 'PROCESSING_SCOPE_OR_LEASE_EXPIRED'; END IF;
 UPDATE fraud_processing.jobs SET state='BLOCKED',terminal_at=clock_timestamp(),last_error_code='',
  lease_token=NULL,lease_until=NULL,claimed_by=NULL,claimed_configuration=NULL WHERE observed_at=p_at AND event_id=p_event;
 RETURN true;
END $$;

CREATE FUNCTION fraud_processing.retry_job(p_witness text,p_at timestamptz,p_event bigint,p_token uuid,p_code text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,fraud_processing,pg_temp AS $$
DECLARE c fraud_ingest.configurations;changed integer;
BEGIN
 c:=fraud_processing.actor(p_witness);
 IF p_code IS NULL OR p_code NOT IN ('INVALID_PROCESSING_OBSERVATION','PROCESSING_STORAGE_UNAVAILABLE')
 THEN RAISE EXCEPTION 'INVALID_PROCESSING_ERROR_CODE'; END IF;
 UPDATE fraud_processing.jobs j SET state=CASE WHEN attempts>=5 THEN 'QUARANTINED' ELSE 'READY' END,
  terminal_at=CASE WHEN attempts>=5 THEN clock_timestamp() END,
  available_at=clock_timestamp()+make_interval(secs=>LEAST(300,2^attempts)::integer),last_error_code=p_code,
  lease_token=NULL,lease_until=NULL,claimed_by=NULL,claimed_configuration=NULL
 WHERE j.observed_at=p_at AND j.event_id=p_event AND j.consumer=session_user AND j.state='LEASED' AND p_token IS NOT NULL
  AND j.lease_token=p_token AND j.claimed_by=session_user AND j.claimed_configuration=c.id
  AND j.lease_until>clock_timestamp() AND c.expires_at>clock_timestamp() AND j.from_member=ANY(c.members) AND j.to_member=ANY(c.members);
 GET DIAGNOSTICS changed=ROW_COUNT;
 RETURN changed=1;
END $$;

CREATE FUNCTION fraud_processing.heartbeat(p_witness text,p_instance uuid,p_state text,p_prepared integer,p_retried integer) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,fraud_processing,pg_temp AS $$
DECLARE c fraud_ingest.configurations;
BEGIN
 c:=fraud_processing.actor(p_witness);
 IF (p_instance IS NOT NULL AND p_state IN ('READY','DEGRADED','STOPPED') AND p_prepared BETWEEN 0 AND 50 AND p_retried BETWEEN 0 AND 50) IS NOT TRUE
 THEN RAISE EXCEPTION 'INVALID_PROCESSING_HEARTBEAT'; END IF;
 INSERT INTO fraud_processing.worker_runtime(consumer,instance,configuration,state,last_success_at,reported_prepared,reported_retried)
 VALUES(session_user,p_instance,c.id,p_state,CASE WHEN p_state='READY' THEN clock_timestamp() END,p_prepared,p_retried)
 ON CONFLICT(consumer,instance) DO UPDATE SET configuration=EXCLUDED.configuration,state=EXCLUDED.state,observed_at=clock_timestamp(),
  last_success_at=CASE WHEN EXCLUDED.state='READY' THEN clock_timestamp()
   WHEN worker_runtime.configuration<>c.id THEN NULL ELSE worker_runtime.last_success_at END,
  reported_prepared=worker_runtime.reported_prepared+p_prepared,reported_retried=worker_runtime.reported_retried+p_retried;
END $$;

CREATE FUNCTION fraud_processing.status(p_witness text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,fraud_processing,pg_temp AS $$
DECLARE c fraud_ingest.configurations;intake jsonb;guards boolean;counts jsonb;sample_size integer;
BEGIN
 c:=fraud_processing.actor(p_witness);intake:=fraud_ingest.status_v2(p_witness);
 SELECT EXISTS(SELECT FROM pg_trigger WHERE tgrelid='fraud_ingest.identity_observations'::regclass AND tgname='enqueue_processing_job'
  AND tgfoid='fraud_processing.enqueue_receipt()'::regprocedure AND tgenabled='O')
 AND EXISTS(SELECT FROM pg_trigger WHERE tgrelid='fraud_processing.jobs'::regclass AND tgname='guard_processing_job' AND tgenabled='O')
 AND EXISTS(SELECT FROM pg_trigger WHERE tgrelid='fraud_processing.results'::regclass AND tgname='immutable_processing_result' AND tgenabled='O')
 AND EXISTS(SELECT FROM pg_trigger WHERE tgrelid='fraud_processing.source_keys'::regclass AND tgname='immutable_processing_source_key' AND tgenabled='O')
 AND NOT EXISTS(SELECT FROM pg_trigger t JOIN pg_class r ON r.oid=t.tgrelid JOIN pg_namespace n ON n.oid=r.relnamespace
  WHERE n.nspname IN ('fraud_ingest','fraud_processing') AND t.tgname IN
   ('enqueue_processing_job','guard_processing_job','immutable_processing_result','immutable_processing_source_key') AND t.tgenabled<>'O')
 AND EXISTS(SELECT FROM pg_constraint WHERE conrelid='fraud_processing.jobs'::regclass
  AND confrelid='fraud_ingest.identity_observations'::regclass AND contype='f' AND convalidated)
 AND EXISTS(SELECT FROM pg_constraint WHERE conrelid='fraud_processing.results'::regclass
  AND confrelid='fraud_processing.jobs'::regclass AND contype='f' AND convalidated)
 INTO guards;
 WITH sample AS MATERIALIZED(SELECT state FROM fraud_processing.jobs j WHERE j.consumer=session_user AND j.state<>'BLOCKED'
  AND j.from_member=ANY(c.members) AND j.to_member=ANY(c.members) ORDER BY state,available_at,observed_at,event_id LIMIT 1001),
 grouped AS(SELECT state,count(*) AS n FROM(SELECT * FROM sample LIMIT 1000)s GROUP BY state)
 SELECT COALESCE((SELECT jsonb_object_agg(state,n) FROM grouped),'{}'::jsonb),(SELECT count(*) FROM sample) INTO counts,sample_size;
 RETURN jsonb_build_object('processorContract','lmps-source-preparation-v1',
  'schemaSha256',(SELECT sha256 FROM fraud_processing.schema_migrations WHERE version=1),
  'schemaVersionSupported',(SELECT count(*)=1 AND max(version)=1 FROM fraud_processing.schema_migrations),
  'captureInstalledAt',(SELECT applied_at FROM fraud_processing.schema_migrations WHERE version=1),
  'captureGuardsEnabled',guards,'intake',intake,
  'processingReady',guards AND EXISTS(SELECT FROM fraud_processing.worker_runtime WHERE consumer=session_user AND configuration=c.id
   AND state='READY' AND observed_at>=clock_timestamp()-interval '60 seconds' AND last_success_at>=clock_timestamp()-interval '60 seconds'),
  'openJobSample',counts,'openJobSampleLimit',1000,'openJobSampleTruncated',sample_size>1000,
  'coverage','NEW_TYPED_RECEIPTS_ONLY','coreStatus','BLOCKED','score',NULL,'scoringEnabled',false);
END $$;
REVOKE ALL ON ALL TABLES IN SCHEMA fraud_processing FROM PUBLIC;
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA fraud_processing FROM PUBLIC;
COMMENT ON SCHEMA fraud_processing IS
 'Durable preparation of newly accepted typed receipts only. UNKNOWN/UNMAPPED, no score/feature/model/dispatch. No automatic historical backfill, replay, archive or purge.';
