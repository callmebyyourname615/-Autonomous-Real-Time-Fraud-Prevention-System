-- Separate intake lineage. Applied transactionally by the explicit observation migration command.
-- No ESlip table/partition change, cluster role creation or database-wide privilege change.
-- The explicit runner prepares the source-queue index CONCURRENTLY before this transaction.
CREATE SCHEMA fraud_ingest;
REVOKE ALL ON SCHEMA fraud_ingest FROM PUBLIC;
CREATE TABLE fraud_ingest.schema_migrations (
 version integer PRIMARY KEY,sha256 text NOT NULL CHECK(sha256 ~ '^[0-9a-f]{64}$'),
 source_index_sha256 text NOT NULL CHECK(source_index_sha256 ~ '^[0-9a-f]{64}$'),
 applied_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE fraud_ingest.token_versions (
 version text PRIMARY KEY,fingerprint text NOT NULL UNIQUE CHECK(fingerprint ~ '^[0-9a-f]{64}$')
);
CREATE TABLE fraud_ingest.configurations (
 id text PRIMARY KEY CHECK(id ~ '^[0-9a-f]{64}$'),consumer name NOT NULL,
 members text[] COLLATE "C" NOT NULL CHECK(cardinality(members) BETWEEN 1 AND 100 AND array_position(members,NULL) IS NULL),
 mode text NOT NULL CHECK(mode IN ('SYNTHETIC','OBSERVATION_SHADOW')),
 key_fingerprints jsonb NOT NULL CHECK(jsonb_typeof(key_fingerprints)='object'),
 token_contract text NOT NULL CHECK(token_contract='lmps-exact-member-account-v1'),
 expires_at timestamptz NOT NULL CHECK(isfinite(expires_at)),created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE fraud_ingest.principals (
 login name PRIMARY KEY,configuration text NOT NULL REFERENCES fraud_ingest.configurations(id),
 enabled boolean NOT NULL DEFAULT true
);
CREATE TABLE fraud_ingest.accounts (
 account_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),member text COLLATE "C" NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE fraud_ingest.account_tokens (
 member text COLLATE "C" NOT NULL,version text NOT NULL REFERENCES fraud_ingest.token_versions(version),
 token bytea NOT NULL CHECK(octet_length(token)=32),account_id uuid NOT NULL REFERENCES fraud_ingest.accounts(account_id),
 PRIMARY KEY(member,version,token)
);
CREATE TABLE fraud_ingest.observations (
 observed_at timestamptz NOT NULL CHECK(isfinite(observed_at)),event_id bigint NOT NULL CHECK(event_id>0),
 source_id bigint NOT NULL CHECK(source_id>0),source_txtime timestamp NOT NULL CHECK(isfinite(source_txtime)),
 source_operation text NOT NULL CHECK(source_operation IN ('INSERT','UPDATE','OBSERVE')),
 source_requesttime timestamp,source_responsetime timestamp,
 source_reference text,source_original_reference text,source_tx_type text,
 is_reconciled boolean,is_settled boolean,source_settletime timestamp,
 sender uuid NOT NULL REFERENCES fraud_ingest.accounts(account_id),receiver uuid NOT NULL REFERENCES fraud_ingest.accounts(account_id),
 amount numeric,fee numeric,currency text,source_result text,reversal_code integer,
 financial_state text NOT NULL DEFAULT 'UNKNOWN' CHECK(financial_state='UNKNOWN'),
 mapping_version text NOT NULL DEFAULT 'UNMAPPED' CHECK(mapping_version='UNMAPPED'),
 configuration text NOT NULL REFERENCES fraud_ingest.configurations(id),
 source_digest bytea NOT NULL CHECK(octet_length(source_digest)=32),
 accepted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(observed_at,event_id),
 CHECK(amount IS NULL OR (amount::text NOT IN ('NaN','Infinity','-Infinity') AND abs(amount)<1e38::numeric AND scale(amount)<=18)),
 CHECK(fee IS NULL OR (fee::text NOT IN ('NaN','Infinity','-Infinity') AND abs(fee)<1e38::numeric AND scale(fee)<=18))
) PARTITION BY RANGE(observed_at);
CREATE INDEX observation_sender ON fraud_ingest.observations(sender,observed_at,event_id);
CREATE INDEX observation_receiver ON fraud_ingest.observations(receiver,observed_at,event_id);
CREATE INDEX observation_source ON fraud_ingest.observations(source_id,source_txtime,observed_at,event_id);
CREATE TABLE fraud_ingest.worker_runtime (
 login name PRIMARY KEY,configuration text NOT NULL,state text NOT NULL CHECK(state IN ('READY','DEGRADED','STOPPED')),
 observed_at timestamptz NOT NULL DEFAULT clock_timestamp(),last_success_at timestamptz,
 accepted bigint NOT NULL DEFAULT 0,retried bigint NOT NULL DEFAULT 0
);
CREATE FUNCTION fraud_ingest.immutable_record() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN RAISE EXCEPTION 'IMMUTABLE_OBSERVATION_RECORD'; END $$;
CREATE TRIGGER immutable_observation BEFORE UPDATE OR DELETE ON fraud_ingest.observations
 FOR EACH ROW EXECUTE FUNCTION fraud_ingest.immutable_record();
CREATE TRIGGER immutable_configuration BEFORE UPDATE OR DELETE ON fraud_ingest.configurations
 FOR EACH ROW EXECUTE FUNCTION fraud_ingest.immutable_record();
CREATE TRIGGER immutable_token_version BEFORE UPDATE OR DELETE ON fraud_ingest.token_versions
 FOR EACH ROW EXECUTE FUNCTION fraud_ingest.immutable_record();
CREATE TRIGGER immutable_account_token BEFORE UPDATE OR DELETE ON fraud_ingest.account_tokens
 FOR EACH ROW EXECUTE FUNCTION fraud_ingest.immutable_record();

CREATE FUNCTION fraud_ingest.actor(p_witness text) RETURNS fraud_ingest.configurations
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,fraud_ingest AS $$
DECLARE c fraud_ingest.configurations;
BEGIN
 SELECT v.* INTO c FROM fraud_ingest.configurations v JOIN fraud_ingest.principals p ON p.configuration=v.id
 WHERE p.login=session_user AND p.enabled AND v.consumer=session_user AND v.id=p_witness AND v.expires_at>clock_timestamp()
 FOR SHARE OF p;
 IF NOT FOUND OR EXISTS(SELECT FROM pg_roles WHERE rolname=session_user AND
  (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls))
  OR EXISTS(SELECT FROM pg_roles WHERE rolname<>session_user AND pg_has_role(session_user,oid,'MEMBER'))
  OR has_schema_privilege(session_user,'fraud_ingest','CREATE')
  OR has_table_privilege(session_user,'public.transfer','SELECT,INSERT,UPDATE,DELETE,TRUNCATE')
  OR has_table_privilege(session_user,'fraud_core.transfer_outbox','SELECT,INSERT,UPDATE,DELETE,TRUNCATE')
  OR has_function_privilege(session_user,'fraud_core.ack_change(bigint,uuid)','EXECUTE')
  OR has_function_privilege(session_user,'fraud_core.claim_changes(integer,uuid,integer)','EXECUTE')
  OR EXISTS(SELECT FROM pg_class r JOIN pg_namespace n ON n.oid=r.relnamespace
   WHERE n.nspname='fraud_ingest' AND r.relkind IN ('r','p')
   AND has_table_privilege(session_user,r.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE')) THEN
  RAISE EXCEPTION 'OBSERVATION_SCOPE_UNAVAILABLE' USING ERRCODE='42501';
 END IF;
 IF EXISTS(SELECT FROM jsonb_each_text(c.key_fingerprints) k LEFT JOIN fraud_ingest.token_versions v ON v.version=k.key
  WHERE v.fingerprint IS DISTINCT FROM k.value) THEN RAISE EXCEPTION 'OBSERVATION_KEY_BINDING_INVALID'; END IF;
 RETURN c;
END $$;

-- One claim at a time avoids spending attempts on a large batch that cannot finish inside its lease.
CREATE FUNCTION fraud_ingest.claim_observation(p_witness text,p_token uuid)
RETURNS TABLE(event_id bigint,source_id bigint,source_txtime timestamp,observed_at timestamptz,payload jsonb,source_digest text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,fraud_ingest AS $$
DECLARE c fraud_ingest.configurations;
BEGIN
 c:=fraud_ingest.actor(p_witness);
 IF p_token IS NULL THEN RAISE EXCEPTION 'INVALID_OBSERVATION_LEASE'; END IF;
 UPDATE fraud_core.transfer_outbox e SET quarantined_at=clock_timestamp(),last_error_code='RETRY_LIMIT'
 WHERE e.event_id IN (SELECT q.event_id FROM fraud_core.transfer_outbox q
  WHERE q.processed_at IS NULL AND q.quarantined_at IS NULL AND q.attempts=5
  AND(q.lease_until IS NULL OR q.lease_until<=clock_timestamp())
  AND (q.payload->>'frommember') COLLATE "C"=ANY(c.members) AND (q.payload->>'tomember') COLLATE "C"=ANY(c.members)
  ORDER BY q.available_at,q.event_id LIMIT 1 FOR UPDATE SKIP LOCKED);
 RETURN QUERY WITH due AS (
  SELECT q.event_id FROM fraud_core.transfer_outbox q
  WHERE q.processed_at IS NULL AND q.quarantined_at IS NULL AND q.attempts<5
   AND q.available_at<=clock_timestamp() AND(q.lease_until IS NULL OR q.lease_until<=clock_timestamp())
   AND (q.payload->>'frommember') COLLATE "C"=ANY(c.members) AND (q.payload->>'tomember') COLLATE "C"=ANY(c.members)
  ORDER BY q.available_at,q.event_id LIMIT 1 FOR UPDATE SKIP LOCKED
 ) UPDATE fraud_core.transfer_outbox e SET attempts=e.attempts+1,lease_token=p_token,
  lease_until=clock_timestamp()+interval '60 seconds',claimed_by=session_user
 FROM due WHERE e.event_id=due.event_id
 RETURNING e.event_id,e.source_id,e.source_txtime,e.observed_at,
  CASE WHEN octet_length(e.payload::text)<=65536 THEN e.payload ELSE '{}'::jsonb END,
  encode(sha256(convert_to(e.payload::text,'UTF8')),'hex');
END $$;

CREATE FUNCTION fraud_ingest.resolve_account(p_member text,p_aliases jsonb,p_keys jsonb) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,fraud_ingest AS $$
DECLARE identities uuid[]; resolved_id uuid; entry jsonb;
BEGIN
 IF p_aliases IS NULL OR jsonb_typeof(p_aliases)<>'array' OR jsonb_array_length(p_aliases) NOT BETWEEN 1 AND 8
 OR (SELECT count(DISTINCT a->>'version') FROM jsonb_array_elements(p_aliases) a)<>jsonb_array_length(p_aliases)
 OR (SELECT count(*) FROM jsonb_object_keys(p_keys))<>jsonb_array_length(p_aliases)
 OR EXISTS(SELECT FROM jsonb_array_elements(p_aliases) a WHERE jsonb_typeof(a)<>'object'
  OR a-ARRAY['version','token']<>'{}'::jsonb OR NOT(p_keys ? (a->>'version'))
  OR (a->>'token' ~ '^[0-9a-f]{64}$') IS NOT TRUE) THEN RAISE EXCEPTION 'INVALID_OBSERVATION_TOKEN'; END IF;
 -- Serialize a member's account-link creation; consistent member order is acquired by accept_observation.
 SELECT array_agg(DISTINCT t.account_id) INTO identities FROM fraud_ingest.account_tokens t
 JOIN jsonb_array_elements(p_aliases) a ON t.version=a->>'version' AND t.token=decode(a->>'token','hex')
 WHERE t.member=p_member;
 IF cardinality(identities)>1 THEN RAISE EXCEPTION 'OBSERVATION_TOKEN_IDENTITY_CONFLICT'; END IF;
 resolved_id:=identities[1];
 IF resolved_id IS NULL THEN INSERT INTO fraud_ingest.accounts(member) VALUES(p_member) RETURNING account_id INTO resolved_id; END IF;
 IF NOT EXISTS(SELECT FROM fraud_ingest.accounts a WHERE a.account_id=resolved_id AND a.member=p_member)
 THEN RAISE EXCEPTION 'OBSERVATION_TOKEN_IDENTITY_CONFLICT'; END IF;
 FOR entry IN SELECT value FROM jsonb_array_elements(p_aliases) LOOP
  INSERT INTO fraud_ingest.account_tokens(member,version,token,account_id)
   VALUES(p_member,entry->>'version',decode(entry->>'token','hex'),resolved_id) ON CONFLICT DO NOTHING;
 END LOOP;
 RETURN resolved_id;
END $$;

CREATE FUNCTION fraud_ingest.accept_observation(p_witness text,p_event bigint,p_token uuid,p_source_digest text,p_sender jsonb,p_receiver jsonb)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,fraud_ingest SET timezone='UTC' AS $$
DECLARE c fraud_ingest.configurations; e fraud_core.transfer_outbox; previous_digest bytea;
 sender_id uuid; receiver_id uuid; m text; day_start timestamptz; child text; digest bytea;
BEGIN
 c:=fraud_ingest.actor(p_witness);
 SELECT * INTO e FROM fraud_core.transfer_outbox q WHERE q.event_id=p_event FOR UPDATE;
 IF NOT FOUND OR p_token IS NULL OR e.lease_token IS DISTINCT FROM p_token OR e.claimed_by IS DISTINCT FROM session_user
  OR e.quarantined_at IS NOT NULL OR ((e.payload->>'frommember') COLLATE "C"=ANY(c.members) AND (e.payload->>'tomember') COLLATE "C"=ANY(c.members)) IS NOT TRUE
 THEN RETURN false; END IF;
 digest:=sha256(convert_to(e.payload::text,'UTF8'));
 IF p_source_digest IS DISTINCT FROM encode(digest,'hex') THEN RAISE EXCEPTION 'OBSERVATION_SOURCE_CHANGED'; END IF;
 IF e.processed_at IS NOT NULL THEN
  SELECT o.source_digest INTO previous_digest FROM fraud_ingest.observations o WHERE o.observed_at=e.observed_at AND o.event_id=e.event_id;
  IF NOT FOUND OR previous_digest<>digest THEN RAISE EXCEPTION 'OBSERVATION_RECEIPT_CONFLICT'; END IF;
  RETURN true;
 END IF;
 IF e.lease_until IS NULL OR e.lease_until<=clock_timestamp() THEN RETURN false; END IF;
 day_start:=date_trunc('day',e.observed_at); child:='observations_'||to_char(day_start,'YYYY_MM_DD');
 -- Create before reading the partitioned parent or taking member locks, avoiding lock-upgrade cycles.
 IF to_regclass(format('fraud_ingest.%I',child)) IS NULL THEN
  PERFORM pg_advisory_xact_lock(15701001);
  IF to_regclass(format('fraud_ingest.%I',child)) IS NULL THEN
   EXECUTE format('CREATE TABLE fraud_ingest.%I PARTITION OF fraud_ingest.observations FOR VALUES FROM (%L) TO (%L)',
    child,day_start,day_start+interval '1 day');
  END IF;
 END IF;
 SELECT o.source_digest INTO previous_digest FROM fraud_ingest.observations o WHERE o.observed_at=e.observed_at AND o.event_id=e.event_id;
 IF FOUND THEN
  RAISE EXCEPTION 'OBSERVATION_ACK_RECEIPT_INCONSISTENT';
 END IF;
 IF (e.payload->>'schemaVersion'='lmps-transfer-observation-v1' AND(e.payload->>'sourceId')::bigint=e.source_id
  AND(e.payload->>'txtime')::timestamp=e.source_txtime AND isfinite(e.observed_at)) IS NOT TRUE
 THEN RAISE EXCEPTION 'INVALID_SOURCE_OBSERVATION'; END IF;
 FOR m IN SELECT DISTINCT value COLLATE "C" FROM unnest(ARRAY[e.payload->>'frommember',e.payload->>'tomember']) value ORDER BY value COLLATE "C" LOOP
  PERFORM pg_advisory_xact_lock(hashtextextended('fraud-ingest-member:'||m,15701));
 END LOOP;
 sender_id:=fraud_ingest.resolve_account(e.payload->>'frommember',p_sender,c.key_fingerprints);
 receiver_id:=fraud_ingest.resolve_account(e.payload->>'tomember',p_receiver,c.key_fingerprints);
 INSERT INTO fraud_ingest.observations(observed_at,event_id,source_id,source_txtime,source_operation,source_requesttime,source_responsetime,
  source_reference,source_original_reference,source_tx_type,is_reconciled,is_settled,source_settletime,
  sender,receiver,amount,fee,currency,source_result,reversal_code,configuration,source_digest)
 VALUES(e.observed_at,e.event_id,e.source_id,e.source_txtime,e.payload->>'operation',(e.payload->>'requesttime')::timestamp,(e.payload->>'responsetime')::timestamp,
  e.payload->>'reference',e.payload->>'originalreference',e.payload->>'txtype',
  (e.payload->>'isreconciled')::boolean,(e.payload->>'issettled')::boolean,(e.payload->>'settletime')::timestamp,
  sender_id,receiver_id,(e.payload->>'amount')::numeric,(e.payload->>'fee')::numeric,e.payload->>'ccy',e.payload->>'result',
  (e.payload->>'shouldrevert')::integer,c.id,digest);
 IF NOT fraud_core.ack_change(e.event_id,p_token) THEN RAISE EXCEPTION 'OBSERVATION_LEASE_LOST'; END IF;
 RETURN true;
END $$;

CREATE FUNCTION fraud_ingest.retry_observation(p_witness text,p_event bigint,p_token uuid,p_code text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,fraud_ingest AS $$
DECLARE c fraud_ingest.configurations;
BEGIN
 c:=fraud_ingest.actor(p_witness);
 IF p_code NOT IN ('INVALID_SOURCE_OBSERVATION','OBSERVATION_STORAGE_UNAVAILABLE') OR p_code IS NULL
 THEN RAISE EXCEPTION 'INVALID_OBSERVATION_ERROR_CODE'; END IF;
 IF NOT EXISTS(SELECT FROM fraud_core.transfer_outbox e WHERE e.event_id=p_event
  AND (e.payload->>'frommember') COLLATE "C"=ANY(c.members) AND (e.payload->>'tomember') COLLATE "C"=ANY(c.members)) THEN RETURN false; END IF;
 RETURN fraud_core.retry_change(p_event,p_token,p_code);
END $$;

CREATE FUNCTION fraud_ingest.heartbeat(p_witness text,p_state text,p_accepted integer,p_retried integer) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,fraud_ingest AS $$
DECLARE c fraud_ingest.configurations;
BEGIN
 c:=fraud_ingest.actor(p_witness);
 IF (p_state IN ('READY','DEGRADED','STOPPED') AND p_accepted BETWEEN 0 AND 50 AND p_retried BETWEEN 0 AND 50) IS NOT TRUE
 THEN RAISE EXCEPTION 'INVALID_OBSERVATION_HEARTBEAT'; END IF;
 INSERT INTO fraud_ingest.worker_runtime(login,configuration,state,last_success_at,accepted,retried)
 VALUES(session_user,c.id,p_state,CASE WHEN p_state='READY' THEN clock_timestamp() END,p_accepted,p_retried)
 ON CONFLICT(login) DO UPDATE SET configuration=EXCLUDED.configuration,state=EXCLUDED.state,observed_at=clock_timestamp(),
 last_success_at=CASE WHEN EXCLUDED.state='READY' THEN clock_timestamp()
  WHEN worker_runtime.configuration<>EXCLUDED.configuration THEN NULL ELSE worker_runtime.last_success_at END,
 accepted=worker_runtime.accepted+EXCLUDED.accepted,retried=worker_runtime.retried+EXCLUDED.retried;
END $$;

CREATE FUNCTION fraud_ingest.status(p_witness text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,fraud_ingest AS $$
DECLARE c fraud_ingest.configurations; result jsonb;
BEGIN
 c:=fraud_ingest.actor(p_witness);
 SELECT jsonb_build_object('intakeReady',COALESCE(r.configuration=c.id AND r.state='READY'
  AND r.last_success_at>=clock_timestamp()-interval '60 seconds' AND r.observed_at>=clock_timestamp()-interval '60 seconds',false),
  'state',r.state,'lastSuccessAt',r.last_success_at,'accepted',r.accepted,'retried',r.retried)
 INTO result FROM (VALUES(1)) v(i) LEFT JOIN fraud_ingest.worker_runtime r ON r.login=session_user;
 RETURN result || jsonb_build_object(
  'schemaSha256',(SELECT sha256 FROM fraud_ingest.schema_migrations WHERE version=1),
  'producerSha256',(SELECT sha256 FROM fraud_core.schema_migrations WHERE version=15),
  'sourceGuardsEnabled',EXISTS(SELECT FROM pg_trigger WHERE tgrelid='public.transfer'::regclass
    AND tgname='fraud_core_capture' AND tgenabled='O') AND
   EXISTS(SELECT FROM pg_trigger WHERE tgrelid='fraud_core.transfer_outbox'::regclass
    AND tgname='immutable_source_snapshot' AND tgenabled='O') AND
   EXISTS(SELECT FROM pg_index WHERE indexrelid=to_regclass('fraud_core.transfer_outbox_observation_scope_due')
    AND indisvalid AND indisready AND indrelid='fraud_core.transfer_outbox'::regclass AND indnkeyatts=4
    AND obj_description(indexrelid,'pg_class')='lmps-observation-scope-v1:'||
     encode(sha256(convert_to(pg_get_indexdef(indexrelid),'UTF8')),'hex')
    AND encode(sha256(convert_to(pg_get_indexdef(indexrelid),'UTF8')),'hex')=
     (SELECT source_index_sha256 FROM fraud_ingest.schema_migrations WHERE version=1)));
END $$;
REVOKE ALL ON ALL TABLES IN SCHEMA fraud_ingest FROM PUBLIC;
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA fraud_ingest FROM PUBLIC;
COMMENT ON TABLE fraud_ingest.observations IS
 'Immutable tokenized source observations and atomic intake receipts; not financial decisions, labels or settlement. Daily UTC observation partitions; no automatic purge.';
