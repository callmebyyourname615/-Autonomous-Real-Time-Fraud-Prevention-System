-- Forward-only typed observation metadata; preserve all v1 receipts, aliases and keys.
-- Only private intake columns become nullable. No ESlip or producer table changes.
ALTER TABLE fraud_ingest.observations ALTER COLUMN sender DROP NOT NULL, ALTER COLUMN receiver DROP NOT NULL;
ALTER TABLE fraud_ingest.worker_runtime ADD COLUMN identity_version integer CHECK(identity_version=2);

CREATE TABLE fraud_ingest.identity_observations (
 observed_at timestamptz NOT NULL,event_id bigint NOT NULL,
 contract_version text NOT NULL DEFAULT 'lmps-source-identity-v2' CHECK(contract_version='lmps-source-identity-v2'),
 from_member text COLLATE "C" NOT NULL,to_member text COLLATE "C" NOT NULL,
 source_to_type text,source_qr_type text,
 sender_kind text NOT NULL CHECK(sender_kind IN ('MISSING','SOURCE_REPRESENTATION')),
 receiver_kind text NOT NULL CHECK(receiver_kind IN ('MISSING','SOURCE_REPRESENTATION','QR_REPRESENTATION')),
 qr_structure text NOT NULL CHECK(qr_structure IN ('NOT_QR','MISSING','STRUCTURAL_ONLY','MALFORMED_TLV','DUPLICATE_TAG')),
 mapping_status text NOT NULL DEFAULT 'UNMAPPED' CHECK(mapping_status='UNMAPPED'),
 account_verified boolean NOT NULL DEFAULT false CHECK(NOT account_verified),
 PRIMARY KEY(observed_at,event_id),
 FOREIGN KEY(observed_at,event_id) REFERENCES fraud_ingest.observations(observed_at,event_id)
) PARTITION BY RANGE(observed_at);
CREATE TRIGGER immutable_identity_observation BEFORE UPDATE OR DELETE ON fraud_ingest.identity_observations
 FOR EACH ROW EXECUTE FUNCTION fraud_ingest.immutable_record();
REVOKE ALL ON fraud_ingest.identity_observations FROM PUBLIC;

CREATE FUNCTION fraud_ingest.require_typed_runtime() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 IF current_setting('lmps.observation_identity_version',true) IS DISTINCT FROM '2' THEN
  RAISE EXCEPTION 'OBSERVATION_TYPED_RUNTIME_REQUIRED';
 END IF;
 RETURN NEW;
END $$;
-- Fence an old writer even if it entered the v1 accept function before migration committed.
CREATE TRIGGER require_typed_receipt BEFORE INSERT ON fraud_ingest.observations
 FOR EACH ROW EXECUTE FUNCTION fraud_ingest.require_typed_runtime();

CREATE OR REPLACE FUNCTION fraud_ingest.actor(p_witness text) RETURNS fraud_ingest.configurations
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,fraud_ingest AS $$
DECLARE c fraud_ingest.configurations;
BEGIN
 IF current_setting('lmps.observation_identity_version',true) IS DISTINCT FROM '2' THEN
  RAISE EXCEPTION 'OBSERVATION_TYPED_RUNTIME_REQUIRED' USING ERRCODE='42501';
 END IF;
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

CREATE OR REPLACE FUNCTION fraud_ingest.accept_observation(p_witness text,p_event bigint,p_token uuid,p_source_digest text,p_sender jsonb,p_receiver jsonb)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN RAISE EXCEPTION 'OBSERVATION_TYPED_RUNTIME_REQUIRED'; END $$;

CREATE FUNCTION fraud_ingest.accept_observation_v2(p_witness text,p_event bigint,p_token uuid,p_source_digest text,p_sender jsonb,p_receiver jsonb,p_qr_structure text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,fraud_ingest SET timezone='UTC' AS $$
DECLARE c fraud_ingest.configurations; e fraud_core.transfer_outbox; digest bytea; previous_digest bytea;
 sender_id uuid;receiver_id uuid;sender_kind text;receiver_kind text;m text;day_start timestamptz;child text;identity_child text;
BEGIN
 c:=fraud_ingest.actor(p_witness);
 SELECT * INTO e FROM fraud_core.transfer_outbox q WHERE q.event_id=p_event FOR UPDATE;
 IF NOT FOUND OR p_token IS NULL OR e.lease_token IS DISTINCT FROM p_token OR e.claimed_by IS DISTINCT FROM session_user
  OR e.quarantined_at IS NOT NULL OR ((e.payload->>'frommember') COLLATE "C"=ANY(c.members) AND (e.payload->>'tomember') COLLATE "C"=ANY(c.members)) IS NOT TRUE
 THEN RETURN false; END IF;
 digest:=sha256(convert_to(e.payload::text,'UTF8'));
 IF p_source_digest IS DISTINCT FROM encode(digest,'hex') THEN RAISE EXCEPTION 'OBSERVATION_SOURCE_CHANGED'; END IF;
 IF e.processed_at IS NOT NULL THEN
  SELECT o.source_digest INTO previous_digest FROM fraud_ingest.observations o
   WHERE o.observed_at=e.observed_at AND o.event_id=e.event_id;
  IF NOT FOUND OR previous_digest<>digest THEN RAISE EXCEPTION 'OBSERVATION_RECEIPT_CONFLICT'; END IF;
  IF NOT EXISTS(SELECT FROM fraud_ingest.identity_observations i WHERE i.observed_at=e.observed_at AND i.event_id=e.event_id)
  THEN RAISE EXCEPTION 'OBSERVATION_LEGACY_RECEIPT_REVIEW_REQUIRED'; END IF;
  RETURN true;
 END IF;
 IF e.lease_until IS NULL OR e.lease_until<=clock_timestamp() THEN RETURN false; END IF;
 sender_kind:=CASE WHEN COALESCE(e.payload->>'fromaccount','')='' THEN 'MISSING' ELSE 'SOURCE_REPRESENTATION' END;
 receiver_kind:=CASE WHEN COALESCE(e.payload->>'toaccount','')='' THEN 'MISSING'
  WHEN e.payload->>'totype'='QR' THEN 'QR_REPRESENTATION' ELSE 'SOURCE_REPRESENTATION' END;
 IF p_sender IS NULL OR p_receiver IS NULL OR jsonb_typeof(p_sender)<>'array' OR jsonb_typeof(p_receiver)<>'array'
  OR (sender_kind='MISSING' AND p_sender<>'[]'::jsonb)
  OR (receiver_kind<>'SOURCE_REPRESENTATION' AND p_receiver<>'[]'::jsonb)
 THEN RAISE EXCEPTION 'INVALID_OBSERVATION_IDENTITY_ALIASES'; END IF;
 IF (CASE WHEN e.payload->>'totype'='QR' THEN
   CASE WHEN receiver_kind='MISSING' THEN p_qr_structure='MISSING'
    ELSE p_qr_structure IN ('STRUCTURAL_ONLY','MALFORMED_TLV','DUPLICATE_TAG') END
  ELSE p_qr_structure='NOT_QR' END) IS NOT TRUE THEN RAISE EXCEPTION 'INVALID_OBSERVATION_QR_STRUCTURE'; END IF;
 day_start:=date_trunc('day',e.observed_at);child:='observations_'||to_char(day_start,'YYYY_MM_DD');
 identity_child:='identities_'||to_char(day_start,'YYYY_MM_DD');
 IF to_regclass(format('fraud_ingest.%I',child)) IS NULL OR to_regclass(format('fraud_ingest.%I',identity_child)) IS NULL THEN
  PERFORM pg_advisory_xact_lock(15701001);
  IF to_regclass(format('fraud_ingest.%I',child)) IS NULL THEN
   EXECUTE format('CREATE TABLE fraud_ingest.%I PARTITION OF fraud_ingest.observations FOR VALUES FROM (%L) TO (%L)',child,day_start,day_start+interval '1 day');
  END IF;
  IF to_regclass(format('fraud_ingest.%I',identity_child)) IS NULL THEN
   EXECUTE format('CREATE TABLE fraud_ingest.%I PARTITION OF fraud_ingest.identity_observations FOR VALUES FROM (%L) TO (%L)',identity_child,day_start,day_start+interval '1 day');
  END IF;
 END IF;
 SELECT o.source_digest INTO previous_digest FROM fraud_ingest.observations o WHERE o.observed_at=e.observed_at AND o.event_id=e.event_id;
 IF FOUND THEN RAISE EXCEPTION 'OBSERVATION_ACK_RECEIPT_INCONSISTENT'; END IF;
 IF (e.payload->>'schemaVersion'='lmps-transfer-observation-v1' AND(e.payload->>'sourceId')::bigint=e.source_id
  AND(e.payload->>'txtime')::timestamp=e.source_txtime AND isfinite(e.observed_at)) IS NOT TRUE
 THEN RAISE EXCEPTION 'INVALID_SOURCE_OBSERVATION'; END IF;
 FOR m IN SELECT DISTINCT value COLLATE "C" FROM unnest(ARRAY[e.payload->>'frommember',e.payload->>'tomember']) value ORDER BY value COLLATE "C" LOOP
  PERFORM pg_advisory_xact_lock(hashtextextended('fraud-ingest-member:'||m,15701));
 END LOOP;
 IF sender_kind='SOURCE_REPRESENTATION' THEN sender_id:=fraud_ingest.resolve_account(e.payload->>'frommember',p_sender,c.key_fingerprints); END IF;
 IF receiver_kind='SOURCE_REPRESENTATION' THEN receiver_id:=fraud_ingest.resolve_account(e.payload->>'tomember',p_receiver,c.key_fingerprints); END IF;
 INSERT INTO fraud_ingest.observations(observed_at,event_id,source_id,source_txtime,source_operation,source_requesttime,source_responsetime,
  source_reference,source_original_reference,source_tx_type,is_reconciled,is_settled,source_settletime,
  sender,receiver,amount,fee,currency,source_result,reversal_code,configuration,source_digest)
 VALUES(e.observed_at,e.event_id,e.source_id,e.source_txtime,e.payload->>'operation',(e.payload->>'requesttime')::timestamp,(e.payload->>'responsetime')::timestamp,
  e.payload->>'reference',e.payload->>'originalreference',e.payload->>'txtype',
  (e.payload->>'isreconciled')::boolean,(e.payload->>'issettled')::boolean,(e.payload->>'settletime')::timestamp,
  sender_id,receiver_id,(e.payload->>'amount')::numeric,(e.payload->>'fee')::numeric,e.payload->>'ccy',e.payload->>'result',
  (e.payload->>'shouldrevert')::integer,c.id,digest);
 INSERT INTO fraud_ingest.identity_observations(observed_at,event_id,from_member,to_member,source_to_type,source_qr_type,sender_kind,receiver_kind,qr_structure)
 VALUES(e.observed_at,e.event_id,e.payload->>'frommember',e.payload->>'tomember',e.payload->>'totype',e.payload->>'qrtype',sender_kind,receiver_kind,p_qr_structure);
 IF NOT fraud_core.ack_change(e.event_id,p_token) THEN RAISE EXCEPTION 'OBSERVATION_LEASE_LOST'; END IF;
 RETURN true;
END $$;

CREATE OR REPLACE FUNCTION fraud_ingest.heartbeat(p_witness text,p_state text,p_accepted integer,p_retried integer) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,fraud_ingest AS $$
DECLARE c fraud_ingest.configurations;
BEGIN
 c:=fraud_ingest.actor(p_witness);
 IF (p_state IN ('READY','DEGRADED','STOPPED') AND p_accepted BETWEEN 0 AND 50 AND p_retried BETWEEN 0 AND 50) IS NOT TRUE
 THEN RAISE EXCEPTION 'INVALID_OBSERVATION_HEARTBEAT'; END IF;
 INSERT INTO fraud_ingest.worker_runtime(login,configuration,state,last_success_at,accepted,retried,identity_version)
 VALUES(session_user,c.id,p_state,CASE WHEN p_state='READY' THEN clock_timestamp() END,p_accepted,p_retried,2)
 ON CONFLICT(login) DO UPDATE SET configuration=EXCLUDED.configuration,state=EXCLUDED.state,observed_at=clock_timestamp(),
 last_success_at=CASE WHEN EXCLUDED.state='READY' THEN clock_timestamp()
  WHEN worker_runtime.configuration<>EXCLUDED.configuration THEN NULL ELSE worker_runtime.last_success_at END,
 accepted=worker_runtime.accepted+EXCLUDED.accepted,retried=worker_runtime.retried+EXCLUDED.retried,identity_version=2;
END $$;

CREATE FUNCTION fraud_ingest.status_v2(p_witness text) RETURNS jsonb
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,fraud_ingest AS $$
 WITH base AS MATERIALIZED(SELECT fraud_ingest.status(p_witness) AS report)
 SELECT base.report||jsonb_build_object('identityVersion',2,'identityContract','lmps-source-identity-v2',
  'intakeReady',COALESCE((base.report->>'intakeReady')::boolean,false) AND
   EXISTS(SELECT FROM fraud_ingest.worker_runtime WHERE login=session_user AND identity_version=2),
  'runtimeIdentityVersion',(SELECT identity_version FROM fraud_ingest.worker_runtime WHERE login=session_user),
  'identitySchemaSha256',(SELECT sha256 FROM fraud_ingest.schema_migrations WHERE version=2),
  'identityGuardsEnabled',
   EXISTS(SELECT FROM pg_trigger WHERE tgrelid='fraud_ingest.observations'::regclass AND tgname='require_typed_receipt' AND tgenabled='O') AND
   EXISTS(SELECT FROM pg_trigger WHERE tgrelid='fraud_ingest.observations'::regclass AND tgname='immutable_observation' AND tgenabled='O') AND
   EXISTS(SELECT FROM pg_trigger WHERE tgrelid='fraud_ingest.identity_observations'::regclass AND tgname='immutable_identity_observation' AND tgenabled='O') AND
   NOT EXISTS(SELECT FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace
    WHERE n.nspname='fraud_ingest' AND t.tgname IN ('require_typed_receipt','immutable_observation','immutable_identity_observation') AND t.tgenabled<>'O') AND
   EXISTS(SELECT FROM pg_constraint WHERE conrelid='fraud_ingest.identity_observations'::regclass
    AND confrelid='fraud_ingest.observations'::regclass AND contype='f' AND convalidated) AND
   (SELECT count(*)=2 AND bool_and(NOT attnotnull) FROM pg_attribute WHERE attrelid='fraud_ingest.observations'::regclass AND attname IN ('sender','receiver')) AND
   (SELECT max(version)=2 FROM fraud_ingest.schema_migrations)) FROM base;
$$;
REVOKE EXECUTE ON FUNCTION fraud_ingest.require_typed_runtime(),
 fraud_ingest.accept_observation_v2(text,bigint,uuid,text,jsonb,jsonb,text),fraud_ingest.status_v2(text) FROM PUBLIC;
COMMENT ON TABLE fraud_ingest.identity_observations IS
 'Immutable versioned source representation metadata. Missing identities and QR receivers have no account UUID. UNMAPPED, unverified, never scoring evidence by themselves; no historical backfill or automatic purge.';
