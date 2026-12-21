-- Additive inline normalization. No old result update, new daemon, history scan or financial verdict.
CREATE TABLE fraud_processing.normalization_migrations (
 version integer PRIMARY KEY CHECK(version=1),sha256 text NOT NULL CHECK(sha256 ~ '^[0-9a-f]{64}$'),
 applied_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE fraud_processing.source_mappings (
 consumer name NOT NULL,digest text NOT NULL CHECK(digest ~ '^[0-9a-f]{64}$'),version text NOT NULL,
 document text NOT NULL CHECK(octet_length(document)<=65536 AND encode(sha256(convert_to(document,'UTF8')),'hex')=digest),
 issued_at timestamptz NOT NULL,expires_at timestamptz NOT NULL,members text[] COLLATE "C" NOT NULL,
 registered_at timestamptz NOT NULL DEFAULT clock_timestamp(),registered_by name NOT NULL DEFAULT session_user,
 PRIMARY KEY(consumer,digest),UNIQUE(consumer,version),CHECK(issued_at<expires_at AND expires_at-issued_at<=interval '24 hours')
);
CREATE TABLE fraud_processing.normalization_bindings (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),consumer name NOT NULL,configuration text NOT NULL REFERENCES fraud_ingest.configurations(id),
 mapping_digest text,declaration_reference text,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),created_by name NOT NULL DEFAULT session_user,
 FOREIGN KEY(consumer,mapping_digest) REFERENCES fraud_processing.source_mappings(consumer,digest),
 CHECK((mapping_digest IS NULL AND declaration_reference IS NULL)
  OR(mapping_digest IS NOT NULL AND declaration_reference IS NOT NULL AND length(declaration_reference) BETWEEN 1 AND 256))
);
CREATE TABLE fraud_processing.normalization_principals (
 consumer name PRIMARY KEY,binding uuid NOT NULL REFERENCES fraud_processing.normalization_bindings(id)
);
CREATE TRIGGER immutable_source_mapping BEFORE UPDATE OR DELETE ON fraud_processing.source_mappings
 FOR EACH ROW EXECUTE FUNCTION fraud_ingest.immutable_record();
CREATE TRIGGER immutable_normalization_binding BEFORE UPDATE OR DELETE ON fraud_processing.normalization_bindings
 FOR EACH ROW EXECUTE FUNCTION fraud_ingest.immutable_record();
ALTER TABLE fraud_processing.results ADD COLUMN normalization jsonb;

-- Same declaration-only projection as ProjectSource; money stays exact numeric, never float/rounded.
CREATE FUNCTION fraud_processing.project_source(p_at timestamptz,p_event bigint,p_document text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET timezone='UTC' AS $$
DECLARE o fraud_ingest.observations;i fraud_ingest.identity_observations;d jsonb;r jsonb;u timestamp;
 version text:='UNMAPPED';digest text:='';state text:='UNKNOWN';currency text;minor text;clock_text text;
 offset_minutes integer;unit_scale integer;scaled numeric;members text[];
 blockers text[]:=ARRAY['ACCOUNT_IDENTITY_UNVERIFIED','REAL_RULESET_NOT_CONFIGURED'];
BEGIN
 SELECT * INTO STRICT o FROM fraud_ingest.observations WHERE observed_at=p_at AND event_id=p_event;
 SELECT * INTO STRICT i FROM fraud_ingest.identity_observations WHERE observed_at=p_at AND event_id=p_event;
 IF p_document IS NOT NULL THEN
  d:=p_document::jsonb;
  SELECT array_agg(value) INTO members FROM jsonb_array_elements_text(d->'members');
  IF NOT(i.from_member=ANY(members) AND i.to_member=ANY(members)) THEN
   blockers:=array_append(blockers,'SOURCE_MAPPING_SCOPE_UNCOVERED');d:=NULL;
  END IF;
 END IF;
 IF d IS NULL THEN
  blockers:=array_append(blockers,'SOURCE_MAPPING_UNAVAILABLE');
 ELSE
  version:=d->>'version';digest:=encode(sha256(convert_to(p_document,'UTF8')),'hex');
  FOR r IN SELECT value FROM jsonb_array_elements(CASE WHEN jsonb_typeof(d->'states')='array' THEN d->'states' ELSE '[]'::jsonb END) LOOP
   IF (r->>'fromMember') COLLATE "C"=i.from_member AND (r->>'toMember') COLLATE "C"=i.to_member
    AND (r->>'result') COLLATE "C" IS NOT DISTINCT FROM o.source_result COLLATE "C"
    AND (r->>'shouldrevert')::integer IS NOT DISTINCT FROM o.reversal_code THEN state:=r->>'state';EXIT; END IF;
  END LOOP;
  IF state='UNKNOWN' THEN blockers:=array_append(blockers,'SOURCE_STATE_UNMAPPED'); END IF;
  offset_minutes:=(d->>'txtimeUtcOffsetMinutes')::integer;
  IF offset_minutes IS NULL THEN blockers:=array_append(blockers,'SOURCE_CLOCK_UNMAPPED');
  ELSE
   u:=o.source_txtime-make_interval(mins=>offset_minutes);
   IF extract(year FROM u) NOT BETWEEN 1 AND 9999 THEN
    RAISE EXCEPTION 'NORMALIZATION_CLOCK_OUT_OF_RANGE' USING ERRCODE='22008';
   END IF;
   clock_text:=to_char(u,'YYYY-MM-DD"T"HH24:MI:SS');
   IF to_char(u,'US')<>'000000' THEN clock_text:=clock_text||'.'||rtrim(to_char(u,'US'),'0'); END IF;
   clock_text:=clock_text||'Z';
  END IF;
  FOR r IN SELECT value FROM jsonb_array_elements(CASE WHEN jsonb_typeof(d->'currencies')='array' THEN d->'currencies' ELSE '[]'::jsonb END) LOOP
   IF (r->>'code') COLLATE "C"=o.currency COLLATE "C" THEN
    currency:=r->>'code';unit_scale:=(r->>'scale')::integer;
    IF o.amount IS NOT NULL THEN
     scaled:=o.amount*power(10::numeric,unit_scale::numeric);
     IF scaled=trunc(scaled) THEN minor:=trunc(scaled)::text; END IF;
    END IF;
    EXIT;
   END IF;
  END LOOP;
  IF currency IS NULL THEN blockers:=array_append(blockers,'SOURCE_CURRENCY_UNMAPPED');
  ELSIF minor IS NULL THEN blockers:=array_append(blockers,'SOURCE_AMOUNT_MISSING_OR_NOT_EXACT'); END IF;
 END IF;
 RETURN jsonb_build_object('schemaVersion','lmps-source-normalization-v1','mappingVersion',version,'mappingSha256',digest,
  'proposedState',state,'txtimeUtc',clock_text,'currency',currency,'amountMinor',minor,
  'coreStatus','BLOCKED','score',NULL,'blockers',to_jsonb(blockers));
END $$;

CREATE FUNCTION fraud_processing.normalize_result() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET timezone='UTC' AS $$
DECLARE c fraud_ingest.configurations;b fraud_processing.normalization_bindings;m fraud_processing.source_mappings;
 i fraud_ingest.identity_observations;projection jsonb;document text;reason text;evaluated_at timestamptz:=clock_timestamp();
BEGIN
 IF NEW.consumer IS DISTINCT FROM session_user OR NEW.financial_state<>'UNKNOWN' OR NEW.mapping_version<>'UNMAPPED'
  OR NEW.outcome<>'BLOCKED' OR NEW.score IS NOT NULL THEN RAISE EXCEPTION 'NORMALIZATION_PREPARATION_CONTRACT_INVALID'; END IF;
 SELECT * INTO STRICT c FROM fraud_ingest.configurations WHERE id=NEW.processing_configuration AND consumer=NEW.consumer;
 SELECT * INTO STRICT i FROM fraud_ingest.identity_observations WHERE observed_at=NEW.observed_at AND event_id=NEW.event_id;
 IF NEW.source_digest IS DISTINCT FROM(SELECT source_digest FROM fraud_ingest.observations
  WHERE observed_at=NEW.observed_at AND event_id=NEW.event_id) THEN RAISE EXCEPTION 'NORMALIZATION_SOURCE_CHANGED'; END IF;
 SELECT v.* INTO b FROM fraud_processing.normalization_bindings v JOIN fraud_processing.normalization_principals p ON p.binding=v.id
 WHERE p.consumer=NEW.consumer AND v.consumer=NEW.consumer;
 IF b.id IS NULL OR b.mapping_digest IS NULL THEN reason:='SOURCE_MAPPING_UNAVAILABLE';
 ELSIF b.configuration<>c.id THEN reason:='SOURCE_MAPPING_BINDING_SCOPE_UNAVAILABLE';
 ELSE
  SELECT * INTO STRICT m FROM fraud_processing.source_mappings WHERE consumer=NEW.consumer AND digest=b.mapping_digest;
  IF m.issued_at>evaluated_at OR m.expires_at<=evaluated_at OR m.expires_at>c.expires_at THEN reason:='SOURCE_MAPPING_EXPIRED_OR_NOT_YET_VALID';
  ELSE document:=m.document; END IF;
 END IF;
 BEGIN
  projection:=fraud_processing.project_source(NEW.observed_at,NEW.event_id,document);
 EXCEPTION WHEN datetime_field_overflow THEN
  reason:='SOURCE_CLOCK_OUT_OF_RANGE';projection:=fraud_processing.project_source(NEW.observed_at,NEW.event_id,NULL);
 END;
 IF document IS NOT NULL AND projection->>'mappingVersion'='UNMAPPED' AND reason IS NULL
 THEN reason:='SOURCE_MAPPING_SCOPE_UNCOVERED'; END IF;
 NEW.normalization:=jsonb_build_object('schemaVersion','lmps-runtime-normalization-v1',
  'declarationOnly',true,'accountVerified',false,'evaluatedAt',evaluated_at,'bindingId',b.id,'selectedMappingSha256',b.mapping_digest,
  'unavailableReason',reason,'sourceProjection',projection,
  'senderKind',i.sender_kind,'receiverKind',i.receiver_kind,'qrStructure',i.qr_structure,
  'canonicalSender',NULL,'canonicalReceiver',NULL);
 RETURN NEW;
END $$;
-- BEFORE INSERT enriches the existing daily result partition; no per-row DDL or second queue.
CREATE TRIGGER normalize_processing_result BEFORE INSERT ON fraud_processing.results
 FOR EACH ROW EXECUTE FUNCTION fraud_processing.normalize_result();

CREATE FUNCTION fraud_processing.normalization_status(p_witness text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE c fraud_ingest.configurations;b fraud_processing.normalization_bindings;m fraud_processing.source_mappings;processing jsonb;guards boolean;mode text;
BEGIN
 c:=fraud_processing.actor(p_witness);processing:=fraud_processing.status(p_witness);
 SELECT v.* INTO b FROM fraud_processing.normalization_bindings v JOIN fraud_processing.normalization_principals p ON p.binding=v.id
 WHERE p.consumer=c.consumer AND v.consumer=c.consumer;
 IF b.id IS NULL OR b.mapping_digest IS NULL THEN mode:='UNMAPPED';
 ELSIF b.configuration<>c.id THEN mode:='BINDING_SCOPE_UNAVAILABLE';
 ELSE
  SELECT * INTO STRICT m FROM fraud_processing.source_mappings WHERE consumer=c.consumer AND digest=b.mapping_digest;
  mode:=CASE WHEN m.issued_at<=clock_timestamp() AND m.expires_at>clock_timestamp() AND m.expires_at<=c.expires_at
   THEN 'DECLARED' ELSE 'EXPIRED_OR_NOT_YET_VALID' END;
 END IF;
 SELECT EXISTS(SELECT FROM pg_trigger WHERE tgrelid='fraud_processing.results'::regclass AND tgname='normalize_processing_result'
  AND tgfoid='fraud_processing.normalize_result()'::regprocedure AND tgenabled='O')
 AND NOT EXISTS(SELECT FROM pg_trigger t JOIN pg_class r ON r.oid=t.tgrelid JOIN pg_namespace n ON n.oid=r.relnamespace
  WHERE n.nspname='fraud_processing' AND t.tgname IN ('normalize_processing_result','immutable_source_mapping','immutable_normalization_binding') AND t.tgenabled<>'O')
 AND EXISTS(SELECT FROM pg_trigger WHERE tgrelid='fraud_processing.source_mappings'::regclass AND tgname='immutable_source_mapping' AND tgenabled='O')
 AND EXISTS(SELECT FROM pg_trigger WHERE tgrelid='fraud_processing.normalization_bindings'::regclass AND tgname='immutable_normalization_binding' AND tgenabled='O')
 AND EXISTS(SELECT FROM pg_attribute WHERE attrelid='fraud_processing.results'::regclass AND attname='normalization' AND atttypid='jsonb'::regtype AND NOT attnotnull AND NOT attisdropped)
 INTO guards;
 RETURN jsonb_build_object('normalizationContract','lmps-runtime-normalization-v1',
  'schemaSha256',(SELECT sha256 FROM fraud_processing.normalization_migrations WHERE version=1),
  'schemaVersionSupported',(SELECT count(*)=1 AND max(version)=1 FROM fraud_processing.normalization_migrations),
  'normalizationGuardsEnabled',guards,'normalizationReady',guards AND COALESCE((processing->>'processingReady')::boolean,false),
  'policyMode',mode,'bindingId',b.id,'selectedMappingVersion',m.version,'mappingExpiresAt',m.expires_at,
  'coverage','NEW_PREPARATION_RESULTS_ONLY','declarationOnly',true,'accountVerified',false,
  'coreStatus','BLOCKED','score',NULL,'scoringEnabled',false,'processing',processing);
END $$;
REVOKE ALL ON fraud_processing.normalization_migrations,fraud_processing.source_mappings,
 fraud_processing.normalization_bindings,fraud_processing.normalization_principals FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION fraud_processing.project_source(timestamptz,bigint,text),
 fraud_processing.normalize_result(),fraud_processing.normalization_status(text) FROM PUBLIC;
COMMENT ON COLUMN fraud_processing.results.normalization IS
 'Declaration-only source projection and unverified identity kinds. Legacy NULL means not normalized. Physical UNKNOWN/UNMAPPED/null score remain unchanged; no bank/account approval or automatic historical rewrite.';
