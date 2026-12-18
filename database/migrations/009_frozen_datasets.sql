-- Synthetic dataset catalog: trainers cannot read locked-test rows or source labels.
BEGIN;
CREATE ROLE lmps_datasets_trainer NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE lmps_datasets_evaluator NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
DO $$ BEGIN
 EXECUTE format('GRANT CONNECT ON DATABASE %I TO lmps_datasets_trainer,lmps_datasets_evaluator',current_database());
END $$;
SET LOCAL ROLE lmps_outcomes_owner;
ALTER TABLE outcome_store.principals DROP CONSTRAINT principals_mode_check;
ALTER TABLE outcome_store.principals ADD CHECK(mode IN ('INGEST','READER','TRAINER','EVALUATOR'));
CREATE OR REPLACE FUNCTION outcome_store.actor() RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,outcome_store AS $$
DECLARE a outcome_store.principals; expected name;
BEGIN
 IF current_setting('transaction_isolation')<>'read committed' OR EXISTS(
  SELECT 1 FROM pg_roles WHERE rolname=session_user AND
  (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)) THEN
  RAISE EXCEPTION 'OUTCOME_ACCESS_DENIED' USING ERRCODE='42501';
 END IF;
 SELECT * INTO a FROM outcome_store.principals
  WHERE login=session_user AND enabled AND expires_at>clock_timestamp();
 IF NOT FOUND OR EXISTS(SELECT 1 FROM unnest(a.members) m WHERE m !~ '^(SIM-|TEST_)[A-Z0-9_-]{1,60}$') THEN
  RAISE EXCEPTION 'OUTCOME_ACCESS_DENIED' USING ERRCODE='42501';
 END IF;
 expected:=CASE a.mode WHEN 'INGEST' THEN 'lmps_outcomes_ingest' WHEN 'READER' THEN 'lmps_outcomes_reader'
  WHEN 'TRAINER' THEN 'lmps_datasets_trainer' WHEN 'EVALUATOR' THEN 'lmps_datasets_evaluator' END;
 IF expected IS NULL OR NOT pg_has_role(session_user,expected,'MEMBER') OR EXISTS(
  SELECT 1 FROM pg_roles r WHERE r.rolname NOT IN (session_user,expected) AND pg_has_role(session_user,r.oid,'MEMBER')) THEN
  RAISE EXCEPTION 'OUTCOME_ACCESS_DENIED' USING ERRCODE='42501';
 END IF;
 RETURN jsonb_build_object('issuer',a.issuer,'mode',a.mode,'members',a.members,'expires_at',a.expires_at);
END $$;
GRANT USAGE ON SCHEMA outcome_store TO lmps_datasets_trainer,lmps_datasets_evaluator;
GRANT EXECUTE ON FUNCTION outcome_store.actor() TO lmps_datasets_trainer,lmps_datasets_evaluator;

CREATE TABLE outcome_store.dataset_builds (
 issuer text NOT NULL DEFAULT (outcome_store.actor()->>'issuer'),
 build_id text NOT NULL CHECK(build_id ~ '^SIM-[A-Za-z0-9_-]{1,120}$'),
 request_sha256 text NOT NULL CHECK(request_sha256 ~ '^[0-9a-f]{64}$'),
 version text NOT NULL UNIQUE CHECK(version ~ '^[0-9a-f]{64}$'),
 manifest bytea NOT NULL CHECK(octet_length(manifest) BETWEEN 1 AND 1048576),
 signature text NOT NULL CHECK(signature ~ '^[A-Za-z0-9+/]{86}==$'),
 principal_snapshot jsonb NOT NULL DEFAULT outcome_store.actor(),
 transaction_id xid8 NOT NULL DEFAULT pg_current_xact_id(),
 PRIMARY KEY(issuer,build_id),
 CHECK(version=encode(sha256(manifest),'hex'))
);
CREATE TABLE outcome_store.dataset_parts (
 version text NOT NULL REFERENCES outcome_store.dataset_builds(version),
 part text NOT NULL CHECK(part IN ('TRAIN','VALIDATION','TEST','AUDIT')),
 payload bytea NOT NULL CHECK(octet_length(payload) BETWEEN 1 AND 67108864),
 PRIMARY KEY(version,part)
);
ALTER TABLE outcome_store.dataset_builds ENABLE ROW LEVEL SECURITY;
ALTER TABLE outcome_store.dataset_parts ENABLE ROW LEVEL SECURITY;
CREATE POLICY dataset_scope ON outcome_store.dataset_builds TO lmps_outcomes_reader,lmps_datasets_trainer,lmps_datasets_evaluator
 USING((outcome_store.actor()->'members') @> (principal_snapshot->'members') AND
  clock_timestamp() BETWEEN (convert_from(manifest,'UTF8')::jsonb->>'issued_at')::timestamptz AND
   (convert_from(manifest,'UTF8')::jsonb->>'expires_at')::timestamptz - interval '1 microsecond')
 WITH CHECK(outcome_store.actor()->>'mode'='READER' AND issuer=outcome_store.actor()->>'issuer');
CREATE POLICY dataset_parts_scope ON outcome_store.dataset_parts TO lmps_outcomes_reader,lmps_datasets_trainer,lmps_datasets_evaluator
 USING(EXISTS(SELECT 1 FROM outcome_store.dataset_builds b WHERE b.version=dataset_parts.version) AND
  (outcome_store.actor()->>'mode'='READER' OR
   (outcome_store.actor()->>'mode'='TRAINER' AND part IN ('TRAIN','VALIDATION')) OR
   (outcome_store.actor()->>'mode'='EVALUATOR' AND part='TEST')))
 WITH CHECK(outcome_store.actor()->>'mode'='READER');
GRANT SELECT ON outcome_store.dataset_builds,outcome_store.dataset_parts TO lmps_outcomes_reader,lmps_datasets_trainer,lmps_datasets_evaluator;
GRANT INSERT(build_id,request_sha256,version,manifest,signature) ON outcome_store.dataset_builds TO lmps_outcomes_reader;
GRANT INSERT(version,part,payload) ON outcome_store.dataset_parts TO lmps_outcomes_reader;

CREATE FUNCTION outcome_store.bind_dataset() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,outcome_store AS $$
DECLARE m jsonb;
BEGIN
 NEW.principal_snapshot:=outcome_store.actor();
 m:=convert_from(NEW.manifest,'UTF8')::jsonb;
 IF NEW.principal_snapshot->>'mode'<>'READER' OR NEW.issuer<>NEW.principal_snapshot->>'issuer' OR
    m->'members' IS DISTINCT FROM NEW.principal_snapshot->'members' OR
    m->>'issuer' IS DISTINCT FROM NEW.issuer OR m->>'build_id' IS DISTINCT FROM NEW.build_id OR
    m->>'request_sha256' IS DISTINCT FROM NEW.request_sha256 OR
    m->>'schema_version' IS DISTINCT FROM 'synthetic-frozen-dataset-v1' OR
    m->>'mode' IS DISTINCT FROM 'SYNTHETIC' OR jsonb_typeof(m->'parts') IS DISTINCT FROM 'object' OR
    NOT (m->'parts' ?& ARRAY['TRAIN','VALIDATION','TEST','AUDIT']) OR
    (m->'parts') - ARRAY['TRAIN','VALIDATION','TEST','AUDIT']<>'{}'::jsonb OR
    (isfinite((m->>'issued_at')::timestamptz) AND isfinite((m->>'expires_at')::timestamptz) AND
     isfinite((m->>'frozen_at')::timestamptz) AND
     (m->>'frozen_at')::timestamptz<=(m->>'issued_at')::timestamptz AND
     (m->>'issued_at')::timestamptz<=clock_timestamp() AND clock_timestamp()<(m->>'expires_at')::timestamptz) IS NOT TRUE THEN
  RAISE EXCEPTION 'INVALID_DATASET_MANIFEST' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER bind_dataset BEFORE INSERT ON outcome_store.dataset_builds FOR EACH ROW EXECUTE FUNCTION outcome_store.bind_dataset();
CREATE FUNCTION outcome_store.bind_dataset_part() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,outcome_store AS $$
DECLARE b outcome_store.dataset_builds; descriptor jsonb;
BEGIN
 SELECT * INTO STRICT b FROM outcome_store.dataset_builds WHERE version=NEW.version;
 IF b.transaction_id<>pg_current_xact_id() OR b.principal_snapshot<>outcome_store.actor() THEN
  RAISE EXCEPTION 'INVALID_DATASET_BUILD' USING ERRCODE='42501';
 END IF;
 descriptor:=(convert_from(b.manifest,'UTF8')::jsonb)->'parts'->NEW.part;
 IF descriptor->>'sha256' IS DISTINCT FROM encode(sha256(NEW.payload),'hex') OR
    (descriptor->>'bytes')::integer IS DISTINCT FROM octet_length(NEW.payload) THEN
  RAISE EXCEPTION 'INVALID_DATASET_PART' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER bind_dataset_part BEFORE INSERT ON outcome_store.dataset_parts FOR EACH ROW EXECUTE FUNCTION outcome_store.bind_dataset_part();
CREATE FUNCTION outcome_store.check_dataset() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,outcome_store AS $$
BEGIN
 IF NEW.principal_snapshot<>outcome_store.actor() OR
    (SELECT count(*) FROM outcome_store.dataset_parts WHERE version=NEW.version)<>4 THEN
  RAISE EXCEPTION 'INCOMPLETE_DATASET_BUILD' USING ERRCODE='23514';
 END IF;
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER complete_dataset AFTER INSERT ON outcome_store.dataset_builds DEFERRABLE INITIALLY DEFERRED
 FOR EACH ROW EXECUTE FUNCTION outcome_store.check_dataset();
CREATE TRIGGER immutable_dataset_builds BEFORE UPDATE OR DELETE ON outcome_store.dataset_builds FOR EACH ROW EXECUTE FUNCTION outcome_store.immutable();
CREATE TRIGGER immutable_dataset_parts BEFORE UPDATE OR DELETE ON outcome_store.dataset_parts FOR EACH ROW EXECUTE FUNCTION outcome_store.immutable();
COMMIT;
