-- Explicit synthetic reporting identities; financial state is never a fraud label.
BEGIN;
CREATE ROLE lmps_outcomes_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE lmps_outcomes_ingest NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE lmps_outcomes_reader NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE SCHEMA outcome_store AUTHORIZATION lmps_outcomes_owner;
REVOKE ALL ON SCHEMA outcome_store FROM PUBLIC;
GRANT USAGE,CREATE ON SCHEMA outcome_store TO lmps_sandbox_migrator;
GRANT USAGE ON SCHEMA sandbox TO lmps_outcomes_owner;
GRANT REFERENCES(request_id) ON sandbox.mock_requests TO lmps_outcomes_owner;
DO $$ BEGIN
 EXECUTE format('GRANT CONNECT ON DATABASE %I TO lmps_outcomes_ingest,lmps_outcomes_reader',current_database());
END $$;
SET LOCAL ROLE lmps_outcomes_owner;
ALTER DEFAULT PRIVILEGES IN SCHEMA outcome_store REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
CREATE TABLE outcome_store.principals (
 login name PRIMARY KEY,
 issuer text NOT NULL UNIQUE CHECK(issuer ~ '^(SIM-|TEST_)[A-Z0-9_-]{1,60}$'),
 mode text NOT NULL CHECK(mode IN ('INGEST','READER')),
 members text[] NOT NULL CHECK(cardinality(members) BETWEEN 1 AND 100),
 expires_at timestamptz NOT NULL CHECK(isfinite(expires_at)),
 enabled boolean NOT NULL DEFAULT true,
 CHECK(array_position(members,NULL) IS NULL)
);
CREATE FUNCTION outcome_store.actor() RETURNS jsonb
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
 expected:=CASE a.mode WHEN 'INGEST' THEN 'lmps_outcomes_ingest' ELSE 'lmps_outcomes_reader' END;
 IF NOT pg_has_role(session_user,expected,'MEMBER') OR EXISTS(
  SELECT 1 FROM pg_roles r WHERE r.rolname NOT IN (session_user,expected) AND pg_has_role(session_user,r.oid,'MEMBER')) THEN
  RAISE EXCEPTION 'OUTCOME_ACCESS_DENIED' USING ERRCODE='42501';
 END IF;
 RETURN jsonb_build_object('issuer',a.issuer,'mode',a.mode,'members',a.members,'expires_at',a.expires_at);
END $$;
GRANT USAGE ON SCHEMA outcome_store TO lmps_outcomes_ingest,lmps_outcomes_reader;
GRANT EXECUTE ON FUNCTION outcome_store.actor() TO lmps_outcomes_ingest,lmps_outcomes_reader,lmps_sandbox_migrator;

CREATE TABLE outcome_store.watermark (
 singleton boolean PRIMARY KEY CHECK(singleton),
 known_at timestamptz NOT NULL CHECK(isfinite(known_at))
);
INSERT INTO outcome_store.watermark VALUES(true,'1970-01-01 00:00:00+00');
CREATE FUNCTION outcome_store.barrier() RETURNS timestamptz
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,outcome_store AS $$
DECLARE result timestamptz;
BEGIN
 PERFORM pg_advisory_xact_lock(524302,12);
 PERFORM outcome_store.actor();
 UPDATE outcome_store.watermark SET known_at=greatest(clock_timestamp(),known_at+interval '1 microsecond')
  WHERE singleton RETURNING known_at INTO STRICT result;
 RETURN result;
END $$;
GRANT EXECUTE ON FUNCTION outcome_store.barrier() TO lmps_outcomes_ingest,lmps_outcomes_reader;

CREATE TABLE outcome_store.sources (
 issuer text NOT NULL DEFAULT (outcome_store.actor()->>'issuer'),
 source_checksum text NOT NULL CHECK(source_checksum ~ '^[0-9a-f]{64}$'),
 known_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 byte_count integer NOT NULL CHECK(byte_count BETWEEN 1 AND 1048576),
 counts jsonb NOT NULL,
 transaction_id xid8 NOT NULL DEFAULT pg_current_xact_id(),
 principal_snapshot jsonb NOT NULL DEFAULT outcome_store.actor(),
 PRIMARY KEY(issuer,source_checksum),
 CHECK(isfinite(known_at)),
 CHECK(jsonb_typeof(counts)='object' AND counts ?& ARRAY['received','matched','duplicate','conflicting','quarantined']
  AND counts - ARRAY['received','matched','duplicate','conflicting','quarantined']='{}'::jsonb)
);
CREATE TABLE outcome_store.reports (
 issuer text NOT NULL DEFAULT (outcome_store.actor()->>'issuer'),
 report_id text NOT NULL CHECK(report_id ~ '^(SIM-|DEMO-).{1,251}$'),
 revision integer NOT NULL CHECK(revision>0),
 request_id text NOT NULL REFERENCES sandbox.mock_requests(request_id),
 member text NOT NULL,
 label text NOT NULL CHECK(label IN ('FRAUD','LEGITIMATE','UNKNOWN')),
 fraud_type text NOT NULL CHECK(fraud_type IN ('SCAM','ACCOUNT_TAKEOVER','OTHER','UNKNOWN')),
 case_ref text NOT NULL CHECK(length(case_ref) BETWEEN 1 AND 256),
 reported_at timestamptz NOT NULL CHECK(isfinite(reported_at)),
 confirmed_at timestamptz CHECK(isfinite(confirmed_at)),
 known_at timestamptz NOT NULL,
 correction_reason text NOT NULL CHECK(length(correction_reason)<=256),
 source_checksum text NOT NULL,
 PRIMARY KEY(issuer,report_id,revision),
 FOREIGN KEY(issuer,source_checksum) REFERENCES outcome_store.sources(issuer,source_checksum),
 CHECK(revision=1 OR length(correction_reason)>0),
 CHECK(label='UNKNOWN' OR confirmed_at IS NOT NULL),
 CHECK(reported_at<=known_at AND (confirmed_at IS NULL OR confirmed_at BETWEEN reported_at AND known_at))
);
CREATE INDEX outcome_reports_request ON outcome_store.reports(member,request_id,known_at);
CREATE TABLE outcome_store.conflicts (
 issuer text NOT NULL DEFAULT (outcome_store.actor()->>'issuer'),
 source_checksum text NOT NULL,
 request_id text NOT NULL REFERENCES sandbox.mock_requests(request_id),
 member text NOT NULL,
 known_at timestamptz NOT NULL,
 PRIMARY KEY(issuer,source_checksum,request_id),
 FOREIGN KEY(issuer,source_checksum) REFERENCES outcome_store.sources(issuer,source_checksum)
);
CREATE INDEX outcome_conflicts_request ON outcome_store.conflicts(member,request_id,known_at);
CREATE TABLE outcome_store.quarantine (
 issuer text NOT NULL DEFAULT (outcome_store.actor()->>'issuer'),
 source_checksum text NOT NULL,
 line integer NOT NULL CHECK(line BETWEEN 2 AND 1048577),
 status text NOT NULL DEFAULT 'REVIEW_REQUIRED' CHECK(status='REVIEW_REQUIRED'),
 PRIMARY KEY(issuer,source_checksum,line),
 FOREIGN KEY(issuer,source_checksum) REFERENCES outcome_store.sources(issuer,source_checksum)
);
ALTER TABLE outcome_store.sources ENABLE ROW LEVEL SECURITY;
ALTER TABLE outcome_store.reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE outcome_store.conflicts ENABLE ROW LEVEL SECURITY;
ALTER TABLE outcome_store.quarantine ENABLE ROW LEVEL SECURITY;
CREATE POLICY own_sources ON outcome_store.sources TO lmps_outcomes_ingest
 USING(issuer=outcome_store.actor()->>'issuer' AND (outcome_store.actor()->'members') @> (principal_snapshot->'members'))
 WITH CHECK(issuer=outcome_store.actor()->>'issuer' AND (outcome_store.actor()->'members') @> (principal_snapshot->'members'));
CREATE POLICY scoped_reports ON outcome_store.reports TO lmps_outcomes_ingest,lmps_outcomes_reader
 USING((outcome_store.actor()->'members') ? member AND
       (outcome_store.actor()->>'mode'='READER' OR issuer=outcome_store.actor()->>'issuer'))
 WITH CHECK(issuer=outcome_store.actor()->>'issuer' AND (outcome_store.actor()->'members') ? member);
CREATE POLICY scoped_conflicts ON outcome_store.conflicts TO lmps_outcomes_ingest,lmps_outcomes_reader
 USING((outcome_store.actor()->'members') ? member AND
       (outcome_store.actor()->>'mode'='READER' OR issuer=outcome_store.actor()->>'issuer'))
 WITH CHECK(issuer=outcome_store.actor()->>'issuer' AND (outcome_store.actor()->'members') ? member);
CREATE POLICY own_quarantine ON outcome_store.quarantine TO lmps_outcomes_ingest
 USING(issuer=outcome_store.actor()->>'issuer' AND EXISTS(SELECT 1 FROM outcome_store.sources s
   WHERE s.issuer=quarantine.issuer AND s.source_checksum=quarantine.source_checksum))
 WITH CHECK(issuer=outcome_store.actor()->>'issuer' AND EXISTS(SELECT 1 FROM outcome_store.sources s
   WHERE s.issuer=quarantine.issuer AND s.source_checksum=quarantine.source_checksum));
GRANT SELECT ON outcome_store.sources,outcome_store.reports,outcome_store.conflicts,outcome_store.quarantine TO lmps_outcomes_ingest;
GRANT SELECT ON outcome_store.reports,outcome_store.conflicts TO lmps_outcomes_reader;
GRANT INSERT(source_checksum,byte_count,counts) ON outcome_store.sources TO lmps_outcomes_ingest;
GRANT INSERT(report_id,revision,request_id,label,fraud_type,case_ref,reported_at,confirmed_at,correction_reason,source_checksum)
 ON outcome_store.reports TO lmps_outcomes_ingest;
GRANT INSERT(source_checksum,request_id) ON outcome_store.conflicts TO lmps_outcomes_ingest;
GRANT INSERT(source_checksum,line) ON outcome_store.quarantine TO lmps_outcomes_ingest;

RESET ROLE;
SET LOCAL ROLE lmps_sandbox_migrator;
CREATE VIEW outcome_store.transactions WITH(security_barrier=true) AS
 SELECT r.request_id,r.member,r.service,p->>'reference' AS reference,(p->>'requestedAt')::timestamptz AS txn_at,
 (p->>'amountLak')::numeric AS amount,r.currency,r.observed_at AS decision_at,r.decision
 FROM sandbox.mock_requests r CROSS JOIN LATERAL (SELECT convert_from(r.payload,'UTF8')::jsonb p) d
 WHERE (outcome_store.actor()->'members') ? r.member;
GRANT SELECT ON outcome_store.transactions TO lmps_outcomes_ingest,lmps_outcomes_reader,lmps_outcomes_owner;
GRANT REFERENCES(request_id) ON sandbox.mock_requests TO lmps_outcomes_owner;
RESET ROLE;
SET LOCAL ROLE lmps_outcomes_owner;
CREATE FUNCTION outcome_store.bind_report() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,outcome_store AS $$
DECLARE a jsonb; receipt timestamptz; t record;
BEGIN
 a:=outcome_store.actor();
 IF a->>'mode'<>'INGEST' OR NEW.issuer<>a->>'issuer' THEN
  RAISE EXCEPTION 'OUTCOME_ACCESS_DENIED' USING ERRCODE='42501';
 END IF;
 SELECT known_at INTO STRICT receipt FROM outcome_store.sources
  WHERE issuer=NEW.issuer AND source_checksum=NEW.source_checksum AND transaction_id=pg_current_xact_id();
 SELECT * INTO t FROM outcome_store.transactions WHERE request_id=NEW.request_id;
 IF NOT FOUND THEN RAISE EXCEPTION 'OUTCOME_ACCESS_DENIED' USING ERRCODE='42501'; END IF;
 NEW.member:=t.member;
 NEW.known_at:=receipt;
 IF TG_TABLE_NAME='reports' THEN
  IF NEW.reported_at<t.txn_at OR NEW.reported_at>receipt OR
   (NEW.confirmed_at IS NOT NULL AND NEW.confirmed_at NOT BETWEEN NEW.reported_at AND receipt) THEN
   RAISE EXCEPTION 'INVALID_OUTCOME_CHRONOLOGY' USING ERRCODE='23514';
  END IF;
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER bind_report BEFORE INSERT ON outcome_store.reports FOR EACH ROW EXECUTE FUNCTION outcome_store.bind_report();
CREATE TRIGGER bind_conflict BEFORE INSERT ON outcome_store.conflicts FOR EACH ROW EXECUTE FUNCTION outcome_store.bind_report();
CREATE FUNCTION outcome_store.bind_source() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,outcome_store AS $$
BEGIN
 NEW.known_at:=outcome_store.barrier();
 NEW.principal_snapshot:=outcome_store.actor();
 IF NEW.principal_snapshot->>'mode'<>'INGEST' OR NEW.issuer<>NEW.principal_snapshot->>'issuer' THEN
  RAISE EXCEPTION 'OUTCOME_ACCESS_DENIED' USING ERRCODE='42501';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER bind_source BEFORE INSERT ON outcome_store.sources FOR EACH ROW EXECUTE FUNCTION outcome_store.bind_source();
CREATE FUNCTION outcome_store.bind_quarantine() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,outcome_store AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM outcome_store.sources WHERE issuer=NEW.issuer AND source_checksum=NEW.source_checksum
   AND transaction_id=pg_current_xact_id()) OR NEW.issuer<>outcome_store.actor()->>'issuer' THEN
  RAISE EXCEPTION 'INVALID_OUTCOME_BATCH' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER bind_quarantine BEFORE INSERT ON outcome_store.quarantine FOR EACH ROW EXECUTE FUNCTION outcome_store.bind_quarantine();
CREATE FUNCTION outcome_store.check_source() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,outcome_store AS $$
DECLARE k text; n numeric;
BEGIN
 IF NEW.principal_snapshot<>outcome_store.actor() THEN
  RAISE EXCEPTION 'OUTCOME_IDENTITY_CHANGED' USING ERRCODE='42501';
 END IF;
 FOR k IN SELECT jsonb_object_keys(NEW.counts) LOOP
  IF jsonb_typeof(NEW.counts->k)<>'number' THEN RAISE EXCEPTION 'INVALID_OUTCOME_COUNTS' USING ERRCODE='23514'; END IF;
  n:=(NEW.counts->>k)::numeric;
  IF n<0 OR n>1000 OR n<>trunc(n) THEN RAISE EXCEPTION 'INVALID_OUTCOME_COUNTS' USING ERRCODE='23514'; END IF;
 END LOOP;
 IF (NEW.counts->>'received')::integer<>(NEW.counts->>'matched')::integer+(NEW.counts->>'duplicate')::integer+(NEW.counts->>'quarantined')::integer OR
    (NEW.counts->>'conflicting')::integer>(NEW.counts->>'quarantined')::integer OR
    (SELECT count(*) FROM outcome_store.reports WHERE issuer=NEW.issuer AND source_checksum=NEW.source_checksum)<>(NEW.counts->>'matched')::integer OR
    (SELECT count(*) FROM outcome_store.quarantine WHERE issuer=NEW.issuer AND source_checksum=NEW.source_checksum)<>(NEW.counts->>'quarantined')::integer THEN
  RAISE EXCEPTION 'INCOMPLETE_OUTCOME_BATCH' USING ERRCODE='23514';
 END IF;
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER complete_source AFTER INSERT ON outcome_store.sources DEFERRABLE INITIALLY DEFERRED
 FOR EACH ROW EXECUTE FUNCTION outcome_store.check_source();
CREATE FUNCTION outcome_store.immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'IMMUTABLE_OUTCOME_HISTORY' USING ERRCODE='42501'; END $$;
CREATE TRIGGER immutable_sources BEFORE UPDATE OR DELETE ON outcome_store.sources FOR EACH ROW EXECUTE FUNCTION outcome_store.immutable();
CREATE TRIGGER immutable_reports BEFORE UPDATE OR DELETE ON outcome_store.reports FOR EACH ROW EXECUTE FUNCTION outcome_store.immutable();
CREATE TRIGGER immutable_conflicts BEFORE UPDATE OR DELETE ON outcome_store.conflicts FOR EACH ROW EXECUTE FUNCTION outcome_store.immutable();
CREATE TRIGGER immutable_quarantine BEFORE UPDATE OR DELETE ON outcome_store.quarantine FOR EACH ROW EXECUTE FUNCTION outcome_store.immutable();
COMMIT;
