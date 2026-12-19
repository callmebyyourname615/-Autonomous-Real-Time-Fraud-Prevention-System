-- Generation-fenced background analysis and offline reviewed operations; no payment replay.
BEGIN;
SET LOCAL ROLE lmps_sandbox_migrator;
CREATE TABLE sandbox.analytics_configuration_audit (
 operation_id text PRIMARY KEY CHECK(operation_id ~ '^SIM-[A-Z0-9_-]{1,60}$'),
 old_configuration text NOT NULL CHECK(old_configuration ~ '^[0-9a-f]{64}$'),
 new_configuration text NOT NULL CHECK(new_configuration ~ '^[0-9a-f]{64}$'),
 members text[] NOT NULL,expires_at timestamptz NOT NULL CHECK(isfinite(expires_at)),
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TRIGGER immutable_analytics_configuration BEFORE UPDATE OR DELETE ON sandbox.analytics_configuration_audit
 FOR EACH ROW EXECUTE FUNCTION sandbox.immutable_account_attempt();
ALTER TABLE sandbox.analysis_jobs
 ADD COLUMN generation bigint NOT NULL DEFAULT 1 CHECK(generation>0),
 ADD COLUMN completed_generation bigint NOT NULL DEFAULT 0 CHECK(completed_generation>=0 AND completed_generation<=generation),
 ADD COLUMN claimed_generation bigint,
 ADD COLUMN control_revision bigint NOT NULL DEFAULT 0 CHECK(control_revision>=0);
UPDATE sandbox.analysis_jobs SET owner=NULL,as_of=NULL,lease_until=NULL;
DROP INDEX sandbox.analysis_jobs_ready;
CREATE INDEX analysis_jobs_ready ON sandbox.analysis_jobs(next_at,member,sender,currency)
 WHERE attempts<5 AND generation>completed_generation;
CREATE TABLE sandbox.analysis_publications (
 member text NOT NULL,sender text NOT NULL,currency text NOT NULL,calculated_at timestamptz NOT NULL,
 owner text NOT NULL,generation bigint NOT NULL CHECK(generation>0),
 PRIMARY KEY(member,sender,currency,calculated_at),
 FOREIGN KEY(member,sender,currency,calculated_at) REFERENCES sandbox.analysis_snapshots(member,sender,currency,calculated_at)
);
CREATE TRIGGER immutable_analysis_publication BEFORE UPDATE OR DELETE ON sandbox.analysis_publications
 FOR EACH ROW EXECUTE FUNCTION sandbox.immutable_account_attempt();
CREATE TABLE sandbox.analysis_reviews (
 operation_id text PRIMARY KEY CHECK(operation_id ~ '^SIM-[A-Z0-9_-]{1,60}$'),
 member text NOT NULL,sender text NOT NULL,currency text NOT NULL,expected_revision bigint NOT NULL,
 reason text NOT NULL CHECK(reason ~ '^SIM-[A-Z0-9_-]{1,60}$'),
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),receipt jsonb NOT NULL
);
CREATE TRIGGER immutable_analysis_review BEFORE UPDATE OR DELETE ON sandbox.analysis_reviews
 FOR EACH ROW EXECUTE FUNCTION sandbox.immutable_account_attempt();

CREATE OR REPLACE FUNCTION sandbox.schedule_analysis() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,sandbox AS $$
BEGIN
 INSERT INTO sandbox.analysis_jobs(member,sender,currency,last_activity) VALUES(NEW.member,NEW.sender,NEW.currency,NEW.observed_at)
 ON CONFLICT(member,sender,currency) DO UPDATE SET
  last_activity=greatest(sandbox.analysis_jobs.last_activity,EXCLUDED.last_activity),generation=sandbox.analysis_jobs.generation+1;
 RETURN NEW;
END $$;
CREATE FUNCTION sandbox.schedule_flow_analysis() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,sandbox AS $$
DECLARE account text;
BEGIN
 -- Consistent account order prevents opposite-direction outcomes taking job locks in reverse order.
 FOR account IN SELECT DISTINCT node FROM unnest(ARRAY[NEW.sender,NEW.receiver]) node ORDER BY node LOOP
  INSERT INTO sandbox.analysis_jobs(member,sender,currency,last_activity) VALUES(NEW.member,account,NEW.currency,NEW.known_at)
  ON CONFLICT(member,sender,currency) DO UPDATE SET
   last_activity=greatest(sandbox.analysis_jobs.last_activity,EXCLUDED.last_activity),generation=sandbox.analysis_jobs.generation+1;
 END LOOP;
 RETURN NEW;
END $$;
CREATE TRIGGER schedule_flow_analysis AFTER INSERT ON sandbox.successful_flows
 FOR EACH ROW EXECUTE FUNCTION sandbox.schedule_flow_analysis();
INSERT INTO sandbox.analysis_jobs(member,sender,currency,last_activity)
 SELECT member,receiver,currency,max(known_at) FROM sandbox.successful_flows GROUP BY member,receiver,currency
 ON CONFLICT(member,sender,currency) DO UPDATE SET
  last_activity=greatest(sandbox.analysis_jobs.last_activity,EXCLUDED.last_activity),generation=sandbox.analysis_jobs.generation+1;

CREATE OR REPLACE FUNCTION sandbox.claim_analysis(token text)
RETURNS TABLE(member text,sender text,currency text,as_of timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,sandbox AS $$
DECLARE allowed text[]; j sandbox.analysis_jobs;
BEGIN
 allowed:=sandbox.analytics_actor();
 IF token IS NULL OR token !~ '^SIM-[A-Z0-9_-]{1,60}$' THEN RAISE EXCEPTION 'ANALYTICS_OWNER_INVALID'; END IF;
 SELECT * INTO j FROM sandbox.analysis_jobs q WHERE q.member=ANY(allowed) AND q.next_at<=clock_timestamp()
  AND q.generation>q.completed_generation AND q.attempts<5 AND(q.lease_until IS NULL OR q.lease_until<=clock_timestamp())
 ORDER BY q.next_at,q.member,q.sender,q.currency FOR UPDATE SKIP LOCKED LIMIT 1;
 IF NOT FOUND THEN RETURN; END IF;
 PERFORM sandbox.analytics_actor();
 UPDATE sandbox.analysis_jobs q SET owner=token,as_of=clock_timestamp(),lease_until=clock_timestamp()+interval '2 minutes',
  claimed_generation=q.generation,attempts=q.attempts+1 WHERE q.member=j.member AND q.sender=j.sender AND q.currency=j.currency;
 RETURN QUERY SELECT q.member,q.sender,q.currency,q.as_of FROM sandbox.analysis_jobs q
 WHERE q.member=j.member AND q.sender=j.sender AND q.currency=j.currency;
END $$;

CREATE OR REPLACE FUNCTION sandbox.publish_analysis(m text,s text,c text,token text,instant timestamptz,value jsonb) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,sandbox AS $$
DECLARE j sandbox.analysis_jobs; allowed text[];
BEGIN
 allowed:=sandbox.analytics_actor();
 IF m IS NULL OR NOT m=ANY(allowed) THEN RAISE EXCEPTION 'ANALYTICS_ACCESS_DENIED' USING ERRCODE='42501'; END IF;
 SELECT * INTO j FROM sandbox.analysis_jobs q WHERE q.member=m AND q.sender=s AND q.currency=c FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'ANALYTICS_JOB_UNAVAILABLE'; END IF;
 IF EXISTS(SELECT 1 FROM sandbox.analysis_publications p JOIN sandbox.analysis_snapshots a
  USING(member,sender,currency,calculated_at) WHERE p.member=m AND p.sender=s AND p.currency=c
  AND p.calculated_at=instant AND p.owner=token AND a.body=value) THEN
  PERFORM sandbox.analytics_actor();
  RETURN true;
 END IF;
 PERFORM sandbox.analysis_scope(m,s,c,token,instant);
 IF j.claimed_generation IS NULL OR (octet_length(value::text)<=65536 AND
  value->>'schemaVersion'='synthetic-analysis-snapshot-v1' AND (value->>'calculatedAt')::timestamptz=instant
  AND jsonb_typeof(value->'profiles')='array' AND jsonb_array_length(value->'profiles')=3
  AND jsonb_typeof(value->'graph')='object' AND value-ARRAY['schemaVersion','calculatedAt','profiles','graph']='{}'::jsonb) IS NOT TRUE THEN
  RAISE EXCEPTION 'ANALYTICS_SNAPSHOT_INVALID' USING ERRCODE='23514';
 END IF;
 INSERT INTO sandbox.analysis_snapshots VALUES(m,s,c,instant,instant+interval '10 minutes',value);
 INSERT INTO sandbox.analysis_publications VALUES(m,s,c,instant,token,j.claimed_generation);
 UPDATE sandbox.analysis_jobs q SET completed_generation=j.claimed_generation,claimed_generation=NULL,
  attempts=0,owner=NULL,as_of=NULL,lease_until=NULL,next_at=clock_timestamp()+interval '5 minutes'
 WHERE q.member=m AND q.sender=s AND q.currency=c;
 PERFORM sandbox.analytics_actor();
 RETURN true;
END $$;

CREATE OR REPLACE FUNCTION sandbox.analysis_status()
RETURNS TABLE(pending_sample bigint,quarantined_sample bigint,truncated boolean,oldest_seconds double precision)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,sandbox AS $$
DECLARE allowed text[];
BEGIN
 allowed:=sandbox.analytics_actor();
 RETURN QUERY WITH jobs AS MATERIALIZED (
  SELECT j.last_activity,j.attempts FROM sandbox.analysis_jobs j
  WHERE j.member=ANY(allowed) AND j.generation>j.completed_generation
  ORDER BY j.next_at,j.member,j.sender,j.currency LIMIT 1001)
 SELECT least(count(*),1000::bigint),least(count(*) FILTER(WHERE attempts=5),1000::bigint),count(*)>1000,
  COALESCE(greatest(extract(epoch FROM clock_timestamp()-min(last_activity)),0),0)::double precision FROM jobs;
 PERFORM sandbox.analytics_actor();
END $$;

CREATE FUNCTION sandbox.review_analysis_job(m text,s text,c text,operation text,expected bigint,reason_code text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,sandbox AS $$
DECLARE j sandbox.analysis_jobs; previous sandbox.analysis_reviews; result jsonb;
BEGIN
 IF (m ~ '^SIM-[A-Z0-9_-]{1,60}$' AND s ~ '^SIM-[A-Z0-9_-]{1,60}$' AND c='LAK'
  AND operation ~ '^SIM-[A-Z0-9_-]{1,60}$' AND reason_code ~ '^SIM-[A-Z0-9_-]{1,60}$' AND expected>=0) IS NOT TRUE THEN
  RAISE EXCEPTION 'ANALYSIS_REVIEW_INVALID' USING ERRCODE='23514';
 END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('analysis-review:'||operation,23));
 SELECT * INTO previous FROM sandbox.analysis_reviews r WHERE r.operation_id=operation;
 IF FOUND THEN
  IF previous.member<>m OR previous.sender<>s OR previous.currency<>c OR previous.expected_revision<>expected
   OR previous.reason<>reason_code THEN RAISE EXCEPTION 'ANALYSIS_REVIEW_CONFLICT' USING ERRCODE='23505'; END IF;
  RETURN previous.receipt;
 END IF;
 SELECT * INTO j FROM sandbox.analysis_jobs q WHERE q.member=m AND q.sender=s AND q.currency=c FOR UPDATE;
 IF NOT FOUND OR j.control_revision<>expected OR j.attempts<>5 OR j.generation<=j.completed_generation
  OR j.lease_until>clock_timestamp() THEN RAISE EXCEPTION 'ANALYSIS_REVIEW_STATE_CONFLICT' USING ERRCODE='23514'; END IF;
 UPDATE sandbox.analysis_jobs q SET attempts=0,owner=NULL,as_of=NULL,claimed_generation=NULL,lease_until=NULL,
  control_revision=q.control_revision+1,next_at=clock_timestamp() WHERE q.member=m AND q.sender=s AND q.currency=c;
 result:=jsonb_build_object('schemaVersion','synthetic-analysis-review-v1','operationId',operation,'member',m,
  'sender',s,'currency',c,'controlRevision',j.control_revision+1,'generation',j.generation,'state','QUEUED','reason',reason_code);
 INSERT INTO sandbox.analysis_reviews(operation_id,member,sender,currency,expected_revision,reason,receipt)
 VALUES(operation,m,s,c,expected,reason_code,result);
 RETURN result;
END $$;
REVOKE ALL ON FUNCTION sandbox.schedule_flow_analysis(),sandbox.review_analysis_job(text,text,text,text,bigint,text) FROM PUBLIC;
COMMIT;
