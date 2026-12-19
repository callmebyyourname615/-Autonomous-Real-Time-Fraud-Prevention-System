-- Local known-success flows and separately authorized asynchronous analysis.
BEGIN;
CREATE ROLE lmps_analytics_client NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
DO $$ BEGIN EXECUTE format('GRANT CONNECT ON DATABASE %I TO lmps_analytics_client',current_database()); END $$;
SET LOCAL ROLE lmps_sandbox_migrator;
GRANT USAGE ON SCHEMA sandbox TO lmps_analytics_client;
CREATE TABLE sandbox.successful_flows (
 request_id text PRIMARY KEY REFERENCES sandbox.account_attempts(request_id),
 event_id text NOT NULL UNIQUE REFERENCES sandbox.mock_events(event_id),
 member text NOT NULL,sender text NOT NULL,receiver text NOT NULL,currency text NOT NULL,
 amount bigint NOT NULL CHECK(amount>0),occurred_at timestamptz NOT NULL CHECK(isfinite(occurred_at)),
 known_at timestamptz NOT NULL CHECK(isfinite(known_at) AND known_at>=occurred_at)
);
CREATE INDEX successful_flow_in ON sandbox.successful_flows(member,receiver,currency,occurred_at,request_id);
CREATE INDEX successful_flow_out ON sandbox.successful_flows(member,sender,currency,occurred_at,request_id);
CREATE FUNCTION sandbox.project_successful_flow() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,sandbox AS $$
BEGIN
 IF NEW.kind='OUTCOME' AND NEW.state='SUCCESS' THEN
  INSERT INTO sandbox.successful_flows
  SELECT a.request_id,NEW.event_id,a.member,a.sender,a.receiver,a.currency,a.amount,a.observed_at,NEW.known_at
  FROM sandbox.account_attempts a WHERE a.request_id=NEW.request_id;
  IF NOT FOUND THEN RAISE EXCEPTION 'FLOW_SOURCE_UNAVAILABLE' USING ERRCODE='23514'; END IF;
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER project_successful_flow AFTER INSERT ON sandbox.mock_events
 FOR EACH ROW EXECUTE FUNCTION sandbox.project_successful_flow();
INSERT INTO sandbox.successful_flows
 SELECT a.request_id,e.event_id,a.member,a.sender,a.receiver,a.currency,a.amount,a.observed_at,e.known_at
 FROM sandbox.mock_events e JOIN sandbox.account_attempts a USING(request_id)
 WHERE e.kind='OUTCOME' AND e.state='SUCCESS';
CREATE TRIGGER immutable_successful_flow BEFORE UPDATE OR DELETE ON sandbox.successful_flows
 FOR EACH ROW EXECUTE FUNCTION sandbox.immutable_account_attempt();
GRANT SELECT ON sandbox.successful_flows TO lmps_sandbox_writer;

CREATE TABLE sandbox.analytics_principals (
 login name PRIMARY KEY,members text[] NOT NULL CHECK(cardinality(members) BETWEEN 1 AND 100
 AND array_position(members,NULL) IS NULL),expires_at timestamptz NOT NULL CHECK(isfinite(expires_at)),
 enabled boolean NOT NULL DEFAULT true
);
CREATE TABLE sandbox.analysis_jobs (
 member text NOT NULL,sender text NOT NULL,currency text NOT NULL,
 last_activity timestamptz NOT NULL,next_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 attempts integer NOT NULL DEFAULT 0 CHECK(attempts BETWEEN 0 AND 5),
 owner text,as_of timestamptz,lease_until timestamptz,
 PRIMARY KEY(member,sender,currency)
);
CREATE INDEX analysis_jobs_ready ON sandbox.analysis_jobs(next_at,member,sender,currency) WHERE attempts<5;
CREATE TABLE sandbox.analysis_snapshots (
 member text NOT NULL,sender text NOT NULL,currency text NOT NULL,
 calculated_at timestamptz NOT NULL,expires_at timestamptz NOT NULL,
 body jsonb NOT NULL CHECK(jsonb_typeof(body)='object' AND octet_length(body::text)<=65536),
 PRIMARY KEY(member,sender,currency,calculated_at),
 CHECK(isfinite(calculated_at) AND expires_at=calculated_at+interval '10 minutes')
);
CREATE TRIGGER immutable_analysis_snapshot BEFORE UPDATE OR DELETE ON sandbox.analysis_snapshots
 FOR EACH ROW EXECUTE FUNCTION sandbox.immutable_account_attempt();
CREATE FUNCTION sandbox.schedule_analysis() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,sandbox AS $$
BEGIN
 INSERT INTO sandbox.analysis_jobs(member,sender,currency,last_activity) VALUES(NEW.member,NEW.sender,NEW.currency,NEW.observed_at)
 ON CONFLICT(member,sender,currency) DO UPDATE SET last_activity=greatest(sandbox.analysis_jobs.last_activity,EXCLUDED.last_activity);
 RETURN NEW;
END $$;
CREATE TRIGGER schedule_analysis AFTER INSERT ON sandbox.account_attempts
 FOR EACH ROW EXECUTE FUNCTION sandbox.schedule_analysis();
INSERT INTO sandbox.analysis_jobs(member,sender,currency,last_activity)
 SELECT member,sender,currency,max(observed_at) FROM sandbox.account_attempts GROUP BY member,sender,currency;

CREATE FUNCTION sandbox.analytics_actor() RETURNS text[]
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,sandbox AS $$
DECLARE a sandbox.analytics_principals;
BEGIN
 IF current_setting('transaction_isolation')<>'read committed'
 OR NOT pg_has_role(session_user,'lmps_analytics_client','USAGE') OR EXISTS(
  SELECT 1 FROM pg_roles WHERE rolname=session_user AND(rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls))
 OR EXISTS(SELECT 1 FROM pg_roles WHERE rolname NOT IN(session_user,'lmps_analytics_client')
  AND pg_has_role(session_user,oid,'MEMBER')) THEN
  RAISE EXCEPTION 'ANALYTICS_ACCESS_DENIED' USING ERRCODE='42501';
 END IF;
 SELECT * INTO a FROM sandbox.analytics_principals WHERE login=session_user AND enabled FOR SHARE;
 IF NOT FOUND OR a.expires_at<=clock_timestamp() OR EXISTS(SELECT 1 FROM unnest(a.members) m
  WHERE m !~ '^SIM-[A-Z0-9_-]{1,60}$') THEN
  RAISE EXCEPTION 'ANALYTICS_ACCESS_DENIED' USING ERRCODE='42501';
 END IF;
 RETURN a.members;
END $$;
CREATE FUNCTION sandbox.claim_analysis(token text)
RETURNS TABLE(member text,sender text,currency text,as_of timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,sandbox AS $$
DECLARE allowed text[]; j sandbox.analysis_jobs;
BEGIN
 allowed:=sandbox.analytics_actor();
 IF token IS NULL OR token !~ '^SIM-[A-Z0-9_-]{1,60}$' THEN RAISE EXCEPTION 'ANALYTICS_OWNER_INVALID'; END IF;
 SELECT * INTO j FROM sandbox.analysis_jobs q WHERE q.member=ANY(allowed) AND q.next_at<=clock_timestamp()
  AND q.attempts<5 AND(q.lease_until IS NULL OR q.lease_until<=clock_timestamp())
 ORDER BY q.next_at,q.member,q.sender,q.currency FOR UPDATE SKIP LOCKED LIMIT 1;
 IF NOT FOUND THEN RETURN; END IF;
 PERFORM sandbox.analytics_actor();
 UPDATE sandbox.analysis_jobs q SET owner=token,as_of=clock_timestamp(),lease_until=clock_timestamp()+interval '2 minutes',
  attempts=q.attempts+1 WHERE q.member=j.member AND q.sender=j.sender AND q.currency=j.currency;
 RETURN QUERY SELECT q.member,q.sender,q.currency,q.as_of FROM sandbox.analysis_jobs q
 WHERE q.member=j.member AND q.sender=j.sender AND q.currency=j.currency;
END $$;
CREATE FUNCTION sandbox.analysis_scope(m text,s text,c text,token text,instant timestamptz) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,sandbox AS $$
BEGIN
 IF NOT m=ANY(sandbox.analytics_actor()) OR NOT EXISTS(SELECT 1 FROM sandbox.analysis_jobs j
  WHERE j.member=m AND j.sender=s AND j.currency=c AND j.owner=token AND j.as_of=instant
   AND j.lease_until>clock_timestamp()) THEN
  RAISE EXCEPTION 'ANALYTICS_LEASE_OR_SCOPE_DENIED' USING ERRCODE='42501';
 END IF;
END $$;
CREATE FUNCTION sandbox.analysis_attempts(m text,s text,c text,token text,instant timestamptz)
RETURNS TABLE(amount bigint,observed_at timestamptz,receiver text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,sandbox AS $$
BEGIN
 PERFORM sandbox.analysis_scope(m,s,c,token,instant);
 RETURN QUERY SELECT a.amount,a.observed_at,a.receiver FROM sandbox.account_attempts a
 WHERE a.member=m AND a.sender=s AND a.currency=c
  AND a.observed_at>=((date_trunc('day',instant AT TIME ZONE 'UTC')-interval '90 days') AT TIME ZONE 'UTC')
  AND a.observed_at<(date_trunc('day',instant AT TIME ZONE 'UTC') AT TIME ZONE 'UTC')
 ORDER BY a.observed_at,a.request_id LIMIT 50001;
END $$;
CREATE FUNCTION sandbox.analysis_edges(m text,s text,c text,token text,instant timestamptz)
RETURNS TABLE(sender text,receiver text,amount text,truncated boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,sandbox AS $$
BEGIN
 PERFORM sandbox.analysis_scope(m,s,c,token,instant);
 RETURN QUERY WITH peers AS MATERIALIZED (
  SELECT DISTINCT CASE WHEN f.sender=s THEN f.receiver ELSE f.sender END AS node
  FROM sandbox.successful_flows f WHERE f.member=m AND f.currency=c AND(f.sender=s OR f.receiver=s)
   AND f.occurred_at>=instant-interval '24 hours' AND f.occurred_at<=instant AND f.known_at<=instant LIMIT 1001)
 SELECT f.sender,f.receiver,sum(f.amount)::text,(SELECT count(*)>1000 FROM peers)
 FROM sandbox.successful_flows f WHERE f.member=m AND f.currency=c
  AND(f.sender=s OR f.receiver=s OR f.sender IN(SELECT node FROM peers) OR f.receiver IN(SELECT node FROM peers))
  AND f.occurred_at>=instant-interval '24 hours' AND f.occurred_at<=instant AND f.known_at<=instant
 GROUP BY f.sender,f.receiver ORDER BY f.sender,f.receiver LIMIT 5001;
END $$;
CREATE FUNCTION sandbox.publish_analysis(m text,s text,c text,token text,instant timestamptz,value jsonb) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,sandbox AS $$
DECLARE affected integer;
BEGIN
 PERFORM sandbox.analytics_actor();
 PERFORM 1 FROM sandbox.analysis_jobs j WHERE j.member=m AND j.sender=s AND j.currency=c FOR UPDATE;
 PERFORM sandbox.analysis_scope(m,s,c,token,instant);
 IF (value->>'schemaVersion'='synthetic-analysis-snapshot-v1' AND
  (value->>'calculatedAt')::timestamptz=instant AND jsonb_typeof(value->'profiles')='array'
  AND jsonb_array_length(value->'profiles')=3 AND jsonb_typeof(value->'graph')='object'
  AND value-ARRAY['schemaVersion','calculatedAt','profiles','graph']='{}'::jsonb) IS NOT TRUE THEN
  RAISE EXCEPTION 'ANALYTICS_SNAPSHOT_INVALID' USING ERRCODE='23514';
 END IF;
 INSERT INTO sandbox.analysis_snapshots VALUES(m,s,c,instant,instant+interval '10 minutes',value) ON CONFLICT DO NOTHING;
 IF NOT EXISTS(SELECT 1 FROM sandbox.analysis_snapshots a WHERE a.member=m AND a.sender=s AND a.currency=c
  AND a.calculated_at=instant AND a.body=value) THEN RAISE EXCEPTION 'ANALYTICS_SNAPSHOT_CONFLICT'; END IF;
 UPDATE sandbox.analysis_jobs j SET attempts=0,owner=NULL,as_of=NULL,lease_until=NULL,
  next_at=clock_timestamp()+interval '5 minutes' WHERE j.member=m AND j.sender=s AND j.currency=c;
 GET DIAGNOSTICS affected=ROW_COUNT;
 RETURN affected=1;
END $$;
CREATE FUNCTION sandbox.read_analysis(m text,s text,c text,instant timestamptz) RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,sandbox AS $$
 SELECT a.body FROM sandbox.analysis_snapshots a WHERE a.member=m AND a.sender=s AND a.currency=c
 AND a.calculated_at<=instant AND a.expires_at>instant ORDER BY a.calculated_at DESC LIMIT 1
$$;
CREATE FUNCTION sandbox.analysis_status()
RETURNS TABLE(pending_sample bigint,quarantined_sample bigint,truncated boolean,oldest_seconds double precision)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,sandbox AS $$
DECLARE allowed text[];
BEGIN
 allowed:=sandbox.analytics_actor();
 RETURN QUERY WITH jobs AS MATERIALIZED (
  SELECT j.last_activity,j.attempts FROM sandbox.analysis_jobs j
  WHERE j.member=ANY(allowed) AND j.next_at<=clock_timestamp()
  ORDER BY j.next_at,j.member,j.sender,j.currency LIMIT 1001)
 SELECT least(count(*),1000::bigint),least(count(*) FILTER(WHERE attempts=5),1000::bigint),count(*)>1000,
  COALESCE(greatest(extract(epoch FROM clock_timestamp()-min(last_activity)),0),0)::double precision FROM jobs;
END $$;
REVOKE ALL ON FUNCTION sandbox.project_successful_flow(),sandbox.schedule_analysis(),sandbox.analytics_actor(),
 sandbox.claim_analysis(text),sandbox.analysis_scope(text,text,text,text,timestamptz),
 sandbox.analysis_attempts(text,text,text,text,timestamptz),sandbox.analysis_edges(text,text,text,text,timestamptz),
 sandbox.publish_analysis(text,text,text,text,timestamptz,jsonb),sandbox.read_analysis(text,text,text,timestamptz),sandbox.analysis_status() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION sandbox.analytics_actor(),sandbox.claim_analysis(text),
 sandbox.analysis_attempts(text,text,text,text,timestamptz),sandbox.analysis_edges(text,text,text,text,timestamptz),
 sandbox.publish_analysis(text,text,text,text,timestamptz,jsonb),sandbox.analysis_status() TO lmps_analytics_client;
GRANT EXECUTE ON FUNCTION sandbox.read_analysis(text,text,text,timestamptz) TO lmps_sandbox_writer;
COMMIT;
