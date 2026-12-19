-- Bounded scoped metadata only; a status read cannot dispatch or resolve a payment.
BEGIN;
GRANT USAGE ON SCHEMA sandbox TO lmps_dispatch_owner;
GRANT SELECT(member,service,state,observed_at,request_id) ON sandbox.mock_requests TO lmps_dispatch_owner;
SET LOCAL ROLE lmps_dispatch_owner;
CREATE FUNCTION dispatch_control.status(a text,m text,s text,after_revision bigint,through_revision bigint,
 requested timestamptz) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,dispatch_control AS $$
DECLARE identity jsonb; latest bigint; through bigint; observed timestamptz;
BEGIN
 identity:=dispatch_control.actor();
 IF a IS DISTINCT FROM identity->>'actor' OR NOT coalesce(identity->'members' ? m,false)
  OR NOT coalesce(identity->'permissions' ? 'READ',false) THEN
  RAISE EXCEPTION 'DISPATCH_ACCESS_DENIED' USING ERRCODE='42501';
 END IF;
 IF s IS DISTINCT FROM 'SIM-TRANSFER' OR after_revision IS NULL OR after_revision<0
  OR (through_revision IS NOT NULL AND through_revision<after_revision)
  OR requested IS NULL OR NOT isfinite(requested) THEN
  RAISE EXCEPTION 'DISPATCH_INVALID' USING ERRCODE='22023';
 END IF;
 PERFORM pg_advisory_xact_lock_shared(524314,hashtext(m||'/'||s));
 PERFORM dispatch_control.actor();
 observed:=clock_timestamp();
 IF requested NOT BETWEEN observed-interval '2 minutes' AND observed+interval '2 minutes' THEN
  RAISE EXCEPTION 'DISPATCH_INVALID' USING ERRCODE='22023';
 END IF;
 SELECT coalesce((SELECT revision FROM dispatch_control.state WHERE member=m AND service=s),0) INTO latest;
 through:=coalesce(through_revision,latest);
 IF after_revision>through OR through>latest THEN
  RAISE EXCEPTION 'DISPATCH_INVALID' USING ERRCODE='22023';
 END IF;
 RETURN (
  WITH history AS MATERIALIZED (
   SELECT e.* FROM dispatch_control.events e WHERE member=m AND service=s
    AND revision>after_revision AND revision<=through ORDER BY revision LIMIT 51
  ), page AS MATERIALIZED (
   SELECT * FROM history ORDER BY revision LIMIT 50
  ), pending AS MATERIALIZED (
   SELECT r.state,r.observed_at,r.request_id,
    row_number() OVER(PARTITION BY r.state ORDER BY r.observed_at,r.request_id) AS position
   FROM (VALUES('READY'),('SENDING'),('UNKNOWN')) queues(kind) CROSS JOIN LATERAL (
    SELECT state,observed_at,request_id FROM sandbox.mock_requests
     WHERE member=m AND service=s AND state=queues.kind ORDER BY observed_at,request_id LIMIT 1001
   ) r
  ), sample AS MATERIALIZED (
   SELECT * FROM pending WHERE position<=1000
  )
  SELECT jsonb_build_object('mode','SYNTHETIC','observedAt',observed,
   'control',dispatch_control.current_state(m,s),
   'history',coalesce((SELECT jsonb_agg(dispatch_control.receipt(ROW(e.*)::dispatch_control.events)
    ORDER BY revision) FROM page e),'[]'::jsonb),
   'historyThroughRevision',through,'nextRevision',coalesce((SELECT max(revision) FROM page),after_revision),
   'historyTruncated',(SELECT count(*)>50 FROM history),
   'backlog',jsonb_build_object('ready',(SELECT count(*) FROM sample WHERE state='READY'),
    'sending',(SELECT count(*) FROM sample WHERE state='SENDING'),'unknown',(SELECT count(*) FROM sample WHERE state='UNKNOWN'),
    'sampled',(SELECT count(*) FROM sample),'sampleLimitPerState',1000,
    'truncated',EXISTS(SELECT 1 FROM pending WHERE position>1000),
    'countsAreLowerBounds',EXISTS(SELECT 1 FROM pending WHERE position>1000),
    'truncatedStates',coalesce((SELECT jsonb_agg(state ORDER BY state) FROM pending WHERE position>1000),'[]'::jsonb),
    'oldestSampledAt',(SELECT min(observed_at) FROM sample)))
 );
END $$;
GRANT EXECUTE ON FUNCTION dispatch_control.status(text,text,text,bigint,bigint,timestamptz) TO lmps_dispatch_client;
COMMIT;
