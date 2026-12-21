-- Forward-only user-scope boundary; preserve query-v1 SQL/body/rows and every source/receipt/lease contract.
ALTER TABLE fraud_query.schema_migrations DROP CONSTRAINT schema_migrations_version_check;
ALTER TABLE fraud_query.schema_migrations ADD CONSTRAINT schema_migrations_version_check CHECK(version IN (1,2));
CREATE FUNCTION fraud_query.user_config(w text,resource text,members text[],caps text[]) RETURNS fraud_ingest.configurations
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,fraud_query AS $$
DECLARE c fraud_ingest.configurations;cap text;
BEGIN
 cap:=CASE resource WHEN 'transactions' THEN 'transactions.read' WHEN 'transaction' THEN 'transactions.read'
 WHEN 'overview' THEN 'overview.read' WHEN 'health' THEN 'health.read' WHEN 'capabilities' THEN 'capabilities.read' END;
 IF cap IS NULL THEN RAISE EXCEPTION 'CORE_QUERY_INVALID';END IF;
 c:=fraud_query.actor(w,cap);
 IF members IS NULL OR caps IS NULL OR cardinality(members) NOT BETWEEN 1 AND 100 OR cardinality(caps) NOT BETWEEN 1 AND 4
  OR array_position(members,NULL) IS NOT NULL OR array_position(caps,NULL) IS NOT NULL
  OR NOT members <@ c.members OR NOT cap=ANY(caps)
  OR NOT caps <@ ARRAY['transactions.read','overview.read','health.read','capabilities.read']::text[] THEN
  RAISE EXCEPTION 'CORE_QUERY_NOT_AUTHORIZED' USING ERRCODE='42501';
 END IF;
 c.members:=members;
 RETURN c;
END $$;
CREATE FUNCTION fraud_query.context_scoped(w text,resource text,members text[],caps text[]) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,fraud_query AS $$
DECLARE c fraud_ingest.configurations;result jsonb;effective text[];
BEGIN
 c:=fraud_query.user_config(w,resource,members,caps);
 result:=fraud_query.context(w,resource);
 SELECT array_agg(cap ORDER BY cap) INTO effective FROM unnest(caps) cap
 WHERE cap=ANY(ARRAY(SELECT jsonb_array_elements_text(result->'capabilities')));
 RETURN result||jsonb_build_object('members',c.members,'capabilities',effective,
  'queryScopeSchema',(SELECT sha256 FROM fraud_query.schema_migrations WHERE version=2));
END $$;
CREATE FUNCTION fraud_query.read_scope_config(c fraud_ingest.configurations,resource text,v text,f timestamptz,t timestamptz,
 b bigint,a bigint,sid bigint,st timestamp,ref text,member_code text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,fraud_query AS $$
DECLARE result jsonb;data jsonb;
BEGIN
 result:=fraud_query.events(c,v,f,t,b,a,sid,st,ref,member_code);
 IF resource IN ('transactions','transaction') THEN RETURN result;END IF;
 WITH rows AS(SELECT value x FROM jsonb_array_elements(result->'items'))
 SELECT jsonb_build_object('records',count(*)::text,'sourceRecords',count(DISTINCT (x->>'sourceId',x->>'sourceWallTime'))::text,
  'verifiedReceipts',count(*) FILTER(WHERE (x->>'receiptVerified')::boolean AND (x->>'sourceAck')::boolean)::text,
  'receiptUnavailable',count(*) FILTER(WHERE x->>'receiptAt' IS NULL)::text,
  'receiptContractMismatch',count(*) FILTER(WHERE x->>'receiptAt' IS NOT NULL AND NOT (x->>'receiptVerified')::boolean)::text,
  'pending',count(*) FILTER(WHERE (x->>'pending')::boolean)::text,
  'quarantined',count(*) FILTER(WHERE (x->>'quarantined')::boolean)::text,
  'newestSourceObservedAt',max((x->>'observedAt')::timestamptz),
  'newestReceiptAt',max((x->>'receiptAt')::timestamptz),
  'oldestSampledPendingObservedAt',min((x->>'observedAt')::timestamptz) FILTER(WHERE (x->>'pending')::boolean),
  'newestReceiptedSourceObservedAt',max((x->>'observedAt')::timestamptz) FILTER(WHERE (x->>'receiptVerified')::boolean AND (x->>'sourceAck')::boolean)) INTO data FROM rows;
 IF resource='overview' THEN
  WITH rows AS(SELECT value x FROM jsonb_array_elements(result->'items')), valid AS MATERIALIZED(
   SELECT x#>>'{payload,ccy}' currency,x#>>'{payload,amount}' amount FROM rows
   WHERE length(x#>>'{payload,amount}')<=40 AND x#>>'{payload,amount}' ~ '^-?(0|[1-9][0-9]{0,37})(\.[0-9]{1,18})?$'
    AND length(replace(replace(x#>>'{payload,amount}','.',''),'-',''))<=38
    AND length(x#>>'{payload,ccy}') BETWEEN 1 AND 32
  ) SELECT data||jsonb_build_object('sourceDeclaredAmounts',COALESCE(jsonb_agg(jsonb_build_object(
   'currency',currency,'decimal',total,'records',n,'basis','SCOPED_SAMPLE_SOURCE_DECLARATIONS_UNVERIFIED_UNITS')),'[]'::jsonb)) INTO data
   FROM(SELECT currency,sum(amount::numeric)::text total,count(*)::text n FROM valid GROUP BY currency ORDER BY currency) totals;
 ELSE
  -- Shared service heartbeats and activity results have no user-member basis: never read or expose them here.
  data:=data||jsonb_build_object('stages',jsonb_build_object(
   'intake',jsonb_build_object('state','UNAVAILABLE','reason','SERVICE_TELEMETRY_NOT_USER_SCOPED'),
   'preparation',jsonb_build_object('state','UNAVAILABLE','reason','SERVICE_TELEMETRY_NOT_USER_SCOPED'),
   'evaluation',jsonb_build_object('state','UNAVAILABLE','reason','SERVICE_TELEMETRY_NOT_USER_SCOPED')),
   'latestActivityResult',jsonb_build_object('state','UNAVAILABLE','reason','ACTIVITY_RESULT_NOT_USER_SCOPED'),
   'normalization',jsonb_build_object('state','UNAVAILABLE','reason','NO_QUERY_TELEMETRY_CONTRACT'),
   'readiness','BLOCKED','capacity','UNAVAILABLE','eta',NULL,'sourceHistoryCoverage','UNAVAILABLE');
 END IF;
 IF resource='overview' THEN
  SELECT data||jsonb_build_object('memberBreakdown',COALESCE(jsonb_agg(jsonb_build_object(
   'member',m,'sourceSent',(SELECT count(*)::text FROM jsonb_array_elements(result->'items') x WHERE x#>>'{payload,frommember}'=m),
   'sourceReceived',(SELECT count(*)::text FROM jsonb_array_elements(result->'items') x WHERE x#>>'{payload,tomember}'=m)) ORDER BY m),'[]'::jsonb)) INTO data FROM unnest(c.members) m;
 END IF;
 RETURN (result-'items')||jsonb_build_object('data',data);
END $$;
CREATE FUNCTION fraud_query.read_scoped(w text,resource text,v text,f timestamptz,t timestamptz,
 b bigint,a bigint,sid bigint,st timestamp,ref text,member_code text,members text[],caps text[]) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,fraud_query AS $$
DECLARE c fraud_ingest.configurations;
BEGIN
 c:=fraud_query.user_config(w,resource,members,caps);
 RETURN fraud_query.read_scope_config(c,resource,v,f,t,b,a,sid,st,ref,member_code);
END $$;
REVOKE ALL ON FUNCTION fraud_query.user_config(text,text,text[],text[]) FROM PUBLIC;
REVOKE ALL ON FUNCTION fraud_query.context_scoped(text,text,text[],text[]) FROM PUBLIC;
REVOKE ALL ON FUNCTION fraud_query.read_scope_config(fraud_ingest.configurations,text,text,timestamptz,timestamptz,bigint,bigint,bigint,timestamp,text,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION fraud_query.read_scoped(text,text,text,timestamptz,timestamptz,bigint,bigint,bigint,timestamp,text,text,text[],text[]) FROM PUBLIC;
