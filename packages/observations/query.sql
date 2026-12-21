-- Separate read-only application boundary. Original producer/intake/preparation lineages are untouched.
CREATE SCHEMA fraud_query;
REVOKE ALL ON SCHEMA fraud_query FROM PUBLIC;
CREATE TABLE fraud_query.schema_migrations(version integer PRIMARY KEY CHECK(version=1),sha256 text NOT NULL,
 applied_at timestamptz NOT NULL DEFAULT clock_timestamp());
CREATE TABLE fraud_query.principals(
 login name PRIMARY KEY,configuration text NOT NULL REFERENCES fraud_ingest.configurations(id),
 capabilities text[] NOT NULL CHECK(cardinality(capabilities) BETWEEN 1 AND 4 AND
 capabilities <@ ARRAY['transactions.read','overview.read','health.read','capabilities.read']::text[] AND array_position(capabilities,NULL) IS NULL),
 enabled boolean NOT NULL DEFAULT true,expires_at timestamptz NOT NULL CHECK(isfinite(expires_at)));
REVOKE ALL ON ALL TABLES IN SCHEMA fraud_query FROM PUBLIC;

CREATE FUNCTION fraud_query.actor(w text,cap text) RETURNS fraud_ingest.configurations
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,fraud_query AS $$
DECLARE c fraud_ingest.configurations;
BEGIN
 SELECT v.* INTO c FROM fraud_ingest.configurations v
 JOIN fraud_ingest.principals i ON i.configuration=v.id AND i.login=v.consumer
 JOIN fraud_query.principals q ON q.configuration=v.id
 WHERE q.login=session_user AND q.enabled AND cap=ANY(q.capabilities)
  AND q.expires_at>clock_timestamp() AND v.expires_at>clock_timestamp() AND i.enabled AND v.id=w;
 IF NOT FOUND OR current_setting('role')<>'none' OR EXISTS(SELECT FROM pg_roles WHERE rolname=session_user AND
  (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls))
  OR EXISTS(SELECT FROM pg_auth_members WHERE member=(SELECT oid FROM pg_roles WHERE rolname=session_user))
  OR has_schema_privilege(session_user,'fraud_query','CREATE')
  OR has_table_privilege(session_user,'fraud_core.transfer_outbox','SELECT,INSERT,UPDATE,DELETE,TRUNCATE')
  OR has_table_privilege(session_user,'public.transfer','SELECT,INSERT,UPDATE,DELETE,TRUNCATE')
  OR has_function_privilege(session_user,'fraud_ingest.claim_observation(text,uuid)','EXECUTE')
  OR has_function_privilege(session_user,'fraud_core.ack_change(bigint,uuid)','EXECUTE')
  OR EXISTS(SELECT FROM pg_class r JOIN pg_namespace n ON n.oid=r.relnamespace
   WHERE n.nspname IN ('fraud_core','fraud_ingest','fraud_processing','fraud_query') AND r.relkind IN ('r','p')
   AND has_table_privilege(session_user,r.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE')) THEN
  RAISE EXCEPTION 'CORE_QUERY_NOT_AUTHORIZED' USING ERRCODE='42501';
 END IF;
 IF pg_is_in_recovery() OR (SELECT sha256 FROM fraud_core.schema_migrations WHERE version=15) IS DISTINCT FROM
  'b71022c934f916da305b8fa297c4ce7c77faa0d0f6acc410c590ef8c47f86459'
  OR (SELECT sha256 FROM fraud_ingest.schema_migrations WHERE version=1) IS DISTINCT FROM
  '73327f1c35d47a04db45363e1a59150b7e71daf396eaf50c2390cb109da3ebcb'
  OR (SELECT sha256 FROM fraud_ingest.schema_migrations WHERE version=2) IS DISTINCT FROM
  '6cb86c39bc6ebaae70e9c74393b1f2c82b09e5bd2c8548baa538508e547ef04f'
  OR EXISTS(SELECT FROM fraud_ingest.schema_migrations WHERE version NOT IN (1,2)) THEN
  RAISE EXCEPTION 'CORE_QUERY_SOURCE_UNAVAILABLE';
 END IF;
 IF EXISTS(SELECT FROM jsonb_each_text(c.key_fingerprints) k LEFT JOIN fraud_ingest.token_versions v ON v.version=k.key
  WHERE v.fingerprint IS DISTINCT FROM k.value) THEN RAISE EXCEPTION 'CORE_QUERY_SOURCE_UNAVAILABLE';END IF;
 RETURN c;
END $$;

CREATE FUNCTION fraud_query.context(w text,resource text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,fraud_query AS $$
DECLARE c fraud_ingest.configurations;cap text;
BEGIN
 cap:=CASE resource WHEN 'transactions' THEN 'transactions.read' WHEN 'transaction' THEN 'transactions.read'
  WHEN 'overview' THEN 'overview.read' WHEN 'health' THEN 'health.read' WHEN 'capabilities' THEN 'capabilities.read' END;
 IF cap IS NULL THEN RAISE EXCEPTION 'CORE_QUERY_INVALID';END IF;
 c:=fraud_query.actor(w,cap);
 RETURN jsonb_build_object('snapshotAt',transaction_timestamp(),'database',current_database(),
  'instance',pg_postmaster_start_time(),'configuration',c.id,'members',c.members,'mode',c.mode,
  'expiresAt',LEAST(c.expires_at,(SELECT expires_at FROM fraud_query.principals WHERE login=session_user)),
  'capabilities',(SELECT capabilities FROM fraud_query.principals WHERE login=session_user),
  'querySchema',(SELECT sha256 FROM fraud_query.schema_migrations WHERE version=1));
END $$;

CREATE FUNCTION fraud_query.events(c fraud_ingest.configurations,v text,f timestamptz,t timestamptz,
 b bigint,a bigint,sid bigint,st timestamp,ref text,member_code text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,fraud_query AS $$
DECLARE result jsonb;item jsonb;items jsonb:='[]';prepared jsonb;
BEGIN
 IF v IS NULL OR b IS NULL OR a IS NULL OR ref IS NULL OR member_code IS NULL OR v NOT IN ('CURRENT','EVENT_HISTORY') OR f IS NULL OR t IS NULL OR NOT isfinite(f) OR NOT isfinite(t)
  OR t<=f OR t-f>interval '90 days' OR b<0 OR a<0 OR (sid IS NOT NULL AND (sid<=0 OR st IS NULL OR NOT isfinite(st)))
  OR length(ref)>200 OR length(member_code)>1024 OR (member_code<>'' AND NOT member_code=ANY(c.members)) THEN
  RAISE EXCEPTION 'CORE_QUERY_INVALID';
 END IF;
 IF a=0 THEN SELECT COALESCE((SELECT event_id FROM fraud_core.transfer_outbox ORDER BY event_id DESC LIMIT 1),0) INTO a;END IF;
 -- shortcut: scan1000 retained indexed event IDs per call, then scope/filter; continue through an explicit cursor, never infer complete history.
 WITH prefix AS MATERIALIZED(
  (SELECT e.* FROM fraud_core.transfer_outbox e WHERE sid IS NULL AND e.event_id<=a AND (b=0 OR e.event_id<b)
   ORDER BY e.event_id DESC LIMIT 1001) UNION ALL
  (SELECT e.* FROM fraud_core.transfer_outbox e WHERE sid IS NOT NULL AND e.source_id=sid AND e.source_txtime=st
   AND e.event_id<=a AND (b=0 OR e.event_id<b) ORDER BY e.event_id DESC LIMIT 1001)
 ), scanned AS MATERIALIZED(SELECT * FROM prefix ORDER BY event_id DESC LIMIT 1000), authorized AS MATERIALIZED(
  SELECT e.* FROM scanned e WHERE e.observed_at>=f AND e.observed_at<t
   AND (e.payload->>'frommember') COLLATE "C"=ANY(c.members)
   AND (e.payload->>'tomember') COLLATE "C"=ANY(c.members)
   AND (ref='' OR e.payload->>'reference'=ref)
   AND (member_code='' OR e.payload->>'frommember'=member_code OR e.payload->>'tomember'=member_code)
 ), scoped AS MATERIALIZED(SELECT e.* FROM authorized e WHERE (v='EVENT_HISTORY' OR (e.event_id=(SELECT x.event_id FROM fraud_core.transfer_outbox x
    WHERE x.source_id=e.source_id AND x.source_txtime=e.source_txtime ORDER BY x.event_id DESC LIMIT 1)
    AND EXISTS(SELECT FROM fraud_core.source_heads h WHERE h.source_id=e.source_id AND h.source_txtime=e.source_txtime
     AND h.fingerprint=sha256(convert_to((e.payload-'operation')::text,'UTF8')))))
 ) SELECT jsonb_build_object('anchor',a::text,'scanLast',COALESCE((SELECT min(event_id)::text FROM scanned),'0'),
  'scanComplete',(SELECT count(*)<=1000 FROM prefix),
  'projectionUnavailable',v='CURRENT' AND EXISTS(SELECT FROM authorized e WHERE e.event_id=(SELECT x.event_id
   FROM fraud_core.transfer_outbox x WHERE x.source_id=e.source_id AND x.source_txtime=e.source_txtime ORDER BY x.event_id DESC LIMIT 1)
   AND NOT EXISTS(SELECT FROM fraud_core.source_heads h WHERE h.source_id=e.source_id AND h.source_txtime=e.source_txtime
    AND h.fingerprint=sha256(convert_to((e.payload-'operation')::text,'UTF8')))),'items',COALESCE((SELECT jsonb_agg(jsonb_build_object(
   'eventId',e.event_id::text,'sourceId',e.source_id::text,'sourceWallTime',to_char(e.source_txtime,'YYYY-MM-DD"T"HH24:MI:SS.US'),
   'sourceDigest',encode(sha256(convert_to(e.payload::text,'UTF8')),'hex'),'observedAt',e.observed_at,'sourceAck',e.processed_at IS NOT NULL,'quarantined',e.quarantined_at IS NOT NULL,
   'pending',e.processed_at IS NULL AND e.quarantined_at IS NULL,
   'payload',CASE WHEN octet_length(e.payload::text)<=65536
    AND e.payload ?& ARRAY['schemaVersion','operation','sourceId','txtime','requesttime','reference','frommember','fromaccount','tomember','totype','toaccount','amount','ccy','fee','result','responsetime','shouldrevert','originalreference','txtype','qrtype','fromchannel','receipt','isreconciled','issettled','settletime']
    AND e.payload-ARRAY['schemaVersion','operation','sourceId','txtime','requesttime','reference','frommember','fromaccount','tomember','totype','toaccount','amount','ccy','fee','result','responsetime','shouldrevert','originalreference','txtype','qrtype','fromchannel','receipt','isreconciled','issettled','settletime']='{}'::jsonb THEN e.payload ||
    '{"fromaccount":null,"toaccount":null,"receipt":null}'::jsonb ELSE '{}'::jsonb END,
   'receiptAt',o.accepted_at,'receiptConfiguration',o.configuration,
   'receiptVerified',COALESCE(o.source_id=e.source_id AND o.source_txtime=e.source_txtime
    AND o.source_digest=sha256(convert_to(e.payload::text,'UTF8')) AND o.financial_state='UNKNOWN'
    AND o.mapping_version='UNMAPPED' AND i.contract_version='lmps-source-identity-v2'
    AND i.from_member=e.payload->>'frommember' AND i.to_member=e.payload->>'tomember'
    AND i.mapping_status='UNMAPPED' AND NOT i.account_verified,false)) ORDER BY e.event_id DESC)
   FROM scoped e LEFT JOIN fraud_ingest.observations o ON o.observed_at=e.observed_at AND o.event_id=e.event_id AND o.configuration=c.id
   LEFT JOIN fraud_ingest.identity_observations i ON i.observed_at=o.observed_at AND i.event_id=o.event_id),'[]'::jsonb)) INTO result;
 FOR item IN SELECT value FROM jsonb_array_elements(result->'items') LOOP
  prepared:=NULL;
  IF to_regclass('fraud_processing.results') IS NOT NULL AND item->>'receiptAt' IS NOT NULL THEN
   EXECUTE 'SELECT jsonb_build_object(''state'',''BLOCKED'',''recordedAt'',r.processed_at,
    ''configuration'',r.processing_configuration,''version'',r.processor_version)
    FROM fraud_processing.results r JOIN fraud_ingest.observations o USING(observed_at,event_id)
    WHERE r.observed_at=$1 AND r.event_id=$2 AND r.consumer=$3 AND r.processing_configuration=$4
    AND o.configuration=$4 AND r.source_digest=o.source_digest AND r.financial_state=''UNKNOWN''
    AND r.mapping_version=''UNMAPPED'' AND r.score IS NULL'
   INTO prepared USING (item->>'observedAt')::timestamptz,(item->>'eventId')::bigint,c.consumer,c.id;
  END IF;
  items:=items||jsonb_build_array(item||jsonb_build_object('preparation',COALESCE(prepared,
   jsonb_build_object('state','UNAVAILABLE','reason','NO_VERIFIED_PREPARATION_RESULT'))));
 END LOOP;
 RETURN jsonb_set(result,'{items}',items);
END $$;

CREATE FUNCTION fraud_query.read(w text,resource text,v text,f timestamptz,t timestamptz,
 b bigint,a bigint,sid bigint,st timestamp,ref text,member_code text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,fraud_query AS $$
DECLARE c fraud_ingest.configurations;cap text;result jsonb;data jsonb;stage jsonb;stages jsonb:='{}';
BEGIN
 cap:=CASE resource WHEN 'transactions' THEN 'transactions.read' WHEN 'transaction' THEN 'transactions.read'
  WHEN 'overview' THEN 'overview.read' WHEN 'health' THEN 'health.read' END;
 IF cap IS NULL THEN RAISE EXCEPTION 'CORE_QUERY_INVALID';END IF;
 c:=fraud_query.actor(w,cap);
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
  SELECT jsonb_build_object('state',state,'observedAt',observed_at,'lastSuccessAt',last_success_at,
   'reportedAccepted',accepted::text,'reportedRetried',retried::text)
   INTO stage FROM fraud_ingest.worker_runtime WHERE login=c.consumer AND configuration=c.id;
  stages:=jsonb_build_object('intake',COALESCE(stage,'{"state":"UNAVAILABLE","reason":"NO_CURRENT_SCOPE_HEARTBEAT"}'::jsonb));
  IF to_regclass('fraud_processing.worker_runtime') IS NOT NULL THEN
   EXECUTE 'SELECT COALESCE(jsonb_agg(x),''[]''::jsonb) FROM (SELECT state,observed_at AS "observedAt",
    last_success_at AS "lastSuccessAt",reported_prepared::text AS "reportedPrepared",reported_retried::text AS "reportedRetried"
    FROM fraud_processing.worker_runtime WHERE consumer=$1 AND configuration=$2 ORDER BY observed_at DESC LIMIT 11) x'
    INTO stage USING c.consumer,c.id;
   stages:=stages||jsonb_build_object('preparation',jsonb_build_object('instances',jsonb_path_query_array(stage,'$[0 to 9]'),'limit',10,'complete',jsonb_array_length(stage)<=10,'truncated',jsonb_array_length(stage)>10,
    'state',CASE WHEN jsonb_array_length(stage)=0 THEN 'UNAVAILABLE' ELSE 'REPORTED_INSTANCES' END,
    'reason',CASE WHEN jsonb_array_length(stage)=0 THEN 'NO_CURRENT_SCOPE_HEARTBEAT' ELSE 'NOT_END_TO_END_READINESS' END));
  ELSE stages:=stages||'{"preparation":{"state":"UNAVAILABLE","reason":"SCHEMA_UNAVAILABLE"}}'::jsonb;END IF;
  IF to_regclass('fraud_processing.evaluation_runtime') IS NOT NULL THEN
   EXECUTE 'SELECT COALESCE(jsonb_agg(x),''[]''::jsonb) FROM (SELECT state,observed_at AS "observedAt",
    last_success_at AS "lastSuccessAt",reported_completed::text AS "reportedCompleted",reported_retried::text AS "reportedRetried"
    FROM fraud_processing.evaluation_runtime WHERE consumer=$1 AND configuration=$2 ORDER BY observed_at DESC LIMIT 11) x'
    INTO stage USING c.consumer,c.id;
   stages:=stages||jsonb_build_object('evaluation',jsonb_build_object('instances',jsonb_path_query_array(stage,'$[0 to 9]'),'limit',10,'complete',jsonb_array_length(stage)<=10,'truncated',jsonb_array_length(stage)>10,
    'state',CASE WHEN jsonb_array_length(stage)=0 THEN 'UNAVAILABLE' ELSE 'REPORTED_INSTANCES' END,
    'reason',CASE WHEN jsonb_array_length(stage)=0 THEN 'NO_CURRENT_SCOPE_HEARTBEAT' ELSE 'NOT_END_TO_END_READINESS' END));
  ELSE stages:=stages||'{"evaluation":{"state":"UNAVAILABLE","reason":"SCHEMA_UNAVAILABLE"}}'::jsonb;END IF;
  IF to_regclass('fraud_processing.evaluation_results') IS NOT NULL THEN
   EXECUTE 'SELECT jsonb_build_object(''namespace'',''lmps.activity.evaluation.v1'',''cutoff'',minute_end,
    ''recordedAt'',recorded_at,''configuration'',configuration,''activityOnly'',activity_only,
    ''score'',score,''dispatchEnabled'',dispatch_enabled,''meaning'',''NOT_AN_INDIVIDUAL_PAYMENT_DECISION'')
    FROM fraud_processing.evaluation_results WHERE consumer=$1 AND configuration=$2 AND minute_end>=$3 AND minute_end<$4
    ORDER BY minute_end DESC LIMIT 1' INTO stage USING c.consumer,c.id,f,t;
   data:=data||jsonb_build_object('latestActivityResult',COALESCE(stage,'{"state":"UNAVAILABLE","reason":"NO_RESULT_IN_QUERY_WINDOW"}'::jsonb));
  ELSE data:=data||'{"latestActivityResult":{"state":"UNAVAILABLE","reason":"SCHEMA_UNAVAILABLE"}}'::jsonb;END IF;
  data:=data||jsonb_build_object('stages',stages,'normalization',jsonb_build_object('state','UNAVAILABLE','reason','NO_QUERY_TELEMETRY_CONTRACT'),
   'readiness','BLOCKED','capacity','UNAVAILABLE','eta',NULL,'sourceHistoryCoverage','UNAVAILABLE');
 END IF;
 IF resource='overview' THEN
  SELECT data||jsonb_build_object('memberBreakdown',COALESCE(jsonb_agg(jsonb_build_object(
   'member',m,'sourceSent',(SELECT count(*)::text FROM jsonb_array_elements(result->'items') x WHERE x#>>'{payload,frommember}'=m),
   'sourceReceived',(SELECT count(*)::text FROM jsonb_array_elements(result->'items') x WHERE x#>>'{payload,tomember}'=m)) ORDER BY m),'[]'::jsonb)) INTO data FROM unnest(c.members) m;
 END IF;
 RETURN (result-'items')||jsonb_build_object('data',data);
END $$;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA fraud_query FROM PUBLIC;
