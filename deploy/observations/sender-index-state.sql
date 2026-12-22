-- Metadata only; called inside the guarded driver's bounded READ ONLY transaction.
WITH indexes AS (
 SELECT c.oid,c.relname,c.relfilenode,c.relowner,c.reltablespace,c.relacl,
        i.indisvalid,i.indisready,i.indislive,i.indisunique,i.indnkeyatts,i.indnatts,
        i.indcollation::text,i.indclass::text,i.indoption::text,
        pg_get_indexdef(c.oid) AS definition,obj_description(c.oid,'pg_class') AS witness,
        NOT i.indisunique AND i.indnkeyatts=4 AND i.indnatts=4 AND i.indpred IS NULL
        AND a.amname='btree' AND c.relpersistence='p'
        AND c.relowner=(SELECT relowner FROM pg_class WHERE oid=i.indrelid)
        AND i.indcollation[0]='"C"'::regcollation::oid AND i.indcollation[1]='"C"'::regcollation::oid
        AND i.indcollation[2]=0 AND i.indcollation[3]=0 AND i.indoption::text='0 0 0 0'
        AND NOT EXISTS(SELECT FROM unnest(i.indclass::oid[]) op JOIN pg_opclass k ON k.oid=op
                       WHERE NOT k.opcdefault OR k.opcnamespace<>'pg_catalog'::regnamespace)
        AND (SELECT array_agg(k.opcname::text ORDER BY o.position)
             FROM unnest(i.indclass::oid[]) WITH ORDINALITY o(oid,position) JOIN pg_opclass k ON k.oid=o.oid)
            =ARRAY['text_ops','text_ops','timestamp_ops','int8_ops']::text[]
        AND CASE WHEN i.indnkeyatts=4 THEN
          pg_get_indexdef(c.oid,1,true)='(payload ->> ''frommember''::text)'
          AND pg_get_indexdef(c.oid,2,true)='(payload ->> ''fromaccount''::text)'
          AND pg_get_indexdef(c.oid,3,true)='source_txtime' AND pg_get_indexdef(c.oid,4,true)='event_id'
        ELSE false END AS shape
 FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid JOIN pg_am a ON a.oid=c.relam
 WHERE i.indrelid='fraud_core.transfer_outbox'::regclass
), baseline AS (
 SELECT jsonb_build_object(
  'database',current_database(),'databaseOid',(SELECT oid FROM pg_database WHERE datname=current_database()),
  'serverVersionNum',current_setting('server_version_num')::int,
  'relation',(SELECT jsonb_build_object('oid',oid,'filenode',relfilenode,'owner',relowner,'acl',relacl,
                'kind',relkind,'persistence',relpersistence,'tablespace',reltablespace,'options',reloptions)
              FROM pg_class WHERE oid='fraud_core.transfer_outbox'::regclass),
  'originalIndexes',(SELECT COALESCE(jsonb_agg(to_jsonb(i) ORDER BY relname),'[]') FROM indexes i
                      WHERE relname<>'transfer_outbox_sender_event_v1'),
  'functions',(SELECT COALESCE(jsonb_agg(jsonb_build_array(p.oid,p.proowner,p.proacl,
                encode(sha256(convert_to(pg_get_functiondef(p.oid),'UTF8')),'hex')) ORDER BY p.oid),'[]')
               FROM pg_proc p WHERE pronamespace IN ('fraud_core'::regnamespace,'fraud_ingest'::regnamespace)
                AND prokind IN ('f','p')),
  'producerLedger',(SELECT jsonb_agg(to_jsonb(m) ORDER BY version) FROM fraud_core.schema_migrations m),
  'intakeLedger',(SELECT jsonb_agg(to_jsonb(m) ORDER BY version) FROM fraud_ingest.schema_migrations m),
  'triggers',(SELECT jsonb_agg(jsonb_build_array(t.oid,t.tgrelid,t.tgenabled,pg_get_triggerdef(t.oid)) ORDER BY t.oid)
               FROM pg_trigger t WHERE NOT t.tgisinternal AND t.tgrelid IN
               ('public.transfer'::regclass,'fraud_core.transfer_outbox'::regclass,
                'fraud_ingest.observations'::regclass,'fraud_ingest.identity_observations'::regclass))
 ) AS value
)
SELECT baseline.value::text AS sender_baseline,
 encode(sha256(convert_to(baseline.value::text,'UTF8')),'hex') AS sender_baseline_sha,
 jsonb_build_object('contract','lmps-sender-index-state-v1','stage',:'stage',
  'snapshotAt',clock_timestamp(),'database',current_database(),'databaseInstance',pg_postmaster_start_time(),
  'baselineSha256',encode(sha256(convert_to(baseline.value::text,'UTF8')),'hex'),'baseline',baseline.value,
  'relationOid','fraud_core.transfer_outbox'::regclass::oid,
  'namedObjectOid',to_regclass('fraud_core.transfer_outbox_sender_event_v1')::oid,
  'index',(SELECT to_jsonb(i) FROM indexes i WHERE relname='transfer_outbox_sender_event_v1'),
  'equivalentObjects',(SELECT count(*) FROM indexes WHERE shape),
  'indexCount',(SELECT count(*) FROM indexes),
  'activeBuilds',(SELECT count(*) FROM pg_stat_progress_create_index WHERE datid=(SELECT oid FROM pg_database WHERE datname=current_database())),
  'waitingRelationLocks',(SELECT count(*) FROM pg_locks WHERE NOT granted AND relation='fraud_core.transfer_outbox'::regclass),
  'oldTransactions',(SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid()
                     AND xact_start<clock_timestamp()-make_interval(secs=>current_setting('lmps_sender.max_xact_age')::int)),
  'databaseTablespace',(SELECT dattablespace FROM pg_database WHERE datname=current_database()),
  'tempTablespaces',current_setting('temp_tablespaces'),
  'heapBytes',pg_relation_size('fraud_core.transfer_outbox'),
  'indexBytes',pg_indexes_size('fraud_core.transfer_outbox'),
  'backendPid',pg_backend_pid(),'backendStarted',(SELECT backend_start FROM pg_stat_activity WHERE pid=pg_backend_pid())
 )::text AS sender_state
FROM baseline \gset
SELECT set_config('lmps_sender.state',:'sender_state',false),set_config('lmps_sender.baseline',:'sender_baseline_sha',false) \gset
SELECT :'sender_state';
