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
), permissions AS (
 SELECT jsonb_build_object(
  'ownerRole',(SELECT to_jsonb(r) FROM pg_roles r WHERE oid=(SELECT relowner FROM pg_class WHERE oid='fraud_core.transfer_outbox'::regclass)),
  'statsMember',pg_has_role((SELECT relowner FROM pg_class WHERE oid='fraud_core.transfer_outbox'::regclass),'pg_read_all_stats','MEMBER'),
  'statsUsable',pg_has_role((SELECT relowner FROM pg_class WHERE oid='fraud_core.transfer_outbox'::regclass),'pg_read_all_stats','USAGE'),
  'canSetTempFileLimit',has_parameter_privilege((SELECT relowner FROM pg_class WHERE oid='fraud_core.transfer_outbox'::regclass),'temp_file_limit','SET'),
  'roleAttributesSha256',(SELECT encode(sha256(convert_to(COALESCE(jsonb_agg(to_jsonb(r) ORDER BY oid),'[]')::text,'UTF8')),'hex') FROM pg_roles r),
  'membershipGraphSha256',(SELECT encode(sha256(convert_to(COALESCE(jsonb_agg(jsonb_build_array(roleid,member,grantor,admin_option,inherit_option,set_option)
                        ORDER BY roleid,member,grantor),'[]')::text,'UTF8')),'hex') FROM pg_auth_members),
  'parameterAclSha256',(SELECT encode(sha256(convert_to(COALESCE(jsonb_agg(jsonb_build_array(p.parname,x.grantor,x.grantee,x.privilege_type,x.is_grantable)
                       ORDER BY p.parname,x.grantor,x.grantee,x.privilege_type,x.is_grantable),'[]')::text,'UTF8')),'hex')
                       FROM pg_parameter_acl p CROSS JOIN LATERAL aclexplode(p.paracl) x),
  'databaseAclSha256',(SELECT encode(sha256(convert_to(COALESCE(jsonb_agg(jsonb_build_array(oid,datdba,datacl) ORDER BY oid),'[]')::text,'UTF8')),'hex') FROM pg_database),
  'schemaAcls',(SELECT jsonb_agg(jsonb_build_array(oid,nspowner,nspacl) ORDER BY oid) FROM pg_namespace
                 WHERE oid IN ('public'::regnamespace,'fraud_core'::regnamespace,'fraud_ingest'::regnamespace)),
  'applicationAcls',(SELECT jsonb_agg(jsonb_build_array(oid,relowner,relacl) ORDER BY oid) FROM pg_class
    WHERE (relnamespace IN ('fraud_core'::regnamespace,'fraud_ingest'::regnamespace)
           OR oid IN ('public.transfer'::regclass,'public.transfer_sync_staging'::regclass))
      AND oid IS DISTINCT FROM to_regclass('fraud_core.transfer_outbox_sender_event_v1')::oid)
 ) AS value
), local_node AS (
 SELECT CASE WHEN current_setting('lmps_sender.operation_mode')='LOCAL_OS_POSTGRES'
              THEN btrim(pg_read_file('/etc/machine-id',0,128,true),E' \t\r\n') END AS machine,
        CASE WHEN current_setting('lmps_sender.operation_mode')='LOCAL_OS_POSTGRES'
              THEN btrim(pg_read_file('/proc/sys/kernel/random/boot_id',0,128,true),E' \t\r\n') END AS boot
), instance AS (
 SELECT CASE WHEN current_setting('lmps_sender.operation_mode')='LOCAL_OS_POSTGRES' THEN
  jsonb_build_object('contract','lmps-sender-index-local-instance-v1',
   'nodeMachineSha256',CASE WHEN machine ~ '^[0-9a-f]{32}$' AND machine<>repeat('0',32)
                          THEN encode(sha256(convert_to(machine,'UTF8')),'hex') END,
   'nodeBootSha256',CASE WHEN boot ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                        AND boot<>'00000000-0000-0000-0000-000000000000'
                       THEN encode(sha256(convert_to(boot,'UTF8')),'hex') END,
   'socketDirectory',current_setting('unix_socket_directories'),'serverPort',current_setting('port')::int,
   'postmasterStartEpoch',extract(epoch FROM pg_postmaster_start_time()),
   'database',current_database(),'databaseOid',(SELECT oid FROM pg_database WHERE datname=current_database()))
 ELSE jsonb_build_object('contract','lmps-sender-index-instance-v1',
  'serverAddress',inet_server_addr()::text,'serverPort',inet_server_port(),
  'postmasterStartEpoch',extract(epoch FROM pg_postmaster_start_time()),
  'database',current_database(),'databaseOid',(SELECT oid FROM pg_database WHERE datname=current_database())) END AS value
 FROM local_node
), baseline AS (
 SELECT jsonb_build_object(
  'database',current_database(),'databaseOid',(SELECT oid FROM pg_database WHERE datname=current_database()),
  'serverVersionNum',current_setting('server_version_num')::int,
  'operationMode',current_setting('lmps_sender.operation_mode'),'actor',current_user,'session',session_user,
  'ownerPermissions',(SELECT value FROM permissions),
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
  'backendInstance',instance.value,
  'instanceSha256',CASE WHEN (current_setting('lmps_sender.operation_mode')='LOCAL_OS_POSTGRES'
                    AND instance.value->>'nodeMachineSha256' IS NOT NULL AND instance.value->>'nodeBootSha256' IS NOT NULL
                    OR current_setting('lmps_sender.operation_mode')<>'LOCAL_OS_POSTGRES'
                    AND instance.value->>'serverAddress' IS NOT NULL) AND instance.value->>'serverPort' IS NOT NULL
                   AND instance.value->>'postmasterStartEpoch' IS NOT NULL
                  THEN encode(sha256(convert_to(instance.value::text,'UTF8')),'hex') END,
  'operationMode',current_setting('lmps_sender.operation_mode'),'actor',current_user,'session',session_user,
  'owner',(SELECT rolname FROM pg_roles WHERE oid=(SELECT relowner FROM pg_class WHERE oid='fraud_core.transfer_outbox'::regclass)),
  'ownerPermissionsSha256',(SELECT encode(sha256(convert_to(value::text,'UTF8')),'hex') FROM permissions),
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
FROM baseline CROSS JOIN instance \gset
SELECT set_config('lmps_sender.state',:'sender_state',false),set_config('lmps_sender.baseline',:'sender_baseline_sha',false) \gset
SELECT :'sender_state';
