\set ON_ERROR_STOP on
\pset pager off
SET search_path=pg_catalog;
SET default_transaction_read_only=on;
SET statement_timeout='5s';
SET lock_timeout='1s';
SELECT set_config('lmps_sender.action',:'action',false),
       set_config('lmps_sender.operation_mode',:'operation_mode',false),
       set_config('lmps_sender.expected_actor',:'expected_actor',false),set_config('lmps_sender.expected_owner',:'expected_owner',false),
       set_config('lmps_sender.database',:'database',false),
       set_config('lmps_sender.expected_baseline',:'baseline',false),
       set_config('lmps_sender.expected_instance',:'instance',false),
       set_config('lmps_sender.witness',:'witness',false),
       set_config('lmps_sender.script_set',:'script_set',false),
       set_config('lmps_sender.mutating',:'mutating',false),set_config('lmps_sender.applying',:'applying',false),
       set_config('lmps_sender.recovery_oid',:'recovery_oid',false),
       set_config('lmps_sender.recovery_filenode',:'recovery_filenode',false),
       set_config('lmps_sender.max_xact_age',:'max_xact_age',false);
BEGIN READ ONLY;
DO $guard$
DECLARE digest text; original_owner oid; original_owner_name name; operation_mode text:=current_setting('lmps_sender.operation_mode');
BEGIN
 IF current_setting('lmps_sender.action') NOT IN ('REVIEW','VERIFY','APPLY','RECOVER')
 OR current_setting('lmps_sender.mutating')::bool IS DISTINCT FROM (current_setting('lmps_sender.action') IN ('APPLY','RECOVER'))
 OR current_setting('lmps_sender.applying')::bool IS DISTINCT FROM (current_setting('lmps_sender.action')='APPLY')
 THEN RAISE EXCEPTION 'SENDER_INDEX_ACTION_MODE_MISMATCH'; END IF;
 IF current_database() NOT IN ('lapnet_eslip_db','fraud_observation_lab')
 OR current_database()<>current_setting('lmps_sender.database') OR pg_is_in_recovery()
 OR current_user<>session_user THEN RAISE EXCEPTION 'SENDER_INDEX_PRIMARY_DATABASE_IDENTITY_REQUIRED'; END IF;
 SELECT c.relowner,r.rolname INTO original_owner,original_owner_name FROM pg_class c JOIN pg_roles r ON r.oid=c.relowner
 WHERE c.oid='fraud_core.transfer_outbox'::regclass AND c.relkind='r' AND c.relpersistence='p';
 IF original_owner IS NULL THEN RAISE EXCEPTION 'SENDER_INDEX_ORDINARY_PERSISTENT_TABLE_OWNER_REQUIRED'; END IF;
 IF operation_mode='OWNER' THEN
  IF original_owner_name<>current_user THEN RAISE EXCEPTION 'SENDER_INDEX_ORDINARY_PERSISTENT_TABLE_OWNER_REQUIRED'; END IF;
 ELSIF operation_mode IN ('DBA','LOCAL_OS_POSTGRES') THEN
  IF current_user<>current_setting('lmps_sender.expected_actor') OR original_owner_name<>current_setting('lmps_sender.expected_owner')
  OR current_user=original_owner_name OR NOT pg_has_role(current_user,original_owner,'USAGE')
  OR (current_database()='lapnet_eslip_db' AND original_owner_name<>'lev')
  THEN RAISE EXCEPTION 'SENDER_INDEX_EXPLICIT_EXISTING_DBA_ACTOR_OWNER_OR_CAPABILITY_MISMATCH'; END IF;
  IF NOT has_parameter_privilege(current_user,'temp_file_limit','SET')
  THEN RAISE EXCEPTION 'SENDER_INDEX_EXISTING_DBA_TEMP_BUDGET_CAPABILITY_REQUIRED'; END IF;
  IF operation_mode='LOCAL_OS_POSTGRES' AND (current_user<>'postgres' OR original_owner_name<>'lev'
   OR NOT (SELECT rolsuper FROM pg_roles WHERE rolname=current_user)
   OR inet_server_addr() IS NOT NULL OR inet_server_port() IS NOT NULL
   OR inet_client_addr() IS NOT NULL OR inet_client_port() IS NOT NULL
   OR current_setting('port')<>'5432' OR current_setting('unix_socket_directories')<>'/var/run/postgresql')
  THEN RAISE EXCEPTION 'SENDER_INDEX_LOCAL_POSTGRES_SOCKET_ACTOR_OWNER_REQUIRED'; END IF;
 ELSE RAISE EXCEPTION 'SENDER_INDEX_EXPLICIT_OPERATION_MODE_REQUIRED'; END IF;
 IF NOT pg_has_role(current_user,'pg_read_all_stats','USAGE') AND NOT (SELECT rolsuper FROM pg_roles WHERE rolname=current_user)
 THEN RAISE EXCEPTION 'SENDER_INDEX_COMPLETE_ACTIVITY_VISIBILITY_REQUIRED'; END IF;
 IF current_setting('lmps_sender.action')<>'REVIEW' AND NOT pg_try_advisory_lock(15701000)
 THEN RAISE EXCEPTION 'OBSERVATION_ADMIN_OPERATION_BUSY'; END IF;
 IF (SELECT count(*) FROM pg_index WHERE indrelid='fraud_core.transfer_outbox'::regclass)>64
 OR (SELECT count(*) FROM pg_proc WHERE pronamespace IN ('fraud_core'::regnamespace,'fraud_ingest'::regnamespace))>256
 OR (SELECT count(*) FROM pg_roles)>4096 OR (SELECT count(*) FROM pg_auth_members)>8192
 OR (SELECT count(*) FROM pg_parameter_acl)>1024
 THEN RAISE EXCEPTION 'SENDER_INDEX_CATALOG_INVENTORY_CAPPED'; END IF;
 IF (SELECT sha256 FROM fraud_core.schema_migrations WHERE version=15) IS DISTINCT FROM
  'b71022c934f916da305b8fa297c4ce7c77faa0d0f6acc410c590ef8c47f86459'
 OR NOT (SELECT count(*)=2 AND bool_and((version=1 AND sha256='73327f1c35d47a04db45363e1a59150b7e71daf396eaf50c2390cb109da3ebcb')
  OR (version=2 AND sha256='6cb86c39bc6ebaae70e9c74393b1f2c82b09e5bd2c8548baa538508e547ef04f')) FROM fraud_ingest.schema_migrations)
 THEN RAISE EXCEPTION 'SENDER_INDEX_SOURCE_LINEAGE_MISMATCH'; END IF;
 SELECT encode(sha256(convert_to(pg_get_indexdef(indexrelid),'UTF8')),'hex') INTO digest
 FROM pg_index WHERE indexrelid=to_regclass('fraud_core.transfer_outbox_observation_scope_due')
 AND indisvalid AND indisready AND indislive AND indrelid='fraud_core.transfer_outbox'::regclass AND indnkeyatts=4
 AND obj_description(indexrelid,'pg_class')='lmps-observation-scope-v1:'||encode(sha256(convert_to(pg_get_indexdef(indexrelid),'UTF8')),'hex');
 IF digest IS NULL OR digest IS DISTINCT FROM (SELECT source_index_sha256 FROM fraud_ingest.schema_migrations WHERE version=1)
 OR digest IS DISTINCT FROM (SELECT source_index_sha256 FROM fraud_ingest.schema_migrations WHERE version=2)
 THEN RAISE EXCEPTION 'SENDER_INDEX_ORIGINAL_SCOPE_WITNESS_MISMATCH'; END IF;
 IF NOT EXISTS(SELECT FROM pg_index WHERE indexrelid=to_regclass('fraud_core.transfer_outbox_pkey')
  AND indrelid='fraud_core.transfer_outbox'::regclass AND indisvalid AND indisready AND indisunique
  AND indnkeyatts=1 AND indpred IS NULL AND indexprs IS NULL AND pg_get_indexdef(indexrelid,1,true)='event_id')
 OR NOT EXISTS(SELECT FROM pg_index WHERE indexrelid=to_regclass('fraud_core.transfer_outbox_source')
  AND indrelid='fraud_core.transfer_outbox'::regclass AND indisvalid AND indisready AND indnkeyatts=3
  AND indpred IS NULL AND indexprs IS NULL AND pg_get_indexdef(indexrelid,1,true)='source_id'
  AND pg_get_indexdef(indexrelid,2,true)='source_txtime' AND pg_get_indexdef(indexrelid,3,true)='event_id')
 THEN RAISE EXCEPTION 'SENDER_INDEX_ORIGINAL_SOURCE_INDEX_MISMATCH'; END IF;
 IF EXISTS(SELECT FROM (VALUES('public.transfer','fraud_core_capture'),('public.transfer','fraud_core_identity'),
  ('fraud_core.transfer_outbox','immutable_source_snapshot'),('fraud_ingest.observations','immutable_observation'),
  ('fraud_ingest.observations','require_typed_receipt'),('fraud_ingest.identity_observations','immutable_identity_observation')) r(relation,name)
 WHERE NOT EXISTS(SELECT FROM pg_trigger WHERE tgrelid=r.relation::regclass AND tgname=r.name AND tgenabled='O'))
 THEN RAISE EXCEPTION 'SENDER_INDEX_ORIGINAL_TRIGGER_REQUIRED'; END IF;
END $guard$;
\set stage BEFORE_OPERATION
\ir sender-index-state.sql
SELECT set_config('lmps_sender.owner_permissions_before',(:'sender_state'::jsonb->>'ownerPermissionsSha256'),false) \gset
DO $preflight$
DECLARE s jsonb:=current_setting('lmps_sender.state')::jsonb; a text:=current_setting('lmps_sender.action');
BEGIN
 IF COALESCE(s->>'instanceSha256','') !~ '^[0-9a-f]{64}$'
 THEN RAISE EXCEPTION 'SENDER_INDEX_PHYSICAL_INSTANCE_IDENTITY_REQUIRED'; END IF;
 IF (s->>'indexCount')::int>64 THEN RAISE EXCEPTION 'SENDER_INDEX_CATALOG_INVENTORY_CAPPED'; END IF;
 IF a IN ('APPLY','RECOVER') THEN
  IF current_setting('lmps_sender.expected_instance') IS DISTINCT FROM s->>'instanceSha256'
  THEN RAISE EXCEPTION 'SENDER_INDEX_REVIEWED_INSTANCE_CHANGED'; END IF;
  IF current_setting('lmps_sender.expected_baseline')<>s->>'baselineSha256'
  THEN RAISE EXCEPTION 'SENDER_INDEX_REVIEWED_BASELINE_CHANGED'; END IF;
  IF (s->>'activeBuilds')::int<>0 OR (s->>'waitingRelationLocks')::int<>0 OR (s->>'oldTransactions')::int<>0
  THEN RAISE EXCEPTION 'SENDER_INDEX_ACTIVE_BUILD_LOCK_OR_OLD_TRANSACTION_REVIEW_REQUIRED'; END IF;
 END IF;
 IF a='APPLY' AND (to_regclass('fraud_core.transfer_outbox_sender_event_v1') IS NOT NULL
                   OR (s->>'equivalentObjects')::int<>0)
 THEN RAISE EXCEPTION 'SENDER_INDEX_PREEXISTING_NAME_OR_EQUIVALENT_REVIEW_REQUIRED'; END IF;
 IF a IN ('VERIFY','RECOVER') THEN
  IF s->'index' IS NULL OR s->'index'='null' OR NOT (s->'index'->>'shape')::bool
  THEN RAISE EXCEPTION 'SENDER_INDEX_EXACT_CATALOG_SHAPE_REQUIRED'; END IF;
  IF a='VERIFY' AND (NOT (s->'index'->>'indisvalid')::bool OR NOT (s->'index'->>'indisready')::bool
   OR NOT (s->'index'->>'indislive')::bool OR COALESCE(s->'index'->>'witness','') !~
   '^lmps-sender-event-index-v1:[0-9a-f]{32}:[0-9a-f]{64}:[0-9a-f]{64}$'
   OR split_part(s->'index'->>'witness',':',3) IS DISTINCT FROM current_setting('lmps_sender.script_set')
   OR split_part(s->'index'->>'witness',':',4) IS DISTINCT FROM s->>'baselineSha256')
  THEN RAISE EXCEPTION 'SENDER_INDEX_INVALID_OR_UNWITNESSED_REVIEW_REQUIRED'; END IF;
  IF a='RECOVER' AND ((s->'index'->>'oid')<>current_setting('lmps_sender.recovery_oid')
   OR (s->'index'->>'relfilenode')<>current_setting('lmps_sender.recovery_filenode')
   OR (s->'index'->>'witness' IS NOT NULL AND s->'index'->>'witness'<>current_setting('lmps_sender.witness')))
  THEN RAISE EXCEPTION 'SENDER_INDEX_RECOVERY_OBJECT_IDENTITY_OR_WITNESS_MISMATCH'; END IF;
 END IF;
END $preflight$;
COMMIT;
\if :mutating
 SET default_transaction_read_only=off;
 SET default_tablespace='';
 SET max_parallel_maintenance_workers=0;
 SET maintenance_work_mem=:'maintenance_mem';
 SET temp_file_limit=:'temp_limit';
 SET statement_timeout=:'build_timeout';
 SET lock_timeout=:'build_lock_timeout';
 SET idle_session_timeout=:'idle_timeout';
 SELECT jsonb_build_object('contract','lmps-sender-index-attempt-v1','stage','BEFORE_DDL',
  'action',current_setting('lmps_sender.action'),'baselineSha256',current_setting('lmps_sender.baseline'),
  'witness',current_setting('lmps_sender.witness'),'state',current_setting('lmps_sender.state')::jsonb);
 \if :applying
  CREATE INDEX CONCURRENTLY transfer_outbox_sender_event_v1
  ON fraud_core.transfer_outbox (((payload->>'frommember') COLLATE "C"),
    ((payload->>'fromaccount') COLLATE "C"),source_txtime,event_id);
  COMMENT ON INDEX fraud_core.transfer_outbox_sender_event_v1 IS :'witness';
 \else
  DROP INDEX CONCURRENTLY fraud_core.transfer_outbox_sender_event_v1;
 \endif
 SET default_transaction_read_only=on;
 SET statement_timeout='5s';
 SET lock_timeout='1s';
 BEGIN READ ONLY;
 \set stage AFTER_OPERATION
 \ir sender-index-state.sql
 DO $postflight$
 DECLARE s jsonb:=current_setting('lmps_sender.state')::jsonb; a text:=current_setting('lmps_sender.action');
 BEGIN
  IF s->>'instanceSha256' IS DISTINCT FROM current_setting('lmps_sender.expected_instance')
  THEN RAISE EXCEPTION 'SENDER_INDEX_REVIEWED_INSTANCE_CHANGED'; END IF;
  IF s->>'ownerPermissionsSha256' IS DISTINCT FROM current_setting('lmps_sender.owner_permissions_before')
  THEN RAISE EXCEPTION 'SENDER_INDEX_OWNER_PERMISSIONS_CHANGED_REVIEW_REQUIRED'; END IF;
  IF s->>'baselineSha256'<>current_setting('lmps_sender.expected_baseline')
  THEN RAISE EXCEPTION 'SENDER_INDEX_ORIGINAL_CATALOG_OR_GUARDS_CHANGED_REVIEW_REQUIRED'; END IF;
  IF a='APPLY' AND (s->'index'='null' OR NOT (s->'index'->>'shape')::bool
   OR NOT (s->'index'->>'indisvalid')::bool OR NOT (s->'index'->>'indisready')::bool
   OR NOT (s->'index'->>'indislive')::bool OR (s->'index'->>'witness') IS DISTINCT FROM current_setting('lmps_sender.witness'))
  THEN RAISE EXCEPTION 'SENDER_INDEX_BUILD_NOT_CATALOG_VERIFIED'; END IF;
  IF a='RECOVER' AND to_regclass('fraud_core.transfer_outbox_sender_event_v1') IS NOT NULL
  THEN RAISE EXCEPTION 'SENDER_INDEX_RECOVERY_NOT_VERIFIED'; END IF;
 END $postflight$;
 COMMIT;
\endif
SELECT CASE WHEN current_setting('lmps_sender.action')<>'REVIEW' THEN pg_advisory_unlock(15701000) ELSE true END;
SELECT jsonb_build_object('contract','lmps-sender-index-result-v1','action',current_setting('lmps_sender.action'),
 'catalogVerified',current_setting('lmps_sender.action') IN ('APPLY','VERIFY'),
 'pilotPlanVerified',false,'realCoverage','UNVERIFIED','scoringEnabled',false,'dispatchEnabled',false,'blockingEnabled',false);
