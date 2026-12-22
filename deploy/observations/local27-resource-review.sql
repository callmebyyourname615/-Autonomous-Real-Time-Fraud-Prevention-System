-- Resource appendix only; execute after exact packet27 REVIEW guards on the same session.
BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL statement_timeout='5s';
SET LOCAL lock_timeout='1s';
DO $resource_guard$
BEGIN
 IF current_database()<>'lapnet_eslip_db' OR current_user<>'postgres' OR session_user<>current_user
 OR pg_is_in_recovery() OR current_setting('lmps_sender.operation_mode')<>'LOCAL_OS_POSTGRES'
 OR current_setting('lmps_sender.state')::jsonb->>'instanceSha256' IS DISTINCT FROM
 '3f167ced4cd87f86a99b91778401eb0b964e1d79e1e17662cc85b299421142fe'
 THEN RAISE EXCEPTION 'RESOURCE_EXACT_REVIEWED_LOCAL_INSTANCE_REQUIRED'; END IF;
END $resource_guard$;
WITH spaces AS MATERIALIZED (
 SELECT oid::bigint AS oid,spcname,pg_tablespace_location(oid) AS location FROM pg_tablespace ORDER BY oid LIMIT 65
), replication AS MATERIALIZED (
 SELECT state,sync_state,sent_lsn,write_lsn,flush_lsn,replay_lsn,write_lag,flush_lag,replay_lag,
        pg_wal_lsn_diff(pg_current_wal_lsn(),replay_lsn) AS replay_lag_bytes
 FROM pg_stat_replication LIMIT 65
), slots AS MATERIALIZED (
 SELECT slot_type,active,restart_lsn,confirmed_flush_lsn,wal_status,safe_wal_size
 FROM pg_replication_slots LIMIT 65
), activity AS MATERIALIZED (
 SELECT pid,backend_type,state,wait_event_type,wait_event,xact_start,
        extract(epoch FROM clock_timestamp()-xact_start) AS transaction_age_seconds
 FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid()
 ORDER BY xact_start NULLS LAST,pid LIMIT 101
), locks AS MATERIALIZED (
 SELECT l.pid,l.locktype,l.mode,l.granted,l.relation,l.waitstart
 FROM pg_locks l JOIN pg_stat_activity a ON a.pid=l.pid
 WHERE a.datname=current_database() ORDER BY l.granted,l.pid LIMIT 129
), lock_waits AS MATERIALIZED (
 SELECT count(*) FILTER (WHERE NOT l.granted) AS database_waiting,
        count(*) FILTER (WHERE NOT l.granted AND l.locktype='relation'
          AND l.relation='fraud_core.transfer_outbox'::regclass) AS outbox_waiting_relation
 FROM pg_locks l JOIN pg_stat_activity a ON a.pid=l.pid WHERE a.datname=current_database()
), builds AS MATERIALIZED (
 SELECT pid,relid,index_relid,command,phase,lockers_total,lockers_done,blocks_total,blocks_done,tuples_total,tuples_done
 FROM pg_stat_progress_create_index WHERE datid=(SELECT oid FROM pg_database WHERE datname=current_database()) LIMIT 65
), io AS MATERIALIZED (SELECT * FROM pg_stat_io LIMIT 129)
SELECT jsonb_build_object('contract','lmps-sender-index-resource-v1','snapshotAt',transaction_timestamp(),
 'readOnly',true,'instanceSha256',current_setting('lmps_sender.state')::jsonb->>'instanceSha256',
 'dataDirectory',current_setting('data_directory'),'serverVersionNum',current_setting('server_version_num')::int,
 'catalogVersion',(SELECT catalog_version_no FROM pg_control_system()),
 'databaseOid',(SELECT oid FROM pg_database WHERE datname=current_database()),
 'databaseTablespace',(SELECT dattablespace::bigint FROM pg_database WHERE datname=current_database()),
 'catalogTablespace',(SELECT reltablespace::bigint FROM pg_class WHERE oid='pg_catalog.pg_class'::regclass),
 'catalogPath',pg_relation_filepath('pg_catalog.pg_class'),
 'tempTablespaces',current_setting('temp_tablespaces'),
 'currentSettings',jsonb_build_object('maintenanceWorkMem',current_setting('maintenance_work_mem'),
   'tempFileLimit',current_setting('temp_file_limit'),'defaultTablespace',current_setting('default_tablespace')),
 'tablespaces',COALESCE((SELECT jsonb_agg(to_jsonb(s)) FROM spaces s),'[]'::jsonb),
 'tablespacesCapped',(SELECT count(*)>=65 FROM spaces),
 'replication',COALESCE((SELECT jsonb_agg(to_jsonb(r)) FROM replication r),'[]'::jsonb),
 'replicationCapped',(SELECT count(*)>=65 FROM replication),
 'slots',COALESCE((SELECT jsonb_agg(to_jsonb(s)) FROM slots s),'[]'::jsonb),'slotsCapped',(SELECT count(*)>=65 FROM slots),
 'activity',COALESCE((SELECT jsonb_agg(to_jsonb(a)) FROM activity a),'[]'::jsonb),'activityCapped',(SELECT count(*)>=101 FROM activity),
 'locks',COALESCE((SELECT jsonb_agg(to_jsonb(l)) FROM locks l),'[]'::jsonb),'locksCapped',(SELECT count(*)>=129 FROM locks),
 'waitingLockCounts',(SELECT jsonb_build_object('databaseWaiting',database_waiting,
   'outboxWaitingRelation',outbox_waiting_relation) FROM lock_waits),
 'builds',COALESCE((SELECT jsonb_agg(to_jsonb(b)) FROM builds b),'[]'::jsonb),'buildsCapped',(SELECT count(*)>=65 FROM builds),
 'wal',(SELECT to_jsonb(w) FROM pg_stat_wal w),
 'io',COALESCE((SELECT jsonb_agg(to_jsonb(i)) FROM io i),'[]'::jsonb),'ioCapped',(SELECT count(*)>=129 FROM io),
 'policyReserveBytes',NULL,'headroomReviewed',false,'walReplicationImpactReviewed',false,
 'buildTimeoutSeconds',NULL,'lockTimeoutSeconds',NULL,'maintenanceWorkMemMB',NULL,
 'tempFileLimitMB',NULL,'maxTransactionAgeSeconds',NULL,'maintenanceWindow',NULL);
COMMIT;
