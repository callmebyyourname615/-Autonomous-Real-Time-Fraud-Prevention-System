\set ON_ERROR_STOP on
\pset tuples_only on
\pset format unaligned
BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL statement_timeout='5s';
SET LOCAL lock_timeout='1s';
SET LOCAL transaction_timeout='20s';
SET LOCAL idle_in_transaction_session_timeout='10s';
DO $guard$
BEGIN
 IF current_database() NOT IN ('lapnet_eslip_db','fraud_observation_lab') THEN
  RAISE EXCEPTION 'SOURCE_DISCOVERY_DATABASE_MISMATCH';
 END IF;
END $guard$;
-- Catalog metadata only. No transfer rows, table counts, defaults, policies or function bodies.
WITH candidates(name) AS (VALUES
 ('public.transfer'),('public.transfer_hist'),('public.inquiry'),('public.crossborder_transfer'),
 ('public.transfer_archive_objects'),('fraud_core.transfer_outbox')
), objects AS (
 SELECT name,to_regclass(name) AS oid FROM candidates
), fields AS (
 SELECT o.name,jsonb_agg(jsonb_build_object('column',a.attname,'type',format_type(a.atttypid,a.atttypmod),
   'notNull',a.attnotnull) ORDER BY a.attnum) AS columns
 FROM objects o JOIN pg_attribute a ON a.attrelid=o.oid AND a.attnum>0 AND NOT a.attisdropped
 GROUP BY o.name
), keys AS (
 SELECT o.name,jsonb_agg(a.attname ORDER BY k.ordinality) AS columns FROM objects o
 JOIN pg_constraint c ON c.conrelid=o.oid AND c.contype='p'
 CROSS JOIN LATERAL unnest(c.conkey) WITH ORDINALITY k(attnum,ordinality)
 JOIN pg_attribute a ON a.attrelid=o.oid AND a.attnum=k.attnum GROUP BY o.name
), indexes AS (
 SELECT o.name,jsonb_agg(jsonb_build_object('valid',i.indisvalid,'ready',i.indisready,
  'unique',i.indisunique,'partial',i.indpred IS NOT NULL,'hasExpressions',i.indexprs IS NOT NULL,
  'keyColumns',(SELECT jsonb_agg(a.attname ORDER BY k.ordinality)
   FROM unnest(i.indkey::smallint[]) WITH ORDINALITY k(attnum,ordinality)
   LEFT JOIN pg_attribute a ON a.attrelid=o.oid AND a.attnum=k.attnum
   WHERE k.ordinality<=i.indnkeyatts)) ORDER BY i.indexrelid) AS definitions,count(*)>=101 AS truncated
 FROM objects o CROSS JOIN LATERAL (SELECT * FROM pg_index WHERE indrelid=o.oid ORDER BY indexrelid LIMIT 101) i
 GROUP BY o.name
), children AS (
 SELECT o.name,jsonb_agg(jsonb_build_object('kind',c.relkind,'isPartition',c.relispartition,
  'defaultPartition',c.relispartition AND pg_get_expr(c.relpartbound,c.oid)='DEFAULT',
  'timeBound',CASE WHEN EXISTS(SELECT FROM pg_partitioned_table pt
   JOIN pg_attribute a ON a.attrelid=pt.partrelid AND a.attnum=pt.partattrs[0]
   WHERE pt.partrelid=o.oid AND pt.partstrat='r' AND pt.partnatts=1 AND
    a.atttypid IN ('date'::regtype,'timestamp'::regtype,'timestamptz'::regtype)) AND
   pg_get_expr(c.relpartbound,c.oid) ~
   '^FOR VALUES FROM \(''[0-9T :.+-]+''\) TO \(''[0-9T :.+-]+''\)$'
   THEN pg_get_expr(c.relpartbound,c.oid) ELSE NULL END) ORDER BY c.oid) AS partitions,
  count(*)>=501 AS truncated
 FROM objects o CROSS JOIN LATERAL (SELECT inhrelid FROM pg_inherits WHERE inhparent=o.oid ORDER BY inhrelid LIMIT 501) i
 JOIN pg_class c ON c.oid=i.inhrelid GROUP BY o.name
), parents AS (
 SELECT o.name,c.relkind,EXISTS(SELECT FROM pg_constraint k WHERE k.conrelid=o.oid AND k.contype='p') AS has_primary_key,
  (SELECT count(*) FROM pg_inherits i WHERE i.inhparent=o.oid) AS direct_child_count,
  (SELECT count(*) FROM pg_index i WHERE i.indrelid=o.oid AND i.indisvalid AND i.indisready) AS valid_index_count
 FROM objects o LEFT JOIN pg_class c ON c.oid=o.oid
)
SELECT jsonb_build_object('contract','lmps-source-metadata-discovery-v1','snapshotAt',transaction_timestamp(),
 'readOnly',true,'sourceRowsRead',0,'historyCoverage','UNVERIFIED','jdbcTimezone','UNVERIFIED',
 'sessionTimezone',current_setting('TimeZone'),'financialMapping','UNVERIFIED','productionReady',false,
 'sources',(SELECT jsonb_agg(jsonb_build_object('source',p.name,'present',p.relkind IS NOT NULL,
   'kind',p.relkind,'hasPrimaryKey',p.has_primary_key,'directChildCount',p.direct_child_count,
   'validIndexCount',p.valid_index_count,'columns',COALESCE(f.columns,'[]'::jsonb),
   'primaryKeyColumns',COALESCE(k.columns,'[]'::jsonb),
   'indexes',COALESCE(x.definitions,'[]'::jsonb),'indexSampleTruncated',COALESCE(x.truncated,false),
   'directPartitions',COALESCE(c.partitions,'[]'::jsonb),'partitionSampleTruncated',COALESCE(c.truncated,false),
   'archiveContentsRead',false) ORDER BY p.name)
 FROM parents p LEFT JOIN fields f USING(name) LEFT JOIN keys k USING(name)
 LEFT JOIN indexes x USING(name) LEFT JOIN children c USING(name)));
COMMIT;
