#!/usr/bin/env bash
set +x
set -euo pipefail

source_sql_client="$(command -v mariadb || command -v mysql || true)"
if [ -z "$source_sql_client" ]; then
  echo SOURCE_SQL_CLIENT_MISSING
  exit 1
fi

source_db_host="$(docker exec eslip-sync-worker printenv SOURCE_DB_HOST)"
source_db_port="$(docker exec eslip-sync-worker printenv SOURCE_DB_PORT)"
source_db_user="$(docker exec eslip-sync-worker printenv SOURCE_DB_USER)"
source_db_name="$(docker exec eslip-sync-worker printenv SOURCE_DB_NAME)"
[[ "$source_db_name" == "lmps" ]]
MYSQL_PWD="$(docker exec eslip-sync-worker printenv SOURCE_DB_PASSWORD)"
export MYSQL_PWD

"$source_sql_client" --protocol=TCP --connect-timeout=5 \
  --host="$source_db_host" --port="$source_db_port" \
  --user="$source_db_user" --database="$source_db_name" --batch <<'SQL'
SET SESSION max_statement_time = 5;
START TRANSACTION READ ONLY;
SELECT VERSION() AS source_version, DATABASE() AS source_database,
       @@session.time_zone AS client_session_timezone,
       @@global.time_zone AS global_timezone,
       @@system_time_zone AS system_timezone,
       NOW(6) AS source_local_clock,
       UTC_TIMESTAMP(6) AS source_utc_clock;
COMMIT;
SQL
unset MYSQL_PWD

review_pg_user="$(docker exec eslip-sync-worker printenv TARGET_DB_USER)"
PGPASSWORD="$(docker exec eslip-sync-worker printenv TARGET_DB_PASSWORD)"
export PGPASSWORD PGCONNECT_TIMEOUT=5
psql -X -w -h 127.0.0.1 -p 5432 \
  -U "$review_pg_user" -d lapnet_eslip_db \
  -v ON_ERROR_STOP=1 -P pager=off <<'SQL'
BEGIN READ ONLY;
SET LOCAL statement_timeout = '5s';
SET LOCAL lock_timeout = '1s';

SELECT c.id AS configuration, c.expires_at,
       p.enabled AND c.expires_at > clock_timestamp() AS scope_active
FROM fraud_ingest.configurations c
JOIN fraud_ingest.principals p ON p.configuration = c.id
WHERE p.login = 'lmps_observer' AND c.consumer = p.login;

WITH latest AS MATERIALIZED (
  SELECT event_id, observed_at, payload
  FROM fraud_core.transfer_outbox
  ORDER BY event_id DESC LIMIT 1000
), scope AS (
  SELECT c.members
  FROM fraud_ingest.configurations c
  JOIN fraud_ingest.principals p ON p.configuration = c.id
  WHERE p.login = 'lmps_observer' AND c.consumer = p.login AND p.enabled
    AND c.expires_at > transaction_timestamp()
)
SELECT e.payload->>'frommember' AS from_member,
       e.payload->>'tomember' AS to_member,
       CASE
         WHEN e.payload->>'result' IS NULL THEN '(NULL)'
         WHEN e.payload->>'result' = '' THEN '(EMPTY)'
         WHEN e.payload->>'result' IN
           ('OK','ERROR','PENDING','4001','4300','4400','4404','4500',
            '4750','4760','4930','4913','4800','4504','4505','4600','7777','8888')
           THEN e.payload->>'result'
         ELSE '(OTHER)'
       END AS result_bucket,
       CASE e.payload->>'shouldrevert'
         WHEN '0' THEN '0' WHEN '1' THEN '1'
         ELSE CASE WHEN e.payload->>'shouldrevert' IS NULL
           THEN '(NULL)' ELSE '(OTHER)' END
       END AS revert_bucket,
       COALESCE(e.payload->>'responsetime','') <> '' AS has_response_field,
       count(*) AS events
FROM latest e CROSS JOIN scope s
WHERE e.observed_at >= transaction_timestamp() - interval '1 hour'
  AND (e.payload->>'frommember') COLLATE "C" = ANY(s.members)
  AND (e.payload->>'tomember') COLLATE "C" = ANY(s.members)
GROUP BY 1,2,3,4,5
ORDER BY events DESC,1,2,3,4
LIMIT 50;
COMMIT;
SQL
unset PGPASSWORD
