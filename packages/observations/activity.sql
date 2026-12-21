-- First-preparation activity counts, never successful payments or canonical-account features.
CREATE TABLE fraud_processing.activity_migrations (
 version integer PRIMARY KEY CHECK(version=1),sha256 text NOT NULL CHECK(sha256 ~ '^[0-9a-f]{64}$'),
 applied_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE fraud_processing.activity_captures (
 consumer name NOT NULL,configuration text NOT NULL REFERENCES fraud_ingest.configurations(id),
 started_at timestamptz NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(consumer,configuration)
);
CREATE TRIGGER immutable_activity_capture BEFORE UPDATE OR DELETE ON fraud_processing.activity_captures
 FOR EACH ROW EXECUTE FUNCTION fraud_ingest.immutable_record();
CREATE TABLE fraud_processing.activity_minutes (
 minute_at timestamptz NOT NULL CHECK(isfinite(minute_at) AND minute_at=date_trunc('minute',minute_at AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'),
 consumer name NOT NULL,configuration text NOT NULL,from_member text COLLATE "C" NOT NULL,to_member text COLLATE "C" NOT NULL,
 source_records bigint NOT NULL CHECK(source_records>0),
 PRIMARY KEY(minute_at,consumer,configuration,from_member,to_member),
 FOREIGN KEY(consumer,configuration) REFERENCES fraud_processing.activity_captures(consumer,configuration)
) PARTITION BY RANGE(minute_at);

CREATE FUNCTION fraud_processing.guard_activity_minute() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'ACTIVITY_BUCKET_RETAINED'; END IF;
 IF ROW(NEW.minute_at,NEW.consumer,NEW.configuration,NEW.from_member,NEW.to_member)
  IS DISTINCT FROM ROW(OLD.minute_at,OLD.consumer,OLD.configuration,OLD.from_member,OLD.to_member)
  OR NEW.source_records<>OLD.source_records+1 THEN RAISE EXCEPTION 'INVALID_ACTIVITY_INCREMENT'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER guard_activity_minute BEFORE UPDATE OR DELETE ON fraud_processing.activity_minutes
 FOR EACH ROW EXECUTE FUNCTION fraud_processing.guard_activity_minute();

CREATE FUNCTION fraud_processing.ensure_activity_partition(p_at timestamptz) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET timezone='UTC' AS $$
DECLARE start_at timestamptz;child text;
BEGIN
 IF p_at IS NULL OR NOT isfinite(p_at) THEN RAISE EXCEPTION 'INVALID_ACTIVITY_PARTITION'; END IF;
 start_at:=date_trunc('day',p_at);child:='activity_'||to_char(start_at,'YYYY_MM_DD');
 IF to_regclass(format('fraud_processing.%I',child)) IS NOT NULL THEN RETURN; END IF;
 PERFORM pg_advisory_xact_lock(15704001);
 IF to_regclass(format('fraud_processing.%I',child)) IS NULL THEN
  EXECUTE format('CREATE TABLE fraud_processing.%I PARTITION OF fraud_processing.activity_minutes FOR VALUES FROM (%L) TO (%L)',
   child,start_at,start_at+interval '1 day');
  EXECUTE format('REVOKE ALL ON fraud_processing.%I FROM PUBLIC',child);
 END IF;
END $$;

CREATE FUNCTION fraud_processing.capture_activity() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET timezone='UTC' AS $$
DECLARE c fraud_ingest.configurations;i fraud_ingest.identity_observations;started timestamptz;
BEGIN
 IF NEW.consumer IS DISTINCT FROM session_user THEN RAISE EXCEPTION 'ACTIVITY_CONSUMER_MISMATCH'; END IF;
 SELECT v.* INTO STRICT c FROM fraud_ingest.configurations v JOIN fraud_ingest.principals p ON p.configuration=v.id
 WHERE p.login=NEW.consumer AND v.consumer=NEW.consumer AND p.enabled AND v.expires_at>clock_timestamp();
 SELECT started_at INTO started FROM fraud_processing.activity_captures WHERE consumer=NEW.consumer AND configuration=c.id;
 -- No retroactive coverage: a new approval needs its own explicit capture activation.
 IF started IS NULL THEN RETURN NEW; END IF;
 SELECT * INTO STRICT i FROM fraud_ingest.identity_observations
 WHERE observed_at=NEW.first_receipt_at AND event_id=NEW.first_receipt_event;
 IF NOT(i.from_member=ANY(c.members) AND i.to_member=ANY(c.members)) OR NEW.first_recorded_at<started
 THEN RAISE EXCEPTION 'ACTIVITY_SCOPE_OR_CLOCK_UNAVAILABLE'; END IF;
 PERFORM fraud_processing.ensure_activity_partition(NEW.first_recorded_at);
 INSERT INTO fraud_processing.activity_minutes(minute_at,consumer,configuration,from_member,to_member,source_records)
 VALUES(date_trunc('minute',NEW.first_recorded_at),NEW.consumer,c.id,i.from_member,i.to_member,1)
 ON CONFLICT(minute_at,consumer,configuration,from_member,to_member)
 DO UPDATE SET source_records=activity_minutes.source_records+1;
 RETURN NEW;
END $$;
-- source_keys already provides cross-day uniqueness; revisions and lost commit replies cannot increment again.
CREATE TRIGGER capture_source_activity AFTER INSERT ON fraud_processing.source_keys
 FOR EACH ROW EXECUTE FUNCTION fraud_processing.capture_activity();

CREATE FUNCTION fraud_processing.activity_status(p_witness text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE c fraud_ingest.configurations;normalization jsonb;guards boolean;started timestamptz;
BEGIN
 c:=fraud_processing.actor(p_witness);normalization:=fraud_processing.normalization_status(p_witness);
 SELECT started_at INTO started FROM fraud_processing.activity_captures WHERE consumer=c.consumer AND configuration=c.id;
 SELECT EXISTS(SELECT FROM pg_trigger WHERE tgrelid='fraud_processing.source_keys'::regclass AND tgname='capture_source_activity'
  AND tgfoid='fraud_processing.capture_activity()'::regprocedure AND tgenabled='O')
 AND EXISTS(SELECT FROM pg_trigger WHERE tgrelid='fraud_processing.activity_minutes'::regclass AND tgname='guard_activity_minute'
  AND tgfoid='fraud_processing.guard_activity_minute()'::regprocedure AND tgenabled='O')
 AND EXISTS(SELECT FROM pg_trigger WHERE tgrelid='fraud_processing.activity_captures'::regclass AND tgname='immutable_activity_capture'
  AND tgfoid='fraud_ingest.immutable_record()'::regprocedure AND tgenabled='O')
 AND NOT EXISTS(SELECT FROM pg_trigger t JOIN pg_class r ON r.oid=t.tgrelid JOIN pg_namespace n ON n.oid=r.relnamespace
  WHERE n.nspname='fraud_processing' AND t.tgname IN ('capture_source_activity','guard_activity_minute','immutable_activity_capture') AND t.tgenabled<>'O')
 INTO guards;
 RETURN jsonb_build_object('activityContract','lmps-member-activity-v1',
  'schemaSha256',(SELECT sha256 FROM fraud_processing.activity_migrations WHERE version=1),
  'schemaVersionSupported',(SELECT count(*)=1 AND max(version)=1 FROM fraud_processing.activity_migrations),
  'activityGuardsEnabled',guards,'captureStartedAt',started,
  'activityReady',guards AND started IS NOT NULL AND COALESCE((normalization->>'normalizationReady')::boolean,false),
  'countBasis','DISTINCT_DATABASE_SOURCE_KEY','timeBasis','FIRST_PREPARATION_UTC',
  'coverage','NEW_SOURCE_KEYS_AFTER_CAPTURE','normalization',normalization);
END $$;

CREATE FUNCTION fraud_processing.inspect_activity(p_witness text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp SET timezone='UTC' AS $$
DECLARE c fraud_ingest.configurations;runtime jsonb;window_end timestamptz:=date_trunc('minute',statement_timestamp());windows jsonb;
BEGIN
 c:=fraud_processing.actor(p_witness);runtime:=fraud_processing.activity_status(p_witness);
 IF NOT COALESCE((runtime->>'activityReady')::boolean,false) THEN RAISE EXCEPTION 'ACTIVITY_NOT_READY'; END IF;
 WITH buckets AS MATERIALIZED (
  SELECT minute_at,from_member,to_member,source_records FROM fraud_processing.activity_minutes
  WHERE minute_at>=window_end-interval '60 minutes' AND minute_at<window_end AND consumer=c.consumer AND configuration=c.id
   AND from_member=ANY(c.members) AND to_member=ANY(c.members)
 ), widths AS(SELECT unnest(ARRAY[1,5,60]) AS minutes), signals AS (
  SELECT w.minutes,m.member,
   COALESCE(sum(b.source_records) FILTER(WHERE b.from_member=m.member),0)::text AS outgoing,
   COALESCE(sum(b.source_records) FILTER(WHERE b.to_member=m.member),0)::text AS incoming
  FROM widths w CROSS JOIN unnest(c.members) m(member)
  LEFT JOIN buckets b ON b.minute_at>=window_end-make_interval(mins=>w.minutes) AND (b.from_member=m.member OR b.to_member=m.member)
  GROUP BY w.minutes,m.member
 )
 SELECT jsonb_agg(jsonb_build_object('minutes',w.minutes,'startUtc',window_end-make_interval(mins=>w.minutes),'endUtc',window_end,
  'captureCoversWindow',(runtime->>'captureStartedAt')::timestamptz<=window_end-make_interval(mins=>w.minutes),
  'sourceRecords',COALESCE((SELECT sum(b.source_records) FROM buckets b WHERE b.minute_at>=window_end-make_interval(mins=>w.minutes)),0)::text,
  'members',(SELECT jsonb_agg(jsonb_build_object('member',s.member,'outgoingSourceRecords',s.outgoing,'incomingSourceRecords',s.incoming) ORDER BY s.member COLLATE "C")
   FROM signals s WHERE s.minutes=w.minutes)) ORDER BY w.minutes) INTO windows FROM widths w;
 RETURN jsonb_build_object('runtime',runtime,'windowBasis','COMPLETED_UTC_MINUTES','windows',windows);
END $$;
REVOKE ALL ON fraud_processing.activity_migrations,fraud_processing.activity_captures,fraud_processing.activity_minutes FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION fraud_processing.guard_activity_minute(),fraud_processing.ensure_activity_partition(timestamptz),
 fraud_processing.capture_activity(),fraud_processing.activity_status(text),fraud_processing.inspect_activity(text) FROM PUBLIC;
COMMENT ON TABLE fraud_processing.activity_minutes IS
 'First prepared distinct database source keys only, grouped by exact member route and preparation UTC minute. No financial success, account identity, amount, economic-payment uniqueness or whole-history completeness. No automatic archive/drop.';
