BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- Add to the shared ESlip projection; never recreate it or its partitions.
ALTER TABLE transfer
    ADD COLUMN IF NOT EXISTS shouldrevert_code INTEGER,
    ADD COLUMN IF NOT EXISTS originalreference VARCHAR(200),
    ADD COLUMN IF NOT EXISTS txtype VARCHAR(200),
    ADD COLUMN IF NOT EXISTS qrtype VARCHAR(100),
    ADD COLUMN IF NOT EXISTS fromchannel VARCHAR(100),
    ADD COLUMN IF NOT EXISTS receipt VARCHAR(100),
    ADD COLUMN IF NOT EXISTS isreconciled BOOLEAN,
    ADD COLUMN IF NOT EXISTS issettled BOOLEAN,
    ADD COLUMN IF NOT EXISTS settletime TIMESTAMP WITHOUT TIME ZONE;
ALTER TABLE transfer_sync_staging
    ADD COLUMN IF NOT EXISTS shouldrevert_code INTEGER,
    ADD COLUMN IF NOT EXISTS originalreference VARCHAR(200),
    ADD COLUMN IF NOT EXISTS txtype VARCHAR(200),
    ADD COLUMN IF NOT EXISTS qrtype VARCHAR(100),
    ADD COLUMN IF NOT EXISTS fromchannel VARCHAR(100),
    ADD COLUMN IF NOT EXISTS receipt VARCHAR(100),
    ADD COLUMN IF NOT EXISTS isreconciled BOOLEAN,
    ADD COLUMN IF NOT EXISTS issettled BOOLEAN,
    ADD COLUMN IF NOT EXISTS settletime TIMESTAMP WITHOUT TIME ZONE;

CREATE SCHEMA IF NOT EXISTS fraud_core;
REVOKE ALL ON SCHEMA fraud_core FROM PUBLIC;
CREATE TABLE fraud_core.schema_migrations (
    version integer PRIMARY KEY,
    sha256 text NOT NULL CHECK(sha256 ~ '^[0-9a-f]{64}$'),
    applied_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE fraud_core.worker_runtime (
    component text PRIMARY KEY CHECK(component IN ('ingestion','pending')),
    release_id text NOT NULL,
    state text NOT NULL CHECK(state IN ('STARTING','READY','WAITING_LOCK','DEGRADED','STOPPED')),
    observed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    last_success_at timestamptz,
    last_source_id bigint NOT NULL DEFAULT 0,
    error_code text NOT NULL DEFAULT ''
);
-- No foreign key to transfer: an ESlip archive operation must not delete fraud evidence.
CREATE TABLE IF NOT EXISTS fraud_core.transfer_outbox (
    event_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    source_id BIGINT NOT NULL,
    source_txtime TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    observed_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    payload JSONB NOT NULL CHECK (jsonb_typeof(payload)='object'),
    available_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 5),
    lease_token UUID,
    lease_until TIMESTAMPTZ,
    claimed_by NAME,
    processed_at TIMESTAMPTZ,
    quarantined_at TIMESTAMPTZ,
    last_error_code VARCHAR(64)
);
CREATE INDEX IF NOT EXISTS transfer_outbox_due ON fraud_core.transfer_outbox(available_at,event_id)
    WHERE processed_at IS NULL AND quarantined_at IS NULL;
CREATE INDEX IF NOT EXISTS transfer_outbox_source ON fraud_core.transfer_outbox(source_id,source_txtime,event_id);
CREATE TABLE IF NOT EXISTS fraud_core.reconcile_cursor (
    name TEXT PRIMARY KEY CHECK (name IN ('recent','history')),
    scope_start TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    window_start TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    window_end TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    after_time TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    after_id BIGINT NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    CHECK (window_start<=window_end AND after_time>=window_start AND after_time<=window_end)
);

CREATE TABLE IF NOT EXISTS fraud_core.source_heads (
    source_id BIGINT NOT NULL,
    source_txtime TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    source_requesttime TIMESTAMP WITHOUT TIME ZONE,
    fingerprint BYTEA,
    observed_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY(source_id,source_txtime),
    CHECK(fingerprint IS NULL OR octet_length(fingerprint)=32)
);
CREATE OR REPLACE FUNCTION fraud_core.record_observation(id bigint, tx_time timestamp, data jsonb) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,fraud_core AS $$
DECLARE current_hash bytea; prior_request timestamp; next_request timestamp;
BEGIN
    IF id IS NULL OR id<=0 OR tx_time IS NULL OR data IS NULL OR jsonb_typeof(data)<>'object'
       OR data->>'schemaVersion' IS DISTINCT FROM 'lmps-transfer-observation-v1'
       OR data->>'sourceId' IS DISTINCT FROM id::text
       OR (data->>'txtime')::timestamp IS DISTINCT FROM tx_time THEN
        RAISE EXCEPTION 'INVALID_LMPS_OBSERVATION';
    END IF;
    next_request:=(data->>'requesttime')::timestamp;
    INSERT INTO fraud_core.source_heads(source_id,source_txtime) VALUES(id,tx_time) ON CONFLICT DO NOTHING;
    SELECT fingerprint,source_requesttime INTO current_hash,prior_request FROM fraud_core.source_heads
      WHERE source_id=id AND source_txtime=tx_time FOR UPDATE;
    IF prior_request IS NOT NULL AND next_request IS NOT NULL AND prior_request<>next_request THEN
        RAISE EXCEPTION 'LMPS_SOURCE_IDENTITY_CONFLICT';
    END IF;
    IF current_hash IS DISTINCT FROM sha256(convert_to((data-'operation')::text,'UTF8')) THEN
        UPDATE fraud_core.source_heads SET fingerprint=sha256(convert_to((data-'operation')::text,'UTF8')),
            source_requesttime=COALESCE(next_request,prior_request),observed_at=clock_timestamp()
          WHERE source_id=id AND source_txtime=tx_time;
        INSERT INTO fraud_core.transfer_outbox(source_id,source_txtime,payload) VALUES(id,tx_time,data);
    END IF;
END $$;

CREATE OR REPLACE FUNCTION fraud_core.capture_transfer() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,fraud_core AS $$
DECLARE data jsonb;
BEGIN
    data:=jsonb_build_object('schemaVersion','lmps-transfer-observation-v1','operation',TG_OP,
        'sourceId',NEW.id,'txtime',NEW.txtime,'requesttime',NEW.requesttime,
        'reference',NEW.reference,'frommember',NEW.frommember,'fromaccount',NEW.fromaccount,
        'tomember',NEW.tomember,'totype',NEW.totype,'toaccount',NEW.toaccount,
        'amount',NEW.amount::text,'ccy',NEW.ccy,'fee',NEW.fee::text,
        'result',NEW.result,'responsetime',NEW.responsetime,'shouldrevert',NEW.shouldrevert_code,
        'originalreference',NEW.originalreference,'txtype',NEW.txtype,'qrtype',NEW.qrtype,
        'fromchannel',NEW.fromchannel,'receipt',NEW.receipt,'isreconciled',NEW.isreconciled,
        'issettled',NEW.issettled,'settletime',NEW.settletime);
    PERFORM fraud_core.record_observation(NEW.id,NEW.txtime,data);
    RETURN NEW;
END $$;
CREATE OR REPLACE FUNCTION fraud_core.guard_transfer_identity() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE archived boolean;
BEGIN
    IF to_regclass(format('%I.transfer_archive_objects',TG_TABLE_SCHEMA)) IS NOT NULL THEN
        EXECUTE format('SELECT EXISTS(SELECT FROM %I.transfer_archive_objects WHERE partition_name=$1 AND status IN (''archived'',''dropped''))',TG_TABLE_SCHEMA)
          INTO archived USING 'transfer_'||to_char(NEW.txtime,'YYYY_MM_DD');
        IF archived THEN RAISE EXCEPTION 'ESLIP_ARCHIVE_RECHECK_REQUIRED'; END IF;
    END IF;
    IF TG_OP='UPDATE' AND OLD.requesttime IS NOT NULL AND NEW.requesttime IS NOT NULL AND OLD.requesttime<>NEW.requesttime THEN
        RAISE EXCEPTION 'LMPS_SOURCE_IDENTITY_CONFLICT';
    END IF;
    RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS fraud_core_identity ON transfer;
CREATE TRIGGER fraud_core_identity BEFORE INSERT OR UPDATE ON transfer FOR EACH ROW EXECUTE FUNCTION fraud_core.guard_transfer_identity();

-- Reapplying this migration under the table lock does not create a capture gap.
DROP TRIGGER IF EXISTS fraud_core_capture ON transfer;
CREATE TRIGGER fraud_core_capture AFTER INSERT OR UPDATE ON transfer
    FOR EACH ROW EXECUTE FUNCTION fraud_core.capture_transfer();

CREATE OR REPLACE FUNCTION fraud_core.guard_outbox_snapshot() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF ROW(NEW.event_id,NEW.source_id,NEW.source_txtime,NEW.observed_at,NEW.payload)
       IS DISTINCT FROM ROW(OLD.event_id,OLD.source_id,OLD.source_txtime,OLD.observed_at,OLD.payload) THEN
        RAISE EXCEPTION 'IMMUTABLE_LMPS_OBSERVATION';
    END IF;
    RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS immutable_source_snapshot ON fraud_core.transfer_outbox;
CREATE TRIGGER immutable_source_snapshot BEFORE UPDATE ON fraud_core.transfer_outbox
    FOR EACH ROW EXECUTE FUNCTION fraud_core.guard_outbox_snapshot();

CREATE OR REPLACE FUNCTION fraud_core.claim_changes(batch_size integer, token uuid, lease_seconds integer)
RETURNS SETOF fraud_core.transfer_outbox
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,fraud_core AS $$
BEGIN
    IF batch_size IS NULL OR lease_seconds IS NULL OR batch_size NOT BETWEEN 1 AND 500 OR token IS NULL OR lease_seconds NOT BETWEEN 10 AND 300 THEN
        RAISE EXCEPTION 'INVALID_FRAUD_CLAIM';
    END IF;
    UPDATE fraud_core.transfer_outbox SET quarantined_at=clock_timestamp(),last_error_code='RETRY_LIMIT'
    WHERE event_id IN (SELECT event_id FROM fraud_core.transfer_outbox
        WHERE processed_at IS NULL AND quarantined_at IS NULL AND attempts=5
          AND (lease_until IS NULL OR lease_until<=clock_timestamp())
        ORDER BY event_id LIMIT batch_size FOR UPDATE SKIP LOCKED);
    RETURN QUERY WITH due AS (
        SELECT event_id FROM fraud_core.transfer_outbox
        WHERE processed_at IS NULL AND quarantined_at IS NULL AND attempts<5
          AND available_at<=clock_timestamp() AND (lease_until IS NULL OR lease_until<=clock_timestamp())
        ORDER BY event_id LIMIT batch_size FOR UPDATE SKIP LOCKED
    ) UPDATE fraud_core.transfer_outbox e SET attempts=e.attempts+1,lease_token=token,
        lease_until=clock_timestamp()+make_interval(secs=>lease_seconds),claimed_by=session_user
      FROM due WHERE e.event_id=due.event_id RETURNING e.*;
END $$;
CREATE OR REPLACE FUNCTION fraud_core.ack_change(id bigint, token uuid) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,fraud_core AS $$
    WITH done AS (UPDATE fraud_core.transfer_outbox SET processed_at=COALESCE(processed_at,clock_timestamp())
      WHERE event_id=id AND lease_token=token AND claimed_by=session_user
        AND quarantined_at IS NULL AND (processed_at IS NOT NULL OR lease_until>clock_timestamp()) RETURNING 1)
    SELECT EXISTS(SELECT FROM done);
$$;
CREATE OR REPLACE FUNCTION fraud_core.retry_change(id bigint, token uuid, error_code text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,fraud_core AS $$
DECLARE changed integer;
BEGIN
    IF error_code IS NULL OR error_code !~ '^[A-Z0-9_]{1,64}$' THEN RAISE EXCEPTION 'INVALID_FRAUD_ERROR_CODE'; END IF;
    UPDATE fraud_core.transfer_outbox SET lease_until=NULL,lease_token=NULL,
        available_at=clock_timestamp()+make_interval(secs=>LEAST(300,2^attempts)::integer),
        quarantined_at=CASE WHEN attempts>=5 THEN clock_timestamp() ELSE NULL END,last_error_code=error_code
      WHERE event_id=id AND lease_token=token AND claimed_by=session_user
        AND processed_at IS NULL AND quarantined_at IS NULL AND lease_until>clock_timestamp();
    GET DIAGNOSTICS changed=ROW_COUNT;
    RETURN changed=1;
END $$;
REVOKE ALL ON fraud_core.transfer_outbox,fraud_core.source_heads,fraud_core.reconcile_cursor,
    fraud_core.schema_migrations,fraud_core.worker_runtime FROM PUBLIC;
REVOKE ALL ON SEQUENCE fraud_core.transfer_outbox_event_id_seq FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION fraud_core.record_observation(bigint,timestamp,jsonb),
    fraud_core.capture_transfer(),fraud_core.guard_transfer_identity(),fraud_core.guard_outbox_snapshot(),
    fraud_core.claim_changes(integer,uuid,integer),fraud_core.ack_change(bigint,uuid),
    fraud_core.retry_change(bigint,uuid,text) FROM PUBLIC;
COMMENT ON TABLE fraud_core.transfer_outbox IS
    'Private immutable source observations plus delivery state; not payment instructions or verified fraud labels. No automatic purge.';
COMMIT;
