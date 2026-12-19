-- Exact retained-attempt projections. No production bank source or identity mapping is implied.
BEGIN;
SET LOCAL ROLE lmps_sandbox_migrator;
CREATE TABLE sandbox.account_attempts (
 request_id text PRIMARY KEY REFERENCES sandbox.mock_requests(request_id),
 member text NOT NULL CHECK(member ~ '^SIM-[A-Z0-9_-]{1,60}$'),
 sender text NOT NULL CHECK(sender ~ '^SIM-[A-Z0-9_-]{1,60}$'),
 receiver text NOT NULL CHECK(receiver ~ '^SIM-[A-Z0-9_-]{1,60}$'),
 currency text NOT NULL CHECK(currency='LAK'),
 amount bigint NOT NULL CHECK(amount>0),
 observed_at timestamptz NOT NULL CHECK(isfinite(observed_at))
);
CREATE INDEX account_attempt_time ON sandbox.account_attempts(member,sender,currency,observed_at,request_id);
CREATE INDEX account_attempt_recipient ON sandbox.account_attempts(member,currency,receiver,observed_at);
CREATE TABLE sandbox.activity_seconds (
 member text NOT NULL,
 sender text NOT NULL,
 currency text NOT NULL,
 bucket timestamptz NOT NULL,
 receiver text NOT NULL,
 attempts bigint NOT NULL CHECK(attempts>0),
 amount numeric(50,0) NOT NULL CHECK(amount>0),
 last_seen timestamptz NOT NULL CHECK(isfinite(last_seen) AND last_seen>=bucket AND last_seen<bucket+interval '1 second'),
 PRIMARY KEY(member,sender,currency,bucket,receiver)
);
CREATE FUNCTION sandbox.project_account_attempt() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,sandbox AS $$
DECLARE p jsonb;
BEGIN
 p:=convert_from(NEW.payload,'UTF8')::jsonb;
 IF (p->>'member'=NEW.member AND p->>'sender'=NEW.sender AND p->>'currency'=NEW.currency
  AND p->>'receiver' ~ '^SIM-[A-Z0-9_-]{1,60}$' AND p->>'service'=NEW.service
  AND jsonb_typeof(p->'amountLak')='number' AND (p->>'amountLak')::bigint>0) IS NOT TRUE THEN
  RAISE EXCEPTION 'ACTIVITY_SOURCE_INVALID' USING ERRCODE='23514';
 END IF;
 INSERT INTO sandbox.account_attempts VALUES(NEW.request_id,NEW.member,NEW.sender,p->>'receiver',NEW.currency,
  (p->>'amountLak')::bigint,NEW.observed_at);
 RETURN NEW;
END $$;
CREATE FUNCTION sandbox.accumulate_activity_second() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,sandbox AS $$
BEGIN
 INSERT INTO sandbox.activity_seconds VALUES(NEW.member,NEW.sender,NEW.currency,date_trunc('second',NEW.observed_at),
  NEW.receiver,1,NEW.amount,NEW.observed_at)
 ON CONFLICT(member,sender,currency,bucket,receiver) DO UPDATE
 SET attempts=sandbox.activity_seconds.attempts+1,amount=sandbox.activity_seconds.amount+EXCLUDED.amount,
  last_seen=greatest(sandbox.activity_seconds.last_seen,EXCLUDED.last_seen);
 RETURN NEW;
END $$;
CREATE TRIGGER accumulate_activity_second AFTER INSERT ON sandbox.account_attempts
 FOR EACH ROW EXECUTE FUNCTION sandbox.accumulate_activity_second();
CREATE TRIGGER project_account_attempt AFTER INSERT ON sandbox.mock_requests
 FOR EACH ROW EXECUTE FUNCTION sandbox.project_account_attempt();
-- The source trigger's table lock fences concurrent inserts until this atomic backfill commits.
DO $$ BEGIN
 IF EXISTS(SELECT 1 FROM sandbox.mock_requests r WHERE
  ((convert_from(r.payload,'UTF8')::jsonb)->>'member'=r.member
   AND (convert_from(r.payload,'UTF8')::jsonb)->>'sender'=r.sender
   AND (convert_from(r.payload,'UTF8')::jsonb)->>'currency'=r.currency
   AND (convert_from(r.payload,'UTF8')::jsonb)->>'service'=r.service
   AND jsonb_typeof((convert_from(r.payload,'UTF8')::jsonb)->'amountLak')='number') IS NOT TRUE) THEN
  RAISE EXCEPTION 'ACTIVITY_BACKFILL_SOURCE_INVALID' USING ERRCODE='23514';
 END IF;
END $$;
INSERT INTO sandbox.account_attempts
 SELECT request_id,member,sender,convert_from(payload,'UTF8')::jsonb->>'receiver',currency,
  (convert_from(payload,'UTF8')::jsonb->>'amountLak')::bigint,observed_at FROM sandbox.mock_requests;
CREATE FUNCTION sandbox.immutable_account_attempt() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN RAISE EXCEPTION 'ACTIVITY_SOURCE_IMMUTABLE' USING ERRCODE='42501'; END $$;
CREATE TRIGGER immutable_account_attempt BEFORE UPDATE OR DELETE ON sandbox.account_attempts
 FOR EACH ROW EXECUTE FUNCTION sandbox.immutable_account_attempt();
REVOKE ALL ON FUNCTION sandbox.project_account_attempt(),sandbox.accumulate_activity_second(),
 sandbox.immutable_account_attempt() FROM PUBLIC;
GRANT SELECT ON sandbox.account_attempts,sandbox.activity_seconds TO lmps_sandbox_writer;
COMMIT;
