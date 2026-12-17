-- Fresh synthetic clusters only. Role provisioning needs a privileged bootstrap identity.
BEGIN;
CREATE ROLE lmps_sandbox_migrator NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE lmps_sandbox_writer NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE lmps_sandbox_publisher NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE lmps_sandbox_sink NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE lmps_sandbox_trainer NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE lmps_sandbox_analyst NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE lmps_sandbox_member_a NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE lmps_sandbox_member_b NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;

DO $$ BEGIN
    EXECUTE format('REVOKE ALL ON DATABASE %I FROM PUBLIC', current_database());
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO lmps_sandbox_migrator,
        lmps_sandbox_writer,lmps_sandbox_publisher,lmps_sandbox_sink,lmps_sandbox_trainer,
        lmps_sandbox_analyst,lmps_sandbox_member_a,lmps_sandbox_member_b', current_database());
END $$;
REVOKE ALL ON SCHEMA sandbox FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA sandbox FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA sandbox FROM PUBLIC;
ALTER SCHEMA sandbox OWNER TO lmps_sandbox_migrator;
ALTER TABLE sandbox.replay_decisions OWNER TO lmps_sandbox_migrator;
ALTER TABLE sandbox.mock_requests OWNER TO lmps_sandbox_migrator;
ALTER TABLE sandbox.mock_events OWNER TO lmps_sandbox_migrator;
ALTER TABLE sandbox.mock_outbox OWNER TO lmps_sandbox_migrator;
ALTER TABLE sandbox.mock_notifications OWNER TO lmps_sandbox_migrator;
ALTER TABLE sandbox.mock_notification_reviews OWNER TO lmps_sandbox_migrator;

SET LOCAL ROLE lmps_sandbox_migrator;
ALTER DEFAULT PRIVILEGES IN SCHEMA sandbox REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
GRANT USAGE ON SCHEMA sandbox TO lmps_sandbox_writer,lmps_sandbox_publisher,
    lmps_sandbox_sink,lmps_sandbox_trainer,lmps_sandbox_analyst,
    lmps_sandbox_member_a,lmps_sandbox_member_b;

GRANT SELECT,INSERT ON sandbox.mock_requests TO lmps_sandbox_writer;
GRANT UPDATE(state) ON sandbox.mock_requests TO lmps_sandbox_writer;
GRANT SELECT,INSERT ON sandbox.mock_events TO lmps_sandbox_writer;
GRANT SELECT ON sandbox.mock_outbox TO lmps_sandbox_writer;
GRANT INSERT(event_id) ON sandbox.mock_outbox TO lmps_sandbox_writer;

GRANT SELECT ON sandbox.mock_events,sandbox.mock_outbox TO lmps_sandbox_publisher;
GRANT UPDATE(published_at,attempts,next_attempt_at,lease_owner,lease_expires_at,
    quarantined_at,last_error_code) ON sandbox.mock_outbox TO lmps_sandbox_publisher;
GRANT SELECT(event_id) ON sandbox.mock_events TO lmps_sandbox_sink;
GRANT SELECT ON sandbox.mock_notifications TO lmps_sandbox_sink;
GRANT INSERT(consumer,event_id) ON sandbox.mock_notifications TO lmps_sandbox_sink;

-- Fixed member filters cannot be replaced by a caller-controlled session claim.
CREATE VIEW sandbox.member_a_decisions WITH (security_barrier=true) AS
    SELECT request_id,service,observed_at,action,state,
        (decision->>'score')::integer AS synthetic_score
    FROM sandbox.mock_requests WHERE member='SIM-BANK-A';
CREATE VIEW sandbox.member_b_decisions WITH (security_barrier=true) AS
    SELECT request_id,service,observed_at,action,state,
        (decision->>'score')::integer AS synthetic_score
    FROM sandbox.mock_requests WHERE member='SIM-BANK-B';
GRANT SELECT ON sandbox.member_a_decisions TO lmps_sandbox_member_a;
GRANT SELECT ON sandbox.member_b_decisions TO lmps_sandbox_member_b;

CREATE VIEW sandbox.training_observations WITH (security_barrier=true) AS
    SELECT observed_at,currency,(decision->>'attempts5m')::integer AS attempts_5m,
        (decision->>'score')::integer AS synthetic_score
    FROM sandbox.mock_requests;
GRANT SELECT ON sandbox.training_observations TO lmps_sandbox_trainer;
CREATE VIEW sandbox.decision_totals WITH (security_barrier=true) AS
    SELECT (observed_at AT TIME ZONE 'Asia/Vientiane')::date AS decision_business_date,
        action,state,count(*) AS decisions
    FROM sandbox.mock_requests GROUP BY 1,2,3;
GRANT SELECT ON sandbox.decision_totals TO lmps_sandbox_analyst;
COMMIT;
