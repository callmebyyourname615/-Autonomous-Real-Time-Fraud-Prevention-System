-- Signed synthetic reconciliation evidence; never apply to a shared database.
BEGIN;
CREATE ROLE lmps_sandbox_reconciler NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
DO $$ BEGIN
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO lmps_sandbox_reconciler', current_database());
END $$;
GRANT USAGE ON SCHEMA sandbox TO lmps_sandbox_reconciler;
SET LOCAL ROLE lmps_sandbox_migrator;
CREATE TABLE sandbox.mock_reconciliations (
    actor text NOT NULL CHECK (actor LIKE 'SIM-%'),
    evidence_id text NOT NULL CHECK (evidence_id LIKE 'SIM-%'),
    member text NOT NULL CHECK (member LIKE 'SIM-%'),
    request_id text NOT NULL REFERENCES sandbox.mock_requests(request_id),
    event_id text NOT NULL UNIQUE REFERENCES sandbox.mock_events(event_id),
    state text NOT NULL CHECK (state IN ('SUCCESS','FAILED')),
    reported_at timestamptz NOT NULL,
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    fingerprint text NOT NULL CHECK (fingerprint ~ '^[0-9a-f]{64}$'),
    payload bytea NOT NULL CHECK (octet_length(payload) BETWEEN 1 AND 8192),
    signature bytea NOT NULL CHECK (octet_length(signature) BETWEEN 256 AND 1024),
    PRIMARY KEY(actor,evidence_id)
);
GRANT SELECT(request_id,member,state,observed_at) ON sandbox.mock_requests TO lmps_sandbox_reconciler;
GRANT UPDATE(state) ON sandbox.mock_requests TO lmps_sandbox_reconciler;
GRANT INSERT ON sandbox.mock_events TO lmps_sandbox_reconciler;
GRANT INSERT(event_id) ON sandbox.mock_outbox TO lmps_sandbox_reconciler;
GRANT SELECT,INSERT ON sandbox.mock_reconciliations TO lmps_sandbox_reconciler;
COMMIT;
