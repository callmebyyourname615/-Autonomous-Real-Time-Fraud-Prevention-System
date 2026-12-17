-- Synthetic feasibility storage only; this is not the approved production schema.
BEGIN;
CREATE TABLE sandbox.mock_requests (
    request_id text PRIMARY KEY,
    member text NOT NULL CHECK (member LIKE 'SIM-%'),
    service text NOT NULL CHECK (service = 'SIM-TRANSFER'),
    idempotency_key text NOT NULL CHECK (idempotency_key LIKE 'SIM-%'),
    fingerprint text NOT NULL CHECK (fingerprint ~ '^[0-9a-f]{64}$'),
    sender text NOT NULL CHECK (sender LIKE 'SIM-%'),
    currency text NOT NULL CHECK (currency = 'LAK'),
    observed_at timestamptz NOT NULL,
    payload bytea NOT NULL CHECK (octet_length(payload) BETWEEN 1 AND 8192),
    signature bytea NOT NULL CHECK (octet_length(signature) BETWEEN 128 AND 1024),
    action text NOT NULL CHECK (action IN ('ALLOW', 'MONITOR', 'BLOCK')),
    state text NOT NULL CHECK (state IN ('READY', 'BLOCKED', 'SENDING', 'SUCCESS', 'FAILED', 'UNKNOWN')),
    decision jsonb NOT NULL,
    UNIQUE (member, service, idempotency_key),
    CHECK ((action = 'BLOCK' AND state = 'BLOCKED') OR (action <> 'BLOCK' AND state <> 'BLOCKED'))
);
CREATE INDEX mock_attempt_window ON sandbox.mock_requests (member, sender, currency, observed_at);
CREATE TABLE sandbox.mock_events (
    event_id text PRIMARY KEY,
    request_id text NOT NULL REFERENCES sandbox.mock_requests(request_id),
    kind text NOT NULL CHECK (kind IN ('DECISION', 'OUTCOME')),
    state text NOT NULL,
    known_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE sandbox.mock_outbox (
    event_id text PRIMARY KEY REFERENCES sandbox.mock_events(event_id),
    published_at timestamptz,
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0)
);
COMMIT;
