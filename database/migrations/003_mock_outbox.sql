-- Isolated worker proof only; no external notification destination exists.
BEGIN;
ALTER TABLE sandbox.mock_outbox
    ADD COLUMN next_attempt_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    ADD COLUMN lease_owner text,
    ADD COLUMN lease_expires_at timestamptz,
    ADD COLUMN quarantined_at timestamptz,
    ADD COLUMN last_error_code text,
    ADD CONSTRAINT mock_outbox_lease_pair CHECK ((lease_owner IS NULL) = (lease_expires_at IS NULL));
CREATE INDEX mock_outbox_ready ON sandbox.mock_outbox (next_attempt_at)
    WHERE published_at IS NULL AND quarantined_at IS NULL;
CREATE TABLE sandbox.mock_notifications (
    consumer text NOT NULL CHECK (consumer LIKE 'SIM-%'),
    event_id text NOT NULL REFERENCES sandbox.mock_events(event_id),
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (consumer, event_id)
);
CREATE TABLE sandbox.mock_notification_reviews (
    review_id text PRIMARY KEY,
    event_id text NOT NULL REFERENCES sandbox.mock_events(event_id),
    reviewer text NOT NULL CHECK (reviewer LIKE 'SIM-%'),
    reason text NOT NULL CHECK (length(reason) BETWEEN 8 AND 256),
    reviewed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
COMMIT;
