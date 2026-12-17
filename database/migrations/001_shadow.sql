BEGIN;
CREATE SCHEMA sandbox;
CREATE TABLE sandbox.replay_decisions (
    batch_id text NOT NULL,
    reference text NOT NULL CHECK (reference LIKE 'SIM-%'),
    observed_at timestamptz NOT NULL,
    amount_lak bigint NOT NULL CHECK (amount_lak > 0),
    score smallint NOT NULL CHECK (score BETWEEN 0 AND 100),
    would_action text NOT NULL CHECK (would_action IN ('ALLOW', 'MONITOR', 'BLOCK')),
    PRIMARY KEY (batch_id, reference)
);
COMMIT;
