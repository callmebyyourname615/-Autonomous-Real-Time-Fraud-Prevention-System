-- Isolated P03.03.1 experiment only. This file is never a startup migration.
BEGIN;
CREATE SCHEMA partition_lab;
CREATE TABLE partition_lab.request_registry (
    request_id text PRIMARY KEY CHECK (request_id LIKE 'SIM-%'),
    member text NOT NULL CHECK (member LIKE 'SIM-%'),
    service text NOT NULL CHECK (service='SIM-TRANSFER'),
    idempotency_key text NOT NULL CHECK (idempotency_key LIKE 'SIM-%'),
    decided_at timestamptz NOT NULL,
    decision_id text NOT NULL CHECK (decision_id LIKE 'SIM-%'),
    UNIQUE(member,service,idempotency_key),
    UNIQUE(request_id,decided_at,decision_id)
);
CREATE TABLE partition_lab.decisions (
    decided_at timestamptz NOT NULL,
    decision_id text NOT NULL,
    request_id text NOT NULL,
    action text NOT NULL CHECK (action IN ('ALLOW','MONITOR','BLOCK')),
    PRIMARY KEY(decided_at,decision_id),
    UNIQUE(request_id,decided_at,decision_id),
    FOREIGN KEY(request_id,decided_at,decision_id)
        REFERENCES partition_lab.request_registry(request_id,decided_at,decision_id)
) PARTITION BY RANGE(decided_at);
CREATE TABLE partition_lab.decisions_20261217 PARTITION OF partition_lab.decisions
    FOR VALUES FROM ('2026-12-16T17:00:00Z') TO ('2026-12-17T17:00:00Z');
CREATE TABLE partition_lab.decisions_20261218 PARTITION OF partition_lab.decisions
    FOR VALUES FROM ('2026-12-17T17:00:00Z') TO ('2026-12-18T17:00:00Z');
ALTER TABLE partition_lab.request_registry ADD CONSTRAINT effective_decision
    FOREIGN KEY(request_id,decided_at,decision_id)
    REFERENCES partition_lab.decisions(request_id,decided_at,decision_id)
    DEFERRABLE INITIALLY DEFERRED;

CREATE TABLE partition_lab.event_registry (
    event_id text PRIMARY KEY CHECK (event_id LIKE 'SIM-%'),
    recorded_at timestamptz NOT NULL,
    request_id text NOT NULL REFERENCES partition_lab.request_registry(request_id),
    UNIQUE(recorded_at,event_id,request_id)
);
CREATE TABLE partition_lab.events (
    recorded_at timestamptz NOT NULL,
    event_id text NOT NULL,
    request_id text NOT NULL,
    decided_at timestamptz NOT NULL,
    decision_id text NOT NULL,
    kind text NOT NULL CHECK (kind IN ('DECISION','OUTCOME')),
    PRIMARY KEY(recorded_at,event_id),
    UNIQUE(recorded_at,event_id,request_id),
    FOREIGN KEY(recorded_at,event_id,request_id)
        REFERENCES partition_lab.event_registry(recorded_at,event_id,request_id),
    FOREIGN KEY(request_id,decided_at,decision_id)
        REFERENCES partition_lab.decisions(request_id,decided_at,decision_id)
) PARTITION BY RANGE(recorded_at);
CREATE TABLE partition_lab.events_20261217 PARTITION OF partition_lab.events
    FOR VALUES FROM ('2026-12-16T17:00:00Z') TO ('2026-12-17T17:00:00Z');
CREATE TABLE partition_lab.events_20261218 PARTITION OF partition_lab.events
    FOR VALUES FROM ('2026-12-17T17:00:00Z') TO ('2026-12-18T17:00:00Z');
ALTER TABLE partition_lab.event_registry ADD CONSTRAINT registered_event
    FOREIGN KEY(recorded_at,event_id,request_id)
    REFERENCES partition_lab.events(recorded_at,event_id,request_id)
    DEFERRABLE INITIALLY DEFERRED;
COMMIT;
