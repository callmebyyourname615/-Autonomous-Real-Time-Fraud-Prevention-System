-- Scoped synthetic recovery reads; no financial state is changed at startup.
BEGIN;
SET LOCAL ROLE lmps_sandbox_migrator;
CREATE INDEX mock_recovery ON sandbox.mock_requests(member,state,observed_at,request_id);
COMMIT;
