-- Routing/explanation metadata only; publisher cannot read signed payment bodies or accounts.
BEGIN;
SET LOCAL ROLE lmps_sandbox_migrator;
CREATE VIEW sandbox.case_notice_context WITH(security_barrier=true) AS
 SELECT e.event_id,r.member,r.action,
        COALESCE(NULLIF(r.decision->>'wouldAction',''),r.action) AS would_action
 FROM sandbox.mock_events e JOIN sandbox.mock_requests r USING(request_id);
GRANT SELECT ON sandbox.case_notice_context TO lmps_sandbox_publisher;
COMMIT;
