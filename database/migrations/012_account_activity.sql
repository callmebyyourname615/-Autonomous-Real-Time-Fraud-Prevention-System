-- Synthetic account snapshots serialize retained attempts and financial state changes.
BEGIN;
SET LOCAL ROLE lmps_sandbox_migrator;
CREATE INDEX mock_unresolved_account ON sandbox.mock_requests(member,sender,currency,observed_at,request_id)
 WHERE state IN ('READY','SENDING','UNKNOWN');
CREATE FUNCTION sandbox.serialize_account_activity() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,sandbox AS $$
DECLARE scope text;
BEGIN
 IF TG_OP='UPDATE' AND NEW.state IS NOT DISTINCT FROM OLD.state THEN RETURN NEW; END IF;
 -- Match the existing compact JSON account key for the supported ASCII synthetic identifiers.
 scope:=format('["account",%s,%s,%s]',to_json(NEW.member),to_json(NEW.sender),to_json(NEW.currency));
 PERFORM pg_advisory_xact_lock(hashtextextended(scope,0));
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION sandbox.serialize_account_activity() FROM PUBLIC;
CREATE TRIGGER serialize_account_activity BEFORE INSERT OR UPDATE OF state ON sandbox.mock_requests
 FOR EACH ROW EXECUTE FUNCTION sandbox.serialize_account_activity();
COMMIT;
