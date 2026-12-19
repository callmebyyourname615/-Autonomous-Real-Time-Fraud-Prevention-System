-- Durable synthetic stops; these identities cannot change payment state or policy mode.
BEGIN;
CREATE ROLE lmps_dispatch_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE lmps_dispatch_client NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE SCHEMA dispatch_control AUTHORIZATION lmps_dispatch_owner;
REVOKE ALL ON SCHEMA dispatch_control FROM PUBLIC;
GRANT USAGE ON SCHEMA dispatch_control TO lmps_dispatch_client,lmps_sandbox_writer;
DO $$ BEGIN
 EXECUTE format('GRANT CONNECT ON DATABASE %I TO lmps_dispatch_client',current_database());
END $$;
SET LOCAL ROLE lmps_dispatch_owner;
ALTER DEFAULT PRIVILEGES IN SCHEMA dispatch_control REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

CREATE TABLE dispatch_control.principals (
 login name PRIMARY KEY,
 actor text NOT NULL UNIQUE CHECK(actor ~ '^SIM-[A-Z0-9_-]{1,60}$'),
 members text[] NOT NULL CHECK(cardinality(members) BETWEEN 1 AND 100 AND array_position(members,NULL) IS NULL),
 permissions text[] NOT NULL CHECK(cardinality(permissions) BETWEEN 1 AND 3
  AND permissions <@ ARRAY['PAUSE','RESUME','READ'] AND array_position(permissions,NULL) IS NULL),
 expires_at timestamptz NOT NULL CHECK(isfinite(expires_at)),
 enabled boolean NOT NULL DEFAULT true
);
CREATE FUNCTION dispatch_control.actor() RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,dispatch_control AS $$
DECLARE a dispatch_control.principals;
BEGIN
 IF current_setting('transaction_isolation')<>'read committed' OR EXISTS(
  SELECT 1 FROM pg_roles WHERE rolname=session_user AND
   (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls))
  OR NOT pg_has_role(session_user,'lmps_dispatch_client','MEMBER') OR EXISTS(
   SELECT 1 FROM pg_roles r WHERE r.rolname NOT IN (session_user,'lmps_dispatch_client')
    AND pg_has_role(session_user,r.oid,'MEMBER')) THEN
  RAISE EXCEPTION 'DISPATCH_ACCESS_DENIED' USING ERRCODE='42501';
 END IF;
 SELECT * INTO a FROM dispatch_control.principals WHERE login=session_user AND enabled FOR SHARE;
 IF NOT FOUND OR a.expires_at<=clock_timestamp() OR EXISTS(
  SELECT 1 FROM unnest(a.members) m WHERE m !~ '^SIM-[A-Z0-9_-]{1,60}$') THEN
  RAISE EXCEPTION 'DISPATCH_ACCESS_DENIED' USING ERRCODE='42501';
 END IF;
 RETURN jsonb_build_object('actor',a.actor,'members',a.members,'permissions',a.permissions,'expiresAt',a.expires_at);
END $$;

CREATE TABLE dispatch_control.state (
 member text NOT NULL CHECK(member ~ '^SIM-[A-Z0-9_-]{1,60}$'),
 service text NOT NULL CHECK(service='SIM-TRANSFER'),
 paused boolean NOT NULL,
 revision bigint NOT NULL CHECK(revision>0),
 changed_at timestamptz NOT NULL CHECK(isfinite(changed_at)),
 PRIMARY KEY(member,service)
);
CREATE TABLE dispatch_control.events (
 actor text NOT NULL CHECK(actor ~ '^SIM-[A-Z0-9_-]{1,60}$'),
 operation_id text NOT NULL CHECK(operation_id ~ '^SIM-[A-Z0-9_-]{1,60}$'),
 member text NOT NULL,
 service text NOT NULL,
 command text NOT NULL CHECK(command IN ('PAUSE','RESUME')),
 expected_revision bigint NOT NULL CHECK(expected_revision>=0),
 revision bigint NOT NULL CHECK(revision=expected_revision+1),
 reason text NOT NULL CHECK(reason ~ '^SIM-[A-Z0-9_-]{1,60}$'),
 fingerprint text NOT NULL CHECK(fingerprint ~ '^[0-9a-f]{64}$'),
 requested_at timestamptz NOT NULL CHECK(isfinite(requested_at)),
 recorded_at timestamptz NOT NULL CHECK(isfinite(recorded_at)),
 payload bytea NOT NULL CHECK(octet_length(payload) BETWEEN 1 AND 8192),
 signature bytea NOT NULL CHECK(octet_length(signature) BETWEEN 256 AND 1024),
 PRIMARY KEY(actor,operation_id),
 UNIQUE(member,service,revision),
 FOREIGN KEY(member,service) REFERENCES dispatch_control.state(member,service)
);

CREATE FUNCTION dispatch_control.receipt(e dispatch_control.events) RETURNS jsonb
LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,dispatch_control AS $$
 SELECT jsonb_build_object('actor',e.actor,'operationId',e.operation_id,'member',e.member,'service',e.service,
  'command',e.command,'expectedRevision',e.expected_revision,'revision',e.revision,'reason',e.reason,
  'requestedAt',e.requested_at,'recordedAt',e.recorded_at,'payloadSha256',encode(sha256(e.payload),'hex'))
$$;
CREATE FUNCTION dispatch_control.current_state(m text,s text) RETURNS jsonb
LANGUAGE sql STABLE SET search_path=pg_catalog,dispatch_control AS $$
 SELECT jsonb_build_object('member',m,'service',s,'paused',coalesce(c.paused,false),
  'revision',coalesce(c.revision,0),'changedAt',c.changed_at)
 FROM (VALUES(true)) singleton(x) LEFT JOIN dispatch_control.state c ON c.member=m AND c.service=s
$$;

CREATE FUNCTION dispatch_control.allowed(m text,s text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,dispatch_control AS $$
BEGIN
 IF m IS NULL OR m !~ '^SIM-[A-Z0-9_-]{1,60}$' OR s IS DISTINCT FROM 'SIM-TRANSFER'
  OR current_setting('transaction_isolation')<>'read committed' THEN
  RAISE EXCEPTION 'DISPATCH_INVALID' USING ERRCODE='22023';
 END IF;
 -- Claims share this lock until commit; an acknowledged stop excludes subsequent claims.
 PERFORM pg_advisory_xact_lock_shared(524314,hashtext(m||'/'||s));
 RETURN NOT coalesce((SELECT paused FROM dispatch_control.state WHERE member=m AND service=s),false);
END $$;

CREATE FUNCTION dispatch_control.change(a text,op text,m text,s text,cmd text,expected bigint,
 reason_code text,fp text,requested timestamptz,body bytea,sig bytea) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,dispatch_control AS $$
DECLARE identity jsonb; e dispatch_control.events; previous bigint; observed timestamptz;
BEGIN
 identity:=dispatch_control.actor();
 IF a IS DISTINCT FROM identity->>'actor' OR NOT coalesce(identity->'members' ? m,false)
  OR NOT coalesce(identity->'permissions' ? cmd,false) THEN
  RAISE EXCEPTION 'DISPATCH_ACCESS_DENIED' USING ERRCODE='42501';
 END IF;
 IF op IS NULL OR op !~ '^SIM-[A-Z0-9_-]{1,60}$' OR s IS DISTINCT FROM 'SIM-TRANSFER'
  OR cmd IS NULL OR cmd NOT IN ('PAUSE','RESUME') OR expected IS NULL OR expected<0
  OR reason_code IS NULL OR reason_code !~ '^SIM-[A-Z0-9_-]{1,60}$'
  OR fp IS NULL OR fp !~ '^[0-9a-f]{64}$' OR requested IS NULL OR NOT isfinite(requested)
  OR body IS NULL OR octet_length(body) NOT BETWEEN 1 AND 8192
  OR sig IS NULL OR octet_length(sig) NOT BETWEEN 256 AND 1024 THEN
  RAISE EXCEPTION 'DISPATCH_INVALID' USING ERRCODE='22023';
 END IF;
 PERFORM pg_advisory_xact_lock(524315,hashtext(a||'/'||op));
 PERFORM pg_advisory_xact_lock(524314,hashtext(m||'/'||s));
 PERFORM dispatch_control.actor();
 observed:=clock_timestamp();
 IF requested NOT BETWEEN observed-interval '2 minutes' AND observed+interval '2 minutes' THEN
  RAISE EXCEPTION 'DISPATCH_INVALID' USING ERRCODE='22023';
 END IF;
 SELECT * INTO e FROM dispatch_control.events WHERE actor=a AND operation_id=op;
 IF FOUND THEN
  IF e.fingerprint<>fp OR e.member<>m OR e.service<>s OR e.command<>cmd
   OR e.expected_revision<>expected OR e.reason<>reason_code THEN
   RAISE EXCEPTION 'DISPATCH_CONFLICT' USING ERRCODE='P4009';
  END IF;
 ELSE
  SELECT coalesce((SELECT revision FROM dispatch_control.state WHERE member=m AND service=s),0) INTO previous;
  IF previous<>expected THEN
   RAISE EXCEPTION 'DISPATCH_CONFLICT' USING ERRCODE='P4009';
  END IF;
  INSERT INTO dispatch_control.state VALUES(m,s,cmd='PAUSE',expected+1,observed)
   ON CONFLICT(member,service) DO UPDATE SET paused=excluded.paused,revision=excluded.revision,changed_at=excluded.changed_at
   RETURNING revision INTO STRICT previous;
  INSERT INTO dispatch_control.events VALUES(a,op,m,s,cmd,expected,expected+1,reason_code,fp,requested,observed,body,sig)
   RETURNING * INTO STRICT e;
 END IF;
 RETURN jsonb_build_object('mode','SYNTHETIC','receipt',dispatch_control.receipt(e),
  'control',dispatch_control.current_state(m,s));
END $$;
GRANT EXECUTE ON FUNCTION dispatch_control.actor() TO lmps_dispatch_client;
GRANT EXECUTE ON FUNCTION dispatch_control.allowed(text,text) TO lmps_sandbox_writer;
GRANT EXECUTE ON FUNCTION dispatch_control.change(text,text,text,text,text,bigint,text,text,timestamptz,bytea,bytea)
 TO lmps_dispatch_client;
COMMIT;
