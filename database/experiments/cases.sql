-- Isolated P08.03.2 prototype, never a startup migration or operator SSO integration.
BEGIN;
CREATE ROLE lmps_case_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE lmps_case_client NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE SCHEMA case_lab AUTHORIZATION lmps_case_owner;
REVOKE ALL ON SCHEMA case_lab FROM PUBLIC;
DO $$ BEGIN
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO lmps_case_client', current_database());
END $$;
SET LOCAL ROLE lmps_case_owner;
ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES IN SCHEMA case_lab REVOKE ALL ON TABLES FROM PUBLIC;

CREATE TABLE case_lab.actors (
    login name PRIMARY KEY,
    subject text NOT NULL CHECK (subject ~ '^SIM-[A-Z0-9_-]{1,60}$'),
    member text NOT NULL CHECK (member ~ '^SIM-[A-Z0-9_-]{1,60}$'),
    role text NOT NULL CHECK (role IN ('analyst','supervisor','auditor')),
    expires_at timestamptz NOT NULL CHECK (isfinite(expires_at))
);
CREATE TABLE case_lab.evidence (
    member text NOT NULL CHECK (member ~ '^SIM-[A-Z0-9_-]{1,60}$'),
    id text NOT NULL CHECK (id ~ '^SIM-[A-Z0-9_-]{1,60}$'),
    kind text NOT NULL CHECK (kind IN ('REQUEST','ACCOUNT')),
    PRIMARY KEY(member,id)
);
CREATE TABLE case_lab.cases (
    member text NOT NULL CHECK (member ~ '^SIM-[A-Z0-9_-]{1,60}$'),
    id text NOT NULL CHECK (id ~ '^SIM-[A-Z0-9_-]{1,60}$'),
    state text NOT NULL CHECK (state IN ('OPEN','ASSIGNED','INVESTIGATING','RESOLVED','REOPENED')),
    assignee text CHECK (assignee ~ '^SIM-[A-Z0-9_-]{1,60}$'),
    revision integer NOT NULL CHECK (revision>0),
    PRIMARY KEY(member,id),
    CHECK ((state IN ('OPEN','REOPENED')) = (assignee IS NULL))
);
CREATE TABLE case_lab.links (
    member text NOT NULL,
    case_id text NOT NULL,
    evidence_id text NOT NULL,
    PRIMARY KEY(member,case_id,evidence_id),
    FOREIGN KEY(member,case_id) REFERENCES case_lab.cases(member,id),
    FOREIGN KEY(member,evidence_id) REFERENCES case_lab.evidence(member,id)
);
CREATE TABLE case_lab.events (
    member text NOT NULL,
    case_id text NOT NULL,
    revision integer NOT NULL CHECK (revision>0),
    at timestamptz NOT NULL DEFAULT clock_timestamp(),
    actor text NOT NULL CHECK (actor ~ '^SIM-[A-Z0-9_-]{1,60}$'),
    operation text NOT NULL CHECK (operation IN ('CREATE','ASSIGN','INVESTIGATE','RESOLVE','REOPEN','LINK')),
    reason text NOT NULL CHECK (reason ~ '^SIM-[A-Z0-9_-]{1,60}$'),
    before_fields jsonb CHECK (jsonb_typeof(before_fields)='object'),
    after_fields jsonb NOT NULL CHECK (jsonb_typeof(after_fields)='object'),
    PRIMARY KEY(member,case_id,revision),
    FOREIGN KEY(member,case_id) REFERENCES case_lab.cases(member,id),
    CHECK ((revision=1) = (before_fields IS NULL))
);
ALTER TABLE case_lab.cases ADD CONSTRAINT current_event
    FOREIGN KEY(member,id,revision) REFERENCES case_lab.events(member,case_id,revision)
    DEFERRABLE INITIALLY DEFERRED;

-- Only the fixture administrator provisions bindings; callers cannot SET a member/role claim.
CREATE FUNCTION case_lab._actor() RETURNS case_lab.actors
LANGUAGE plpgsql SET search_path=pg_catalog,case_lab AS $$
DECLARE actor case_lab.actors;
BEGIN
    -- Reject transaction snapshots that could retain a revoked identity binding.
    IF current_setting('transaction_isolation')<>'read committed' THEN
        RAISE EXCEPTION 'ACCESS_DENIED' USING ERRCODE='42501';
    END IF;
    SELECT * INTO actor FROM case_lab.actors
        WHERE login=session_user AND expires_at>clock_timestamp();
    IF NOT FOUND THEN RAISE EXCEPTION 'ACCESS_DENIED' USING ERRCODE='42501'; END IF;
    RETURN actor;
END $$;

CREATE FUNCTION case_lab._evidence(p_member text,p_ids text[]) RETURNS text[]
LANGUAGE plpgsql SET search_path=pg_catalog,case_lab AS $$
DECLARE result text[];
BEGIN
    IF p_ids IS NULL OR cardinality(p_ids) NOT BETWEEN 1 AND 50 OR array_ndims(p_ids)<>1 OR
        EXISTS (SELECT 1 FROM unnest(p_ids) u(id) WHERE u.id IS NULL OR u.id !~ '^SIM-[A-Z0-9_-]{1,60}$' OR
            NOT EXISTS (SELECT 1 FROM case_lab.evidence e WHERE e.member=p_member AND e.id=u.id)) THEN
        RAISE EXCEPTION 'INVALID_INPUT' USING ERRCODE='22023';
    END IF;
    SELECT array_agg(id ORDER BY id) INTO result FROM (SELECT DISTINCT unnest(p_ids) id) ids;
    RETURN result;
END $$;

-- Nested snapshot reads must share the calling statement's committed view.
CREATE FUNCTION case_lab._fields(p_member text,p_id text) RETURNS jsonb
LANGUAGE sql STABLE SET search_path=pg_catalog,case_lab AS $$
    SELECT jsonb_build_object('state',c.state,'assignee',c.assignee,'evidenceIds',
        COALESCE((SELECT jsonb_agg(evidence_id ORDER BY evidence_id) FROM case_lab.links
            WHERE member=p_member AND case_id=p_id),'[]'::jsonb))
    FROM case_lab.cases c WHERE c.member=p_member AND c.id=p_id
$$;

CREATE FUNCTION case_lab._snapshot(p_member text,p_id text) RETURNS jsonb
LANGUAGE sql STABLE SET search_path=pg_catalog,case_lab AS $$
    SELECT case_lab._fields(p_member,p_id) || jsonb_build_object('id',c.id,'member',c.member,
        'revision',c.revision,'history',COALESCE((SELECT jsonb_agg(jsonb_build_object(
            'revision',e.revision,'at',to_char(e.at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
            'actor',e.actor,'operation',e.operation,'reason',e.reason,
            'before',e.before_fields,'after',e.after_fields) ORDER BY e.revision)
            FROM case_lab.events e WHERE e.member=p_member AND e.case_id=p_id),'[]'::jsonb))
    FROM case_lab.cases c WHERE c.member=p_member AND c.id=p_id
$$;

CREATE FUNCTION case_lab.write_case(p_id text,p_revision integer,p_command text,p_ids text[],p_reason text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,case_lab AS $$
DECLARE
    actor case_lab.actors := case_lab._actor();
    item case_lab.cases;
    before_fields jsonb;
    ids text[];
    previous_ids text[];
BEGIN
    IF actor.role NOT IN ('analyst','supervisor') THEN
        RAISE EXCEPTION 'ACCESS_DENIED' USING ERRCODE='42501';
    END IF;
    IF p_command='CREATE' THEN
        IF (p_id ~ '^SIM-[A-Z0-9_-]{1,60}$') IS NOT TRUE OR p_revision IS DISTINCT FROM 0 OR
            p_reason IS DISTINCT FROM 'SIM-REVIEW-REQUESTED' THEN
            RAISE EXCEPTION 'INVALID_INPUT' USING ERRCODE='22023';
        END IF;
        -- Match create's existing-case conflict before inspecting replacement evidence.
        IF EXISTS (SELECT 1 FROM case_lab.cases WHERE member=actor.member AND id=p_id) THEN
            RAISE EXCEPTION 'CONFLICT' USING ERRCODE='23505';
        END IF;
        ids := case_lab._evidence(actor.member,p_ids);
        IF NOT EXISTS (SELECT 1 FROM case_lab.evidence
            WHERE member=actor.member AND id=ANY(ids) AND kind='REQUEST') THEN
            RAISE EXCEPTION 'INVALID_INPUT' USING ERRCODE='22023';
        END IF;
        INSERT INTO case_lab.cases VALUES(actor.member,p_id,'OPEN',NULL,1)
            ON CONFLICT DO NOTHING RETURNING * INTO item;
        IF NOT FOUND THEN RAISE EXCEPTION 'CONFLICT' USING ERRCODE='23505'; END IF;
    ELSE
        SELECT * INTO item FROM case_lab.cases WHERE member=actor.member AND id=p_id FOR UPDATE;
        IF NOT FOUND THEN RAISE EXCEPTION 'NOT_FOUND' USING ERRCODE='P0002'; END IF;
        -- A blocked writer must not retain an expired or changed identity binding.
        IF actor IS DISTINCT FROM case_lab._actor() THEN
            RAISE EXCEPTION 'ACCESS_DENIED' USING ERRCODE='42501';
        END IF;
        IF p_revision IS DISTINCT FROM item.revision THEN
            RAISE EXCEPTION 'VERSION_CONFLICT' USING ERRCODE='40001';
        END IF;
        IF (p_reason ~ '^SIM-[A-Z0-9_-]{1,60}$') IS NOT TRUE OR (p_command<>'LINK' AND p_ids IS NOT NULL) THEN
            RAISE EXCEPTION 'INVALID_INPUT' USING ERRCODE='22023';
        END IF;
        before_fields := case_lab._fields(actor.member,p_id);
        IF p_command='LINK' THEN
            IF item.state='RESOLVED' OR (actor.role<>'supervisor' AND item.assignee IS DISTINCT FROM actor.subject) THEN
                RAISE EXCEPTION 'ACCESS_DENIED' USING ERRCODE='42501';
            END IF;
            ids := case_lab._evidence(actor.member,p_ids);
            SELECT array_agg(evidence_id ORDER BY evidence_id) INTO previous_ids
                FROM case_lab.links WHERE member=actor.member AND case_id=p_id;
            SELECT array_agg(id ORDER BY id) INTO ids FROM
                (SELECT DISTINCT unnest(previous_ids || ids) id) combined;
            ids := case_lab._evidence(actor.member,ids);
            IF cardinality(ids)=cardinality(previous_ids) THEN
                RAISE EXCEPTION 'CONFLICT' USING ERRCODE='23505';
            END IF;
        ELSIF p_command='ASSIGN' AND item.state IN ('OPEN','REOPENED') THEN
            item.state := 'ASSIGNED'; item.assignee := actor.subject;
        ELSIF p_command='INVESTIGATE' AND item.state='ASSIGNED' AND item.assignee=actor.subject THEN
            item.state := 'INVESTIGATING';
        ELSIF p_command='RESOLVE' AND item.state='INVESTIGATING' AND item.assignee=actor.subject THEN
            item.state := 'RESOLVED';
        ELSIF p_command='REOPEN' AND item.state='RESOLVED' AND actor.role='supervisor' THEN
            item.state := 'REOPENED'; item.assignee := NULL;
        ELSE
            RAISE EXCEPTION 'INVALID_TRANSITION' USING ERRCODE='55000';
        END IF;
        item.revision := item.revision+1;
        UPDATE case_lab.cases SET state=item.state,assignee=item.assignee,revision=item.revision
            WHERE member=actor.member AND id=p_id;
    END IF;
    IF ids IS NOT NULL THEN
        INSERT INTO case_lab.links SELECT actor.member,p_id,unnest(ids) ON CONFLICT DO NOTHING;
    END IF;
    IF actor IS DISTINCT FROM case_lab._actor() THEN
        RAISE EXCEPTION 'ACCESS_DENIED' USING ERRCODE='42501';
    END IF;
    INSERT INTO case_lab.events(member,case_id,revision,actor,operation,reason,before_fields,after_fields)
        VALUES(actor.member,p_id,item.revision,actor.subject,p_command,p_reason,before_fields,
            case_lab._fields(actor.member,p_id));
    RETURN case_lab._snapshot(actor.member,p_id);
END $$;

CREATE FUNCTION case_lab.read_case(p_id text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,case_lab AS $$
DECLARE actor case_lab.actors := case_lab._actor(); result jsonb;
BEGIN
    result := case_lab._snapshot(actor.member,p_id);
    IF result IS NULL THEN RAISE EXCEPTION 'NOT_FOUND' USING ERRCODE='P0002'; END IF;
    IF actor IS DISTINCT FROM case_lab._actor() THEN
        RAISE EXCEPTION 'ACCESS_DENIED' USING ERRCODE='42501';
    END IF;
    RETURN result;
END $$;

-- shortcut: first 100 scoped cases; agree pagination before wiring an API.
CREATE FUNCTION case_lab.list_cases() RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,case_lab AS $$
DECLARE actor case_lab.actors := case_lab._actor(); result jsonb;
BEGIN
    SELECT COALESCE(jsonb_agg(case_lab._snapshot(actor.member,id) ORDER BY id),'[]'::jsonb)
        INTO result FROM (SELECT id FROM case_lab.cases WHERE member=actor.member ORDER BY id LIMIT 100) scoped;
    IF actor IS DISTINCT FROM case_lab._actor() THEN
        RAISE EXCEPTION 'ACCESS_DENIED' USING ERRCODE='42501';
    END IF;
    RETURN result;
END $$;

CREATE FUNCTION case_lab.export_case(p_id text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,case_lab AS $$
DECLARE actor case_lab.actors := case_lab._actor(); result jsonb;
BEGIN
    result := case_lab.read_case(p_id);
    IF actor IS DISTINCT FROM case_lab._actor() THEN
        RAISE EXCEPTION 'ACCESS_DENIED' USING ERRCODE='42501';
    END IF;
    RETURN jsonb_build_object('exportedBy',actor.subject,'authorizationExpiresAt',
        to_char(actor.expires_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),'case',result);
END $$;

REVOKE ALL ON ALL TABLES IN SCHEMA case_lab FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA case_lab FROM PUBLIC;
GRANT USAGE ON SCHEMA case_lab TO lmps_case_client;
GRANT EXECUTE ON FUNCTION case_lab.write_case(text,integer,text,text[],text),
    case_lab.read_case(text),case_lab.list_cases(),case_lab.export_case(text) TO lmps_case_client;
COMMIT;
