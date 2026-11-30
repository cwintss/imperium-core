-- SPDX-License-Identifier: MPL-2.0
-- LAB ONLY. Mandatory player registration.
-- A subject is the nanos account identity also used by private.platform_identity.
-- The game server (WRITE_APP) may only ask for a subject's status; the first ask
-- records a PENDING request with a short code. Only the maintenance role
-- (RECON_APP) decides, and every decision is audited.
DO $lab$
BEGIN
    -- LAB (migration_lab_* on 55432) or a database the provisioning superuser marked
    -- imperium.deployment_profile=production. Loopback only.
    IF NOT ((current_database() ~ '^migration_lab_[a-z0-9_]+$' AND inet_server_port() = 55432)
            OR coalesce(current_setting('imperium.deployment_profile', true), '') = 'production')
       OR inet_server_addr() IS DISTINCT FROM '127.0.0.1'::inet THEN
        RAISE EXCEPTION 'REGISTRATION_LAB_REQUIRED';
    END IF;
END;
$lab$;

SET ROLE __OWNER__;
CREATE TABLE private.registration (
    subject text PRIMARY KEY CHECK (length(subject) BETWEEN 1 AND 256 AND subject !~ '[[:cntrl:]]'),
    state text NOT NULL DEFAULT 'PENDING' CHECK (state IN ('PENDING','APPROVED','REVOKED')),
    code text NOT NULL UNIQUE CHECK (code ~ '^[0-9A-F]{8}$'),
    requested_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    last_seen_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    decided_at timestamptz,
    decided_by name,
    reference text,
    CONSTRAINT registration_decision_evidence CHECK (
        (state = 'PENDING' AND decided_at IS NULL AND decided_by IS NULL AND reference IS NULL)
        OR (state <> 'PENDING' AND decided_at IS NOT NULL AND decided_by IS NOT NULL
            AND reference ~ '^[A-Za-z0-9_-]{1,64}$'))
);
CREATE TABLE private.registration_audit (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    at timestamptz NOT NULL DEFAULT clock_timestamp(),
    principal name NOT NULL DEFAULT session_user,
    subject text,
    action text NOT NULL,
    outcome text NOT NULL,
    reference text
);
GRANT SELECT, INSERT, UPDATE(last_seen_at) ON private.registration TO __WRITE_FN__;
GRANT SELECT, INSERT, UPDATE(state, decided_at, decided_by, reference) ON private.registration TO __RECON_FN__;
GRANT INSERT ON private.registration_audit TO __RECON_FN__;
RESET ROLE;

CREATE SCHEMA imperium_admission AUTHORIZATION __OWNER__;
GRANT USAGE ON SCHEMA imperium_admission TO __WRITE_FN__, __RECON_FN__, __WRITE_APP__, __RECON_APP__;
GRANT CREATE ON SCHEMA imperium_admission TO __WRITE_FN__, __RECON_FN__;

SET ROLE __WRITE_FN__;
CREATE FUNCTION imperium_admission.check_v1(p_subject text)
RETURNS TABLE(status text, code text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,private,pg_temp AS $$
DECLARE
    row_found private.registration%ROWTYPE;
    attempt integer;
BEGIN
    IF p_subject IS NULL OR length(p_subject) NOT BETWEEN 1 AND 256 OR p_subject ~ '[[:cntrl:]]' THEN
        RETURN QUERY SELECT 'INVALID'::text, NULL::text;
        RETURN;
    END IF;
    FOR attempt IN 1..8 LOOP
        SELECT * INTO row_found FROM private.registration r WHERE r.subject = p_subject FOR UPDATE;
        IF FOUND THEN
            UPDATE private.registration r SET last_seen_at = clock_timestamp() WHERE r.subject = p_subject;
            RETURN QUERY SELECT
                CASE row_found.state WHEN 'APPROVED' THEN 'REGISTERED' WHEN 'REVOKED' THEN 'REVOKED' ELSE 'PENDING' END,
                CASE WHEN row_found.state = 'PENDING' THEN row_found.code END;
            RETURN;
        END IF;
        -- A code collision or a concurrent first request inserts nothing; look again.
        INSERT INTO private.registration(subject, code)
        VALUES (p_subject, upper(substr(replace(gen_random_uuid()::text, '-', ''), 1, 8)))
        ON CONFLICT DO NOTHING;
    END LOOP;
    RETURN QUERY SELECT 'UNAVAILABLE'::text, NULL::text;
END;
$$;
REVOKE ALL ON FUNCTION imperium_admission.check_v1(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION imperium_admission.check_v1(text) TO __WRITE_APP__;
RESET ROLE;

SET ROLE __RECON_FN__;
CREATE FUNCTION imperium_admission.decide_v1(p_target text, p_action text, p_reference text)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,private,pg_temp AS $$
DECLARE
    row_found private.registration%ROWTYPE;
    wanted text;
    attempt integer;
BEGIN
    IF p_target IS NULL OR length(p_target) NOT BETWEEN 1 AND 256 OR p_target ~ '[[:cntrl:]]'
       OR p_action IS NULL OR p_action NOT IN ('APPROVE', 'REVOKE')
       OR p_reference IS NULL OR p_reference !~ '^[A-Za-z0-9_-]{1,64}$' THEN
        INSERT INTO private.registration_audit(action, outcome) VALUES ('DECIDE', 'REJECTED');
        RETURN 'REJECTED';
    END IF;
    wanted := CASE p_action WHEN 'APPROVE' THEN 'APPROVED' ELSE 'REVOKED' END;
    -- A target is a pending code (8 hex characters) or an exact subject.
    SELECT * INTO row_found FROM private.registration r
     WHERE (p_target ~ '^[0-9A-F]{8}$' AND r.code = p_target AND r.state = 'PENDING')
        OR r.subject = p_target
     ORDER BY (r.subject = p_target) DESC
     LIMIT 1 FOR UPDATE;
    IF NOT FOUND THEN
        IF p_action <> 'APPROVE' OR p_target ~ '^[0-9A-F]{8}$' THEN
            INSERT INTO private.registration_audit(action, outcome, reference) VALUES (p_action, 'NOT_FOUND', p_reference);
            RETURN 'NOT_FOUND';
        END IF;
        -- Pre-registration of a subject that has not connected yet.
        FOR attempt IN 1..8 LOOP
            INSERT INTO private.registration(subject, code, state, decided_at, decided_by, reference)
            VALUES (p_target, upper(substr(replace(gen_random_uuid()::text, '-', ''), 1, 8)),
                    'APPROVED', clock_timestamp(), session_user, p_reference)
            ON CONFLICT DO NOTHING;
            IF FOUND THEN
                INSERT INTO private.registration_audit(subject, action, outcome, reference)
                VALUES (p_target, p_action, 'CHANGED', p_reference);
                RETURN 'CHANGED';
            END IF;
            IF EXISTS (SELECT 1 FROM private.registration r WHERE r.subject = p_target) THEN
                INSERT INTO private.registration_audit(subject, action, outcome, reference)
                VALUES (p_target, p_action, 'RETRY', p_reference);
                RETURN 'RETRY';
            END IF;
        END LOOP;
        INSERT INTO private.registration_audit(subject, action, outcome, reference)
        VALUES (p_target, p_action, 'UNAVAILABLE', p_reference);
        RETURN 'UNAVAILABLE';
    END IF;
    IF row_found.state = wanted THEN
        INSERT INTO private.registration_audit(subject, action, outcome, reference)
        VALUES (row_found.subject, p_action, 'UNCHANGED', p_reference);
        RETURN 'UNCHANGED';
    END IF;
    UPDATE private.registration r
       SET state = wanted, decided_at = clock_timestamp(), decided_by = session_user, reference = p_reference
     WHERE r.subject = row_found.subject;
    INSERT INTO private.registration_audit(subject, action, outcome, reference)
    VALUES (row_found.subject, p_action, 'CHANGED', p_reference);
    RETURN 'CHANGED';
END;
$$;
CREATE FUNCTION imperium_admission.pending_v1()
RETURNS TABLE(code text, subject text, requested_at text, last_seen_at text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,private,pg_temp AS $$
    SELECT r.code, r.subject, r.requested_at::text, r.last_seen_at::text
      FROM private.registration r WHERE r.state = 'PENDING'
     ORDER BY r.last_seen_at DESC LIMIT 100
$$;
REVOKE ALL ON FUNCTION imperium_admission.decide_v1(text, text, text), imperium_admission.pending_v1() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION imperium_admission.decide_v1(text, text, text), imperium_admission.pending_v1() TO __RECON_APP__;
RESET ROLE;
REVOKE CREATE ON SCHEMA imperium_admission FROM __WRITE_FN__, __RECON_FN__;
