-- SPDX-License-Identifier: MPL-2.0
-- Character selection screen rules (the session ownership policy): one character per account by
-- default, raised to at most 3 by the administration; only administrators delete (soft delete,
-- restorable, audited). The limit is enforced in SQL on every character insert.
--   private.character_policy.default_slots: NULL = no limit (LAB and legacy behaviour),
--   provisioning sets 1 for real installs. private.character_slot overrides per account.
-- READ_APP:  imperium_ownership.list_v2 (ids + identity block of the document), slots_v1.
-- RECON_APP: imperium_admission.set_slots_v1, delete_character_v1, restore_character_v1,
--            account_characters_v1 (operator view).
DO $lab$
BEGIN
    IF NOT ((current_database() ~ '^migration_lab_[a-z0-9_]+$' AND inet_server_port() = 55432)
            OR coalesce(current_setting('imperium.deployment_profile', true), '') = 'production')
       OR inet_server_addr() IS DISTINCT FROM '127.0.0.1'::inet THEN
        RAISE EXCEPTION 'CHARACTER_SLOTS_PROFILE_REQUIRED';
    END IF;
END;
$lab$;

SET ROLE __OWNER__;
CREATE TABLE private.character_policy (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    default_slots integer CHECK (default_slots BETWEEN 1 AND 3)
);
INSERT INTO private.character_policy VALUES (true, NULL);
CREATE TABLE private.character_slot (
    account_id text PRIMARY KEY REFERENCES private.account_identity(account_id) ON DELETE RESTRICT,
    slots integer NOT NULL CHECK (slots BETWEEN 1 AND 3),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_by name NOT NULL DEFAULT session_user,
    reference text NOT NULL CHECK (reference ~ '^[A-Za-z0-9_-]{1,64}$')
);
CREATE TABLE private.character_admin_audit (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at timestamptz NOT NULL DEFAULT clock_timestamp(),
    principal name NOT NULL DEFAULT session_user,
    action text NOT NULL CHECK (action IN ('SLOTS', 'DELETE', 'RESTORE')),
    target text,
    outcome text NOT NULL,
    reference text
);

CREATE FUNCTION private.character_slots_allowed(p_account text) RETURNS integer
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, private, pg_temp AS $$
    SELECT coalesce((SELECT s.slots FROM private.character_slot s WHERE s.account_id = p_account),
                    (SELECT p.default_slots FROM private.character_policy p))
$$;
REVOKE ALL ON FUNCTION private.character_slots_allowed(text) FROM PUBLIC;

-- Every creation path inserts here while holding the account row lock (FOR UPDATE OF account),
-- so the count cannot race. A full account gets an exception: the create transaction rolls back.
CREATE FUNCTION private.enforce_character_slots() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, private, pg_temp AS $$
DECLARE
    allowed integer := private.character_slots_allowed(NEW.account);
BEGIN
    IF allowed IS NOT NULL AND NEW.lifecycle = 'ACTIVE' AND (
        SELECT count(*) FROM private.character c WHERE c.account = NEW.account AND c.lifecycle = 'ACTIVE'
    ) >= allowed THEN
        RAISE EXCEPTION USING ERRCODE = 'P0001', MESSAGE = 'CHARACTER_SLOTS_FULL';
    END IF;
    RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION private.enforce_character_slots() FROM PUBLIC;
CREATE TRIGGER enforce_character_slots BEFORE INSERT ON private.character
FOR EACH ROW EXECUTE FUNCTION private.enforce_character_slots();

GRANT EXECUTE ON FUNCTION private.character_slots_allowed(text) TO __READ_FN__, __RECON_FN__;
GRANT SELECT ON private.character_policy, private.character_slot TO __READ_FN__;
GRANT SELECT(id, document) ON private.module TO __READ_FN__;
GRANT SELECT, INSERT, UPDATE(slots, updated_at, updated_by, reference) ON private.character_slot TO __RECON_FN__;
GRANT INSERT ON private.character_admin_audit TO __RECON_FN__;
GRANT SELECT ON private.platform_identity TO __RECON_FN__;
GRANT UPDATE(lifecycle) ON private.character TO __RECON_FN__;
-- Row lock only (restore takes the same account lock as creation); the key column is never changed.
GRANT UPDATE(account_id) ON private.account_identity TO __RECON_FN__;
RESET ROLE;

-- ---------------------------------------------------------------- READ_APP: selection screen
GRANT CREATE ON SCHEMA imperium_ownership TO __READ_FN__;
SET ROLE __READ_FN__;
CREATE FUNCTION imperium_ownership.list_v2(p_native text)
RETURNS TABLE(character_id text, character_version text, core text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, private, pg_temp AS $$
    SELECT c.id::text, c.version::text, coalesce(m.document -> 'core', '{}'::jsonb)::text
      FROM private.platform_identity n
      JOIN private.account_identity a USING (account_id)
      JOIN private.character c ON c.account = a.account_id
      JOIN private.module m ON m.id = c.id
     WHERE n.provider = 'nanos_world' AND n.subject = p_native AND a.state = 'ACTIVE'
       AND c.lifecycle = 'ACTIVE'
       AND p_native IS NOT NULL AND length(p_native) BETWEEN 1 AND 256 AND p_native !~ '[[:cntrl:]]'
     ORDER BY c.id
     LIMIT 32
$$;
CREATE FUNCTION imperium_ownership.slots_v1(p_native text)
RETURNS TABLE(used text, allowed text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, private, pg_temp AS $$
    -- An unmapped subject has no characters yet; its allowance is the default policy.
    SELECT (SELECT count(*) FROM private.platform_identity n JOIN private.character c ON c.account = n.account_id
             WHERE n.provider = 'nanos_world' AND n.subject = p_native AND c.lifecycle = 'ACTIVE')::text,
           coalesce((SELECT private.character_slots_allowed(n.account_id) FROM private.platform_identity n
                      WHERE n.provider = 'nanos_world' AND n.subject = p_native),
                    (SELECT p.default_slots FROM private.character_policy p))::text
     WHERE p_native IS NOT NULL AND length(p_native) BETWEEN 1 AND 256 AND p_native !~ '[[:cntrl:]]'
$$;
REVOKE ALL ON FUNCTION imperium_ownership.list_v2(text), imperium_ownership.slots_v1(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION imperium_ownership.list_v2(text), imperium_ownership.slots_v1(text) TO __READ_APP__;
RESET ROLE;
REVOKE CREATE ON SCHEMA imperium_ownership FROM __READ_FN__;

-- ---------------------------------------------------------------- RECON_APP: administration
GRANT CREATE ON SCHEMA imperium_admission TO __RECON_FN__;
SET ROLE __RECON_FN__;
CREATE FUNCTION imperium_admission.set_slots_v1(p_subject text, p_slots integer, p_reference text)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, private, pg_temp AS $$
DECLARE
    target text;
    previous integer;
BEGIN
    IF p_subject IS NULL OR length(p_subject) NOT BETWEEN 1 AND 256 OR p_subject ~ '[[:cntrl:]]'
       OR p_slots IS NULL OR p_slots NOT BETWEEN 1 AND 3
       OR p_reference IS NULL OR p_reference !~ '^[A-Za-z0-9_-]{1,64}$' THEN
        INSERT INTO private.character_admin_audit(action, outcome) VALUES ('SLOTS', 'REJECTED');
        RETURN 'REJECTED';
    END IF;
    SELECT n.account_id INTO target FROM private.platform_identity n
     WHERE n.provider = 'nanos_world' AND n.subject = p_subject;
    IF NOT FOUND THEN
        INSERT INTO private.character_admin_audit(action, target, outcome, reference)
        VALUES ('SLOTS', p_subject, 'NOT_FOUND', p_reference);
        RETURN 'NOT_FOUND';
    END IF;
    SELECT s.slots INTO previous FROM private.character_slot s WHERE s.account_id = target FOR UPDATE;
    IF previous = p_slots THEN
        INSERT INTO private.character_admin_audit(action, target, outcome, reference)
        VALUES ('SLOTS', p_subject, 'UNCHANGED', p_reference);
        RETURN 'UNCHANGED';
    END IF;
    INSERT INTO private.character_slot(account_id, slots, reference) VALUES (target, p_slots, p_reference)
    ON CONFLICT (account_id) DO UPDATE
       SET slots = EXCLUDED.slots, updated_at = clock_timestamp(), updated_by = session_user,
           reference = EXCLUDED.reference;
    INSERT INTO private.character_admin_audit(action, target, outcome, reference)
    VALUES ('SLOTS', p_subject || ':' || p_slots, 'CHANGED', p_reference);
    RETURN 'CHANGED';
END $$;

-- Soft delete. A character that is in use (writer held or dirty, or an unresolved save) is
-- refused; recovery runs first. History, snapshots and receipts are kept.
CREATE FUNCTION imperium_admission.delete_character_v1(p_character bigint, p_reference text)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, private, pg_temp
SET lock_timeout = '250ms' AS $$
DECLARE
    head private.character%ROWTYPE;
BEGIN
    IF p_character IS NULL OR p_character <= 0 OR p_reference IS NULL OR p_reference !~ '^[A-Za-z0-9_-]{1,64}$' THEN
        INSERT INTO private.character_admin_audit(action, outcome) VALUES ('DELETE', 'REJECTED');
        RETURN 'REJECTED';
    END IF;
    SELECT * INTO head FROM private.character c WHERE c.id = p_character FOR UPDATE NOWAIT;
    IF NOT FOUND THEN
        INSERT INTO private.character_admin_audit(action, target, outcome, reference)
        VALUES ('DELETE', p_character::text, 'NOT_FOUND', p_reference);
        RETURN 'NOT_FOUND';
    END IF;
    IF head.lifecycle = 'DELETED' THEN
        INSERT INTO private.character_admin_audit(action, target, outcome, reference)
        VALUES ('DELETE', p_character::text, 'ALREADY_DELETED', p_reference);
        RETURN 'ALREADY_DELETED';
    END IF;
    IF EXISTS (SELECT 1 FROM private.character_writer w WHERE w.character_id = head.id AND w.state IN ('HELD', 'DIRTY'))
       OR EXISTS (SELECT 1 FROM private.pending j WHERE j.id = head.id AND j.state = 'UNKNOWN') THEN
        INSERT INTO private.character_admin_audit(action, target, outcome, reference)
        VALUES ('DELETE', p_character::text, 'IN_USE', p_reference);
        RETURN 'IN_USE';
    END IF;
    UPDATE private.character c SET lifecycle = 'DELETED' WHERE c.id = head.id;
    INSERT INTO private.character_admin_audit(action, target, outcome, reference)
    VALUES ('DELETE', p_character::text, 'DELETED', p_reference);
    RETURN 'DELETED';
EXCEPTION WHEN lock_not_available THEN
    RETURN 'LOCK_BUSY';
END $$;

CREATE FUNCTION imperium_admission.restore_character_v1(p_character bigint, p_reference text)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, private, pg_temp
SET lock_timeout = '250ms' AS $$
DECLARE
    head private.character%ROWTYPE;
    allowed integer;
BEGIN
    IF p_character IS NULL OR p_character <= 0 OR p_reference IS NULL OR p_reference !~ '^[A-Za-z0-9_-]{1,64}$' THEN
        INSERT INTO private.character_admin_audit(action, outcome) VALUES ('RESTORE', 'REJECTED');
        RETURN 'REJECTED';
    END IF;
    SELECT * INTO head FROM private.character c WHERE c.id = p_character FOR UPDATE NOWAIT;
    IF NOT FOUND OR head.lifecycle <> 'DELETED' THEN
        INSERT INTO private.character_admin_audit(action, target, outcome, reference)
        VALUES ('RESTORE', p_character::text, CASE WHEN FOUND THEN 'NOT_DELETED' ELSE 'NOT_FOUND' END, p_reference);
        RETURN CASE WHEN FOUND THEN 'NOT_DELETED' ELSE 'NOT_FOUND' END;
    END IF;
    -- Same account lock as creation, so a restore and a creation cannot both take the last slot.
    PERFORM 1 FROM private.account_identity a WHERE a.account_id = head.account FOR UPDATE;
    allowed := private.character_slots_allowed(head.account);
    IF allowed IS NOT NULL AND (SELECT count(*) FROM private.character c
                                 WHERE c.account = head.account AND c.lifecycle = 'ACTIVE') >= allowed THEN
        INSERT INTO private.character_admin_audit(action, target, outcome, reference)
        VALUES ('RESTORE', p_character::text, 'SLOTS_FULL', p_reference);
        RETURN 'SLOTS_FULL';
    END IF;
    UPDATE private.character c SET lifecycle = 'ACTIVE' WHERE c.id = head.id;
    INSERT INTO private.character_admin_audit(action, target, outcome, reference)
    VALUES ('RESTORE', p_character::text, 'RESTORED', p_reference);
    RETURN 'RESTORED';
EXCEPTION WHEN lock_not_available THEN
    RETURN 'LOCK_BUSY';
END $$;

CREATE FUNCTION imperium_admission.account_characters_v1(p_subject text)
RETURNS TABLE(character_id text, lifecycle text, character_version text, core text, slots text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, private, pg_temp AS $$
    SELECT c.id::text, c.lifecycle, c.version::text, coalesce(m.document -> 'core', '{}'::jsonb)::text,
           private.character_slots_allowed(n.account_id)::text
      FROM private.platform_identity n
      JOIN private.character c ON c.account = n.account_id
      JOIN private.module m ON m.id = c.id
     WHERE n.provider = 'nanos_world' AND n.subject = p_subject
       AND p_subject IS NOT NULL AND length(p_subject) BETWEEN 1 AND 256 AND p_subject !~ '[[:cntrl:]]'
     ORDER BY c.id
     LIMIT 32
$$;
REVOKE ALL ON FUNCTION imperium_admission.set_slots_v1(text, integer, text),
    imperium_admission.delete_character_v1(bigint, text), imperium_admission.restore_character_v1(bigint, text),
    imperium_admission.account_characters_v1(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION imperium_admission.set_slots_v1(text, integer, text),
    imperium_admission.delete_character_v1(bigint, text), imperium_admission.restore_character_v1(bigint, text),
    imperium_admission.account_characters_v1(text) TO __RECON_APP__;
RESET ROLE;
REVOKE CREATE ON SCHEMA imperium_admission FROM __RECON_FN__;
