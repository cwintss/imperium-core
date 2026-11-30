-- SPDX-License-Identifier: MPL-2.0
-- LAB ONLY. Writer runtime liveness proof (the session ownership policy).
-- A runtime opened with open_v2 holds a session advisory lock (18768,key) on its
-- dedicated liveness connection. When no other session holds that key, the
-- runtime can no longer hold it again; prove_runtime_lost_v1 then closes it with
-- the existing close_v1 semantics (revoke, fence+1, DIRTY for pending UNKNOWN).
-- Safety of later writes relies on the existing rule: every writer path locks
-- the runtime row and re-checks state='ACTIVE' after the lock.
DO $lab$
BEGIN
    -- LAB (migration_lab_* on 55432) or a database the provisioning superuser marked
    -- imperium.deployment_profile=production. Loopback only.
    IF NOT ((current_database() ~ '^migration_lab_[a-z0-9_]+$' AND inet_server_port() = 55432)
            OR coalesce(current_setting('imperium.deployment_profile', true), '') = 'production')
       OR inet_server_addr() IS DISTINCT FROM '127.0.0.1'::inet THEN
        RAISE EXCEPTION 'RUNTIME_LIVENESS_LAB_REQUIRED';
    END IF;
END;
$lab$;

SET ROLE __OWNER__;
CREATE SEQUENCE private.writer_runtime_liveness_key AS integer MINVALUE 1 MAXVALUE 2147483647 CYCLE;
ALTER TABLE private.writer_runtime
    ADD COLUMN liveness_key integer,
    ADD COLUMN liveness_pid integer,
    ADD COLUMN close_reason text,
    ADD COLUMN lost_at timestamptz,
    ADD COLUMN lost_by name,
    ADD COLUMN lost_reference text,
    ADD CONSTRAINT writer_runtime_liveness_pair CHECK ((liveness_key IS NULL) = (liveness_pid IS NULL)),
    ADD CONSTRAINT writer_runtime_liveness_key_range CHECK (liveness_key IS NULL OR liveness_key > 0),
    ADD CONSTRAINT writer_runtime_lost_evidence CHECK (
        (close_reason IS NULL AND lost_at IS NULL AND lost_by IS NULL AND lost_reference IS NULL)
        OR (close_reason = 'LIVENESS_LOST' AND state = 'CLOSED' AND liveness_key IS NOT NULL
            AND lost_at IS NOT NULL AND lost_by IS NOT NULL
            AND lost_reference ~ '^[A-Za-z0-9_-]{1,64}$'));
-- No two live runtimes may share a key. CYCLE may reuse keys of ended runtimes only.
CREATE UNIQUE INDEX writer_runtime_active_liveness_key
    ON private.writer_runtime(liveness_key) WHERE state = 'ACTIVE' AND liveness_key IS NOT NULL;
GRANT USAGE ON SEQUENCE private.writer_runtime_liveness_key TO __WRITE_FN__;
RESET ROLE;
GRANT CREATE ON SCHEMA imperium_writer TO __WRITE_FN__;
GRANT USAGE,CREATE ON SCHEMA imperium_reconciliation TO __WRITE_FN__;

SET ROLE __WRITE_FN__;
-- Must run on the runtime's dedicated liveness connection; never on a pooled write handle.
CREATE FUNCTION imperium_writer.open_v2()
RETURNS TABLE(runtime_id text, runtime_proof text, liveness_key text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, private, pg_temp
AS $$
DECLARE
    key integer;
    created private.writer_runtime%ROWTYPE;
BEGIN
    key := nextval('private.writer_runtime_liveness_key')::integer;
    -- Session-level: survives this transaction and ends with the backend.
    IF NOT pg_try_advisory_lock(18768, key) THEN
        RAISE EXCEPTION USING ERRCODE = '55P03', MESSAGE = 'runtime liveness key busy';
    END IF;
    INSERT INTO private.writer_runtime(id, proof, db_start, state, liveness_key, liveness_pid)
    VALUES (gen_random_uuid(), gen_random_uuid(), pg_postmaster_start_time(), 'ACTIVE', key, pg_backend_pid())
    RETURNING * INTO created;
    RETURN QUERY SELECT created.id::text, created.proof::text, key::text;
END;
$$;
REVOKE ALL ON FUNCTION imperium_writer.open_v2() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION imperium_writer.open_v2() TO __WRITE_APP__;

-- Explicit maintenance proof. Never a timeout: only a free liveness key proves
-- that the origin backend no longer exists (or released its lock).
CREATE FUNCTION imperium_reconciliation.prove_runtime_lost_v1(p_runtime uuid, p_reference text)
RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, private, imperium_writer, pg_temp
SET lock_timeout = '250ms'
AS $$
DECLARE
    rt private.writer_runtime%ROWTYPE;
BEGIN
    IF p_runtime IS NULL OR p_reference IS NULL OR p_reference !~ '^[A-Za-z0-9_-]{1,64}$' THEN
        RETURN 'INVALID';
    END IF;
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RETURN 'UNSAFE_CONTEXT';
    END IF;
    SELECT * INTO rt FROM private.writer_runtime WHERE id = p_runtime FOR UPDATE NOWAIT;
    IF NOT FOUND THEN RETURN 'NOT_FOUND'; END IF;
    IF rt.state = 'CLOSED' THEN
        RETURN CASE WHEN rt.close_reason = 'LIVENESS_LOST' THEN 'ALREADY_LOST' ELSE 'ALREADY_CLOSED' END;
    END IF;
    IF rt.db_start <> pg_postmaster_start_time() THEN RETURN 'DB_RESTARTED'; END IF;
    IF rt.liveness_key IS NULL THEN RETURN 'NO_LIVENESS_KEY'; END IF;
    -- Advisory locks are reentrant within one session: the origin backend itself proves nothing.
    IF rt.liveness_pid = pg_backend_pid() THEN RETURN 'ORIGIN_ACTIVE'; END IF;
    IF NOT pg_try_advisory_xact_lock(18768, rt.liveness_key) THEN RETURN 'ORIGIN_ACTIVE'; END IF;
    IF imperium_writer.close_v1(rt.id, rt.proof) IS DISTINCT FROM 'CLOSED' THEN
        RAISE EXCEPTION 'RUNTIME_LIVENESS_CLOSE_FAILED';
    END IF;
    UPDATE private.writer_runtime
       SET close_reason = 'LIVENESS_LOST', lost_at = clock_timestamp(),
           lost_by = SESSION_USER, lost_reference = p_reference
     WHERE id = rt.id AND state = 'CLOSED' AND close_reason IS NULL;
    IF NOT FOUND THEN RAISE EXCEPTION 'RUNTIME_LIVENESS_EVIDENCE_FAILED'; END IF;
    RETURN 'LOST';
EXCEPTION WHEN lock_not_available THEN
    RETURN 'LOCK_BUSY';
END;
$$;
REVOKE ALL ON FUNCTION imperium_reconciliation.prove_runtime_lost_v1(uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION imperium_reconciliation.prove_runtime_lost_v1(uuid, text) TO __RECON_APP__;
RESET ROLE;
REVOKE CREATE ON SCHEMA imperium_writer FROM __WRITE_FN__;
REVOKE USAGE,CREATE ON SCHEMA imperium_reconciliation FROM __WRITE_FN__;
