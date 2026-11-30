-- SPDX-License-Identifier: MPL-2.0
-- LAB ONLY. M7-B operations surface, RECON_APP only.
-- sweep_lost_runtimes_v1: runs prove_runtime_lost_v1 for every ACTIVE runtime. The proof cannot
--   touch a live runtime (ORIGIN_ACTIVE), so the server runs it automatically at startup.
-- recovery_status_v1 / recovery_summary_v1: what still needs an operator (UNKNOWN pending, DIRTY writers).
-- settle_v1: one operator step per operation id. A present receipt is reconciled with resolve_v1;
--   an absent receipt goes to abort_orphan_save_v1. Both keep every existing safety check;
--   settle_v1 only looks the envelope up so the operator never retypes it.
DO $lab$
BEGIN
    -- LAB (migration_lab_* on 55432) or a database the provisioning superuser marked
    -- imperium.deployment_profile=production. Loopback only.
    IF NOT ((current_database() ~ '^migration_lab_[a-z0-9_]+$' AND inet_server_port() = 55432)
            OR coalesce(current_setting('imperium.deployment_profile', true), '') = 'production')
       OR inet_server_addr() IS DISTINCT FROM '127.0.0.1'::inet THEN
        RAISE EXCEPTION 'OPERATIONS_RECOVERY_LAB_REQUIRED';
    END IF;
END;
$lab$;

-- The liveness proof stays owned by WRITE_FN; RECON_FN may only call it.
GRANT USAGE ON SCHEMA imperium_reconciliation TO __WRITE_FN__;
SET ROLE __WRITE_FN__;
GRANT EXECUTE ON FUNCTION imperium_reconciliation.prove_runtime_lost_v1(uuid, text) TO __RECON_FN__;
RESET ROLE;
REVOKE USAGE ON SCHEMA imperium_reconciliation FROM __WRITE_FN__;

GRANT CREATE ON SCHEMA imperium_reconciliation TO __RECON_FN__;
SET ROLE __RECON_FN__;

CREATE FUNCTION imperium_reconciliation.sweep_lost_runtimes_v1(p_reference text)
RETURNS TABLE(runtime_id text, outcome text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, private, pg_temp
AS $$
DECLARE
    candidate uuid;
    result text;
BEGIN
    IF p_reference IS NULL OR p_reference !~ '^[A-Za-z0-9_-]{1,64}$' THEN
        RETURN QUERY SELECT NULL::text, 'INVALID'::text;
        RETURN;
    END IF;
    FOR candidate IN
        SELECT w.id FROM private.writer_runtime w WHERE w.state = 'ACTIVE' ORDER BY w.id LIMIT 64
    LOOP
        BEGIN
            result := imperium_reconciliation.prove_runtime_lost_v1(candidate, p_reference);
        EXCEPTION WHEN OTHERS THEN
            -- One failed proof rolls back only its own subtransaction.
            result := 'ERROR';
        END;
        RETURN QUERY SELECT candidate::text, result;
    END LOOP;
END;
$$;

CREATE FUNCTION imperium_reconciliation.recovery_status_v1()
RETURNS TABLE(operation_id text, character_id text, writer_state text, receipt text, origin text)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, private, pg_temp
AS $$
    SELECT j.op, j.id::text, coalesce(w.state, 'NONE'),
           CASE WHEN EXISTS (SELECT 1 FROM private.receipt r WHERE r.op = j.op) THEN 'PRESENT' ELSE 'ABSENT' END,
           CASE WHEN rt.id IS NULL THEN 'UNPROVEN'
                WHEN rt.state = 'ACTIVE' AND rt.db_start = pg_postmaster_start_time() THEN 'ACTIVE'
                WHEN rt.state = 'ACTIVE' THEN 'PRIOR_DB'
                ELSE 'CLOSED' || coalesce(':' || rt.close_reason, '') END
      FROM private.pending j
      LEFT JOIN private.character_writer w ON w.character_id = j.id
      LEFT JOIN private.writer_activation a ON a.id::text = j.authorization_id
      LEFT JOIN private.writer_runtime rt ON rt.id = a.runtime_id
     WHERE j.state = 'UNKNOWN'
     ORDER BY j.op
     LIMIT 256
$$;

CREATE FUNCTION imperium_reconciliation.recovery_summary_v1()
RETURNS TABLE(active_runtimes text, unknown_pending text, dirty_writers text)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, private, pg_temp
AS $$
    SELECT (SELECT count(*) FROM private.writer_runtime w
             WHERE w.state = 'ACTIVE' AND w.db_start = pg_postmaster_start_time())::text,
           (SELECT count(*) FROM private.pending j WHERE j.state = 'UNKNOWN')::text,
           (SELECT count(*) FROM private.character_writer w WHERE w.state = 'DIRTY')::text
$$;

CREATE FUNCTION imperium_reconciliation.settle_v1(p_op text, p_reference text)
RETURNS TABLE(status text, code text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, private, pg_temp
AS $$
DECLARE
    j private.pending%ROWTYPE;
    v_version bigint;
    resolved record;
    aborted text;
BEGIN
    IF p_op IS NULL OR p_op !~* '^[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}$'
       OR p_reference IS NULL OR p_reference !~ '^[A-Za-z0-9_-]{1,64}$' THEN
        RETURN QUERY SELECT 'REJECTED'::text, 'INVALID'::text;
        RETURN;
    END IF;
    SELECT * INTO j FROM private.pending WHERE op = p_op;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'REJECTED'::text, 'NOT_FOUND'::text;
        RETURN;
    END IF;
    IF j.state <> 'UNKNOWN' THEN
        RETURN QUERY SELECT 'UNCHANGED'::text, j.state;
        RETURN;
    END IF;
    SELECT r.result_version INTO v_version FROM private.receipt r WHERE r.op = p_op;
    IF FOUND THEN
        SELECT * INTO resolved FROM imperium_reconciliation.resolve_v1(
            j.op, j.id, j.account, j.holder, j.fence, j.expected, j.payload,
            j.generation, j.authorization_id, v_version);
        RETURN QUERY SELECT resolved.status, resolved.code;
        RETURN;
    END IF;
    IF j.authorization_id IS NULL
       OR j.authorization_id !~* '^[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}$' THEN
        RETURN QUERY SELECT 'UNKNOWN'::text, 'ACTIVATION_UNPROVEN'::text;
        RETURN;
    END IF;
    aborted := imperium_reconciliation.abort_orphan_save_v1(
        p_op::uuid, j.id, j.account, j.holder, j.fence, j.expected, j.payload,
        j.generation, j.authorization_id::uuid, p_reference);
    RETURN QUERY SELECT CASE WHEN aborted = 'ABORTED' THEN 'ABORTED' ELSE 'UNKNOWN' END, aborted;
END;
$$;

REVOKE ALL ON FUNCTION imperium_reconciliation.sweep_lost_runtimes_v1(text),
    imperium_reconciliation.recovery_status_v1(), imperium_reconciliation.recovery_summary_v1(),
    imperium_reconciliation.settle_v1(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION imperium_reconciliation.sweep_lost_runtimes_v1(text),
    imperium_reconciliation.recovery_status_v1(), imperium_reconciliation.recovery_summary_v1(),
    imperium_reconciliation.settle_v1(text, text) TO __RECON_APP__;
RESET ROLE;
REVOKE CREATE ON SCHEMA imperium_reconciliation FROM __RECON_FN__;
