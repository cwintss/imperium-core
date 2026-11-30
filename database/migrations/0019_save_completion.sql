-- SPDX-License-Identifier: MPL-2.0
-- LAB ONLY. Normal SAVE completion.
-- A regular SAVE that commits now resolves its own pending envelope in the same
-- transaction, under the runtime, character and pending row locks that
-- apply_save_internal already holds. Operator and module migration paths call
-- apply_save_internal directly and keep their pending UNKNOWN until reconciled.
-- If the in-transaction evidence does not match, nothing is resolved: the SAVE
-- stays committed with an UNKNOWN pending, exactly as before this migration.
DO $lab$
BEGIN
    -- LAB (migration_lab_* on 55432) or a database the provisioning superuser marked
    -- imperium.deployment_profile=production. Loopback only.
    IF NOT ((current_database() ~ '^migration_lab_[a-z0-9_]+$' AND inet_server_port() = 55432)
            OR coalesce(current_setting('imperium.deployment_profile', true), '') = 'production')
       OR inet_server_addr() IS DISTINCT FROM '127.0.0.1'::inet THEN
        RAISE EXCEPTION 'SAVE_COMPLETION_LAB_REQUIRED';
    END IF;
END;
$lab$;

-- CREATE OR REPLACE checks schema CREATE even for the owner; grant it only for this file.
GRANT CREATE ON SCHEMA imperium_writer TO __WRITE_FN__;
SET ROLE __WRITE_FN__;
CREATE OR REPLACE FUNCTION imperium_writer.apply_v2(uuid,uuid,text,text,bigint,text,text,bigint,bigint,jsonb,text,text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,imperium_writer,pg_temp AS $$
DECLARE
    outcome text;
BEGIN
    IF NOT regular_save_allowed($1,$5,$4,$12,$10) THEN RETURN 'REJECTED'; END IF;
    outcome := apply_save_internal($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12);
    IF outcome IS DISTINCT FROM 'COMMITTED' THEN RETURN outcome; END IF;
    -- The receipt was written by this transaction; the full envelope must match it.
    -- Like acknowledge_v1, completion leaves reconciled_* empty: those columns are
    -- operator reconciliation evidence and keep load_v1 limited to real recovery work.
    UPDATE private.pending j
       SET state = 'RESOLVED'
      FROM private.receipt r
     WHERE j.op = $4 AND j.state = 'UNKNOWN'
       AND j.id = $5 AND j.account = $6 AND j.holder = $7 AND j.fence = $8
       AND j.expected = $9 AND j.payload = $10 AND j.generation = $11 AND j.authorization_id = $12
       AND r.op = j.op AND r.id = j.id AND r.account = j.account AND r.holder = j.holder
       AND r.fence = j.fence AND r.expected = j.expected AND r.payload = j.payload
       AND r.result_version = j.expected + 1;
    RETURN 'COMMITTED';
END $$;
RESET ROLE;
REVOKE CREATE ON SCHEMA imperium_writer FROM __WRITE_FN__;
