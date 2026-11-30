-- SPDX-License-Identifier: MPL-2.0
-- Loopback deployment profile. Production readiness requires independent validation:
-- this only makes an approved, loopback-only production database technically installable.
--
-- Migration time: 0017-0025 accept a LAB database (migration_lab_* on 55432) or a database whose
-- provisioning superuser set  ALTER DATABASE <db> SET imperium.deployment_profile = 'production'.
-- Run time: a session can set any custom GUC, so run-time guards never trust it. This migration
-- records the profile once, in an OWNER-only table, and private.deployment_allowed() reads that row.
DO $lab$
BEGIN
    IF NOT ((current_database() ~ '^migration_lab_[a-z0-9_]+$' AND inet_server_port() = 55432)
            OR coalesce(current_setting('imperium.deployment_profile', true), '') = 'production')
       OR inet_server_addr() IS DISTINCT FROM '127.0.0.1'::inet THEN
        RAISE EXCEPTION 'DEPLOYMENT_PROFILE_REQUIRED';
    END IF;
END;
$lab$;

SET ROLE __OWNER__;
CREATE TABLE private.deployment_profile (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    profile text NOT NULL CHECK (profile = 'production'),
    database_name name NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    recorded_by name NOT NULL DEFAULT SESSION_USER
);
-- A LAB database never gets a row; a production database gets exactly one, for its own name.
INSERT INTO private.deployment_profile(profile, database_name)
SELECT 'production', current_database()
 WHERE coalesce(current_setting('imperium.deployment_profile', true), '') = 'production'
   AND current_database() !~ '^migration_lab_';

CREATE FUNCTION private.deployment_allowed() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, private, pg_temp AS $$
    SELECT inet_server_addr() IS NOT DISTINCT FROM '127.0.0.1'::inet
       AND ((current_database() ~ '^migration_lab_[a-z0-9_]+$' AND inet_server_port() = 55432)
            OR EXISTS (SELECT 1 FROM private.deployment_profile p
                        WHERE p.profile = 'production' AND p.database_name = current_database()))
$$;
REVOKE ALL ON FUNCTION private.deployment_allowed() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION private.deployment_allowed() TO __RECON_FN__;
RESET ROLE;

GRANT CREATE ON SCHEMA imperium_reconciliation TO __RECON_FN__;
SET ROLE __RECON_FN__;
-- 0025's body with only the environment guard changed to private.deployment_allowed().
CREATE OR REPLACE FUNCTION imperium_reconciliation.abort_orphan_save_v1(
    p_op uuid,p_id integer,p_account text,p_holder text,p_fence bigint,p_expected bigint,
    p_payload jsonb,p_generation text,p_activation uuid,p_reference text
) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
-- Persistent objects and the two application validators are schema-qualified.
SET search_path=pg_catalog,private,pg_temp
SET lock_timeout='250ms'
AS $$
DECLARE
    origin uuid;
    activation private.writer_activation%ROWTYPE;
    head private.character%ROWTYPE;
    writer private.character_writer%ROWTYPE;
    pending private.pending%ROWTYPE;
    module_value integer;
    module_probe jsonb;
    module_document jsonb;
BEGIN
    IF private.deployment_allowed() IS DISTINCT FROM true
       OR current_setting('transaction_isolation')<>'read committed'
       OR current_setting('synchronous_commit')<>'on'
       OR current_setting('fsync')<>'on' THEN
        RETURN 'UNSAFE_CONTEXT';
    END IF;
    IF p_op IS NULL OR p_id IS NULL OR p_id<=0 OR p_activation IS NULL
       OR p_account IS NULL OR p_account !~ '^[A-Za-z0-9_-]{1,128}$'
       OR p_holder IS NULL OR p_holder !~ '^[A-Za-z0-9_-]{1,128}$'
       OR p_generation IS NULL OR p_generation !~ '^[A-Za-z0-9_-]{1,128}$'
       OR p_fence IS NULL OR p_fence<=0 OR p_expected IS NULL OR p_expected<=0
       OR p_reference IS NULL OR p_reference !~ '^[A-Za-z0-9_-]{1,64}$'
       OR private.valid_character_payload(p_payload) IS DISTINCT FROM true THEN
        RETURN 'INVALID_ENVELOPE';
    END IF;

    -- Only the immutable activation binding is read to find the lock root.
    SELECT a.runtime_id INTO origin FROM private.writer_activation a WHERE a.id=p_activation;
    IF NOT FOUND THEN RETURN 'ACTIVATION_UNPROVEN'; END IF;
    PERFORM id FROM private.writer_runtime WHERE id=origin FOR UPDATE NOWAIT;
    IF NOT FOUND THEN RETURN 'ACTIVATION_UNPROVEN'; END IF;
    SELECT * INTO head FROM private.character WHERE id=p_id FOR UPDATE NOWAIT;
    IF NOT FOUND THEN RETURN 'HEAD_UNPROVEN'; END IF;
    SELECT * INTO pending FROM private.pending WHERE op=p_op::text FOR UPDATE NOWAIT;
    IF NOT FOUND OR pending.id IS DISTINCT FROM p_id OR pending.account IS DISTINCT FROM p_account
       OR pending.holder IS DISTINCT FROM p_holder OR pending.fence IS DISTINCT FROM p_fence
       OR pending.expected IS DISTINCT FROM p_expected OR pending.payload IS DISTINCT FROM p_payload
       OR pending.generation IS DISTINCT FROM p_generation
       OR pending.authorization_id IS DISTINCT FROM p_activation::text THEN
        RETURN 'PENDING_MISMATCH';
    END IF;

    -- Retention takes only the character protection lock. Cross-character
    -- legacy PREPARE may hold the UUID lock before locking this pending row.
    -- Try both advisory locks. Raising on contention rolls back all locks
    -- acquired in this function's exception block rather than waiting in reverse order.
    IF NOT pg_try_advisory_xact_lock(18766,p_id) THEN
        RAISE EXCEPTION USING ERRCODE='55P03', MESSAGE='orphan SAVE character protection busy';
    END IF;
    IF NOT pg_try_advisory_xact_lock(hashtextextended('protected-operation:'||p_op::text,0)) THEN
        RAISE EXCEPTION USING ERRCODE='55P03', MESSAGE='orphan SAVE operation busy';
    END IF;

    SELECT * INTO activation FROM private.writer_activation WHERE id=p_activation;
    IF NOT FOUND OR activation.runtime_id IS DISTINCT FROM origin OR activation.character_id IS DISTINCT FROM p_id
       OR activation.account_id IS DISTINCT FROM p_account OR activation.holder_id IS DISTINCT FROM p_holder
       OR activation.generation IS DISTINCT FROM p_generation OR activation.fence IS DISTINCT FROM p_fence
       OR activation.selection_epoch IS NULL THEN
        RETURN 'ACTIVATION_UNPROVEN';
    END IF;
    -- M7-C P1: an intent blocks orphan abort only until its approval window has expired.
    -- apply_module_migration_v1 rejects an expired intent, and the fence proof below is
    -- still required, so an expired, never-applied intent can be closed here audited.
    IF EXISTS(SELECT 1 FROM private.module_migration_intent m
              WHERE (m.operation_id=p_op::text OR m.activation_id=p_activation::text)
                AND m.expires_at>extract(epoch FROM clock_timestamp())) THEN
        RETURN 'MIGRATION_INTENT';
    END IF;
    IF EXISTS(SELECT 1 FROM private.receipt r WHERE r.op=p_op::text) THEN
        IF pending.state='ABORTED' THEN RETURN 'EVIDENCE_CONFLICT'; END IF;
        RETURN 'RECEIPT_PRESENT';
    END IF;
    IF EXISTS(SELECT 1 FROM private.history h WHERE h.op=p_op::text)
       OR EXISTS(SELECT 1 FROM imperium_protection.event e WHERE e.operation_id=p_op)
       OR EXISTS(SELECT 1 FROM imperium_protection.restore_receipt r WHERE r.operation_id=p_op)
       OR EXISTS(SELECT 1 FROM private.character_creation r WHERE r.operation_id=p_op)
       OR EXISTS(SELECT 1 FROM private.character_create_intent i WHERE i.operation_id=p_op) THEN
        RETURN 'EVIDENCE_CONFLICT';
    END IF;

    -- Historical proof survives newer selections. This branch cannot write.
    IF pending.state='ABORTED' THEN
        IF activation.state='REVOKED' AND pending.aborted_at IS NOT NULL
           AND pending.aborted_by IS NOT NULL AND pending.abort_reference IS NOT NULL
           AND pending.aborted_fence::numeric=p_fence::numeric+1
           AND EXISTS(SELECT 1 FROM imperium_protection.operation_key k
                      WHERE k.operation_id=p_op AND k.character_id=p_id AND k.kind='SAVE_ABORTED') THEN
            RETURN 'ALREADY_ABORTED';
        END IF;
        RETURN 'EVIDENCE_CONFLICT';
    END IF;
    IF pending.state<>'UNKNOWN' OR EXISTS(
        SELECT 1 FROM imperium_protection.operation_key k WHERE k.operation_id=p_op
    ) THEN
        RETURN 'EVIDENCE_CONFLICT';
    END IF;

    SELECT * INTO writer FROM private.character_writer WHERE character_id=p_id;
    IF NOT FOUND OR writer.state<>'DIRTY' OR activation.state<>'DIRTY'
       OR writer.activation_id IS DISTINCT FROM p_activation OR writer.runtime_id IS DISTINCT FROM origin
       OR writer.session_id IS DISTINCT FROM activation.session_id OR writer.account_id IS DISTINCT FROM p_account
       OR writer.holder_id IS DISTINCT FROM p_holder OR writer.generation IS DISTINCT FROM p_generation
       OR writer.fence IS DISTINCT FROM p_fence OR writer.authorization_id IS DISTINCT FROM p_activation::text
       OR NOT EXISTS(
           SELECT 1 FROM private.character_selection_fence s
           WHERE s.runtime_id=origin AND s.session_id=activation.session_id
             AND s.epoch=activation.selection_epoch AND s.character_id=p_id
             AND s.holder_id=p_holder AND s.generation=p_generation
       ) OR NOT (
           EXISTS(SELECT 1 FROM private.character_selection_fence s
                  WHERE s.runtime_id=origin AND s.session_id=activation.session_id
                    AND s.epoch=activation.selection_epoch AND s.closed)
           OR EXISTS(SELECT 1 FROM private.revoked_session s
                     WHERE s.runtime_id=origin AND s.session_id=activation.session_id)
       ) OR head.holder<>'revoked' OR head.fence::numeric<>p_fence::numeric+1 THEN
        RETURN 'FENCE_UNPROVEN';
    END IF;
    IF EXISTS(SELECT 1 FROM private.pending j WHERE j.id=p_id AND j.op<>p_op::text AND j.state='UNKNOWN') THEN
        RETURN 'OTHER_PENDING';
    END IF;
    IF head.account<>p_account OR head.lifecycle<>'ACTIVE' OR head.schema_version<>1
       OR head.version<>p_expected OR NOT EXISTS(
           SELECT 1 FROM private.account_identity a WHERE a.account_id=p_account AND a.state='ACTIVE'
       ) THEN
        RETURN 'HEAD_UNPROVEN';
    END IF;
    SELECT m.value,m.schema_probe,m.document INTO module_value,module_probe,module_document
      FROM private.module m WHERE m.id=p_id;
    IF NOT FOUND OR module_value IS DISTINCT FROM head.value
       OR EXISTS(SELECT 1 FROM private.history h WHERE h.id=p_id AND h.version>p_expected)
       OR EXISTS(SELECT 1 FROM imperium_protection.event e WHERE e.character_id=p_id AND e.character_version>p_expected)
       OR EXISTS(SELECT 1 FROM imperium_protection.snapshot s WHERE s.character_id=p_id AND s.character_version>p_expected)
       OR NOT EXISTS(
           SELECT 1
           FROM (
               SELECT e.bundle,e.checksum FROM imperium_protection.event e
               WHERE e.character_id=p_id AND e.character_version=p_expected
               UNION ALL
               SELECT s.bundle,s.checksum FROM imperium_protection.snapshot s
               WHERE s.character_id=p_id AND s.character_version=p_expected
           ) baseline
           WHERE imperium_protection.valid_bundle_v1(baseline.bundle,baseline.checksum,p_id,p_expected)
             AND baseline.bundle->>'account'=head.account
             AND baseline.bundle->>'ownership_version'=head.ownership_version::text
             AND baseline.bundle#>'{root,value}'=to_jsonb(head.value)
             AND (baseline.bundle#>'{modules,schema_probe}') IS NOT DISTINCT FROM module_probe
             AND (baseline.bundle#>'{modules,document}') IS NOT DISTINCT FROM module_document
       ) THEN
        RETURN 'BASELINE_UNPROVEN';
    END IF;

    INSERT INTO imperium_protection.operation_key(operation_id,character_id,kind)
    VALUES(p_op,p_id,'SAVE_ABORTED');
    UPDATE private.pending
       SET state='ABORTED',aborted_at=clock_timestamp(),aborted_by=SESSION_USER,
           aborted_fence=head.fence,abort_reference=p_reference
       WHERE op=p_op::text AND state='UNKNOWN';
    IF NOT FOUND THEN RAISE EXCEPTION 'ORPHAN_SAVE_AUDIT_NOT_WRITTEN'; END IF;
    UPDATE private.character_writer SET state='REVOKED'
       WHERE character_id=p_id AND activation_id=p_activation AND state='DIRTY';
    IF NOT FOUND THEN RAISE EXCEPTION 'ORPHAN_SAVE_WRITER_NOT_RELEASED'; END IF;
    UPDATE private.writer_activation SET state='REVOKED' WHERE id=p_activation AND state='DIRTY';
    IF NOT FOUND THEN RAISE EXCEPTION 'ORPHAN_SAVE_ACTIVATION_NOT_RELEASED'; END IF;
    RETURN 'ABORTED';
EXCEPTION WHEN lock_not_available THEN
    RETURN 'LOCK_BUSY';
END;
$$;
RESET ROLE;
REVOKE CREATE ON SCHEMA imperium_reconciliation FROM __RECON_FN__;
