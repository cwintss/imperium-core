-- SPDX-License-Identifier: MPL-2.0
-- LAB ONLY. An explicit maintenance action for an already fenced normal SAVE.
DO $lab$
DECLARE
    trusted_owner oid := to_regrole('__OWNER__')::oid;
    migrator oid := to_regrole('__MIGRATOR__')::oid;
    reconciliation_owner oid := to_regrole('__RECON_FN__')::oid;
    private_schema pg_namespace%ROWTYPE;
BEGIN
    -- LAB (migration_lab_* on 55432) or a database the provisioning superuser marked
    -- imperium.deployment_profile=production. Loopback only.
    IF NOT ((current_database() ~ '^migration_lab_[a-z0-9_]+$' AND inet_server_port() = 55432)
            OR coalesce(current_setting('imperium.deployment_profile', true), '') = 'production')
       OR inet_server_addr() IS DISTINCT FROM '127.0.0.1'::inet THEN
        RAISE EXCEPTION 'ORPHAN_SAVE_LAB_REQUIRED';
    END IF;
    SELECT * INTO private_schema FROM pg_namespace WHERE nspname='private';
    IF NOT FOUND OR trusted_owner IS NULL OR migrator IS NULL OR reconciliation_owner IS NULL
       OR private_schema.nspowner IS DISTINCT FROM trusted_owner
       OR NOT EXISTS(SELECT 1 FROM pg_roles WHERE oid=trusted_owner
                     AND NOT rolcanlogin AND NOT rolsuper AND NOT rolbypassrls)
       OR EXISTS(
           SELECT 1 FROM aclexplode(coalesce(private_schema.nspacl,acldefault('n',trusted_owner))) acl
           WHERE (acl.privilege_type='CREATE' AND acl.grantee<>trusted_owner)
              OR (acl.privilege_type='USAGE' AND acl.grantee=0)
       )
       OR EXISTS(
           SELECT 1 FROM pg_roles r WHERE NOT r.rolsuper AND r.oid NOT IN (trusted_owner,migrator)
             AND pg_has_role(r.oid,trusted_owner,'MEMBER')
       )
       OR NOT has_schema_privilege(reconciliation_owner,private_schema.oid,'USAGE') THEN
        RAISE EXCEPTION 'ORPHAN_SAVE_UNSAFE_PRIVATE_SCHEMA';
    END IF;
END;
$lab$;

SET ROLE __OWNER__;
ALTER TABLE private.pending
    DROP CONSTRAINT pending_state_check,
    ADD CONSTRAINT pending_state_check CHECK (state IN ('UNKNOWN','RESOLVED','ABORTED')),
    ADD COLUMN aborted_at timestamptz,
    ADD COLUMN aborted_by name,
    ADD COLUMN aborted_fence bigint,
    ADD COLUMN abort_reference text,
    ADD CONSTRAINT orphan_save_abort_evidence CHECK (
        (state<>'ABORTED' AND aborted_at IS NULL AND aborted_by IS NULL
            AND aborted_fence IS NULL AND abort_reference IS NULL)
        OR (state='ABORTED' AND aborted_at IS NOT NULL AND aborted_by IS NOT NULL
            AND aborted_fence IS NOT NULL AND aborted_fence::numeric=fence::numeric+1
            AND abort_reference IS NOT NULL AND abort_reference ~ '^[A-Za-z0-9_-]{1,64}$'
            AND reconciled_version IS NULL AND reconciled_fence IS NULL
            AND reconciled_activation IS NULL));

-- The global UUID primary key remains the arbiter for every writer, including
-- legacy LAB SAVE via the existing receipt trigger. Reservations are not events.
ALTER TABLE imperium_protection.operation_key
    DROP CONSTRAINT operation_key_kind_check,
    ADD CONSTRAINT operation_key_kind_check CHECK (kind IN ('CREATE','SAVE','RESTORE','SAVE_ABORTED'));
ALTER TABLE imperium_protection.event
    ADD CONSTRAINT protection_event_committed_kind CHECK (kind IN ('CREATE','SAVE','RESTORE'));

GRANT CREATE ON SCHEMA imperium_reconciliation TO __RECON_FN__;
GRANT USAGE ON SCHEMA imperium_protection TO __RECON_FN__;
GRANT SELECT (account_id,state) ON private.account_identity TO __RECON_FN__;
GRANT SELECT (operation_id,activation_id) ON private.module_migration_intent TO __RECON_FN__;
GRANT SELECT (operation_id) ON private.character_creation,private.character_create_intent TO __RECON_FN__;
GRANT SELECT (operation_id,character_id,kind),INSERT (operation_id,character_id,kind)
    ON imperium_protection.operation_key TO __RECON_FN__;
GRANT SELECT (operation_id,character_id,character_version,bundle,checksum)
    ON imperium_protection.event TO __RECON_FN__;
GRANT SELECT (character_id,character_version,bundle,checksum)
    ON imperium_protection.snapshot TO __RECON_FN__;
GRANT SELECT (operation_id) ON imperium_protection.restore_receipt TO __RECON_FN__;
GRANT UPDATE (aborted_at,aborted_by,aborted_fence,abort_reference) ON private.pending TO __RECON_FN__;
GRANT EXECUTE ON FUNCTION private.valid_schema_probe(jsonb),private.valid_character_payload(jsonb)
    TO __RECON_FN__;
RESET ROLE;
SET ROLE __PROTECT_FN__;
GRANT EXECUTE ON FUNCTION imperium_protection.valid_bundle_v1(jsonb,text,integer,bigint),
    imperium_protection.bundle_status_v2(jsonb,text,integer,bigint),
    imperium_protection.valid_legacy_bundle(jsonb,text,integer,bigint),
    imperium_protection.digest_v1(jsonb) TO __RECON_FN__;
RESET ROLE;

SET ROLE __RECON_FN__;
-- Keep historical receipt-backed proof discoverable, but keep ABORTED UUIDs
-- out of the bounded recovery page even if a later writer becomes DIRTY.
CREATE OR REPLACE FUNCTION imperium_reconciliation.load_v1()
RETURNS TABLE(operation_id text,character_id text,account_id text,holder_id text,fence text,
 expected_version text,payload text,generation text,authorization_id text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,private,pg_temp AS $$
    SELECT j.op,j.id::text,j.account,j.holder,j.fence::text,j.expected::text,
           j.payload::text,j.generation,j.authorization_id
    FROM private.pending j
    WHERE j.state<>'ABORTED' AND (
        j.state='UNKNOWN' OR j.reconciled_version IS NOT NULL OR
        EXISTS(SELECT 1 FROM private.character_writer w WHERE w.character_id=j.id AND w.state='DIRTY')
    )
    ORDER BY j.op LIMIT 257
$$;

CREATE FUNCTION imperium_reconciliation.abort_orphan_save_v1(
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
BEGIN
    IF current_database() !~ '^migration_lab_[a-z0-9_]+$'
       OR inet_server_addr() IS DISTINCT FROM '127.0.0.1'::inet
       OR inet_server_port() IS DISTINCT FROM 55432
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
    IF EXISTS(SELECT 1 FROM private.module_migration_intent m
              WHERE m.operation_id=p_op::text OR m.activation_id=p_activation::text) THEN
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
    SELECT m.value,m.schema_probe INTO module_value,module_probe FROM private.module m WHERE m.id=p_id;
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
REVOKE ALL ON FUNCTION imperium_reconciliation.abort_orphan_save_v1(
    uuid,integer,text,text,bigint,bigint,jsonb,text,uuid,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION imperium_reconciliation.abort_orphan_save_v1(
    uuid,integer,text,text,bigint,bigint,jsonb,text,uuid,text) TO __RECON_APP__;
RESET ROLE;
REVOKE CREATE ON SCHEMA imperium_reconciliation FROM __RECON_FN__;
