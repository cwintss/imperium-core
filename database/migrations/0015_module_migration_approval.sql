-- SPDX-License-Identifier: MPL-2.0
-- Approval records a decision only. This migration adds no module data write path.
SET ROLE __OWNER__;
ALTER TABLE private.operator_permission DROP CONSTRAINT operator_permission_permission_check;
ALTER TABLE private.operator_permission ADD CHECK
    (permission IN ('recovery.diagnose','character.restore','module.migration.approve'));
ALTER TABLE private.operator_audit ADD COLUMN approval_digest text;
CREATE UNIQUE INDEX operator_module_plan_once ON private.operator_audit(operation_id)
    WHERE action='MODULE_MIGRATION_APPROVAL';
GRANT SELECT(operator_id,action,operation_id,approval_digest) ON private.operator_audit TO __OP_FN__;
RESET ROLE;

GRANT CREATE ON SCHEMA imperium_writer TO __READ_FN__,__WRITE_FN__;
GRANT USAGE ON SCHEMA imperium_writer TO __OP_FN__;
SET ROLE __READ_FN__;
CREATE FUNCTION imperium_writer.module_migration_evidence_v1(wanted integer, snapshot_state text)
RETURNS TABLE(fingerprint text,integrity_ref text,points text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,private,imperium_writer,imperium_protection,pg_temp
AS $$
DECLARE head record; copies jsonb; proof_rows jsonb;
BEGIN
    SELECT c.account,c.value,c.holder,c.version,c.fence,c.ownership_version,m.value AS base_value,m.schema_probe INTO STRICT head
        FROM private.character c JOIN private.module m USING(id) WHERE c.id=wanted;
    SELECT coalesce(jsonb_agg(jsonb_build_array(s.snapshot_id,s.character_version,extract(epoch FROM s.created_at),s.checksum,
                   imperium_protection.digest_v1(s.bundle)) ORDER BY s.character_version DESC,s.created_at DESC,s.snapshot_id DESC),'[]')
    INTO copies FROM (
        SELECT snapshot_id,character_version,created_at,checksum,bundle
        FROM imperium_protection.snapshot WHERE character_id=wanted
        ORDER BY character_version DESC,created_at DESC,snapshot_id DESC LIMIT 33
    ) s;
    SELECT coalesce(jsonb_agg(jsonb_build_array(h.op,h.value,h.schema_probe,r.account,r.result_version,r.payload)
        ORDER BY h.op),'[]') INTO proof_rows
        FROM private.history h LEFT JOIN private.receipt r ON r.op=h.op
        WHERE h.id=wanted AND h.version=head.version;
    integrity_ref:=imperium_protection.digest_v1(jsonb_build_array(copies,proof_rows));
    fingerprint:=imperium_protection.digest_v1(jsonb_build_array(wanted,head.account,head.holder,
        head.version,head.fence,head.ownership_version,head.value,head.base_value,head.schema_probe,
        snapshot_state,integrity_ref,extract(epoch FROM pg_postmaster_start_time())));
    points:=head.schema_probe->>'points';
    RETURN NEXT;
END $$;
REVOKE ALL ON FUNCTION imperium_writer.module_migration_evidence_v1(integer,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION imperium_writer.module_migration_evidence_v1(integer,text) TO __OP_FN__;

CREATE FUNCTION imperium_writer.module_migration_review_v1(rt uuid, proof_key uuid, subject_key text, session_key text, wanted integer)
RETURNS TABLE(status text, reason text, character_version text, fence text, ownership_version text,
              probe_state text, snapshot_state text, fingerprint text, integrity_ref text, points text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,private,imperium_writer,imperium_protection,pg_temp
AS $$
DECLARE observed record;
BEGIN
    SELECT * INTO STRICT observed FROM imperium_writer.preflight_v1(rt,proof_key,subject_key,session_key,wanted);
    status:=observed.status; reason:=observed.reason;
    IF status NOT IN ('INPUT_REQUIRED','CONVERTIBLE') THEN RETURN NEXT; RETURN; END IF;
    character_version:=observed.character_version; fence:=observed.fence; ownership_version:=observed.ownership_version;
    probe_state:=observed.probe_state; snapshot_state:=observed.snapshot_state;
    SELECT e.fingerprint,e.integrity_ref,e.points INTO fingerprint,integrity_ref,points
    FROM imperium_writer.module_migration_evidence_v1(wanted,snapshot_state) e;
    RETURN NEXT;
END $$;
REVOKE ALL ON FUNCTION imperium_writer.module_migration_review_v1(uuid,uuid,text,text,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION imperium_writer.module_migration_review_v1(uuid,uuid,text,text,integer) TO __WRITE_APP__,__OP_FN__;
RESET ROLE;
SET ROLE __WRITE_FN__;
-- Share-lock the owner Writer runtime before the character row, like the existing writer order.
CREATE FUNCTION imperium_writer.lock_module_review_runtime(rt uuid, proof_key uuid) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,private,pg_temp AS $$
BEGIN
    PERFORM id FROM private.writer_runtime WHERE id=rt AND proof=proof_key
       AND state='ACTIVE' AND db_start=pg_postmaster_start_time() FOR SHARE NOWAIT;
    RETURN FOUND;
END $$;
REVOKE ALL ON FUNCTION imperium_writer.lock_module_review_runtime(uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION imperium_writer.lock_module_review_runtime(uuid,uuid) TO __OP_FN__;
RESET ROLE;
REVOKE CREATE ON SCHEMA imperium_writer FROM __READ_FN__,__WRITE_FN__;

GRANT CREATE ON SCHEMA imperium_operator TO __OP_FN__;
SET ROLE __OP_FN__;
CREATE OR REPLACE FUNCTION imperium_operator.set_permission_v1(p_subject text,p_permission text,p_account text,p_enabled boolean)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,private,pg_temp AS $$
DECLARE actor uuid; action_name text; scope_id uuid;
BEGIN
    action_name:=CASE WHEN p_enabled THEN 'GRANT' ELSE 'REVOKE' END;
    IF p_subject IS NULL OR length(p_subject) NOT BETWEEN 1 AND 256 OR p_subject ~ '[[:cntrl:]]'
      OR p_permission IS NULL OR p_permission NOT IN ('recovery.diagnose','character.restore','module.migration.approve')
      OR p_enabled IS NULL OR NOT EXISTS(SELECT 1 FROM private.account_identity a WHERE a.account_id=p_account)
      OR current_setting('synchronous_commit')<>'on' OR current_setting('fsync')<>'on'
    THEN
        INSERT INTO private.operator_audit(action,outcome) VALUES(action_name,'REJECTED');
        RETURN 'REJECTED';
    END IF;
    IF p_enabled THEN
        INSERT INTO private.operator_identity(native_subject) VALUES(p_subject) ON CONFLICT(native_subject) DO NOTHING;
    END IF;
    SELECT id INTO actor FROM private.operator_identity WHERE native_subject=p_subject FOR UPDATE;
    IF NOT FOUND THEN
        INSERT INTO private.operator_audit(action,outcome) VALUES(action_name,'REJECTED');
        RETURN 'REJECTED';
    END IF;
    IF p_enabled THEN
        INSERT INTO private.operator_permission(operator_id,permission,account_id)
          VALUES(actor,p_permission,p_account) ON CONFLICT DO NOTHING RETURNING scope_ref INTO scope_id;
    ELSE
        DELETE FROM private.operator_permission WHERE operator_id=actor AND permission=p_permission AND account_id=p_account
          RETURNING scope_ref INTO scope_id;
    END IF;
    IF FOUND THEN
        UPDATE private.operator_identity SET revision=revision+1 WHERE id=actor;
        INSERT INTO private.operator_audit(operator_id,action,outcome,scope_ref)
          VALUES(actor,action_name||':'||p_permission,'CHANGED',scope_id);
        RETURN 'CHANGED';
    END IF;
    INSERT INTO private.operator_audit(operator_id,action,outcome) VALUES(actor,action_name||':'||p_permission,'UNCHANGED');
    RETURN 'UNCHANGED';
END $$;

CREATE FUNCTION imperium_operator.approve_module_migration_v1(p_token uuid,p_plan uuid,p_character integer,p_fingerprint text,
    p_points integer,p_expiry bigint,p_writer uuid,p_proof uuid,p_subject text,p_owner_session text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,private,imperium_operator,imperium_writer,pg_temp AS $$
DECLARE owner_account text; actor uuid; observed record; seal text; now_epoch bigint;
BEGIN
    now_epoch:=floor(extract(epoch FROM clock_timestamp()))::bigint;
    IF p_plan IS NULL OR p_character IS NULL OR p_character<=0 OR p_fingerprint IS NULL
       OR p_fingerprint !~ '^[a-f0-9]{64}$' OR p_points IS NULL OR p_points NOT BETWEEN 0 AND 9999
       OR p_expiry IS NULL OR p_expiry<=now_epoch OR p_expiry>now_epoch+300
       OR current_setting('transaction_isolation')<>'read committed'
       OR current_setting('synchronous_commit')<>'on' OR current_setting('fsync')<>'on'
    THEN RETURN 'REJECTED'; END IF;

    SELECT c.account INTO owner_account FROM private.character c WHERE c.id=p_character;
    actor:=imperium_operator.authorize_internal(p_token,'module.migration.approve',owner_account);
    IF actor IS NULL THEN RETURN 'REJECTED'; END IF;
    IF NOT imperium_writer.lock_module_review_runtime(p_writer,p_proof) THEN RETURN 'STALE'; END IF;
    PERFORM c.id FROM private.character c WHERE c.id=p_character AND c.account=owner_account FOR UPDATE NOWAIT;
    IF NOT FOUND THEN RETURN 'STALE'; END IF;

    SELECT * INTO STRICT observed FROM imperium_writer.module_migration_review_v1(
        p_writer,p_proof,p_subject,p_owner_session,p_character);
    IF observed.status NOT IN ('INPUT_REQUIRED','CONVERTIBLE') OR observed.fingerprint IS DISTINCT FROM p_fingerprint
       OR (observed.status='CONVERTIBLE' AND observed.points IS DISTINCT FROM p_points::text)
       OR floor(extract(epoch FROM clock_timestamp()))::bigint>=p_expiry
    THEN RETURN 'STALE'; END IF;

    IF NOT pg_try_advisory_xact_lock_shared(18766,p_character) THEN RETURN 'STALE'; END IF;
    IF (SELECT fingerprint FROM imperium_writer.module_migration_evidence_v1(p_character,observed.snapshot_state))
       IS DISTINCT FROM p_fingerprint THEN RETURN 'STALE'; END IF;

    seal:=encode(sha256(convert_to(jsonb_build_array(p_character,p_fingerprint,p_points,p_expiry,p_writer,p_owner_session)::text,'UTF8')),'hex');
    INSERT INTO private.operator_audit(operator_id,action,outcome,operation_id,approval_digest)
    VALUES(actor,'MODULE_MIGRATION_APPROVAL','APPROVED',p_plan,seal)
    ON CONFLICT(operation_id) WHERE action='MODULE_MIGRATION_APPROVAL' DO NOTHING;
    IF FOUND OR EXISTS(SELECT 1 FROM private.operator_audit a WHERE a.operation_id=p_plan
       AND a.action='MODULE_MIGRATION_APPROVAL' AND a.operator_id=actor AND a.approval_digest=seal)
    THEN RETURN 'APPROVED'; END IF;
    RETURN 'REJECTED';
EXCEPTION WHEN lock_not_available THEN
    RETURN 'STALE';
END $$;
REVOKE ALL ON FUNCTION imperium_operator.approve_module_migration_v1(uuid,uuid,integer,text,integer,bigint,uuid,uuid,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION imperium_operator.approve_module_migration_v1(uuid,uuid,integer,text,integer,bigint,uuid,uuid,text,text) TO __OP_ACTION_APP__;
RESET ROLE;
REVOKE CREATE ON SCHEMA imperium_operator FROM __OP_FN__;
