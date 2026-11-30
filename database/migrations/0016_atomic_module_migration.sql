-- SPDX-License-Identifier: MPL-2.0
-- One approved schema_probe V1 conversion. Pending survives a lost dispatch reply.
SET ROLE __OWNER__;
ALTER TABLE private.operator_audit ADD COLUMN approval_revision bigint;
CREATE TABLE private.module_migration_intent (
    plan_id uuid PRIMARY KEY,
    operation_id text NOT NULL UNIQUE REFERENCES private.pending(op),
    activation_id text NOT NULL UNIQUE,
    character_id integer NOT NULL REFERENCES private.character(id),
    operator_id uuid NOT NULL REFERENCES private.operator_identity(id),
    approval_revision bigint NOT NULL,
    approval_digest text NOT NULL,
    expires_at bigint NOT NULL,
    runtime_id uuid NOT NULL REFERENCES private.writer_runtime(id),
    session_id text NOT NULL,
    ownership_version bigint NOT NULL,
    observed_fence bigint NOT NULL,
    activated_fence bigint NOT NULL CHECK (activated_fence=observed_fence+1),
    snapshot_state text NOT NULL,
    activated_fingerprint text NOT NULL,
    prepare_transaction xid8 NOT NULL DEFAULT pg_current_xact_id()
);
CREATE UNIQUE INDEX module_apply_audit_once ON private.operator_audit(operation_id)
    WHERE action='MODULE_MIGRATION_APPLY';
GRANT SELECT,INSERT ON private.module_migration_intent TO __OP_FN__;
GRANT SELECT ON private.module_migration_intent TO __WRITE_FN__;
GRANT SELECT(approval_revision,outcome) ON private.operator_audit TO __OP_FN__;
GRANT SELECT(version,fence,holder,ownership_version,value) ON private.character TO __OP_FN__;
GRANT SELECT(id,schema_probe) ON private.module TO __OP_FN__,__WRITE_FN__;
GRANT SELECT(id,holder,fence,expected,payload,generation,authorization_id) ON private.pending TO __OP_FN__;
GRANT SELECT(character_id,character_version,purpose,bundle,checksum) ON imperium_protection.snapshot TO __PROTECT_FN__;
GRANT SELECT(operation_id,character_id,kind,character_version,bundle,checksum) ON imperium_protection.event TO __PROTECT_FN__;
RESET ROLE;

GRANT CREATE ON SCHEMA imperium_writer TO __WRITE_FN__;
SET ROLE __WRITE_FN__;
CREATE FUNCTION imperium_writer.lock_migration_runtime(rt uuid, proof_key uuid) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,private,pg_temp AS $$
BEGIN
    PERFORM id FROM private.writer_runtime WHERE id=rt AND proof=proof_key
      AND state='ACTIVE' AND db_start=pg_postmaster_start_time() FOR UPDATE NOWAIT;
    RETURN FOUND;
END $$;

ALTER FUNCTION imperium_writer.prepare_v2(uuid,uuid,text,text,bigint,text,text,bigint,bigint,jsonb,text,text)
    RENAME TO prepare_save_internal;
ALTER FUNCTION imperium_writer.apply_v2(uuid,uuid,text,text,bigint,text,text,bigint,bigint,jsonb,text,text)
    RENAME TO apply_save_internal;
REVOKE ALL ON FUNCTION
    imperium_writer.prepare_save_internal(uuid,uuid,text,text,bigint,text,text,bigint,bigint,jsonb,text,text),
    imperium_writer.apply_save_internal(uuid,uuid,text,text,bigint,text,text,bigint,bigint,jsonb,text,text)
    FROM PUBLIC,__WRITE_APP__;

CREATE FUNCTION imperium_writer.regular_save_allowed(rt uuid, wanted bigint, op_key text, activation text, target jsonb)
RETURNS boolean LANGUAGE plpgsql SET search_path=pg_catalog,private,pg_temp AS $$
BEGIN
    IF current_setting('transaction_isolation')<>'read committed' THEN RETURN false; END IF;
    PERFORM id FROM private.writer_runtime WHERE id=rt FOR UPDATE;
    PERFORM id FROM private.character WHERE id=wanted FOR UPDATE;
    RETURN NOT EXISTS(SELECT 1 FROM private.module_migration_intent m
                      WHERE m.operation_id=op_key OR m.activation_id=activation)
       AND NOT EXISTS(SELECT 1 FROM private.module m WHERE m.id=wanted
           AND m.schema_probe->'version'='1'::jsonb AND target#>'{modules,schema_probe,version}'='2'::jsonb);
END $$;

CREATE FUNCTION imperium_writer.prepare_v2(uuid,uuid,text,text,bigint,text,text,bigint,bigint,jsonb,text,text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,imperium_writer,pg_temp AS $$
BEGIN
    IF NOT regular_save_allowed($1,$5,$4,$12,$10) THEN RETURN 'REJECTED'; END IF;
    RETURN prepare_save_internal($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12);
END $$;

CREATE FUNCTION imperium_writer.apply_v2(uuid,uuid,text,text,bigint,text,text,bigint,bigint,jsonb,text,text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,imperium_writer,pg_temp AS $$
BEGIN
    IF NOT regular_save_allowed($1,$5,$4,$12,$10) THEN RETURN 'REJECTED'; END IF;
    RETURN apply_save_internal($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12);
END $$;

REVOKE ALL ON FUNCTION imperium_writer.lock_migration_runtime(uuid,uuid),
    imperium_writer.regular_save_allowed(uuid,bigint,text,text,jsonb),
    imperium_writer.prepare_v2(uuid,uuid,text,text,bigint,text,text,bigint,bigint,jsonb,text,text),
    imperium_writer.apply_v2(uuid,uuid,text,text,bigint,text,text,bigint,bigint,jsonb,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION
    imperium_writer.lock_migration_runtime(uuid,uuid),
    imperium_writer.prepare_save_internal(uuid,uuid,text,text,bigint,text,text,bigint,bigint,jsonb,text,text),
    imperium_writer.apply_save_internal(uuid,uuid,text,text,bigint,text,text,bigint,bigint,jsonb,text,text)
    TO __OP_FN__;
GRANT EXECUTE ON FUNCTION
    imperium_writer.prepare_v2(uuid,uuid,text,text,bigint,text,text,bigint,bigint,jsonb,text,text),
    imperium_writer.apply_v2(uuid,uuid,text,text,bigint,text,text,bigint,bigint,jsonb,text,text)
    TO __WRITE_APP__;
RESET ROLE;
GRANT EXECUTE ON FUNCTION imperium_writer.activate_selection_v1(uuid,uuid,text,bigint,text,text,text,bigint),
    imperium_writer.release_selection_v1(uuid,uuid,bigint,text,text,text,bigint) TO __OP_FN__;
REVOKE CREATE ON SCHEMA imperium_writer FROM __WRITE_FN__;

GRANT CREATE ON SCHEMA imperium_protection TO __PROTECT_FN__;
SET ROLE __PROTECT_FN__;
CREATE FUNCTION imperium_protection.require_migration_snapshot(op uuid, wanted integer, result_version bigint,
    account_key text, expected_probe jsonb) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,imperium_protection,pg_temp AS $$
DECLARE body jsonb; hash text;
BEGIN
    body:=imperium_protection.capture_v1(wanted);
    hash:=imperium_protection.digest_v1(body);
    IF NOT imperium_protection.valid_bundle_v1(body,hash,wanted,result_version)
       OR body->>'account' IS DISTINCT FROM account_key
       OR body#>'{modules,schema_probe}' IS DISTINCT FROM expected_probe
       OR NOT EXISTS(SELECT 1 FROM imperium_protection.event e
           WHERE e.operation_id=op AND e.character_id=wanted AND e.kind='SAVE'
           AND e.character_version=result_version AND e.bundle=body AND e.checksum=hash)
    THEN RAISE EXCEPTION 'MIGRATION_EVENT_INVALID'; END IF;
    IF NOT EXISTS(SELECT 1 FROM imperium_protection.snapshot s
       WHERE s.character_id=wanted AND s.character_version=result_version AND s.purpose='PERIODIC') THEN
        INSERT INTO imperium_protection.snapshot(character_id,character_version,purpose,bundle,checksum)
        VALUES(wanted,result_version,'PERIODIC',body,hash);
    END IF;
    IF NOT EXISTS(SELECT 1 FROM imperium_protection.snapshot s WHERE s.character_id=wanted
       AND s.character_version=result_version AND s.purpose='PERIODIC' AND s.bundle=body AND s.checksum=hash)
       OR EXISTS(SELECT 1 FROM imperium_protection.snapshot s WHERE s.character_id=wanted
       AND s.character_version=result_version AND (s.bundle IS DISTINCT FROM body OR s.checksum IS DISTINCT FROM hash))
    THEN RAISE EXCEPTION 'MIGRATION_SNAPSHOT_INVALID'; END IF;
END $$;
REVOKE ALL ON FUNCTION imperium_protection.require_migration_snapshot(uuid,integer,bigint,text,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION imperium_protection.require_migration_snapshot(uuid,integer,bigint,text,jsonb) TO __OP_FN__;
RESET ROLE;
REVOKE CREATE ON SCHEMA imperium_protection FROM __PROTECT_FN__;

GRANT CREATE ON SCHEMA imperium_operator TO __OP_FN__;
SET ROLE __OP_FN__;
CREATE FUNCTION imperium_operator.stamp_module_approval() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,private,pg_temp AS $$
BEGIN
    SELECT revision INTO STRICT NEW.approval_revision FROM private.operator_identity WHERE id=NEW.operator_id;
    RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION imperium_operator.stamp_module_approval() FROM PUBLIC;
RESET ROLE;
GRANT EXECUTE ON FUNCTION imperium_operator.stamp_module_approval() TO __OWNER__;
SET ROLE __OWNER__;
CREATE TRIGGER module_approval_revision BEFORE INSERT ON private.operator_audit
FOR EACH ROW WHEN (NEW.action='MODULE_MIGRATION_APPROVAL' AND NEW.outcome='APPROVED')
EXECUTE FUNCTION imperium_operator.stamp_module_approval();
RESET ROLE;
SET ROLE __OP_FN__;

CREATE FUNCTION imperium_operator.reserve_module_migration_v1(
    token uuid, plan uuid, wanted integer, fingerprint text, points integer, expiry bigint,
    rt uuid, proof_key uuid, subject_key text, session_key text, holder_key text, gen text, selection_epoch bigint)
RETURNS TABLE(status text, operation_id text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,private,imperium_operator,imperium_writer,pg_temp AS $$
DECLARE account_key text; actor uuid; revision_key bigint; seal text; observed record; activation record;
    source_value integer; target jsonb; op uuid; active_fingerprint text;
BEGIN
    IF plan IS NULL OR wanted IS NULL OR wanted<=0 OR fingerprint IS NULL OR fingerprint !~ '^[a-f0-9]{64}$'
       OR points IS NULL OR points NOT BETWEEN 0 AND 9999 OR expiry IS NULL
       OR expiry<=extract(epoch FROM clock_timestamp()) OR selection_epoch IS NULL OR selection_epoch<=0
       OR holder_key IS NULL OR holder_key !~ '^[A-Za-z0-9_-]{1,128}$'
       OR gen IS NULL OR gen !~ '^[A-Za-z0-9_-]{1,128}$'
       OR current_setting('transaction_isolation')<>'read committed'
       OR current_setting('synchronous_commit')<>'on' OR current_setting('fsync')<>'on'
    THEN RETURN QUERY SELECT 'REJECTED'::text,NULL::text; RETURN; END IF;

    SELECT c.account INTO account_key FROM private.character c WHERE c.id=wanted;
    actor:=authorize_internal(token,'module.migration.approve',account_key);
    SELECT i.revision INTO revision_key FROM private.operator_identity i WHERE i.id=actor;
    seal:=encode(sha256(convert_to(jsonb_build_array(wanted,fingerprint,points,expiry,rt,session_key)::text,'UTF8')),'hex');
    IF actor IS NULL OR NOT EXISTS(SELECT 1 FROM private.operator_audit a
        WHERE a.operation_id=plan AND a.operator_id=actor AND a.action='MODULE_MIGRATION_APPROVAL'
        AND a.outcome='APPROVED' AND a.approval_revision=revision_key AND a.approval_digest=seal)
    THEN RETURN QUERY SELECT 'REJECTED'::text,NULL::text; RETURN; END IF;
    IF NOT imperium_writer.lock_migration_runtime(rt,proof_key) THEN
        RETURN QUERY SELECT 'STALE'::text,NULL::text; RETURN;
    END IF;
    SELECT c.value INTO source_value FROM private.character c WHERE c.id=wanted AND c.account=account_key FOR UPDATE NOWAIT;
    IF NOT FOUND OR EXISTS(SELECT 1 FROM private.module_migration_intent m WHERE m.plan_id=plan) THEN
        RETURN QUERY SELECT 'STALE'::text,NULL::text; RETURN;
    END IF;
    SELECT * INTO STRICT observed FROM imperium_writer.module_migration_review_v1(rt,proof_key,subject_key,session_key,wanted);
    IF observed.status IS DISTINCT FROM 'CONVERTIBLE' OR observed.probe_state IS DISTINCT FROM 'V1'
       OR observed.points IS DISTINCT FROM points::text OR observed.fingerprint IS DISTINCT FROM fingerprint
       OR NOT pg_try_advisory_xact_lock(18766,wanted)
    THEN RETURN QUERY SELECT 'STALE'::text,NULL::text; RETURN; END IF;
    IF (SELECT e.fingerprint FROM imperium_writer.module_migration_evidence_v1(wanted,observed.snapshot_state) e)
       IS DISTINCT FROM fingerprint OR expiry<=extract(epoch FROM clock_timestamp())
    THEN RETURN QUERY SELECT 'STALE'::text,NULL::text; RETURN; END IF;

    SELECT * INTO STRICT activation FROM imperium_writer.activate_selection_v1(
        rt,proof_key,subject_key,wanted,session_key,holder_key,gen,selection_epoch);
    IF activation.status IS DISTINCT FROM 'ACTIVE' OR activation.account_id IS DISTINCT FROM account_key
       OR activation.fence::bigint IS DISTINCT FROM observed.fence::bigint+1
    THEN RAISE EXCEPTION 'MIGRATION_ACTIVATION_REJECTED'; END IF;
    target:=jsonb_build_object('schema',1,'value',source_value,
        'modules',jsonb_build_object('schema_probe',jsonb_build_object('version',2,'points',points,'bonus',points*2)));
    op:=gen_random_uuid();
    IF imperium_writer.prepare_save_internal(rt,proof_key,subject_key,op::text,wanted,account_key,holder_key,
        activation.fence::bigint,observed.character_version::bigint,target,gen,activation.activation_id) IS DISTINCT FROM 'DURABLE'
    THEN RAISE EXCEPTION 'MIGRATION_PENDING_NOT_DURABLE'; END IF;
    SELECT e.fingerprint INTO STRICT active_fingerprint
    FROM imperium_writer.module_migration_evidence_v1(wanted,observed.snapshot_state) e
    WHERE e.integrity_ref=observed.integrity_ref;
    INSERT INTO private.module_migration_intent(plan_id,operation_id,activation_id,character_id,operator_id,
        approval_revision,approval_digest,expires_at,runtime_id,session_id,ownership_version,observed_fence,
        activated_fence,snapshot_state,activated_fingerprint)
    VALUES(plan,op::text,activation.activation_id,wanted,actor,revision_key,seal,expiry,rt,session_key,
        observed.ownership_version::bigint,observed.fence::bigint,activation.fence::bigint,observed.snapshot_state,active_fingerprint);
    RETURN QUERY SELECT 'DURABLE'::text,op::text;
EXCEPTION WHEN lock_not_available THEN
    RETURN QUERY SELECT 'STALE'::text,NULL::text;
END $$;


CREATE FUNCTION imperium_operator.apply_module_migration_v1(
    token uuid, plan uuid, op uuid, rt uuid, proof_key uuid,
    subject_key text, session_key text, holder_key text, gen text, selection_epoch bigint)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,private,imperium_operator,imperium_writer,imperium_protection,pg_temp AS $$
DECLARE intent private.module_migration_intent%ROWTYPE; journal record; head record; actor uuid; applied text;
    observed_points integer; target jsonb;
BEGIN
    IF token IS NULL OR plan IS NULL OR op IS NULL OR rt IS NULL OR proof_key IS NULL
       OR subject_key IS NULL OR session_key IS NULL OR holder_key IS NULL OR gen IS NULL
       OR selection_epoch IS NULL OR selection_epoch<=0 OR current_setting('transaction_isolation')<>'read committed'
       OR current_setting('synchronous_commit')<>'on' OR current_setting('fsync')<>'on'
    THEN RETURN 'REJECTED'; END IF;
    SELECT * INTO intent FROM private.module_migration_intent m
    WHERE m.plan_id=plan AND m.operation_id=op::text AND m.runtime_id=rt AND m.session_id=session_key;
    IF NOT FOUND OR intent.prepare_transaction=pg_current_xact_id() THEN RETURN 'REJECTED'; END IF;

    SELECT p.id,p.account,p.holder,p.fence,p.expected,p.payload,p.generation,p.authorization_id INTO STRICT journal
    FROM private.pending p WHERE p.op=intent.operation_id;
    actor:=authorize_internal(token,'module.migration.approve',journal.account);
    IF actor IS NULL OR actor IS DISTINCT FROM intent.operator_id OR NOT EXISTS(
        SELECT 1 FROM private.operator_identity i WHERE i.id=actor AND i.revision=intent.approval_revision)
    OR NOT EXISTS(SELECT 1 FROM private.operator_audit a WHERE a.operation_id=plan
        AND a.action='MODULE_MIGRATION_APPROVAL' AND a.outcome='APPROVED' AND a.operator_id=actor
        AND a.approval_revision=intent.approval_revision AND a.approval_digest=intent.approval_digest)
    THEN RETURN 'REJECTED'; END IF;
    IF NOT imperium_writer.lock_migration_runtime(rt,proof_key) THEN RETURN 'STALE'; END IF;
    SELECT c.account,c.version,c.fence,c.holder,c.ownership_version,c.value INTO head
    FROM private.character c WHERE c.id=intent.character_id FOR UPDATE NOWAIT;
    IF NOT FOUND OR journal.id IS DISTINCT FROM intent.character_id
       OR journal.authorization_id IS DISTINCT FROM intent.activation_id
       OR journal.holder IS DISTINCT FROM holder_key OR journal.generation IS DISTINCT FROM gen
       OR head.holder IS DISTINCT FROM holder_key OR head.account IS DISTINCT FROM journal.account
       OR head.version IS DISTINCT FROM journal.expected OR head.ownership_version IS DISTINCT FROM intent.ownership_version
       OR head.fence IS DISTINCT FROM intent.activated_fence OR journal.fence IS DISTINCT FROM intent.activated_fence
       OR intent.expires_at<=extract(epoch FROM clock_timestamp())
       OR NOT pg_try_advisory_xact_lock(18766,intent.character_id)
    THEN RETURN 'STALE'; END IF;
    IF (SELECT e.fingerprint FROM imperium_writer.module_migration_evidence_v1(intent.character_id,intent.snapshot_state) e)
       IS DISTINCT FROM intent.activated_fingerprint THEN RETURN 'STALE'; END IF;

    SELECT (m.schema_probe->>'points')::integer INTO observed_points FROM private.module m
    WHERE m.id=intent.character_id AND m.schema_probe->'version'='1'::jsonb;
    IF NOT FOUND THEN RETURN 'STALE'; END IF;
    target:=jsonb_build_object('schema',1,'value',head.value,
        'modules',jsonb_build_object('schema_probe',jsonb_build_object('version',2,'points',observed_points,'bonus',observed_points*2)));
    IF journal.payload IS DISTINCT FROM target THEN RETURN 'STALE'; END IF;

    applied:=imperium_writer.apply_save_internal(rt,proof_key,subject_key,op::text,intent.character_id,
        journal.account,holder_key,journal.fence,journal.expected,target,gen,intent.activation_id);
    IF applied IS DISTINCT FROM 'COMMITTED' THEN RETURN 'STALE'; END IF;
    PERFORM imperium_protection.require_migration_snapshot(op,intent.character_id,journal.expected+1,
        journal.account,target#>'{modules,schema_probe}');
    INSERT INTO private.operator_audit(operator_id,action,outcome,operation_id,approval_digest)
    VALUES(actor,'MODULE_MIGRATION_APPLY','COMMITTED',op,intent.approval_digest);
    IF NOT FOUND THEN RAISE EXCEPTION 'MIGRATION_AUDIT_MISSING'; END IF;
    -- A receipt alone does not acknowledge pending. Revoke this dedicated writer
    -- and leave the exact journal envelope available to the existing reconciler.
    IF imperium_writer.release_selection_v1(rt,proof_key,intent.character_id,session_key,holder_key,gen,selection_epoch)
       IS DISTINCT FROM 'DIRTY' THEN RAISE EXCEPTION 'MIGRATION_RELEASE_NOT_PROVEN'; END IF;
    RETURN 'COMMITTED';
EXCEPTION WHEN lock_not_available THEN
    RETURN 'STALE';
END $$;

REVOKE ALL ON FUNCTION
    imperium_operator.reserve_module_migration_v1(uuid,uuid,integer,text,integer,bigint,uuid,uuid,text,text,text,text,bigint),
    imperium_operator.apply_module_migration_v1(uuid,uuid,uuid,uuid,uuid,text,text,text,text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION
    imperium_operator.reserve_module_migration_v1(uuid,uuid,integer,text,integer,bigint,uuid,uuid,text,text,text,text,bigint),
    imperium_operator.apply_module_migration_v1(uuid,uuid,uuid,uuid,uuid,text,text,text,text,bigint) TO __OP_ACTION_APP__;
RESET ROLE;
REVOKE CREATE ON SCHEMA imperium_operator FROM __OP_FN__;
