-- SPDX-License-Identifier: MPL-2.0
CREATE SCHEMA imperium_operator AUTHORIZATION __OWNER__;
GRANT USAGE,CREATE ON SCHEMA imperium_operator TO __OP_FN__;
GRANT USAGE ON SCHEMA private,imperium_diagnostics,imperium_protection TO __OP_FN__;
GRANT EXECUTE ON FUNCTION imperium_diagnostics.inspect_v1(text,uuid),
    imperium_protection.restore_v1(uuid,integer,uuid,bigint),
    imperium_protection.restore_status_v1(uuid) TO __OP_FN__;
SET ROLE __OWNER__;

CREATE TABLE private.operator_identity (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    native_subject text NOT NULL UNIQUE,
    revision bigint NOT NULL DEFAULT 1
);
CREATE TABLE private.operator_permission (
    operator_id uuid NOT NULL REFERENCES private.operator_identity,
    permission text NOT NULL CHECK(permission IN ('recovery.diagnose','character.restore')),
    account_id text NOT NULL REFERENCES private.account_identity(account_id),
    scope_ref uuid NOT NULL DEFAULT gen_random_uuid(),
    PRIMARY KEY(operator_id,permission,account_id)
);
CREATE TABLE private.operator_runtime (
    id uuid PRIMARY KEY, proof_hash bytea NOT NULL,
    db_epoch timestamptz NOT NULL DEFAULT pg_postmaster_start_time(),
    closed boolean NOT NULL DEFAULT false
);
CREATE TABLE private.operator_session (
    runtime_id uuid NOT NULL REFERENCES private.operator_runtime,
    session_id text NOT NULL, holder_id text NOT NULL, generation text NOT NULL,
    operator_id uuid NOT NULL REFERENCES private.operator_identity,
    revision bigint NOT NULL, token_hash bytea NOT NULL UNIQUE,
    closed boolean NOT NULL DEFAULT false, PRIMARY KEY(runtime_id,session_id)
);
CREATE TABLE private.operator_revoked_session (
    runtime_id uuid NOT NULL REFERENCES private.operator_runtime,
    session_id text NOT NULL, PRIMARY KEY(runtime_id,session_id)
);
CREATE TABLE private.operator_audit (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(), at timestamptz NOT NULL DEFAULT clock_timestamp(),
    principal name NOT NULL DEFAULT session_user, operator_id uuid,
    action text NOT NULL, outcome text NOT NULL, operation_id uuid, scope_ref uuid
);

GRANT SELECT,INSERT ON private.operator_identity,private.operator_runtime,private.operator_session TO __OP_FN__;
GRANT UPDATE(revision) ON private.operator_identity TO __OP_FN__;
GRANT UPDATE(closed) ON private.operator_runtime,private.operator_session TO __OP_FN__;
GRANT SELECT,INSERT,DELETE ON private.operator_permission TO __OP_FN__;
GRANT INSERT ON private.operator_audit TO __OP_FN__;
GRANT SELECT,INSERT ON private.operator_revoked_session TO __OP_FN__;
GRANT SELECT(account_id) ON private.account_identity TO __OP_FN__;
GRANT SELECT(id,account) ON private.character TO __OP_FN__;
GRANT UPDATE(id) ON private.character TO __OP_FN__; -- Row lock only.
GRANT SELECT(operation_id,account_id) ON private.character_create_intent TO __OP_FN__;
GRANT SELECT(op,account) ON private.pending TO __OP_FN__;
GRANT SELECT(operation_id,account_id) ON imperium_protection.restore_receipt TO __OP_FN__;
RESET ROLE;
SET ROLE __OP_FN__;

CREATE FUNCTION imperium_operator.set_permission_v1(p_subject text,p_permission text,p_account text,p_enabled boolean)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,private,pg_temp AS $$
DECLARE actor uuid; action_name text; scope_id uuid;
BEGIN
    action_name:=CASE WHEN p_enabled THEN 'GRANT' ELSE 'REVOKE' END;
    IF p_subject IS NULL OR length(p_subject) NOT BETWEEN 1 AND 256 OR p_subject ~ '[[:cntrl:]]'
      OR p_permission IS NULL OR p_permission NOT IN ('recovery.diagnose','character.restore')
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

CREATE FUNCTION imperium_operator.open_runtime_v1() RETURNS TABLE(runtime_id text,proof text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,private,pg_temp AS $$
DECLARE new_runtime uuid:=gen_random_uuid(); new_proof uuid:=gen_random_uuid();
BEGIN
    IF current_setting('synchronous_commit')<>'on' OR current_setting('fsync')<>'on' THEN RETURN; END IF;
    -- The isolated operator service has one runtime owner per database.
    -- A replacement fences an unclean previous incarnation, even in the same DB epoch.
    PERFORM pg_advisory_xact_lock(18767,1);
    UPDATE private.operator_runtime SET closed=true WHERE NOT closed;
    INSERT INTO private.operator_runtime(id,proof_hash) VALUES(new_runtime,sha256(uuid_send(new_proof)));
    RETURN QUERY SELECT new_runtime::text,new_proof::text;
END $$;

CREATE FUNCTION imperium_operator.bind_v1(p_runtime uuid,p_proof uuid,p_subject text,p_session text,p_holder text,p_gen text)
RETURNS TABLE(status text,token text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,private,pg_temp AS $$
DECLARE actor uuid; rev bigint; new_token uuid:=gen_random_uuid();
BEGIN
    IF p_session IS NULL OR length(p_session) NOT BETWEEN 1 AND 256
       OR p_holder IS NULL OR p_holder !~ '^[A-Za-z0-9_-]{1,128}$'
       OR p_gen IS NULL OR p_gen !~ '^[A-Za-z0-9_-]{1,128}$'
    THEN RETURN QUERY SELECT 'REJECTED'::text,NULL::text; RETURN; END IF;
    PERFORM id FROM private.operator_runtime WHERE id=p_runtime AND proof_hash=sha256(uuid_send(p_proof))
      AND db_epoch=pg_postmaster_start_time() AND NOT closed FOR UPDATE;
    IF NOT FOUND OR EXISTS(SELECT 1 FROM private.operator_revoked_session s
        WHERE s.runtime_id=p_runtime AND s.session_id=p_session)
    THEN RETURN QUERY SELECT 'REJECTED'::text,NULL::text; RETURN; END IF;
    SELECT id,revision INTO actor,rev FROM private.operator_identity WHERE native_subject=p_subject FOR SHARE;
    IF actor IS NULL OR NOT EXISTS(SELECT 1 FROM private.operator_permission WHERE operator_id=actor) THEN
        INSERT INTO private.operator_audit(action,outcome) VALUES('BIND','REJECTED');
        RETURN QUERY SELECT 'REJECTED'::text,NULL::text; RETURN;
    END IF;
    -- A changed/revoked authorization never rebinds the same logical session.
    INSERT INTO private.operator_session(runtime_id,session_id,holder_id,generation,operator_id,revision,token_hash)
      VALUES(p_runtime,p_session,p_holder,p_gen,actor,rev,sha256(uuid_send(new_token))) ON CONFLICT DO NOTHING;
    IF NOT FOUND THEN RETURN QUERY SELECT 'REJECTED'::text,NULL::text; RETURN; END IF;
    RETURN QUERY SELECT 'BOUND'::text,new_token::text;
END $$;

CREATE FUNCTION imperium_operator.close_v1(p_runtime uuid,p_proof uuid,p_session text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,private,pg_temp AS $$
BEGIN
    PERFORM id FROM private.operator_runtime WHERE id=p_runtime AND proof_hash=sha256(uuid_send(p_proof)) FOR UPDATE;
    IF NOT FOUND THEN RETURN 'REJECTED'; END IF;
    IF p_session IS NULL THEN
        UPDATE private.operator_runtime SET closed=true WHERE id=p_runtime;
    ELSE
        INSERT INTO private.operator_revoked_session VALUES(p_runtime,p_session) ON CONFLICT DO NOTHING;
        UPDATE private.operator_session SET closed=true WHERE runtime_id=p_runtime AND session_id=p_session;
    END IF;
    RETURN 'CLOSED';
END $$;

CREATE FUNCTION imperium_operator.authorize_internal(p_token uuid,p_permission text,p_account text)
RETURNS uuid LANGUAGE plpgsql SET search_path=pg_catalog,private,pg_temp AS $$
DECLARE bound private.operator_session%ROWTYPE; rev bigint;
BEGIN
    SELECT * INTO bound FROM private.operator_session WHERE token_hash=sha256(uuid_send(p_token));
    IF NOT FOUND OR p_account IS NULL THEN RETURN NULL; END IF;
    -- Close takes an exclusive runtime lock. Revocation takes an exclusive
    -- identity row lock. Hold both shared locks until the caller commits.
    PERFORM id FROM private.operator_runtime WHERE id=bound.runtime_id AND NOT closed
      AND db_epoch=pg_postmaster_start_time() FOR SHARE;
    IF NOT FOUND THEN RETURN NULL; END IF;
    SELECT revision INTO rev FROM private.operator_identity WHERE id=bound.operator_id FOR SHARE;
    IF rev IS DISTINCT FROM bound.revision OR NOT EXISTS(
        SELECT 1 FROM private.operator_session s WHERE s.runtime_id=bound.runtime_id
        AND s.session_id=bound.session_id AND NOT s.closed
    ) OR NOT EXISTS(
        SELECT 1 FROM private.operator_permission p WHERE p.operator_id=bound.operator_id
        AND p.permission=p_permission AND p.account_id=p_account
    ) THEN RETURN NULL; END IF;
    RETURN bound.operator_id;
END $$;

CREATE FUNCTION imperium_operator.current_v1(p_token uuid) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,private,pg_temp AS $$
    SELECT CASE WHEN EXISTS(
       SELECT 1 FROM private.operator_session s JOIN private.operator_identity i ON i.id=s.operator_id
        JOIN private.operator_runtime r ON r.id=s.runtime_id
       WHERE s.token_hash=sha256(uuid_send(p_token)) AND NOT s.closed AND NOT r.closed
        AND s.revision=i.revision AND r.db_epoch=pg_postmaster_start_time()
    ) THEN 'CURRENT' ELSE 'REJECTED' END
$$;

CREATE FUNCTION imperium_operator.diagnose_v1(p_token uuid,p_kind text,p_operation uuid)
RETURNS TABLE(status text,reason text,receipt_status text,terminal_status text,recommendation text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,private,imperium_operator,imperium_diagnostics,pg_temp AS $$
DECLARE acct text; actor uuid; result record;
BEGIN
    IF p_kind='CREATE' THEN
        SELECT i.account_id INTO acct FROM private.character_create_intent i WHERE i.operation_id=p_operation;
    ELSIF p_kind='SAVE' THEN
        SELECT j.account INTO acct FROM private.pending j WHERE j.op=p_operation::text;
    END IF;
    actor:=imperium_operator.authorize_internal(p_token,'recovery.diagnose',acct);
    IF actor IS NULL THEN
        INSERT INTO private.operator_audit(action,outcome,operation_id) VALUES('DIAGNOSE','REJECTED',p_operation);
        RETURN QUERY SELECT 'REJECTED'::text,'UNAVAILABLE'::text,NULL::text,NULL::text,NULL::text; RETURN;
    END IF;
    SELECT d.* INTO result FROM imperium_diagnostics.inspect_v1(p_kind,p_operation) d
    WHERE (p_kind='CREATE' AND EXISTS(SELECT 1 FROM private.character_create_intent i WHERE i.operation_id=p_operation AND i.account_id=acct))
       OR (p_kind='SAVE' AND EXISTS(SELECT 1 FROM private.pending j WHERE j.op=p_operation::text AND j.account=acct));
    IF NOT FOUND THEN
        INSERT INTO private.operator_audit(operator_id,action,outcome,operation_id) VALUES(actor,'DIAGNOSE','REJECTED',p_operation);
        RETURN QUERY SELECT 'REJECTED'::text,'UNAVAILABLE'::text,NULL::text,NULL::text,NULL::text; RETURN;
    END IF;
    INSERT INTO private.operator_audit(operator_id,action,outcome,operation_id) VALUES(actor,'DIAGNOSE',result.status,p_operation);
    RETURN QUERY SELECT result.status,result.reason,result.receipt_status,result.terminal_status,result.recommendation;
END $$;

CREATE FUNCTION imperium_operator.restore_v1(p_token uuid,p_operation uuid,p_character integer,p_snapshot uuid,p_expected bigint)
RETURNS TABLE(status text,result_version text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,private,imperium_operator,imperium_protection,pg_temp AS $$
DECLARE acct text; actor uuid; result record;
BEGIN
    SELECT c.account INTO acct FROM private.character c WHERE c.id=p_character;
    actor:=imperium_operator.authorize_internal(p_token,'character.restore',acct);
    IF actor IS NOT NULL THEN
        -- Prevent a scope change between the authorization and existing M3 restore.
        PERFORM id FROM private.character WHERE id=p_character AND account=acct FOR UPDATE;
        IF NOT FOUND THEN actor:=NULL; END IF;
    END IF;
    IF actor IS NULL THEN
        INSERT INTO private.operator_audit(action,outcome,operation_id) VALUES('RESTORE','REJECTED',p_operation);
        RETURN QUERY SELECT 'REJECTED'::text,NULL::text; RETURN;
    END IF;
    SELECT * INTO STRICT result FROM imperium_protection.restore_v1(p_operation,p_character,p_snapshot,p_expected);
    -- Audit failure aborts this statement, including any M3 mutations.
    INSERT INTO private.operator_audit(operator_id,action,outcome,operation_id) VALUES(actor,'RESTORE',result.status,p_operation);
    RETURN QUERY SELECT result.status,result.result_version;
END $$;

CREATE FUNCTION imperium_operator.restore_status_v1(p_token uuid,p_operation uuid)
RETURNS TABLE(status text,result_version text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,private,imperium_operator,imperium_protection,pg_temp AS $$
DECLARE acct text; actor uuid; result record;
BEGIN
    SELECT r.account_id INTO acct FROM imperium_protection.restore_receipt r WHERE r.operation_id=p_operation;
    actor:=imperium_operator.authorize_internal(p_token,'character.restore',acct);
    IF actor IS NULL THEN
        INSERT INTO private.operator_audit(action,outcome,operation_id) VALUES('RESTORE_STATUS','REJECTED',p_operation);
        RETURN QUERY SELECT 'REJECTED'::text,NULL::text; RETURN;
    END IF;
    SELECT * INTO result FROM imperium_protection.restore_status_v1(p_operation);
    IF NOT FOUND THEN
        INSERT INTO private.operator_audit(operator_id,action,outcome,operation_id) VALUES(actor,'RESTORE_STATUS','UNKNOWN',p_operation);
        RETURN QUERY SELECT 'UNKNOWN'::text,NULL::text; RETURN;
    END IF;
    INSERT INTO private.operator_audit(operator_id,action,outcome,operation_id) VALUES(actor,'RESTORE_STATUS',result.status,p_operation);
    RETURN QUERY SELECT result.status,result.result_version;
END $$;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA imperium_operator FROM PUBLIC;
RESET ROLE;
REVOKE CREATE ON SCHEMA imperium_operator FROM __OP_FN__;
GRANT USAGE ON SCHEMA imperium_operator TO __OP_BIND_APP__,__OP_ACTION_APP__,__OP_PROVISION_APP__;
GRANT EXECUTE ON FUNCTION imperium_operator.set_permission_v1(text,text,text,boolean) TO __OP_PROVISION_APP__;
GRANT EXECUTE ON FUNCTION imperium_operator.open_runtime_v1(),imperium_operator.bind_v1(uuid,uuid,text,text,text,text),
    imperium_operator.close_v1(uuid,uuid,text) TO __OP_BIND_APP__;
GRANT EXECUTE ON FUNCTION imperium_operator.current_v1(uuid),imperium_operator.diagnose_v1(uuid,text,uuid),
    imperium_operator.restore_v1(uuid,uuid,integer,uuid,bigint),
    imperium_operator.restore_status_v1(uuid,uuid) TO __OP_ACTION_APP__;
