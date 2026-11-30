-- SPDX-License-Identifier: MPL-2.0
-- Only isolated maintenance credentials can execute this surface. Scope starts empty.
GRANT USAGE,CREATE ON SCHEMA imperium_protection TO __RESTORE_FN__;
GRANT USAGE ON SCHEMA private TO __RESTORE_FN__;
SET ROLE __OWNER__;
CREATE TABLE imperium_protection.restore_scope (
    principal name NOT NULL, account_id text NOT NULL REFERENCES private.account_identity(account_id),
    PRIMARY KEY(principal,account_id)
);
CREATE TABLE imperium_protection.restore_receipt (
    operation_id uuid PRIMARY KEY REFERENCES imperium_protection.operation_key(operation_id),
    principal name NOT NULL, account_id text NOT NULL, character_id integer NOT NULL,
    snapshot_id uuid NOT NULL, before_snapshot uuid NOT NULL REFERENCES imperium_protection.snapshot(snapshot_id),
    result_snapshot uuid NOT NULL REFERENCES imperium_protection.snapshot(snapshot_id),
    expected_version bigint NOT NULL, result_version bigint NOT NULL,
    source_checksum text NOT NULL, committed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
GRANT SELECT ON imperium_protection.restore_scope,imperium_protection.operation_key TO __RESTORE_FN__;
GRANT UPDATE(principal) ON imperium_protection.restore_scope TO __RESTORE_FN__; -- Row lock only.
GRANT SELECT,INSERT ON imperium_protection.restore_receipt,imperium_protection.snapshot TO __RESTORE_FN__;
GRANT SELECT(id,account,value,version,fence,holder,lifecycle,ownership_version,schema_version)
    ON private.character TO __RESTORE_FN__;
GRANT UPDATE(value,version,fence,holder) ON private.character TO __RESTORE_FN__;
GRANT SELECT(id,value),UPDATE(value) ON private.module TO __RESTORE_FN__;
GRANT SELECT(character_id,state) ON private.character_writer TO __RESTORE_FN__;
GRANT SELECT(id,state) ON private.pending TO __RESTORE_FN__;
RESET ROLE;

-- The record helper owns its existing protection-only grants. Restore has no direct event/key DML.
SET ROLE __PROTECT_FN__;
ALTER FUNCTION imperium_protection.record_v1(uuid,integer,text,bigint,text) SECURITY DEFINER;
ALTER FUNCTION imperium_protection.record_v1(uuid,integer,text,bigint,text) SET search_path=pg_catalog,imperium_protection,pg_temp;
GRANT EXECUTE ON FUNCTION imperium_protection.record_v1(uuid,integer,text,bigint,text),
    imperium_protection.capture_v1(integer),imperium_protection.digest_v1(jsonb),
    imperium_protection.valid_bundle_v1(jsonb,text,integer,bigint) TO __RESTORE_FN__;
RESET ROLE;

SET ROLE __RESTORE_FN__;
CREATE FUNCTION imperium_protection.restore_v1(p_op uuid,p_id integer,p_source uuid,p_expected bigint)
RETURNS TABLE(status text,result_version text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,private,imperium_protection,pg_temp AS $$
DECLARE
    owner_id text;
    current_version bigint;
    ownership bigint;
    current_fence bigint;
    source imperium_protection.snapshot%ROWTYPE;
    prior imperium_protection.restore_receipt%ROWTYPE;
    before_bundle jsonb;
    before_checksum text;
    before_id uuid;
    result_id uuid;
    new_value integer;
BEGIN
    IF p_op IS NULL OR p_source IS NULL OR p_id IS NULL OR p_id<=0 OR p_expected IS NULL OR p_expected<1
       OR current_setting('transaction_isolation')<>'read committed'
       OR current_setting('synchronous_commit')<>'on' OR current_setting('fsync')<>'on'
    THEN RETURN QUERY SELECT 'REJECTED'::text,NULL::text; RETURN; END IF;
    -- Character lock orders restore against legacy save/activate/revoke. Retention
    -- takes only the protection lock, so it never waits on a character-row lock.
    SELECT c.account,c.version,c.ownership_version,c.fence INTO owner_id,current_version,ownership,current_fence
    FROM private.character c JOIN imperium_protection.restore_scope scope
      ON scope.account_id=c.account AND scope.principal=session_user
    WHERE c.id=p_id AND c.lifecycle='ACTIVE' AND c.schema_version=1 FOR UPDATE OF c FOR KEY SHARE OF scope;
    IF NOT FOUND THEN RETURN QUERY SELECT 'REJECTED'::text,NULL::text; RETURN; END IF;
    IF NOT pg_try_advisory_xact_lock(18766,p_id) THEN
        RETURN QUERY SELECT 'UNKNOWN'::text,NULL::text; RETURN;
    END IF;
    SELECT * INTO prior FROM imperium_protection.restore_receipt r WHERE r.operation_id=p_op;
    IF FOUND THEN
        IF prior.principal=session_user AND prior.account_id=owner_id AND prior.character_id=p_id
           AND prior.snapshot_id=p_source AND prior.expected_version=p_expected
        THEN
            IF EXISTS(SELECT 1 FROM imperium_protection.restore_status_v1(p_op)) THEN
                RETURN QUERY SELECT 'REPLAY'::text,prior.result_version::text;
            ELSE RETURN QUERY SELECT 'UNKNOWN'::text,NULL::text; END IF;
        ELSE RETURN QUERY SELECT 'REJECTED'::text,NULL::text; END IF;
        RETURN;
    END IF;
    IF EXISTS(SELECT 1 FROM imperium_protection.operation_key k WHERE k.operation_id=p_op) THEN
        RETURN QUERY SELECT 'UNKNOWN'::text,NULL::text; RETURN;
    END IF;
    IF current_version<>p_expected OR EXISTS(
       SELECT 1 FROM private.character_writer w WHERE w.character_id=p_id AND w.state IN ('HELD','DIRTY')
    ) OR EXISTS(SELECT 1 FROM private.pending j WHERE j.id=p_id AND j.state='UNKNOWN')
    THEN RETURN QUERY SELECT 'REJECTED'::text,NULL::text; RETURN; END IF;
    SELECT * INTO source FROM imperium_protection.snapshot s WHERE s.snapshot_id=p_source AND s.character_id=p_id;
    IF NOT FOUND OR source.character_version>current_version
       OR NOT imperium_protection.valid_bundle_v1(source.bundle,source.checksum,p_id,source.character_version)
       OR source.bundle->>'account' IS DISTINCT FROM owner_id
       OR source.bundle->>'ownership_version' IS DISTINCT FROM ownership::text
    THEN RETURN QUERY SELECT 'REJECTED'::text,NULL::text; RETURN; END IF;
    before_bundle:=imperium_protection.capture_v1(p_id);
    before_checksum:=imperium_protection.digest_v1(before_bundle);
    IF NOT imperium_protection.valid_bundle_v1(before_bundle,before_checksum,p_id,current_version)
    THEN RETURN QUERY SELECT 'REJECTED'::text,NULL::text; RETURN; END IF;
    INSERT INTO imperium_protection.snapshot(character_id,character_version,purpose,bundle,checksum)
        VALUES(p_id,current_version,'PRE_RESTORE',before_bundle,before_checksum) RETURNING snapshot_id INTO before_id;
    new_value:=(source.bundle#>>'{root,value}')::integer;
    UPDATE private.character SET value=new_value,version=current_version+1,fence=current_fence+1,holder='restored'
      WHERE id=p_id AND version=current_version;
    IF NOT FOUND THEN RAISE EXCEPTION 'RESTORE_ROOT_MISSING'; END IF;
    UPDATE private.module SET value=new_value WHERE id=p_id;
    IF NOT FOUND THEN RAISE EXCEPTION 'RESTORE_MODULE_MISSING'; END IF;
    PERFORM imperium_protection.record_v1(p_op,p_id,'RESTORE',current_version+1,owner_id);
    SELECT s.snapshot_id INTO STRICT result_id FROM imperium_protection.snapshot s
       WHERE s.character_id=p_id AND s.character_version=current_version+1 AND s.purpose='RESTORE'
       AND (s.bundle#>>'{root,value}')::int=new_value;
    INSERT INTO imperium_protection.restore_receipt(operation_id,principal,account_id,character_id,snapshot_id,
        before_snapshot,result_snapshot,expected_version,result_version,source_checksum)
      VALUES(p_op,session_user,owner_id,p_id,p_source,before_id,result_id,p_expected,current_version+1,source.checksum);
    RETURN QUERY SELECT 'RESTORED'::text,(current_version+1)::text;
END $$;

CREATE FUNCTION imperium_protection.restore_status_v1(p_op uuid)
RETURNS TABLE(status text,result_version text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,private,imperium_protection,pg_temp AS $$
    SELECT 'VERIFIED'::text,r.result_version::text FROM imperium_protection.restore_receipt r
    JOIN imperium_protection.restore_scope a ON a.principal=session_user AND a.account_id=r.account_id
    JOIN private.character c ON c.id=r.character_id AND c.account=r.account_id
    JOIN imperium_protection.operation_key k ON k.operation_id=r.operation_id AND k.character_id=r.character_id AND k.kind='RESTORE'
    JOIN imperium_protection.snapshot s ON s.snapshot_id=r.before_snapshot AND s.purpose='PRE_RESTORE'
    JOIN imperium_protection.snapshot after_copy ON after_copy.snapshot_id=r.result_snapshot AND after_copy.purpose='RESTORE'
    WHERE r.operation_id=p_op AND r.principal=session_user
      AND after_copy.character_id=r.character_id AND after_copy.character_version=r.result_version
      AND after_copy.bundle->>'account'=r.account_id
      AND imperium_protection.valid_bundle_v1(after_copy.bundle,after_copy.checksum,after_copy.character_id,after_copy.character_version)
      AND s.character_id=r.character_id AND s.character_version=r.expected_version
      AND r.result_version::numeric=r.expected_version::numeric+1
      AND imperium_protection.valid_bundle_v1(s.bundle,s.checksum,s.character_id,s.character_version)
$$;
REVOKE ALL ON FUNCTION imperium_protection.restore_v1(uuid,integer,uuid,bigint),
    imperium_protection.restore_status_v1(uuid) FROM PUBLIC;
RESET ROLE;
REVOKE CREATE ON SCHEMA imperium_protection FROM __RESTORE_FN__;
GRANT USAGE ON SCHEMA imperium_protection TO __RESTORE_APP__;
GRANT EXECUTE ON FUNCTION imperium_protection.restore_v1(uuid,integer,uuid,bigint),
    imperium_protection.restore_status_v1(uuid) TO __RESTORE_APP__;
