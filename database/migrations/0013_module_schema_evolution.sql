-- SPDX-License-Identifier: MPL-2.0
-- A dedicated child namespace. NULL denotes pre-enrollment, never a synthetic default.
SET ROLE __OWNER__;
CREATE FUNCTION private.valid_schema_probe(p_data jsonb) RETURNS boolean
LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $$
    SELECT CASE WHEN jsonb_typeof(p_data)='object' AND jsonb_typeof(p_data->'points')='number'
                    AND p_data->>'points' ~ '^(0|[1-9][0-9]{0,3})$'
        THEN p_data=jsonb_build_object('version',1,'points',p_data->'points')
          OR p_data=jsonb_build_object('version',2,'points',p_data->'points','bonus',(p_data->>'points')::integer*2)
        ELSE false END
$$;
CREATE FUNCTION private.valid_character_payload(p_data jsonb) RETURNS boolean
LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $$
    SELECT coalesce(
        p_data->'schema'='1'::jsonb AND jsonb_typeof(p_data->'value')='number'
        AND p_data->>'value' ~ '^[0-9]{1,6}$'
        AND (p_data=jsonb_build_object('schema',1,'value',p_data->'value')
             OR (private.valid_schema_probe(p_data#>'{modules,schema_probe}')
                AND p_data=jsonb_build_object('schema',1,'value',p_data->'value',
                    'modules',jsonb_build_object('schema_probe',p_data#>'{modules,schema_probe}')))),false)
$$;
REVOKE ALL ON FUNCTION private.valid_schema_probe(jsonb),private.valid_character_payload(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION private.valid_schema_probe(jsonb)
    TO __FN__,__WRITE_FN__,__PROTECT_FN__,__RESTORE_FN__,__DIAG_FN__;
GRANT EXECUTE ON FUNCTION private.valid_character_payload(jsonb) TO __FN__,__WRITE_FN__,__DIAG_FN__;
ALTER TABLE private.module ADD COLUMN schema_probe jsonb
    CHECK (schema_probe IS NULL OR private.valid_schema_probe(schema_probe));
ALTER TABLE private.history ADD COLUMN schema_probe jsonb
    CHECK (schema_probe IS NULL OR private.valid_schema_probe(schema_probe));
GRANT SELECT(schema_probe) ON private.module TO __PROTECT_FN__,__RESTORE_FN__;
GRANT UPDATE(schema_probe) ON private.module TO __RESTORE_FN__;
GRANT SELECT(schema_probe) ON private.history TO __DIAG_FN__;
RESET ROLE;

-- Keep the original validator for format 1 and use it to validate the common portion of format 2.
GRANT CREATE ON SCHEMA imperium_protection TO __PROTECT_FN__;
SET ROLE __PROTECT_FN__;
ALTER FUNCTION imperium_protection.valid_bundle_v1(jsonb,text,integer,bigint) RENAME TO valid_legacy_bundle;
CREATE FUNCTION imperium_protection.bundle_status_v2(p_bundle jsonb,p_hash text,p_id integer,p_version bigint)
RETURNS text LANGUAGE plpgsql IMMUTABLE SET search_path=pg_catalog,imperium_protection,pg_temp AS $$
DECLARE probe jsonb; policy text; common jsonb;
BEGIN
    IF p_bundle IS NULL OR p_hash IS NULL OR imperium_protection.digest_v1(p_bundle)<>p_hash THEN
        RETURN 'CORRUPTED';
    END IF;
    IF p_bundle->'format'='1'::jsonb THEN
        IF imperium_protection.valid_legacy_bundle(p_bundle,p_hash,p_id,p_version) THEN
            RETURN 'COMPATIBLE';
        END IF;
        RETURN 'CORRUPTED';
    END IF;
    IF p_bundle->'format' IS DISTINCT FROM '2'::jsonb THEN RETURN 'INCOMPATIBLE'; END IF;
    policy:=p_bundle->>'probe_policy';
    probe:=p_bundle#>'{modules,schema_probe}';
    IF policy IS NULL OR policy NOT IN ('required','optional')
       OR p_bundle->'probe_policy' IS DISTINCT FROM to_jsonb(policy)
       OR (policy='required' AND probe IS NULL) THEN RETURN 'CORRUPTED'; END IF;
    IF probe IS NOT NULL THEN
        IF jsonb_typeof(probe)='object' AND jsonb_typeof(probe->'version')='number'
           AND probe->'version' NOT IN ('1'::jsonb,'2'::jsonb) THEN RETURN 'INCOMPATIBLE'; END IF;
        IF NOT private.valid_schema_probe(probe) THEN RETURN 'CORRUPTED'; END IF;
    END IF;
    common:=jsonb_set((p_bundle-'probe_policy') #- '{modules,schema_probe}','{format}','1');
    IF NOT imperium_protection.valid_legacy_bundle(common,imperium_protection.digest_v1(common),p_id,p_version)
    THEN RETURN 'CORRUPTED'; END IF;
    RETURN 'COMPATIBLE';
END $$;
CREATE FUNCTION imperium_protection.valid_bundle_v1(p_bundle jsonb,p_hash text,p_id integer,p_version bigint)
RETURNS boolean LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,imperium_protection,pg_temp AS $$
    SELECT imperium_protection.bundle_status_v2(p_bundle,p_hash,p_id,p_version)='COMPATIBLE'
$$;
REVOKE ALL ON FUNCTION imperium_protection.bundle_status_v2(jsonb,text,integer,bigint),
    imperium_protection.valid_bundle_v1(jsonb,text,integer,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION imperium_protection.valid_bundle_v1(jsonb,text,integer,bigint),
    imperium_protection.bundle_status_v2(jsonb,text,integer,bigint) TO __RESTORE_FN__;
GRANT EXECUTE ON FUNCTION imperium_protection.valid_bundle_v1(jsonb,text,integer,bigint),
    imperium_protection.bundle_status_v2(jsonb,text,integer,bigint) TO __CLEAN_FN__;
RESET ROLE;
GRANT USAGE ON SCHEMA private TO __CLEAN_FN__;
-- Invoker validators called by retention also need the nested validator.
GRANT EXECUTE ON FUNCTION private.valid_schema_probe(jsonb) TO __CLEAN_FN__;
REVOKE CREATE ON SCHEMA imperium_protection FROM __PROTECT_FN__;

-- Legacy runtime credentials cannot write the new namespace via api.save.
GRANT CREATE ON SCHEMA api TO __FN__;
SET ROLE __FN__;
ALTER FUNCTION api.save(text,integer,text,text,bigint,bigint,jsonb) RENAME TO save_versioned;
REVOKE EXECUTE ON FUNCTION api.save_versioned(text,integer,text,text,bigint,bigint,jsonb) FROM __APP__;
CREATE OR REPLACE FUNCTION api.save_versioned(p_op text,p_id int,p_account text,p_holder text,p_fence bigint,p_expected bigint,p_payload jsonb)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,private,pg_temp AS $$
DECLARE c private.character%ROWTYPE; r private.receipt%ROWTYPE; n int; v int; old_probe jsonb; new_probe jsonb;
BEGIN
 IF p_op IS NULL OR length(btrim(p_op))=0 OR length(p_op)>128 OR p_id IS NULL OR p_id<=0 OR p_account IS NULL OR length(btrim(p_account))=0 OR length(p_account)>128 OR p_holder IS NULL OR length(btrim(p_holder))=0 OR length(p_holder)>128 OR p_fence IS NULL OR p_fence<=0 OR p_expected IS NULL OR p_expected<=0 OR p_payload IS NULL THEN RETURN 'INVALID'; END IF;
 IF NOT private.valid_character_payload(p_payload) THEN RETURN 'INVALID'; END IF;
 new_probe:=p_payload#>'{modules,schema_probe}';
 v:=(p_payload->>'value')::int;
 SELECT * INTO c FROM private.character WHERE id=p_id FOR UPDATE;
 IF NOT FOUND OR c.account IS DISTINCT FROM p_account THEN RETURN 'REJECTED'; END IF;
 SELECT * INTO r FROM private.receipt WHERE op=p_op;
 IF FOUND THEN
  IF r.id IS DISTINCT FROM p_id OR r.account IS DISTINCT FROM p_account OR r.holder IS DISTINCT FROM p_holder OR r.fence IS DISTINCT FROM p_fence OR r.expected IS DISTINCT FROM p_expected OR r.payload IS DISTINCT FROM p_payload THEN RETURN 'CONFLICT'; END IF;
  RETURN 'REPLAY';
 END IF;
 IF c.holder IS DISTINCT FROM p_holder OR c.fence IS DISTINCT FROM p_fence OR c.version IS DISTINCT FROM p_expected THEN RETURN 'REJECTED'; END IF;
 SELECT schema_probe INTO old_probe FROM private.module WHERE id=p_id FOR UPDATE;
 IF NOT FOUND THEN RETURN 'INCOMPLETE'; END IF;
 IF old_probe IS NOT NULL AND (new_probe IS NULL OR
     (old_probe->'version'='2'::jsonb AND new_probe->'version'='1'::jsonb)) THEN RETURN 'REJECTED'; END IF;
 UPDATE private.character SET value=v,version=version+1 WHERE id=p_id AND version=p_expected;
 GET DIAGNOSTICS n=ROW_COUNT; IF n<>1 THEN RAISE EXCEPTION 'LAB_MAIN_COUNT'; END IF;
 UPDATE private.module SET value=v,schema_probe=new_probe WHERE id=p_id;
 GET DIAGNOSTICS n=ROW_COUNT; IF n<>1 THEN RAISE EXCEPTION 'LAB_MODULE_COUNT'; END IF;
 INSERT INTO private.history(op,id,version,value,schema_probe) VALUES(p_op,p_id,c.version+1,v,new_probe);
 GET DIAGNOSTICS n=ROW_COUNT; IF n<>1 THEN RAISE EXCEPTION 'LAB_HISTORY_COUNT'; END IF;
 INSERT INTO private.receipt VALUES(p_op,p_id,p_account,p_holder,p_fence,p_expected,p_payload,c.version+1);
 GET DIAGNOSTICS n=ROW_COUNT; IF n<>1 THEN RAISE EXCEPTION 'LAB_RECEIPT_COUNT'; END IF;
 IF NOT EXISTS(SELECT 1 FROM private.character a JOIN private.module b USING(id) JOIN private.history h ON h.id=a.id AND h.op=p_op JOIN private.receipt rc ON rc.id=a.id AND rc.op=p_op WHERE a.id=p_id AND a.value=b.value AND a.value=h.value AND b.schema_probe IS NOT DISTINCT FROM new_probe
  AND h.schema_probe IS NOT DISTINCT FROM new_probe AND a.version=h.version AND a.version=rc.result_version) THEN RAISE EXCEPTION 'LAB_INTEGRITY'; END IF;
 RETURN 'COMMITTED';
END $$;
CREATE FUNCTION api.save(p_op text,p_id int,p_account text,p_holder text,p_fence bigint,p_expected bigint,p_payload jsonb)
RETURNS text LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,api,pg_temp AS $$
    SELECT CASE WHEN p_payload ? 'modules' THEN 'INVALID'
        ELSE api.save_versioned(p_op,p_id,p_account,p_holder,p_fence,p_expected,p_payload) END
$$;
REVOKE ALL ON FUNCTION api.save(text,integer,text,text,bigint,bigint,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION api.save(text,integer,text,text,bigint,bigint,jsonb) TO __APP__;
RESET ROLE;
REVOKE CREATE ON SCHEMA api FROM __FN__;

GRANT CREATE ON SCHEMA imperium_writer TO __WRITE_FN__;
SET ROLE __WRITE_FN__;
CREATE OR REPLACE FUNCTION imperium_writer.apply_v2(p_runtime uuid,p_proof uuid,p_native text,p_op text,p_id bigint,p_account text,p_holder text,p_fence bigint,p_expected bigint,p_payload jsonb,p_gen text,p_auth text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,private,imperium_writer,api,pg_temp AS $$
DECLARE a private.writer_activation%ROWTYPE;j private.pending%ROWTYPE;
BEGIN
 PERFORM id FROM private.writer_runtime WHERE id=p_runtime FOR UPDATE;
 PERFORM id FROM private.character WHERE id=p_id FOR UPDATE;
 SELECT * INTO a FROM private.writer_activation WHERE id::text=p_auth;
 IF NOT FOUND OR a.account_id IS DISTINCT FROM p_account OR NOT imperium_writer.valid_v1(p_runtime,p_proof,p_native,p_id,a.session_id,p_holder,p_gen,p_fence,p_auth) THEN RETURN 'REJECTED';END IF;
 IF EXISTS(SELECT 1 FROM private.pending other WHERE other.id=p_id AND other.op<>p_op AND other.state='UNKNOWN') THEN RETURN 'UNKNOWN';END IF;
 SELECT * INTO j FROM private.pending WHERE op=p_op FOR UPDATE;
 IF NOT FOUND OR j.id IS DISTINCT FROM p_id OR j.account IS DISTINCT FROM p_account OR j.holder IS DISTINCT FROM p_holder OR j.fence IS DISTINCT FROM p_fence OR j.expected IS DISTINCT FROM p_expected OR j.payload IS DISTINCT FROM p_payload OR j.generation IS DISTINCT FROM p_gen OR j.authorization_id IS DISTINCT FROM p_auth THEN RETURN 'CONFLICT';END IF;
 IF j.state='RESOLVED' AND NOT EXISTS(SELECT 1 FROM private.receipt r WHERE r.op=p_op) THEN RETURN 'UNKNOWN';END IF;
 RETURN api.save_versioned(p_op,p_id::int,p_account,p_holder,p_fence,p_expected,p_payload);
END $$;
CREATE OR REPLACE FUNCTION imperium_writer.prepare_v2(p_runtime uuid,p_proof uuid,p_native text,p_op text,p_id bigint,p_account text,p_holder text,p_fence bigint,p_expected bigint,p_payload jsonb,p_gen text,p_auth text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,private,imperium_writer,pg_temp AS $$
BEGIN
    IF NOT private.valid_character_payload(p_payload) THEN RETURN 'CONFLICT'; END IF;
    PERFORM id FROM private.writer_runtime WHERE id=p_runtime FOR UPDATE;
    PERFORM id FROM private.character WHERE id=p_id FOR UPDATE;
    IF NOT EXISTS(SELECT 1 FROM private.pending WHERE op=p_op) AND NOT EXISTS(
       SELECT 1 FROM private.character c JOIN private.module m USING(id)
       WHERE c.id=p_id AND c.version=p_expected AND c.schema_version=1 AND c.lifecycle='ACTIVE'
       AND c.value=m.value AND c.value BETWEEN 0 AND 999999
       AND (m.schema_probe IS NULL OR (p_payload#>'{modules,schema_probe}' IS NOT NULL
           AND NOT (m.schema_probe->'version'='2'::jsonb AND p_payload#>'{modules,schema_probe,version}'='1'::jsonb))))
    THEN RETURN 'CONFLICT'; END IF;
    RETURN imperium_writer.prepare_validated_intent_internal(p_runtime,p_proof,p_native,p_op,p_id,p_account,p_holder,p_fence,p_expected,p_payload,p_gen,p_auth);
END $$;
CREATE FUNCTION imperium_writer.load_character_v2(rt uuid, proof_key uuid, subject_key text, session_key text, wanted bigint)
RETURNS TABLE(status text,character_version text,character_value text,probe_version text,probe_points text,probe_bonus text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,private,imperium_writer,pg_temp AS $$
    SELECT loaded.status,loaded.character_version,loaded.character_value,
        m.schema_probe->>'version',m.schema_probe->>'points',m.schema_probe->>'bonus'
    FROM imperium_writer.load_character_v1(rt,proof_key,subject_key,session_key,wanted) loaded
    LEFT JOIN private.module m ON loaded.status='LOADED' AND m.id=wanted
$$;
REVOKE ALL ON FUNCTION imperium_writer.load_character_v2(uuid,uuid,text,text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION imperium_writer.load_character_v2(uuid,uuid,text,text,bigint) TO __WRITE_APP__;
RESET ROLE;
REVOKE CREATE ON SCHEMA imperium_writer FROM __WRITE_FN__;

GRANT CREATE ON SCHEMA imperium_protection TO __PROTECT_FN__,__RESTORE_FN__;
SET ROLE __PROTECT_FN__;
CREATE OR REPLACE FUNCTION imperium_protection.capture_v1(p_id integer) RETURNS jsonb
LANGUAGE sql STABLE SET search_path=pg_catalog,private,pg_temp AS $$
    SELECT jsonb_build_object('format',1,'schema',c.schema_version,'character',c.id::text,'version',c.version::text,
      'account',c.account,'ownership_version',c.ownership_version::text,
      'root',jsonb_build_object('value',c.value),
      'modules',jsonb_build_object('required',jsonb_build_object('schema',1,'value',m.value))
          || CASE WHEN m.schema_probe IS NOT NULL THEN jsonb_build_object('schema_probe',m.schema_probe) ELSE '{}'::jsonb END)
      || CASE WHEN m.schema_probe IS NOT NULL THEN '{"format":2,"probe_policy":"required"}'::jsonb ELSE '{}'::jsonb END
    FROM private.character c JOIN private.module m USING(id)
    WHERE c.id=p_id AND c.lifecycle='ACTIVE'
$$;
RESET ROLE;
SET ROLE __RESTORE_FN__;
CREATE OR REPLACE FUNCTION imperium_protection.restore_v1(p_op uuid,p_id integer,p_source uuid,p_expected bigint)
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
    new_probe jsonb;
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
    new_probe:=source.bundle#>'{modules,schema_probe}';
    IF new_probe IS NULL AND before_bundle#>'{modules,schema_probe}' IS NOT NULL THEN
        RETURN QUERY SELECT 'MIGRATION_REQUIRED'::text,NULL::text; RETURN;
    END IF;
    IF new_probe->'version'='1'::jsonb THEN
        new_probe:=jsonb_set(new_probe,'{version}','2')
          || jsonb_build_object('bonus',(new_probe->>'points')::integer*2);
    END IF;
    INSERT INTO imperium_protection.snapshot(character_id,character_version,purpose,bundle,checksum)
        VALUES(p_id,current_version,'PRE_RESTORE',before_bundle,before_checksum) RETURNING snapshot_id INTO before_id;
    new_value:=(source.bundle#>>'{root,value}')::integer;
    UPDATE private.character SET value=new_value,version=current_version+1,fence=current_fence+1,holder='restored'
      WHERE id=p_id AND version=current_version;
    IF NOT FOUND THEN RAISE EXCEPTION 'RESTORE_ROOT_MISSING'; END IF;
    UPDATE private.module SET value=new_value,schema_probe=new_probe WHERE id=p_id;
    IF NOT FOUND THEN RAISE EXCEPTION 'RESTORE_MODULE_MISSING'; END IF;
    PERFORM imperium_protection.record_v1(p_op,p_id,'RESTORE',current_version+1,owner_id);
    SELECT s.snapshot_id INTO STRICT result_id FROM imperium_protection.snapshot s
       WHERE s.character_id=p_id AND s.character_version=current_version+1 AND s.purpose='RESTORE'
       AND (s.bundle#>>'{root,value}')::int=new_value
       AND s.bundle#>'{modules,schema_probe}' IS NOT DISTINCT FROM new_probe;
    INSERT INTO imperium_protection.restore_receipt(operation_id,principal,account_id,character_id,snapshot_id,
        before_snapshot,result_snapshot,expected_version,result_version,source_checksum)
      VALUES(p_op,session_user,owner_id,p_id,p_source,before_id,result_id,p_expected,current_version+1,source.checksum);
    RETURN QUERY SELECT 'RESTORED'::text,(current_version+1)::text;
END $$;
RESET ROLE;

REVOKE CREATE ON SCHEMA imperium_protection FROM __PROTECT_FN__,__RESTORE_FN__;

-- SQL receipt proof survives pruning of protection events.
GRANT CREATE ON SCHEMA imperium_persistence TO __FN__;
GRANT CREATE ON SCHEMA imperium_reconciliation TO __RECON_FN__;
GRANT CREATE ON SCHEMA imperium_diagnostics TO __DIAG_FN__;
SET ROLE __FN__;
CREATE OR REPLACE FUNCTION imperium_persistence.receipt_v1(p_op text,p_id bigint,p_account text,p_holder text,p_fence bigint,p_expected bigint,p_payload jsonb)
RETURNS TABLE(outcome text,operation_id text,character_id text,account_id text,holder_id text,fence text,expected_version text,payload_matches text,integrity_verified text,result_version text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,private,pg_temp AS $$
DECLARE r private.receipt%ROWTYPE;
BEGIN
 SELECT * INTO r FROM private.receipt WHERE op=p_op;
 IF NOT FOUND THEN RETURN QUERY SELECT 'ABSENT'::text,NULL::text,NULL::text,NULL::text,NULL::text,NULL::text,NULL::text,'UNMATCHED'::text,'UNVERIFIED'::text,NULL::text;RETURN;END IF;
 IF r.id IS DISTINCT FROM p_id OR r.account IS DISTINCT FROM p_account OR r.holder IS DISTINCT FROM p_holder OR r.fence IS DISTINCT FROM p_fence OR r.expected IS DISTINCT FROM p_expected OR r.payload IS DISTINCT FROM p_payload THEN RETURN QUERY SELECT 'MISMATCH'::text,NULL::text,NULL::text,NULL::text,NULL::text,NULL::text,NULL::text,'UNMATCHED'::text,'UNVERIFIED'::text,NULL::text;RETURN;END IF;
 RETURN QUERY SELECT 'MATCH'::text,r.op,r.id::text,r.account,r.holder,r.fence::text,r.expected::text,'MATCHED'::text,
 CASE WHEN (r.result_version=r.expected+1 AND EXISTS(SELECT 1 FROM private.history h WHERE h.op=r.op AND h.id=r.id AND h.version=r.result_version AND h.value=(r.payload->>'value')::int
 AND h.schema_probe IS NOT DISTINCT FROM r.payload#>'{modules,schema_probe}')) THEN 'VERIFIED' ELSE 'UNVERIFIED' END,r.result_version::text;
END $$;
CREATE OR REPLACE FUNCTION imperium_persistence.acknowledge_v1(p_op text,p_id bigint,p_account text,p_holder text,p_fence bigint,p_expected bigint,p_payload jsonb,p_gen text,p_auth text,p_version bigint)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,private,pg_temp AS $$
DECLARE j private.pending%ROWTYPE;r private.receipt%ROWTYPE;
BEGIN
 PERFORM id FROM private.character WHERE id=p_id FOR UPDATE;
 SELECT * INTO j FROM private.pending WHERE op=p_op FOR UPDATE;
 IF NOT FOUND OR j.id IS DISTINCT FROM p_id OR j.account IS DISTINCT FROM p_account OR j.holder IS DISTINCT FROM p_holder OR j.fence IS DISTINCT FROM p_fence OR j.expected IS DISTINCT FROM p_expected OR j.payload IS DISTINCT FROM p_payload OR j.generation IS DISTINCT FROM p_gen OR j.authorization_id IS DISTINCT FROM p_auth THEN RETURN 'CONFLICT';END IF;
 SELECT * INTO r FROM private.receipt WHERE op=p_op;
 IF NOT FOUND OR r.id IS DISTINCT FROM j.id OR r.account IS DISTINCT FROM j.account OR r.holder IS DISTINCT FROM j.holder OR r.fence IS DISTINCT FROM j.fence OR r.expected IS DISTINCT FROM j.expected OR r.payload IS DISTINCT FROM j.payload OR r.result_version IS DISTINCT FROM p_version OR r.result_version<>j.expected+1 THEN RETURN 'UNKNOWN';END IF;
 IF NOT EXISTS(SELECT 1 FROM private.history h WHERE h.op=r.op AND h.id=r.id AND h.version=r.result_version AND h.value=(r.payload->>'value')::int
 AND h.schema_probe IS NOT DISTINCT FROM r.payload#>'{modules,schema_probe}') THEN RETURN 'UNKNOWN';END IF;
 UPDATE private.pending SET state='RESOLVED' WHERE op=p_op;
 RETURN 'RESOLVED';
END $$;
RESET ROLE;
SET ROLE __RECON_FN__;
CREATE OR REPLACE FUNCTION imperium_reconciliation.resolve_v1(p_op text,p_id bigint,p_account text,p_holder text,p_fence bigint,p_expected bigint,p_payload jsonb,p_gen text,p_auth text,p_version bigint)
RETURNS TABLE(status text,code text,writer_state text,operation_id text,character_id text,result_version text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,private,pg_temp AS $$
DECLARE a private.writer_activation%ROWTYPE;rt private.writer_runtime%ROWTYPE;
 c private.character%ROWTYPE;j private.pending%ROWTYPE;r private.receipt%ROWTYPE;w private.character_writer%ROWTYPE;
BEGIN
 IF p_op IS NULL OR length(btrim(p_op))=0 OR p_id IS NULL OR p_id<=0 OR p_account IS NULL OR p_holder IS NULL OR
 p_fence IS NULL OR p_fence<=0 OR p_expected IS NULL OR p_expected<=0 OR p_payload IS NULL OR p_gen IS NULL OR p_auth IS NULL OR p_version IS NULL THEN
  RETURN QUERY SELECT 'UNKNOWN'::text,'INVALID_ENVELOPE'::text,NULL::text,p_op,p_id::text,NULL::text;RETURN;
 END IF;
 -- Immutable activation identifies lock root. Re-read all protected evidence after locks.
 SELECT * INTO a FROM private.writer_activation WHERE id::text=p_auth;
 IF NOT FOUND THEN RETURN QUERY SELECT 'UNKNOWN'::text,'ACTIVATION_UNPROVEN'::text,NULL::text,p_op,p_id::text,NULL::text;RETURN;END IF;
 PERFORM id FROM private.writer_runtime WHERE id=a.runtime_id FOR UPDATE;
 SELECT * INTO c FROM private.character WHERE id=p_id FOR UPDATE;
 IF NOT FOUND THEN RETURN QUERY SELECT 'UNKNOWN'::text,'CHARACTER_MISSING'::text,NULL::text,p_op,p_id::text,NULL::text;RETURN;END IF;
 SELECT * INTO j FROM private.pending WHERE op=p_op FOR UPDATE;
 IF NOT FOUND OR j.id IS DISTINCT FROM p_id OR j.account IS DISTINCT FROM p_account OR j.holder IS DISTINCT FROM p_holder OR
 j.fence IS DISTINCT FROM p_fence OR j.expected IS DISTINCT FROM p_expected OR j.payload IS DISTINCT FROM p_payload OR
 j.generation IS DISTINCT FROM p_gen OR j.authorization_id IS DISTINCT FROM p_auth THEN
  RETURN QUERY SELECT 'UNKNOWN'::text,'PENDING_MISMATCH'::text,NULL::text,p_op,p_id::text,NULL::text;RETURN;
 END IF;
 SELECT * INTO w FROM private.character_writer cw WHERE cw.character_id=p_id;
 SELECT * INTO r FROM private.receipt WHERE op=p_op;
 IF NOT FOUND THEN RETURN QUERY SELECT 'UNKNOWN'::text,'RECEIPT_ABSENT'::text,w.state,p_op,p_id::text,NULL::text;RETURN;END IF;
 IF r.id IS DISTINCT FROM j.id OR r.account IS DISTINCT FROM j.account OR r.holder IS DISTINCT FROM j.holder OR
 r.fence IS DISTINCT FROM j.fence OR r.expected IS DISTINCT FROM j.expected OR r.payload IS DISTINCT FROM j.payload OR
 r.result_version IS DISTINCT FROM p_version OR r.result_version<>j.expected+1 OR
 NOT EXISTS(SELECT 1 FROM private.history h WHERE h.op=r.op AND h.id=r.id AND h.version=r.result_version AND h.value=(r.payload->>'value')::int
 AND h.schema_probe IS NOT DISTINCT FROM r.payload#>'{modules,schema_probe}') THEN
  RETURN QUERY SELECT 'UNKNOWN'::text,'RECEIPT_MISMATCH'::text,w.state,p_op,p_id::text,NULL::text;RETURN;
 END IF;
 SELECT * INTO w FROM private.character_writer cw WHERE cw.character_id=p_id;
 IF j.state='RESOLVED' AND j.reconciled_version=r.result_version AND j.reconciled_activation=a.id AND j.reconciled_fence IS NOT NULL THEN
  -- Historical result survives restart/new owners. Never touch a newer writer or head here.
  RETURN QUERY SELECT 'RESOLVED'::text,'ALREADY_RECONCILED'::text,w.state,p_op,p_id::text,r.result_version::text;RETURN;
 END IF;
 SELECT * INTO a FROM private.writer_activation WHERE id::text=p_auth;
 SELECT * INTO rt FROM private.writer_runtime WHERE id=a.runtime_id;
 IF w.character_id IS NULL OR w.state<>'DIRTY' OR w.activation_id IS DISTINCT FROM a.id OR w.runtime_id IS DISTINCT FROM a.runtime_id OR
 a.state<>'DIRTY' OR a.character_id<>c.id OR a.account_id<>c.account OR a.account_id<>j.account OR
 a.fence<>j.fence OR a.holder_id<>j.holder OR a.generation<>j.generation OR
 w.account_id<>a.account_id OR w.fence<>a.fence OR w.holder_id<>a.holder_id OR w.session_id<>a.session_id OR
 w.generation<>a.generation OR w.authorization_id<>a.id::text OR
 NOT(rt.state='CLOSED' OR rt.db_start<>pg_postmaster_start_time() OR EXISTS(SELECT 1 FROM private.revoked_session s WHERE s.runtime_id=rt.id AND s.session_id=a.session_id) OR EXISTS(
   SELECT 1 FROM private.character_selection_fence sf WHERE sf.runtime_id=rt.id AND sf.session_id=a.session_id
    AND sf.epoch=a.selection_epoch AND sf.character_id=a.character_id AND sf.holder_id=a.holder_id
    AND sf.generation=a.generation AND sf.closed)) THEN
  RETURN QUERY SELECT 'UNKNOWN'::text,'WRITER_NOT_REVOKED'::text,w.state,p_op,p_id::text,NULL::text;RETURN;
 END IF;
 IF c.account IS DISTINCT FROM j.account OR c.lifecycle<>'ACTIVE' OR c.schema_version<>1 OR
 c.version IS DISTINCT FROM r.result_version OR c.value IS DISTINCT FROM (r.payload->>'value')::int OR
 c.holder<>'revoked' OR c.fence IS DISTINCT FROM w.fence+1 THEN
  RETURN QUERY SELECT 'UNKNOWN'::text,'HEAD_MISMATCH'::text,w.state,p_op,p_id::text,NULL::text;RETURN;
 END IF;
 IF NOT EXISTS(SELECT 1 FROM private.module m WHERE m.id=c.id AND m.value=c.value AND m.schema_probe IS NOT DISTINCT FROM r.payload#>'{modules,schema_probe}') THEN
  RETURN QUERY SELECT 'UNKNOWN'::text,'HEAD_INCOMPLETE'::text,w.state,p_op,p_id::text,NULL::text;RETURN;
 END IF;
 UPDATE private.pending SET state='RESOLVED',reconciled_version=r.result_version,reconciled_fence=c.fence,reconciled_activation=a.id WHERE op=p_op;
 IF EXISTS(SELECT 1 FROM private.pending other WHERE other.id=p_id AND other.state='UNKNOWN') THEN
  RETURN QUERY SELECT 'RESOLVED'::text,'DIRTY_PENDING'::text,'DIRTY'::text,p_op,p_id::text,r.result_version::text;RETURN;
 END IF;
 UPDATE private.character_writer cw SET state='REVOKED' WHERE cw.character_id=p_id;
 UPDATE private.writer_activation SET state='REVOKED' WHERE id=a.id;
 RETURN QUERY SELECT 'RESOLVED'::text,'RECONCILED'::text,'REVOKED'::text,p_op,p_id::text,r.result_version::text;
END $$;
RESET ROLE;
SET ROLE __DIAG_FN__;
CREATE OR REPLACE FUNCTION imperium_diagnostics.inspect_v1(p_kind text,p_operation uuid)
RETURNS TABLE(operation_id text,operation_kind text,status text,reason text,journal_status text,
    receipt_status text,runtime_status text,generation_status text,fencing_status text,ownership_status text,
    terminal_status text,recommendation text)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path=pg_catalog,private,pg_temp
SET lock_timeout='250ms'
AS $$
DECLARE
    evidence record;
BEGIN
    operation_id:=p_operation::text;
    operation_kind:=p_kind;
    status:='UNKNOWN';
    reason:='NOT_OBSERVED';
    journal_status:='NOT_OBSERVED';
    receipt_status:='NOT_CHECKED';
    runtime_status:='NOT_CHECKED';
    generation_status:='NOT_CHECKED';
    fencing_status:='NOT_CHECKED';
    ownership_status:='NOT_CHECKED';
    terminal_status:='UNPROVEN';
    recommendation:='REQUERY';

    IF p_kind IS NULL OR p_kind NOT IN ('CREATE','SAVE') OR p_operation IS NULL THEN
        RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='invalid diagnostics request';
    END IF;

    IF p_kind='CREATE' THEN
        SELECT i.closed_at,i.close_reason,i.close_origin_db_start,i.close_observed_db_start,
          i.committed_character_id,r.operation_id IS NOT NULL AS has_receipt,
          c.account=i.account_id AS owner_matches,
          r.initial_account=i.account_id AND i.payload_key='character-create:v1:0'
            AND r.payload_key=i.payload_key AND r.character_id=i.committed_character_id
            AND c.lifecycle='ACTIVE' AND c.schema_version=1 AND c.version>=1 AND c.value=m.value
            AND c.value BETWEEN 0 AND 999999 AND (c.version>1 OR c.value=0) AS receipt_matches,
          CASE WHEN rt.id IS NULL THEN 'UNPROVEN'
               WHEN rt.db_start<>pg_postmaster_start_time() THEN 'PRIOR_DB'
               WHEN rt.state='CLOSED' THEN 'CLOSED'
               WHEN s.runtime_id IS NOT NULL THEN 'REVOKED'
               ELSE 'ACTIVE' END AS epoch_status,
          rt.state AS origin_state,rt.db_start AS origin_start
        INTO evidence
        FROM private.character_create_intent i
        JOIN private.recovery_diagnostic_scope scope ON scope.account_id=i.account_id AND scope.principal=session_user
        JOIN private.account_identity owner ON owner.account_id=i.account_id AND owner.state='ACTIVE'
        LEFT JOIN private.character_creation r ON r.operation_id=i.operation_id
        LEFT JOIN private.character c ON c.id=i.committed_character_id
        LEFT JOIN private.module m ON m.id=c.id
        LEFT JOIN private.writer_runtime rt ON rt.id=i.runtime_id
        LEFT JOIN private.revoked_session s ON s.runtime_id=rt.id AND s.session_id=i.session_id
        WHERE i.operation_id=p_operation;
        IF NOT FOUND THEN RETURN NEXT; RETURN; END IF;

        journal_status:=CASE WHEN evidence.closed_at IS NOT NULL THEN 'CANCELED'
                             WHEN evidence.committed_character_id IS NOT NULL THEN 'COMMITTED'
                             ELSE 'PENDING' END;
        runtime_status:=evidence.epoch_status;
        generation_status:='RECORDED_ONLY';
        ownership_status:=CASE WHEN evidence.committed_character_id IS NULL THEN 'SCOPED'
                               WHEN evidence.owner_matches THEN 'MATCH'
                               ELSE 'UNPROVEN' END;
        fencing_status:=CASE WHEN evidence.closed_at IS NOT NULL THEN 'TERMINAL_MARKER'
                             WHEN runtime_status IN ('CLOSED','PRIOR_DB','REVOKED') THEN 'ORIGIN_INVALID'
                             ELSE 'NOT_APPLICABLE' END;
        receipt_status:=CASE WHEN NOT evidence.has_receipt THEN 'ABSENT'
                             WHEN evidence.receipt_matches AND evidence.owner_matches AND evidence.closed_at IS NULL
                             THEN 'VERIFIED' ELSE 'CONFLICT' END;
        IF journal_status='CANCELED' AND NOT evidence.has_receipt AND
           evidence.close_origin_db_start=evidence.origin_start AND
           ((evidence.close_reason='RUNTIME_CLOSED' AND evidence.origin_state='CLOSED') OR
            (evidence.close_reason='DB_RESTARTED' AND evidence.close_observed_db_start<>evidence.origin_start))
        THEN
            status:='CANCELED'; reason:=evidence.close_reason;
            terminal_status:='VERIFIED'; recommendation:='VERIFIED_RESULT';
        ELSIF receipt_status='VERIFIED' THEN
            status:='VERIFIED'; reason:='RECEIPT_MATCH';
            terminal_status:='VERIFIED'; recommendation:='VERIFIED_RESULT';
        ELSIF receipt_status='CONFLICT' OR journal_status<>'PENDING' THEN
            reason:='INTEGRITY_UNVERIFIED'; recommendation:='REVIEW';
        ELSE
            reason:='RECEIPT_ABSENT';
            IF runtime_status<>'ACTIVE' THEN recommendation:='REVIEW'; END IF;
        END IF;
    ELSE
        SELECT j.state,j.reconciled_version,j.reconciled_fence,j.reconciled_activation,
          a.id AS activation_id, r.result_version,
          c.account=j.account AS owner_matches, c.fence AS head_fence,
          j.fence AS intent_fence,r.op IS NOT NULL AS has_receipt,
          (a.character_id=j.id AND a.account_id=j.account AND a.holder_id=j.holder
             AND a.fence=j.fence AND a.generation=j.generation) AS binding_matches,
          a.generation IS DISTINCT FROM j.generation AS generation_mismatch,
          CASE WHEN rt.id IS NULL THEN 'UNPROVEN'
               WHEN rt.db_start<>pg_postmaster_start_time() THEN 'PRIOR_DB'
               WHEN rt.state='CLOSED' THEN 'CLOSED'
               WHEN s.runtime_id IS NOT NULL THEN 'REVOKED'
               ELSE 'ACTIVE' END AS epoch_status,
          r.id=j.id AND r.account=j.account AND r.holder=j.holder AND r.fence=j.fence
            AND r.expected=j.expected AND r.payload=j.payload
            AND r.result_version::numeric=j.expected::numeric+1
            AND h.id=r.id AND h.version=r.result_version
            AND private.valid_character_payload(r.payload) AND h.value::text=r.payload->>'value'
            AND h.schema_probe IS NOT DISTINCT FROM r.payload#>'{modules,schema_probe}' AS receipt_matches
        INTO evidence
        FROM private.pending j
        JOIN private.recovery_diagnostic_scope scope ON scope.account_id=j.account AND scope.principal=session_user
        JOIN private.account_identity owner ON owner.account_id=j.account AND owner.state='ACTIVE'
        LEFT JOIN private.receipt r ON r.op=j.op
        LEFT JOIN private.history h ON h.op=j.op
        LEFT JOIN private.character c ON c.id=j.id
        LEFT JOIN private.writer_activation a ON a.id=CASE
          WHEN j.authorization_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
          THEN j.authorization_id::uuid END
        LEFT JOIN private.writer_runtime rt ON rt.id=a.runtime_id
        LEFT JOIN private.revoked_session s ON s.runtime_id=rt.id AND s.session_id=a.session_id
        WHERE j.op=p_operation::text;
        IF NOT FOUND THEN RETURN NEXT; RETURN; END IF;

        journal_status:=evidence.state;
        ownership_status:=CASE WHEN evidence.owner_matches THEN 'MATCH' ELSE 'UNPROVEN' END;
        runtime_status:=CASE WHEN evidence.activation_id IS NULL THEN 'UNPROVEN'
                             WHEN evidence.generation_mismatch THEN 'GENERATION_MISMATCH'
                             WHEN evidence.binding_matches THEN evidence.epoch_status
                             ELSE 'UNPROVEN' END;
        generation_status:=CASE WHEN evidence.activation_id IS NULL THEN 'UNPROVEN'
                                WHEN evidence.generation_mismatch THEN 'MISMATCH' ELSE 'MATCH' END;
        fencing_status:=CASE WHEN NOT coalesce(evidence.binding_matches,false) OR evidence.head_fence IS NULL
                             THEN 'UNPROVEN'
                             WHEN evidence.head_fence>evidence.intent_fence THEN 'ADVANCED'
                             WHEN evidence.head_fence=evidence.intent_fence THEN 'MATCH'
                             ELSE 'UNPROVEN' END;
        receipt_status:=CASE WHEN NOT evidence.has_receipt THEN 'ABSENT'
                             WHEN evidence.receipt_matches THEN 'VERIFIED' ELSE 'CONFLICT' END;
        IF receipt_status='VERIFIED' AND evidence.owner_matches AND evidence.binding_matches
           AND fencing_status='ADVANCED' AND journal_status='RESOLVED'
           AND evidence.reconciled_version=evidence.result_version
           AND evidence.reconciled_activation=evidence.activation_id
           AND evidence.reconciled_fence::numeric=evidence.intent_fence::numeric+1
           AND evidence.head_fence>=evidence.reconciled_fence
           AND runtime_status IN ('REVOKED','CLOSED','PRIOR_DB')
        THEN
            status:='VERIFIED'; reason:='RECONCILIATION_PROOF';
            terminal_status:='VERIFIED'; recommendation:='VERIFIED_RESULT';
        ELSIF receipt_status='VERIFIED' THEN
            reason:='RECONCILIATION_UNPROVEN'; recommendation:='REVIEW';
        ELSIF receipt_status='CONFLICT' OR journal_status='RESOLVED' THEN
            reason:='INTEGRITY_UNVERIFIED'; recommendation:='REVIEW';
        ELSE
            reason:='RECEIPT_ABSENT';
            IF runtime_status<>'ACTIVE' OR ownership_status<>'MATCH' OR fencing_status<>'MATCH'
            THEN recommendation:='REVIEW'; END IF;
        END IF;
    END IF;
    RETURN NEXT;
EXCEPTION WHEN lock_not_available THEN
    -- MVCC reads ignore ordinary row locks. This means a read lock timed out.
    RETURN QUERY SELECT p_operation::text,p_kind,'UNKNOWN','LOCK_BUSY','NOT_OBSERVED','NOT_CHECKED',
        'NOT_CHECKED','NOT_CHECKED','NOT_CHECKED','NOT_CHECKED','UNPROVEN','REQUERY';
END $$;
RESET ROLE;

REVOKE CREATE ON SCHEMA imperium_persistence FROM __FN__;
REVOKE CREATE ON SCHEMA imperium_reconciliation FROM __RECON_FN__;
REVOKE CREATE ON SCHEMA imperium_diagnostics FROM __DIAG_FN__;
