-- SPDX-License-Identifier: MPL-2.0
-- The v1 record is the existing schema=1 integer value and its required module.
SET ROLE __OWNER__;
CREATE SEQUENCE private.character_ids AS integer;
SELECT setval('private.character_ids', greatest(coalesce(max(id)::bigint,0)+1,1), false)
FROM private.character;
CREATE TABLE private.character_creation (
    operation_id uuid PRIMARY KEY,
    character_id int NOT NULL UNIQUE REFERENCES private.character(id) ON DELETE RESTRICT,
    initial_account text NOT NULL REFERENCES private.account_identity(account_id)
);
GRANT SELECT,INSERT ON private.character_creation TO __WRITE_FN__;
GRANT INSERT ON private.character, private.module TO __WRITE_FN__;
GRANT SELECT ON private.module TO __WRITE_FN__;
GRANT USAGE ON SEQUENCE private.character_ids TO __WRITE_FN__;
GRANT UPDATE(state) ON private.account_identity TO __WRITE_FN__;
GRANT CREATE ON SCHEMA imperium_writer TO __WRITE_FN__;
RESET ROLE;

CREATE FUNCTION imperium_writer.create_character_v1(
    rt uuid, proof_key uuid, subject_key text, session_key text, op uuid
) RETURNS TABLE(status text, character_id text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,private,pg_temp AS $$
DECLARE owner_id text; new_id integer; prior private.character_creation%ROWTYPE;
BEGIN
    PERFORM id FROM private.writer_runtime WHERE id=rt AND proof=proof_key
      AND state='ACTIVE' AND db_start=pg_postmaster_start_time() FOR UPDATE;
    IF NOT FOUND OR op IS NULL OR session_key IS NULL OR length(session_key) NOT BETWEEN 1 AND 256
       OR EXISTS(SELECT 1 FROM private.revoked_session WHERE runtime_id=rt AND session_id=session_key)
    THEN RETURN QUERY SELECT 'REJECTED'::text,NULL::text; RETURN; END IF;

    SELECT a.account_id INTO owner_id FROM private.platform_identity n
      JOIN private.account_identity a USING(account_id)
      WHERE n.provider='nanos_world' AND n.subject=subject_key AND a.state='ACTIVE'
      FOR UPDATE OF a;
    IF NOT FOUND THEN RETURN QUERY SELECT 'REJECTED'::text,NULL::text; RETURN; END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('create:'||op::text,0));
    SELECT * INTO prior FROM private.character_creation WHERE operation_id=op;
    IF FOUND THEN
        IF prior.initial_account=owner_id AND EXISTS(SELECT 1 FROM private.character
          WHERE id=prior.character_id AND account=owner_id AND lifecycle='ACTIVE') THEN
            RETURN QUERY SELECT 'REPLAY'::text,prior.character_id::text;
        ELSE RETURN QUERY SELECT 'REJECTED'::text,NULL::text; END IF;
        RETURN;
    END IF;
    new_id:=nextval('private.character_ids');
    INSERT INTO private.character(id,account,holder,fence,version,value)
      VALUES(new_id,owner_id,'unassigned',1,1,0);
    INSERT INTO private.module VALUES(new_id,0);
    INSERT INTO private.character_creation VALUES(op,new_id,owner_id);
    IF NOT EXISTS(SELECT 1 FROM private.character c JOIN private.module m USING(id)
        JOIN private.character_creation cr ON cr.character_id=c.id
        WHERE c.id=new_id AND c.account=owner_id AND cr.operation_id=op
          AND c.version=1 AND c.value=0 AND m.value=0)
    THEN RAISE EXCEPTION 'CREATE_INCOMPLETE'; END IF;
    RETURN QUERY SELECT 'CREATED'::text,new_id::text;
END $$;

CREATE FUNCTION imperium_writer.load_character_v1(
    rt uuid, proof_key uuid, subject_key text, session_key text, wanted bigint
) RETURNS TABLE(status text,character_version text,character_value text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,private,pg_temp AS $$
 WITH owned AS (
   SELECT c.version,c.value,CASE
     WHEN c.lifecycle<>'ACTIVE' THEN 'DELETED'
     WHEN c.schema_version<>1 THEN 'UNSUPPORTED_SCHEMA'
     WHEN c.value NOT BETWEEN 0 AND 999999 OR m.value IS DISTINCT FROM c.value THEN 'CORRUPT'
     ELSE 'LOADED' END AS outcome
   FROM private.writer_runtime r JOIN private.platform_identity n ON n.provider='nanos_world' AND n.subject=subject_key
   JOIN private.account_identity a ON a.account_id=n.account_id AND a.state='ACTIVE'
   JOIN private.character c ON c.account=a.account_id AND c.id=wanted
   LEFT JOIN private.module m ON m.id=c.id
   WHERE r.id=rt AND r.proof=proof_key AND r.state='ACTIVE' AND r.db_start=pg_postmaster_start_time()
     AND length(session_key) BETWEEN 1 AND 256
     AND NOT EXISTS(SELECT 1 FROM private.revoked_session WHERE runtime_id=rt AND session_id=session_key)
 )
 SELECT outcome,CASE WHEN outcome='LOADED' THEN version::text END,CASE WHEN outcome='LOADED' THEN value::text END FROM owned
 UNION ALL SELECT 'NOT_FOUND',NULL,NULL WHERE NOT EXISTS(SELECT 1 FROM owned)
$$;
ALTER FUNCTION imperium_writer.create_character_v1(uuid,uuid,text,text,uuid) OWNER TO __WRITE_FN__;
ALTER FUNCTION imperium_writer.load_character_v1(uuid,uuid,text,text,bigint) OWNER TO __WRITE_FN__;
REVOKE ALL ON FUNCTION imperium_writer.create_character_v1(uuid,uuid,text,text,uuid),
    imperium_writer.load_character_v1(uuid,uuid,text,text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION imperium_writer.create_character_v1(uuid,uuid,text,text,uuid),
    imperium_writer.load_character_v1(uuid,uuid,text,text,bigint) TO __WRITE_APP__;
REVOKE CREATE ON SCHEMA imperium_writer FROM __WRITE_FN__;

-- Block legacy numeric writes against unknown schema or a damaged required module.
SET ROLE __OWNER__;
CREATE FUNCTION private.check_character_save_v1() RETURNS trigger LANGUAGE plpgsql
SET search_path=pg_catalog,private,pg_temp AS $$
BEGIN
    IF OLD.schema_version<>1 OR OLD.lifecycle<>'ACTIVE' OR OLD.value NOT BETWEEN 0 AND 999999
       OR NOT EXISTS(SELECT 1 FROM private.module WHERE id=OLD.id AND value=OLD.value)
    THEN RAISE EXCEPTION 'CHARACTER_INTEGRITY'; END IF;
    RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION private.check_character_save_v1() FROM PUBLIC;
CREATE TRIGGER check_character_save BEFORE UPDATE OF value ON private.character
FOR EACH ROW EXECUTE FUNCTION private.check_character_save_v1();
RESET ROLE;

-- Reject invalid data before recording durable intent. Existing intents remain recoverable.
GRANT CREATE ON SCHEMA imperium_writer TO __WRITE_FN__;
SET ROLE __WRITE_FN__;
ALTER FUNCTION imperium_writer.prepare_v2(uuid,uuid,text,text,bigint,text,text,bigint,bigint,jsonb,text,text)
    RENAME TO prepare_validated_intent_internal;
REVOKE EXECUTE ON FUNCTION imperium_writer.prepare_validated_intent_internal(uuid,uuid,text,text,bigint,text,text,bigint,bigint,jsonb,text,text) FROM __WRITE_APP__;
CREATE FUNCTION imperium_writer.prepare_v2(p_runtime uuid,p_proof uuid,p_native text,p_op text,p_id bigint,p_account text,p_holder text,p_fence bigint,p_expected bigint,p_payload jsonb,p_gen text,p_auth text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,private,imperium_writer,pg_temp AS $$
BEGIN
    IF jsonb_typeof(p_payload) IS DISTINCT FROM 'object' THEN RETURN 'CONFLICT'; END IF;
    IF p_payload->'schema' IS DISTINCT FROM '1'::jsonb OR jsonb_typeof(p_payload->'value') IS DISTINCT FROM 'number'
       OR p_payload->>'value' !~ '^[0-9]{1,6}$' OR (p_payload-'schema'-'value')<>'{}'::jsonb
    THEN RETURN 'CONFLICT'; END IF;
    PERFORM id FROM private.writer_runtime WHERE id=p_runtime FOR UPDATE;
    PERFORM id FROM private.character WHERE id=p_id FOR UPDATE;
    IF NOT EXISTS(SELECT 1 FROM private.pending WHERE op=p_op) AND NOT EXISTS(
       SELECT 1 FROM private.character c JOIN private.module m USING(id)
       WHERE c.id=p_id AND c.version=p_expected AND c.schema_version=1 AND c.lifecycle='ACTIVE'
       AND c.value=m.value AND c.value BETWEEN 0 AND 999999)
    THEN RETURN 'CONFLICT'; END IF;
    RETURN imperium_writer.prepare_validated_intent_internal(p_runtime,p_proof,p_native,p_op,p_id,p_account,p_holder,p_fence,p_expected,p_payload,p_gen,p_auth);
END $$;
REVOKE ALL ON FUNCTION imperium_writer.prepare_v2(uuid,uuid,text,text,bigint,text,text,bigint,bigint,jsonb,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION imperium_writer.prepare_v2(uuid,uuid,text,text,bigint,text,text,bigint,bigint,jsonb,text,text) TO __WRITE_APP__;
RESET ROLE;
REVOKE CREATE ON SCHEMA imperium_writer FROM __WRITE_FN__;
