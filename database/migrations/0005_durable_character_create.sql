-- SPDX-License-Identifier: MPL-2.0
-- Creation has no character ID or writer fence until committed. Keep its journal
-- separate from the existing-character save journal and bind dispatch to its origin.
SET ROLE __OWNER__;
CREATE TABLE private.character_create_intent (
    operation_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id text NOT NULL REFERENCES private.account_identity(account_id),
    runtime_id uuid NOT NULL REFERENCES private.writer_runtime(id),
    session_id text NOT NULL,
    holder_id text NOT NULL,
    generation text NOT NULL,
    payload_key text NOT NULL,
    prepared_tx xid8 NOT NULL DEFAULT pg_current_xact_id(),
    committed_character_id integer UNIQUE REFERENCES private.character(id),
    acknowledged_at timestamptz,
    CHECK (acknowledged_at IS NULL OR committed_character_id IS NOT NULL)
);
CREATE UNIQUE INDEX character_create_open_account
    ON private.character_create_intent(account_id) WHERE acknowledged_at IS NULL;
ALTER TABLE private.character_creation ADD COLUMN payload_key text;
GRANT SELECT, INSERT ON private.character_create_intent TO __WRITE_FN__;
GRANT UPDATE(committed_character_id, acknowledged_at) ON private.character_create_intent TO __WRITE_FN__;
GRANT UPDATE(payload_key) ON private.character_creation TO __WRITE_FN__;
GRANT CREATE ON SCHEMA imperium_writer TO __WRITE_FN__;
RESET ROLE;

SET ROLE __WRITE_FN__;
REVOKE EXECUTE ON FUNCTION imperium_writer.create_character_v1(uuid,uuid,text,text,uuid) FROM __WRITE_APP__;

CREATE FUNCTION imperium_writer.creation_account_internal(rt uuid, proof_key uuid, subject_key text, session_key text)
RETURNS text LANGUAGE sql STABLE SET search_path=pg_catalog,private,pg_temp AS $$
    SELECT a.account_id
    FROM private.writer_runtime r JOIN private.platform_identity n
      ON n.provider='nanos_world' AND n.subject=subject_key
    JOIN private.account_identity a ON a.account_id=n.account_id AND a.state='ACTIVE'
    WHERE r.id=rt AND r.proof=proof_key AND r.state='ACTIVE' AND r.db_start=pg_postmaster_start_time()
      AND length(session_key) BETWEEN 1 AND 256
      AND NOT EXISTS(SELECT 1 FROM private.revoked_session s WHERE s.runtime_id=rt AND s.session_id=session_key)
$$;

CREATE FUNCTION imperium_writer.creation_lock_internal(rt uuid, proof_key uuid, subject_key text, session_key text)
RETURNS text LANGUAGE plpgsql SET search_path=pg_catalog,private,imperium_writer,pg_temp AS $$
DECLARE owner_id text;
BEGIN
    PERFORM id FROM private.writer_runtime WHERE id=rt AND proof=proof_key FOR UPDATE;
    IF NOT FOUND THEN RETURN NULL; END IF;
    SELECT account_id INTO owner_id FROM private.account_identity
      WHERE account_id=imperium_writer.creation_account_internal(rt,proof_key,subject_key,session_key)
        AND state='ACTIVE' FOR UPDATE;
    IF NOT FOUND THEN RETURN NULL; END IF;
    RETURN owner_id;
END $$;

CREATE FUNCTION imperium_writer.prepare_creation_v2(
    rt uuid, proof_key uuid, subject_key text, session_key text, holder_key text, gen_key text, requested jsonb
) RETURNS TABLE(status text,operation_id text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,private,imperium_writer,pg_temp AS $$
DECLARE owner_id text; intent private.character_create_intent%ROWTYPE;
BEGIN
    IF current_setting('synchronous_commit') <> 'on' OR current_setting('fsync') <> 'on'
       OR requested IS DISTINCT FROM '{"schema":1,"value":0}'::jsonb
       OR holder_key IS NULL OR holder_key !~ '^[A-Za-z0-9_-]{1,128}$'
       OR gen_key IS NULL OR gen_key !~ '^[A-Za-z0-9_-]{1,128}$'
    THEN RETURN QUERY SELECT 'REJECTED'::text,NULL::text; RETURN; END IF;
    owner_id:=imperium_writer.creation_lock_internal(rt,proof_key,subject_key,session_key);
    IF owner_id IS NULL THEN RETURN QUERY SELECT 'REJECTED'::text,NULL::text; RETURN; END IF;
    SELECT * INTO intent FROM private.character_create_intent i
    WHERE i.account_id=owner_id AND i.acknowledged_at IS NULL;
    IF NOT FOUND THEN
        INSERT INTO private.character_create_intent(account_id,runtime_id,session_id,holder_id,generation,payload_key)
        VALUES(owner_id,rt,session_key,holder_key,gen_key,'character-create:v1:0')
        RETURNING * INTO intent;
    END IF;
    RETURN QUERY SELECT
      CASE WHEN intent.runtime_id=rt AND intent.session_id=session_key AND intent.holder_id=holder_key
        AND intent.generation=gen_key AND intent.payload_key='character-create:v1:0'
        AND intent.committed_character_id IS NULL THEN 'DURABLE' ELSE 'RECOVERY_REQUIRED' END,
      intent.operation_id::text;
END $$;

-- A stable, read-only check. A committed marker must agree with the independent
-- receipt and with the currently owned root and required module.
CREATE FUNCTION imperium_writer.recover_creation_v2(
    rt uuid, proof_key uuid, subject_key text, session_key text, op uuid
) RETURNS TABLE(status text,operation_id text,character_id text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,private,imperium_writer,pg_temp AS $$
DECLARE owner_id text; intent private.character_create_intent%ROWTYPE;
BEGIN
    owner_id:=imperium_writer.creation_account_internal(rt,proof_key,subject_key,session_key);
    IF owner_id IS NULL THEN RETURN QUERY SELECT 'REJECTED'::text,NULL::text,NULL::text; RETURN; END IF;
    SELECT * INTO intent FROM private.character_create_intent i WHERE i.account_id=owner_id
      AND ((op IS NULL AND i.acknowledged_at IS NULL) OR i.operation_id=op);
    IF NOT FOUND THEN RETURN QUERY SELECT 'NOT_OBSERVED'::text,NULL::text,NULL::text; RETURN; END IF;
    IF intent.committed_character_id IS NULL AND NOT EXISTS(
        SELECT 1 FROM private.character_creation c WHERE c.operation_id=intent.operation_id
    ) THEN RETURN QUERY SELECT 'PENDING'::text,intent.operation_id::text,NULL::text; RETURN; END IF;
    IF intent.payload_key='character-create:v1:0' AND EXISTS(
        SELECT 1 FROM private.character_creation r JOIN private.character c ON c.id=r.character_id
        JOIN private.module m ON m.id=c.id
        WHERE r.operation_id=intent.operation_id AND r.initial_account=owner_id
          AND r.payload_key=intent.payload_key AND r.character_id=intent.committed_character_id
          AND c.account=owner_id AND c.lifecycle='ACTIVE' AND c.schema_version=1
          AND c.version>=1 AND c.value=m.value AND c.value BETWEEN 0 AND 999999
          AND (c.version>1 OR c.value=0)
    ) THEN RETURN QUERY SELECT 'VERIFIED'::text,intent.operation_id::text,intent.committed_character_id::text; RETURN; END IF;
    RETURN QUERY SELECT 'INTEGRITY_UNVERIFIED'::text,intent.operation_id::text,NULL::text;
END $$;

CREATE FUNCTION imperium_writer.dispatch_creation_v2(
    rt uuid, proof_key uuid, subject_key text, session_key text, holder_key text, gen_key text, op uuid
) RETURNS TABLE(status text,character_id text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,private,imperium_writer,pg_temp AS $$
DECLARE owner_id text; intent private.character_create_intent%ROWTYPE; created record;
BEGIN
    IF current_setting('synchronous_commit') <> 'on' OR current_setting('fsync') <> 'on'
    THEN RETURN QUERY SELECT 'REJECTED'::text,NULL::text; RETURN; END IF;
    owner_id:=imperium_writer.creation_lock_internal(rt,proof_key,subject_key,session_key);
    SELECT * INTO intent FROM private.character_create_intent i WHERE i.operation_id=op AND i.account_id=owner_id;
    IF NOT FOUND OR intent.runtime_id IS DISTINCT FROM rt OR intent.session_id IS DISTINCT FROM session_key
       OR intent.holder_id IS DISTINCT FROM holder_key OR intent.generation IS DISTINCT FROM gen_key
       OR intent.payload_key<>'character-create:v1:0' OR intent.prepared_tx=pg_current_xact_id()
    THEN RETURN QUERY SELECT 'REJECTED'::text,NULL::text; RETURN; END IF;
    IF intent.committed_character_id IS NOT NULL THEN
        RETURN QUERY SELECT CASE WHEN r.status='VERIFIED' THEN 'REPLAY' ELSE 'UNKNOWN' END,r.character_id
          FROM imperium_writer.recover_creation_v2(rt,proof_key,subject_key,session_key,op) r;
        RETURN;
    END IF;
    IF EXISTS(SELECT 1 FROM private.character_creation c WHERE c.operation_id=op) THEN
        RETURN QUERY SELECT 'UNKNOWN'::text,NULL::text; RETURN;
    END IF;
    SELECT * INTO created FROM imperium_writer.create_character_v1(rt,proof_key,subject_key,session_key,op);
    IF created.status IS DISTINCT FROM 'CREATED' THEN RAISE EXCEPTION 'CREATE_NOT_CONFIRMED'; END IF;
    UPDATE private.character_creation c SET payload_key=intent.payload_key
      WHERE c.operation_id=op AND c.initial_account=owner_id AND c.character_id=created.character_id::integer;
    IF NOT FOUND THEN RAISE EXCEPTION 'CREATE_RECEIPT_MISSING'; END IF;
    UPDATE private.character_create_intent i SET committed_character_id=created.character_id::integer WHERE i.operation_id=op;
    IF NOT FOUND THEN RAISE EXCEPTION 'CREATE_INTENT_MISSING'; END IF;
    RETURN QUERY SELECT 'CREATED'::text,created.character_id;
END $$;

-- Delivery acknowledgement is explicit, retains both rows and never dispatches.
CREATE FUNCTION imperium_writer.ack_creation_v2(
    rt uuid, proof_key uuid, subject_key text, session_key text, op uuid
) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,private,imperium_writer,pg_temp AS $$
DECLARE owner_id text;
BEGIN
    owner_id:=imperium_writer.creation_lock_internal(rt,proof_key,subject_key,session_key);
    IF current_setting('synchronous_commit') <> 'on' OR current_setting('fsync') <> 'on'
       OR owner_id IS NULL OR op IS NULL OR NOT EXISTS(
        SELECT 1 FROM imperium_writer.recover_creation_v2(rt,proof_key,subject_key,session_key,op) r WHERE r.status='VERIFIED'
    ) THEN RETURN 'UNKNOWN'; END IF;
    UPDATE private.character_create_intent i SET acknowledged_at=coalesce(i.acknowledged_at,clock_timestamp())
      WHERE i.operation_id=op AND i.account_id=owner_id;
    RETURN 'ACKNOWLEDGED';
END $$;

REVOKE ALL ON FUNCTION imperium_writer.creation_account_internal(uuid,uuid,text,text),
    imperium_writer.creation_lock_internal(uuid,uuid,text,text),
    imperium_writer.prepare_creation_v2(uuid,uuid,text,text,text,text,jsonb),
    imperium_writer.recover_creation_v2(uuid,uuid,text,text,uuid),
    imperium_writer.dispatch_creation_v2(uuid,uuid,text,text,text,text,uuid),
    imperium_writer.ack_creation_v2(uuid,uuid,text,text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION imperium_writer.prepare_creation_v2(uuid,uuid,text,text,text,text,jsonb),
    imperium_writer.recover_creation_v2(uuid,uuid,text,text,uuid),
    imperium_writer.dispatch_creation_v2(uuid,uuid,text,text,text,text,uuid),
    imperium_writer.ack_creation_v2(uuid,uuid,text,text,uuid) TO __WRITE_APP__;
RESET ROLE;
REVOKE CREATE ON SCHEMA imperium_writer FROM __WRITE_FN__;
