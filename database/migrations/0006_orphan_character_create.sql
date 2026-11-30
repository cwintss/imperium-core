-- SPDX-License-Identifier: MPL-2.0
-- The durable cancellation marker is a dispatch fence and an audit record.
SET ROLE __OWNER__;
ALTER TABLE private.character_create_intent
    ADD COLUMN closed_at timestamptz,
    ADD COLUMN close_reason text,
    ADD COLUMN close_origin_db_start timestamptz,
    ADD COLUMN close_observed_db_start timestamptz,
    ADD COLUMN close_actor_runtime uuid REFERENCES private.writer_runtime(id),
    ADD COLUMN close_actor_session text,
    ADD CONSTRAINT character_create_close_evidence CHECK (
        (closed_at IS NULL AND close_reason IS NULL AND close_origin_db_start IS NULL
          AND close_observed_db_start IS NULL AND close_actor_runtime IS NULL AND close_actor_session IS NULL)
        OR (closed_at IS NOT NULL AND committed_character_id IS NULL AND acknowledged_at IS NULL
          AND close_reason IS NOT NULL AND close_reason IN ('RUNTIME_CLOSED','DB_RESTARTED')
          AND close_origin_db_start IS NOT NULL AND close_observed_db_start IS NOT NULL
          AND close_actor_runtime IS NOT NULL AND close_actor_runtime<>runtime_id AND close_actor_session IS NOT NULL
          AND (close_reason<>'DB_RESTARTED' OR close_origin_db_start<>close_observed_db_start))
    );
DROP INDEX private.character_create_open_account;
CREATE UNIQUE INDEX character_create_open_account
    ON private.character_create_intent(account_id) WHERE acknowledged_at IS NULL AND closed_at IS NULL;
GRANT UPDATE(closed_at,close_reason,close_origin_db_start,close_observed_db_start,close_actor_runtime,close_actor_session)
    ON private.character_create_intent TO __WRITE_FN__;
GRANT CREATE ON SCHEMA imperium_writer TO __WRITE_FN__;
RESET ROLE;

SET ROLE __WRITE_FN__;
CREATE FUNCTION imperium_writer.close_orphan_creation_v3(
    rt uuid, proof_key uuid, subject_key text, session_key text, op uuid
) RETURNS TABLE(status text, reason text, character_id text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,private,imperium_writer,pg_temp AS $$
DECLARE
    owner_id text;
    origin_id uuid;
    origin private.writer_runtime%ROWTYPE;
    intent private.character_create_intent%ROWTYPE;
    recovery record;
    db_epoch timestamptz:=pg_postmaster_start_time();
    evidence text;
BEGIN
    IF current_setting('synchronous_commit')<>'on' OR current_setting('fsync')<>'on'
       OR current_setting('transaction_isolation')<>'read committed'
    THEN RETURN QUERY SELECT 'UNKNOWN'::text,'UNSAFE_TRANSACTION'::text,NULL::text; RETURN; END IF;
    owner_id:=imperium_writer.creation_account_internal(rt,proof_key,subject_key,session_key);
    IF owner_id IS NULL THEN RETURN QUERY SELECT 'REJECTED'::text,NULL::text,NULL::text; RETURN; END IF;
    SELECT i.runtime_id INTO origin_id FROM private.character_create_intent i
      WHERE i.operation_id=op AND i.account_id=owner_id;
    IF NOT FOUND THEN RETURN QUERY SELECT 'UNKNOWN'::text,'NOT_OBSERVED'::text,NULL::text; RETURN; END IF;

    -- Dispatch and close_v1 lock the originating runtime before mutation.
    -- Acquire both runtime locks in a common order, before the account and intent.
    BEGIN
        PERFORM r.id FROM private.writer_runtime r WHERE r.id IN (rt,origin_id) ORDER BY r.id FOR UPDATE NOWAIT;
        PERFORM a.account_id FROM private.account_identity a WHERE a.account_id=owner_id FOR UPDATE NOWAIT;
        SELECT * INTO intent FROM private.character_create_intent i WHERE i.operation_id=op FOR UPDATE NOWAIT;
    EXCEPTION WHEN lock_not_available THEN
        RETURN QUERY SELECT 'UNKNOWN'::text,'LOCK_BUSY'::text,NULL::text; RETURN;
    END;
    IF intent.account_id IS DISTINCT FROM owner_id OR intent.runtime_id IS DISTINCT FROM origin_id
       OR imperium_writer.creation_account_internal(rt,proof_key,subject_key,session_key) IS DISTINCT FROM owner_id
    THEN RETURN QUERY SELECT 'UNKNOWN'::text,'SCOPE_CHANGED'::text,NULL::text; RETURN; END IF;

    -- Re-read under the write fence. Existing but unverifiable evidence blocks cancellation.
    SELECT * INTO recovery FROM imperium_writer.recover_creation_v2(rt,proof_key,subject_key,session_key,op);
    IF recovery.status='VERIFIED' THEN
        RETURN QUERY SELECT 'VERIFIED'::text,NULL::text,recovery.character_id; RETURN;
    END IF;
    IF recovery.status='CANCELED' THEN
        RETURN QUERY SELECT 'CANCELED'::text,intent.close_reason,NULL::text; RETURN;
    END IF;
    IF recovery.status IS DISTINCT FROM 'PENDING' THEN
        RETURN QUERY SELECT 'UNKNOWN'::text,'INTEGRITY_UNVERIFIED'::text,NULL::text; RETURN;
    END IF;

    SELECT * INTO origin FROM private.writer_runtime r WHERE r.id=origin_id;
    IF origin.db_start IS DISTINCT FROM db_epoch THEN evidence:='DB_RESTARTED';
    ELSIF origin.state='CLOSED' THEN evidence:='RUNTIME_CLOSED';
    ELSE
        RETURN QUERY SELECT 'UNKNOWN'::text,'ORIGIN_ACTIVE'::text,NULL::text; RETURN;
    END IF;
    UPDATE private.character_create_intent i SET closed_at=clock_timestamp(),close_reason=evidence,
        close_origin_db_start=origin.db_start,close_observed_db_start=db_epoch,
        close_actor_runtime=rt,close_actor_session=session_key
      WHERE i.operation_id=op AND i.closed_at IS NULL AND i.committed_character_id IS NULL;
    IF NOT FOUND THEN RAISE EXCEPTION 'ORPHAN_CLOSE_UNCONFIRMED'; END IF;
    RETURN QUERY SELECT 'CANCELED'::text,evidence,NULL::text;
END $$;
REVOKE ALL ON FUNCTION imperium_writer.close_orphan_creation_v3(uuid,uuid,text,text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION imperium_writer.close_orphan_creation_v3(uuid,uuid,text,text,uuid) TO __WRITE_APP__;

CREATE OR REPLACE FUNCTION imperium_writer.prepare_creation_v2(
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
    WHERE i.account_id=owner_id AND i.acknowledged_at IS NULL AND i.closed_at IS NULL;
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

CREATE OR REPLACE FUNCTION imperium_writer.recover_creation_v2(
    rt uuid, proof_key uuid, subject_key text, session_key text, op uuid
) RETURNS TABLE(status text,operation_id text,character_id text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,private,imperium_writer,pg_temp AS $$
DECLARE owner_id text; intent private.character_create_intent%ROWTYPE;
BEGIN
    owner_id:=imperium_writer.creation_account_internal(rt,proof_key,subject_key,session_key);
    IF owner_id IS NULL THEN RETURN QUERY SELECT 'REJECTED'::text,NULL::text,NULL::text; RETURN; END IF;
    SELECT * INTO intent FROM private.character_create_intent i WHERE i.account_id=owner_id
      AND ((op IS NULL AND i.acknowledged_at IS NULL AND i.closed_at IS NULL) OR i.operation_id=op);
    IF NOT FOUND THEN RETURN QUERY SELECT 'NOT_OBSERVED'::text,NULL::text,NULL::text; RETURN; END IF;
    IF intent.closed_at IS NOT NULL THEN
        IF EXISTS(SELECT 1 FROM private.character_creation c WHERE c.operation_id=intent.operation_id) THEN
            RETURN QUERY SELECT 'INTEGRITY_UNVERIFIED'::text,intent.operation_id::text,NULL::text;
        ELSE
            RETURN QUERY SELECT 'CANCELED'::text,intent.operation_id::text,NULL::text;
        END IF;
        RETURN;
    END IF;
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

CREATE OR REPLACE FUNCTION imperium_writer.dispatch_creation_v2(
    rt uuid, proof_key uuid, subject_key text, session_key text, holder_key text, gen_key text, op uuid
) RETURNS TABLE(status text,character_id text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,private,imperium_writer,pg_temp AS $$
DECLARE owner_id text; intent private.character_create_intent%ROWTYPE; created record;
BEGIN
    IF current_setting('synchronous_commit') <> 'on' OR current_setting('fsync') <> 'on'
    THEN RETURN QUERY SELECT 'REJECTED'::text,NULL::text; RETURN; END IF;
    owner_id:=imperium_writer.creation_lock_internal(rt,proof_key,subject_key,session_key);
    SELECT * INTO intent FROM private.character_create_intent i WHERE i.operation_id=op AND i.account_id=owner_id FOR UPDATE;
    IF NOT FOUND OR intent.closed_at IS NOT NULL OR intent.runtime_id IS DISTINCT FROM rt OR intent.session_id IS DISTINCT FROM session_key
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

RESET ROLE;
REVOKE CREATE ON SCHEMA imperium_writer FROM __WRITE_FN__;
