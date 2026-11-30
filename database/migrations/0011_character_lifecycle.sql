-- SPDX-License-Identifier: MPL-2.0
-- Durable per-attempt binding. No runtime startup or live connection wiring.
SET ROLE __OWNER__;
ALTER TABLE private.writer_activation ADD COLUMN selection_epoch bigint CHECK(selection_epoch>0);
ALTER TABLE private.writer_activation DROP CONSTRAINT writer_activation_runtime_id_character_id_session_id_key;
CREATE UNIQUE INDEX writer_activation_legacy_once
  ON private.writer_activation(runtime_id,character_id,session_id) WHERE selection_epoch IS NULL;
CREATE UNIQUE INDEX writer_activation_selection_once
  ON private.writer_activation(runtime_id,session_id,selection_epoch) WHERE selection_epoch IS NOT NULL;
CREATE TABLE private.character_selection_fence (
    runtime_id uuid NOT NULL REFERENCES private.writer_runtime,
    session_id text NOT NULL, epoch bigint NOT NULL CHECK(epoch>0),
    character_id bigint NOT NULL CHECK(character_id>0), holder_id text NOT NULL,
    generation text NOT NULL, closed boolean NOT NULL DEFAULT false,
    PRIMARY KEY(runtime_id,session_id,epoch)
);
GRANT SELECT,INSERT,UPDATE(closed) ON private.character_selection_fence TO __WRITE_FN__;
GRANT SELECT(id,value) ON private.module TO __WRITE_FN__;
GRANT CREATE ON SCHEMA imperium_writer TO __WRITE_FN__;
RESET ROLE;

SET ROLE __WRITE_FN__;
CREATE FUNCTION imperium_writer.release_selection_v1(
    p_runtime uuid,p_proof uuid,p_id bigint,p_session text,p_holder text,p_gen text,p_epoch bigint
) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,private,pg_temp AS $$
DECLARE selected private.character_selection_fence%ROWTYPE;
        activation private.writer_activation%ROWTYPE;
        writer private.character_writer%ROWTYPE;
        root private.character%ROWTYPE;
        dirty boolean;
BEGIN
    IF p_epoch IS NULL OR p_epoch<=0 OR p_id IS NULL OR p_id<=0
       OR p_session IS NULL OR length(p_session) NOT BETWEEN 1 AND 256
       OR p_holder IS NULL OR p_holder !~ '^[A-Za-z0-9_-]{1,128}$'
       OR p_gen IS NULL OR p_gen !~ '^[A-Za-z0-9_-]{1,128}$'
       OR current_setting('synchronous_commit')<>'on' OR current_setting('fsync')<>'on'
    THEN RETURN 'UNKNOWN'; END IF;
    -- Closing is safe even for a prior db epoch. Serialize with activation and SAVE.
    PERFORM id FROM private.writer_runtime WHERE id=p_runtime AND proof=p_proof FOR UPDATE;
    IF NOT FOUND THEN RETURN 'UNKNOWN'; END IF;
    SELECT * INTO selected FROM private.character_selection_fence s
       WHERE s.runtime_id=p_runtime AND s.session_id=p_session AND s.epoch=p_epoch;
    IF NOT FOUND THEN
        -- A delayed command may still arrive. Fence the exact attempt before acknowledging.
        INSERT INTO private.character_selection_fence VALUES(p_runtime,p_session,p_epoch,p_id,p_holder,p_gen,true);
        RETURN 'RELEASED';
    END IF;
    IF selected.character_id<>p_id OR selected.holder_id<>p_holder OR selected.generation<>p_gen
    THEN RETURN 'UNKNOWN'; END IF;
    SELECT * INTO activation FROM private.writer_activation a WHERE a.runtime_id=p_runtime
      AND a.session_id=p_session AND a.selection_epoch=p_epoch;
    IF NOT FOUND THEN
        UPDATE private.character_selection_fence SET closed=true
          WHERE runtime_id=p_runtime AND session_id=p_session AND epoch=p_epoch;
        RETURN 'RELEASED';
    END IF;
    IF activation.state='REVOKED' AND selected.closed THEN RETURN 'RELEASED'; END IF;
    SELECT * INTO root FROM private.character c WHERE c.id=p_id FOR UPDATE;
    SELECT * INTO writer FROM private.character_writer w WHERE w.character_id=p_id;
    IF root.id IS NULL OR writer.activation_id IS DISTINCT FROM activation.id
       OR writer.runtime_id IS DISTINCT FROM p_runtime OR writer.session_id IS DISTINCT FROM p_session
       OR writer.holder_id IS DISTINCT FROM p_holder OR writer.generation IS DISTINCT FROM p_gen
       OR writer.account_id IS DISTINCT FROM root.account OR activation.fence IS DISTINCT FROM writer.fence
    THEN RETURN 'UNKNOWN'; END IF;
    dirty:=writer.state='DIRTY' OR activation.state='DIRTY'
      OR EXISTS(SELECT 1 FROM private.pending j WHERE j.id=p_id AND j.state='UNKNOWN');
    IF writer.state='HELD' THEN
        IF root.fence<>writer.fence OR root.holder<>p_holder THEN RETURN 'UNKNOWN'; END IF;
        UPDATE private.character SET fence=fence+1,holder='revoked' WHERE id=p_id;
    END IF;
    UPDATE private.character_writer SET state=CASE WHEN dirty THEN 'DIRTY' ELSE 'REVOKED' END WHERE character_id=p_id;
    UPDATE private.writer_activation SET state=CASE WHEN dirty THEN 'DIRTY' ELSE 'REVOKED' END WHERE id=activation.id;
    UPDATE private.character_selection_fence SET closed=true
      WHERE runtime_id=p_runtime AND session_id=p_session AND epoch=p_epoch;
    RETURN CASE WHEN dirty THEN 'DIRTY' ELSE 'RELEASED' END;
END $$;
REVOKE ALL ON FUNCTION imperium_writer.release_selection_v1(uuid,uuid,bigint,text,text,text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION imperium_writer.release_selection_v1(uuid,uuid,bigint,text,text,text,bigint) TO __WRITE_APP__;

CREATE OR REPLACE FUNCTION imperium_writer.activate_v1(p_runtime uuid,p_proof uuid,p_native text,p_id bigint,p_session text,p_holder text,p_gen text)
RETURNS TABLE(status text,account_id text,activation_id text,fence text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,private,imperium_writer,pg_temp AS $$
DECLARE rt private.writer_runtime%ROWTYPE;c private.character%ROWTYPE;w private.character_writer%ROWTYPE;a private.writer_activation%ROWTYPE;new_id uuid;new_fence bigint;
BEGIN
 IF p_native IS NULL OR length(p_native) NOT BETWEEN 1 AND 256 OR p_native ~ '[[:cntrl:]]' OR p_id IS NULL OR p_id<=0 OR p_session IS NULL OR length(p_session) NOT BETWEEN 1 AND 256 OR
 p_holder IS NULL OR p_holder !~ '^[A-Za-z0-9_-]{1,128}$' OR p_gen IS NULL OR p_gen !~ '^[A-Za-z0-9_-]{1,128}$' THEN RETURN QUERY SELECT 'REJECTED'::text,NULL::text,NULL::text,NULL::text;RETURN;END IF;
 -- All mutation functions: runtime row -> character(s) ascending -> activation/pending.
 SELECT * INTO rt FROM private.writer_runtime WHERE id=p_runtime FOR UPDATE;
 IF NOT FOUND OR rt.proof IS DISTINCT FROM p_proof OR rt.state<>'ACTIVE' OR rt.db_start<>pg_postmaster_start_time() THEN RETURN QUERY SELECT 'REJECTED'::text,NULL::text,NULL::text,NULL::text;RETURN;END IF;
 IF EXISTS(SELECT 1 FROM private.revoked_session s WHERE s.runtime_id=p_runtime AND s.session_id=p_session) THEN RETURN QUERY SELECT 'REJECTED'::text,NULL::text,NULL::text,NULL::text;RETURN;END IF;
 IF EXISTS(SELECT 1 FROM private.character_writer other WHERE other.runtime_id=p_runtime
 AND other.session_id=p_session AND other.character_id<>p_id AND other.state IN ('HELD','DIRTY'))
 THEN RETURN QUERY SELECT 'UNKNOWN'::text,NULL::text,NULL::text,NULL::text;RETURN;END IF;
 SELECT * INTO c FROM private.character WHERE id=p_id FOR UPDATE;
 IF NOT FOUND OR c.lifecycle<>'ACTIVE' OR NOT EXISTS(SELECT 1 FROM private.platform_identity n JOIN private.account_identity ac USING(account_id) WHERE n.provider='nanos_world' AND n.subject=p_native AND n.account_id=c.account AND ac.state='ACTIVE') THEN RETURN QUERY SELECT 'REJECTED'::text,NULL::text,NULL::text,NULL::text;RETURN;END IF;
 SELECT * INTO a FROM private.writer_activation WHERE runtime_id=p_runtime AND character_id=p_id AND session_id=p_session AND selection_epoch IS NULL;
 IF FOUND THEN
  IF imperium_writer.valid_v1(p_runtime,p_proof,p_native,p_id,p_session,p_holder,p_gen,a.fence,a.id::text) THEN RETURN QUERY SELECT 'ACTIVE'::text,a.account_id,a.id::text,a.fence::text;
  ELSE RETURN QUERY SELECT 'UNKNOWN'::text,NULL::text,NULL::text,NULL::text;END IF;RETURN;
 END IF;
 SELECT * INTO w FROM private.character_writer WHERE character_id=p_id;
 IF FOUND AND w.state IN('HELD','DIRTY') THEN RETURN QUERY SELECT 'UNKNOWN'::text,NULL::text,NULL::text,NULL::text;RETURN;END IF;
 IF EXISTS(SELECT 1 FROM private.pending j WHERE j.id=p_id AND j.state='UNKNOWN') THEN RETURN QUERY SELECT 'UNKNOWN'::text,NULL::text,NULL::text,NULL::text;RETURN;END IF;
 new_id:=gen_random_uuid();new_fence:=c.fence+1;
 UPDATE private.character SET fence=new_fence,holder=p_holder WHERE id=p_id;
 INSERT INTO private.writer_activation VALUES(new_id,p_runtime,p_id,c.account,p_session,p_holder,p_gen,new_fence,'ACTIVE');
 INSERT INTO private.character_writer(character_id,account_id,session_id,holder_id,generation,fence,authorization_id,state,runtime_id,activation_id)
 VALUES(p_id,c.account,p_session,p_holder,p_gen,new_fence,new_id::text,'HELD',p_runtime,new_id)
 ON CONFLICT(character_id) DO UPDATE SET account_id=excluded.account_id,session_id=excluded.session_id,holder_id=excluded.holder_id,generation=excluded.generation,fence=excluded.fence,authorization_id=excluded.authorization_id,state=excluded.state,runtime_id=excluded.runtime_id,activation_id=excluded.activation_id;
 RETURN QUERY SELECT 'ACTIVE'::text,c.account,new_id::text,new_fence::text;
END $$;

CREATE FUNCTION imperium_writer.activate_selection_v1(p_runtime uuid,p_proof uuid,p_native text,p_id bigint,p_session text,p_holder text,p_gen text,p_epoch bigint)
RETURNS TABLE(status text,account_id text,activation_id text,fence text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,private,imperium_writer,pg_temp AS $$
DECLARE rt private.writer_runtime%ROWTYPE;c private.character%ROWTYPE;w private.character_writer%ROWTYPE;a private.writer_activation%ROWTYPE;new_id uuid;new_fence bigint;selected private.character_selection_fence%ROWTYPE;
BEGIN
 IF p_epoch IS NULL OR p_epoch<=0 OR current_setting('synchronous_commit')<>'on' OR current_setting('fsync')<>'on' OR p_native IS NULL OR length(p_native) NOT BETWEEN 1 AND 256 OR p_native ~ '[[:cntrl:]]' OR p_id IS NULL OR p_id<=0 OR p_session IS NULL OR length(p_session) NOT BETWEEN 1 AND 256 OR
 p_holder IS NULL OR p_holder !~ '^[A-Za-z0-9_-]{1,128}$' OR p_gen IS NULL OR p_gen !~ '^[A-Za-z0-9_-]{1,128}$' THEN RETURN QUERY SELECT 'REJECTED'::text,NULL::text,NULL::text,NULL::text;RETURN;END IF;
 -- All mutation functions: runtime row -> character(s) ascending -> activation/pending.
 SELECT * INTO rt FROM private.writer_runtime WHERE id=p_runtime FOR UPDATE;
 IF NOT FOUND OR rt.proof IS DISTINCT FROM p_proof OR rt.state<>'ACTIVE' OR rt.db_start<>pg_postmaster_start_time() THEN RETURN QUERY SELECT 'REJECTED'::text,NULL::text,NULL::text,NULL::text;RETURN;END IF;
 IF EXISTS(SELECT 1 FROM private.revoked_session s WHERE s.runtime_id=p_runtime AND s.session_id=p_session) THEN RETURN QUERY SELECT 'REJECTED'::text,NULL::text,NULL::text,NULL::text;RETURN;END IF;
 IF EXISTS(SELECT 1 FROM private.character_writer other WHERE other.runtime_id=p_runtime
 AND other.session_id=p_session AND other.character_id<>p_id AND other.state IN ('HELD','DIRTY'))
 THEN RETURN QUERY SELECT 'UNKNOWN'::text,NULL::text,NULL::text,NULL::text;RETURN;END IF;
 SELECT * INTO c FROM private.character WHERE id=p_id FOR UPDATE;
 IF NOT FOUND OR c.lifecycle<>'ACTIVE' OR c.schema_version<>1 OR c.value NOT BETWEEN 0 AND 999999 OR NOT EXISTS(SELECT 1 FROM private.module m WHERE m.id=c.id AND m.value=c.value) OR NOT EXISTS(SELECT 1 FROM private.platform_identity n JOIN private.account_identity ac USING(account_id) WHERE n.provider='nanos_world' AND n.subject=p_native AND n.account_id=c.account AND ac.state='ACTIVE') THEN RETURN QUERY SELECT 'REJECTED'::text,NULL::text,NULL::text,NULL::text;RETURN;END IF;
 SELECT * INTO selected FROM private.character_selection_fence s
 WHERE s.runtime_id=p_runtime AND s.session_id=p_session AND s.epoch=p_epoch;
 IF FOUND THEN
  IF selected.closed OR selected.character_id<>p_id OR selected.holder_id<>p_holder OR selected.generation<>p_gen
  THEN RETURN QUERY SELECT 'REJECTED'::text,NULL::text,NULL::text,NULL::text;RETURN; END IF;
 END IF;
 SELECT * INTO a FROM private.writer_activation WHERE runtime_id=p_runtime AND session_id=p_session AND selection_epoch=p_epoch;
 IF FOUND THEN
  IF imperium_writer.valid_v1(p_runtime,p_proof,p_native,p_id,p_session,p_holder,p_gen,a.fence,a.id::text) THEN RETURN QUERY SELECT 'ACTIVE'::text,a.account_id,a.id::text,a.fence::text;
  ELSE RETURN QUERY SELECT 'UNKNOWN'::text,NULL::text,NULL::text,NULL::text;END IF;RETURN;
 END IF;
 SELECT * INTO w FROM private.character_writer WHERE character_id=p_id;
 IF FOUND AND w.state='DIRTY' THEN RETURN QUERY SELECT 'UNKNOWN'::text,NULL::text,NULL::text,NULL::text;RETURN;END IF;
 IF FOUND AND w.state='HELD' THEN
  -- With the character row locked, old apply cannot cross this check. A still
  -- live origin in the same DB epoch cannot be presumed dead from timeout.
  SELECT * INTO a FROM private.writer_activation old WHERE old.id=w.activation_id
    AND old.state='ACTIVE' AND old.fence=w.fence AND old.holder_id=w.holder_id
    AND old.generation=w.generation AND old.runtime_id=w.runtime_id
    AND old.session_id=w.session_id AND old.character_id=c.id AND old.account_id=c.account;
  IF NOT FOUND OR a.selection_epoch IS NULL OR c.fence<>w.fence OR c.holder<>w.holder_id
    OR NOT EXISTS(SELECT 1 FROM private.writer_runtime old_rt WHERE old_rt.id=w.runtime_id
      AND (old_rt.state='CLOSED' OR old_rt.db_start<>pg_postmaster_start_time()))
  THEN RETURN QUERY SELECT 'UNKNOWN'::text,NULL::text,NULL::text,NULL::text;RETURN;END IF;
  UPDATE private.character_selection_fence sf SET closed=true
    WHERE sf.runtime_id=a.runtime_id AND sf.session_id=a.session_id AND sf.epoch=a.selection_epoch
      AND sf.character_id=c.id AND sf.holder_id=a.holder_id AND sf.generation=a.generation;
  IF NOT FOUND THEN RETURN QUERY SELECT 'UNKNOWN'::text,NULL::text,NULL::text,NULL::text;RETURN;END IF;
  IF EXISTS(SELECT 1 FROM private.pending j WHERE j.id=c.id AND j.state='UNKNOWN') THEN
   UPDATE private.character SET fence=fence+1,holder='revoked' WHERE id=c.id;
   UPDATE private.character_writer SET state='DIRTY' WHERE character_id=c.id;
   UPDATE private.writer_activation SET state='DIRTY' WHERE id=a.id;
   RETURN QUERY SELECT 'UNKNOWN'::text,NULL::text,NULL::text,NULL::text;RETURN;
  END IF;
  UPDATE private.writer_activation SET state='REVOKED' WHERE id=a.id;
 END IF;
 IF EXISTS(SELECT 1 FROM private.pending j WHERE j.id=p_id AND j.state='UNKNOWN') THEN RETURN QUERY SELECT 'UNKNOWN'::text,NULL::text,NULL::text,NULL::text;RETURN;END IF;
 new_id:=gen_random_uuid();new_fence:=c.fence+1;
 UPDATE private.character SET fence=new_fence,holder=p_holder WHERE id=p_id;
 INSERT INTO private.character_selection_fence VALUES(p_runtime,p_session,p_epoch,p_id,p_holder,p_gen,false);
 INSERT INTO private.writer_activation VALUES(new_id,p_runtime,p_id,c.account,p_session,p_holder,p_gen,new_fence,'ACTIVE',p_epoch);
 INSERT INTO private.character_writer(character_id,account_id,session_id,holder_id,generation,fence,authorization_id,state,runtime_id,activation_id)
 VALUES(p_id,c.account,p_session,p_holder,p_gen,new_fence,new_id::text,'HELD',p_runtime,new_id)
 ON CONFLICT(character_id) DO UPDATE SET account_id=excluded.account_id,session_id=excluded.session_id,holder_id=excluded.holder_id,generation=excluded.generation,fence=excluded.fence,authorization_id=excluded.authorization_id,state=excluded.state,runtime_id=excluded.runtime_id,activation_id=excluded.activation_id;
 RETURN QUERY SELECT 'ACTIVE'::text,c.account,new_id::text,new_fence::text;
END $$;
REVOKE ALL ON FUNCTION imperium_writer.activate_selection_v1(uuid,uuid,text,bigint,text,text,text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION imperium_writer.activate_selection_v1(uuid,uuid,text,bigint,text,text,text,bigint) TO __WRITE_APP__;
RESET ROLE;
REVOKE CREATE ON SCHEMA imperium_writer FROM __WRITE_FN__;

-- Exact closed selection also proves revocation for the existing DIRTY reconciler.
GRANT SELECT ON private.character_selection_fence TO __RECON_FN__;
GRANT CREATE ON SCHEMA imperium_reconciliation TO __RECON_FN__;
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
 NOT EXISTS(SELECT 1 FROM private.history h WHERE h.op=r.op AND h.id=r.id AND h.version=r.result_version AND h.value=(r.payload->>'value')::int) THEN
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
 IF NOT EXISTS(SELECT 1 FROM private.module m WHERE m.id=c.id AND m.value=c.value) THEN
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
REVOKE CREATE ON SCHEMA imperium_reconciliation FROM __RECON_FN__;
