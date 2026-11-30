-- SPDX-License-Identifier: MPL-2.0
-- LAB ONLY: adds proof metadata to existing pending; no production migration or new status names.

ALTER DEFAULT PRIVILEGES FOR ROLE __RECON_FN__ REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
SET ROLE __OWNER__;
ALTER TABLE private.pending
 ADD COLUMN reconciled_version bigint,
 ADD COLUMN reconciled_fence bigint,
 ADD COLUMN reconciled_activation uuid REFERENCES private.writer_activation(id),
 ADD CONSTRAINT reconciliation_evidence_complete CHECK(
  (reconciled_version IS NULL AND reconciled_fence IS NULL AND reconciled_activation IS NULL) OR
  (state='RESOLVED' AND reconciled_version IS NOT NULL AND reconciled_version>0 AND
   reconciled_fence IS NOT NULL AND reconciled_fence>0 AND reconciled_activation IS NOT NULL));
RESET ROLE;
CREATE SCHEMA imperium_reconciliation AUTHORIZATION __OWNER__;
GRANT CREATE ON SCHEMA imperium_reconciliation TO __FN__,__READ_FN__,__WRITE_FN__,__RECON_FN__;
GRANT USAGE ON SCHEMA private,imperium_reconciliation TO __RECON_FN__;
GRANT SELECT ON private.pending,private.receipt,private.history,private.character,private.module,
 private.writer_runtime,private.writer_activation,private.character_writer,private.revoked_session TO __RECON_FN__;
-- PostgreSQL row locks require UPDATE privilege on at least one column. App receives none.
GRANT UPDATE(id) ON private.writer_runtime,private.character TO __RECON_FN__;
GRANT UPDATE(state,reconciled_version,reconciled_fence,reconciled_activation) ON private.pending TO __RECON_FN__;
GRANT UPDATE(state) ON private.writer_activation,private.character_writer TO __RECON_FN__;

CREATE FUNCTION imperium_reconciliation.load_v1()
RETURNS TABLE(operation_id text,character_id text,account_id text,holder_id text,fence text,
 expected_version text,payload text,generation text,authorization_id text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,private,pg_temp AS $$
 SELECT j.op,j.id::text,j.account,j.holder,j.fence::text,j.expected::text,j.payload::text,j.generation,j.authorization_id
 FROM private.pending j WHERE j.state='UNKNOWN' OR j.reconciled_version IS NOT NULL OR
 EXISTS(SELECT 1 FROM private.character_writer w WHERE w.character_id=j.id AND w.state='DIRTY') ORDER BY j.op LIMIT 257
$$;

CREATE FUNCTION imperium_reconciliation.resolve_v1(p_op text,p_id bigint,p_account text,p_holder text,p_fence bigint,p_expected bigint,p_payload jsonb,p_gen text,p_auth text,p_version bigint)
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
 NOT(rt.state='CLOSED' OR rt.db_start<>pg_postmaster_start_time() OR EXISTS(SELECT 1 FROM private.revoked_session s WHERE s.runtime_id=rt.id AND s.session_id=a.session_id)) THEN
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
ALTER FUNCTION imperium_reconciliation.load_v1() OWNER TO __RECON_FN__;
ALTER FUNCTION imperium_reconciliation.resolve_v1(text,bigint,text,text,bigint,bigint,jsonb,text,text,bigint) OWNER TO __RECON_FN__;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA imperium_reconciliation FROM PUBLIC;
GRANT USAGE ON SCHEMA imperium_reconciliation,imperium_persistence TO __RECON_APP__;
GRANT EXECUTE ON FUNCTION imperium_reconciliation.load_v1(),imperium_reconciliation.resolve_v1(text,bigint,text,text,bigint,bigint,jsonb,text,text,bigint),
 imperium_persistence.receipt_v1(text,bigint,text,text,bigint,bigint,jsonb) TO __RECON_APP__;

REVOKE CREATE ON SCHEMA imperium_reconciliation FROM __FN__,__READ_FN__,__WRITE_FN__,__RECON_FN__;
