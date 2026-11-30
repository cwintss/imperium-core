-- SPDX-License-Identifier: MPL-2.0
-- Lab-scoped, read-only inspection. No principals are authorized by this migration.
CREATE SCHEMA imperium_diagnostics AUTHORIZATION __OWNER__;
REVOKE ALL ON SCHEMA imperium_diagnostics FROM PUBLIC;
GRANT USAGE,CREATE ON SCHEMA imperium_diagnostics TO __DIAG_FN__;
GRANT USAGE ON SCHEMA private TO __DIAG_FN__;
SET ROLE __OWNER__;
CREATE TABLE private.recovery_diagnostic_scope (
    principal name NOT NULL,
    account_id text NOT NULL REFERENCES private.account_identity(account_id),
    PRIMARY KEY(principal,account_id)
);
GRANT SELECT ON private.recovery_diagnostic_scope TO __DIAG_FN__;
GRANT SELECT(account_id,state) ON private.account_identity TO __DIAG_FN__;
GRANT SELECT(operation_id,account_id,runtime_id,session_id,payload_key,committed_character_id,
    closed_at,close_reason,close_origin_db_start,close_observed_db_start)
    ON private.character_create_intent TO __DIAG_FN__;
GRANT SELECT(operation_id,initial_account,payload_key,character_id) ON private.character_creation TO __DIAG_FN__;
GRANT SELECT(op,id,account,holder,fence,expected,payload,generation,authorization_id,state,
    reconciled_version,reconciled_fence,reconciled_activation) ON private.pending TO __DIAG_FN__;
GRANT SELECT(op,id,account,holder,fence,expected,payload,result_version) ON private.receipt TO __DIAG_FN__;
GRANT SELECT(op,id,version,value) ON private.history TO __DIAG_FN__;
GRANT SELECT(id,account,version,value,schema_version,lifecycle,fence) ON private.character TO __DIAG_FN__;
GRANT SELECT(id,value) ON private.module TO __DIAG_FN__;
GRANT SELECT(id,runtime_id,character_id,account_id,holder_id,generation,fence,session_id)
    ON private.writer_activation TO __DIAG_FN__;
GRANT SELECT(id,state,db_start) ON private.writer_runtime TO __DIAG_FN__;
GRANT SELECT(runtime_id,session_id) ON private.revoked_session TO __DIAG_FN__;
RESET ROLE;

SET ROLE __DIAG_FN__;
CREATE FUNCTION imperium_diagnostics.inspect_v1(p_kind text,p_operation uuid)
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
            AND jsonb_typeof(r.payload)='object' AND r.payload->'schema'='1'::jsonb
            AND jsonb_typeof(r.payload->'value')='number'
            AND r.payload-'schema'-'value'='{}'::jsonb AND h.value::text=r.payload->>'value' AS receipt_matches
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
REVOKE ALL ON FUNCTION imperium_diagnostics.inspect_v1(text,uuid) FROM PUBLIC;
RESET ROLE;
REVOKE CREATE ON SCHEMA imperium_diagnostics FROM __DIAG_FN__;
GRANT USAGE ON SCHEMA imperium_diagnostics TO __DIAG_APP__;
GRANT EXECUTE ON FUNCTION imperium_diagnostics.inspect_v1(text,uuid) TO __DIAG_APP__;
