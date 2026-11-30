-- SPDX-License-Identifier: MPL-2.0
-- Stable inspection only. Uses the existing owner-bound writer read proof.
GRANT USAGE,CREATE ON SCHEMA imperium_writer TO __READ_FN__;
GRANT EXECUTE ON FUNCTION imperium_writer.load_character_v1(uuid,uuid,text,text,bigint) TO __READ_FN__;
GRANT SELECT(id,value,schema_probe) ON private.module TO __READ_FN__;
GRANT SELECT(op,id,version,value,schema_probe) ON private.history TO __READ_FN__;
GRANT SELECT(op,id,account,payload,result_version) ON private.receipt TO __READ_FN__;
GRANT SELECT(id,state) ON private.pending TO __READ_FN__;
GRANT USAGE ON SCHEMA imperium_protection TO __READ_FN__;
GRANT SELECT(snapshot_id,character_id,character_version,purpose,bundle,checksum,created_at)
    ON imperium_protection.snapshot TO __READ_FN__;
GRANT SELECT(character_id,account_id,result_version,result_snapshot)
    ON imperium_protection.restore_receipt TO __READ_FN__;
GRANT EXECUTE ON FUNCTION private.valid_schema_probe(jsonb) TO __READ_FN__;
GRANT EXECUTE ON FUNCTION imperium_protection.bundle_status_v2(jsonb,text,integer,bigint),
    imperium_protection.valid_legacy_bundle(jsonb,text,integer,bigint),
    imperium_protection.digest_v1(jsonb) TO __READ_FN__;

SET ROLE __READ_FN__;
CREATE FUNCTION imperium_writer.preflight_v1(rt uuid, proof_key uuid, subject_key text, session_key text, wanted integer)
RETURNS TABLE(status text, reason text, character_version text, fence text, ownership_version text,
              probe_state text, snapshot_state text, newer_issue text, restore_fit text)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path=pg_catalog,private,imperium_writer,imperium_protection,pg_temp
AS $$
DECLARE
    loaded text;
    head record;
    candidate record;
    evidence record;
    health text;
    examined integer := 0;
    previously_enrolled boolean := false;
    saved_proof boolean := false;
    restore_proof boolean := false;
BEGIN
    status := 'UNKNOWN'; reason := 'NOT_OBSERVED';
    SELECT l.status INTO loaded
    FROM imperium_writer.load_character_v1(rt,proof_key,subject_key,session_key,wanted) l;
    IF loaded IS NULL OR loaded='NOT_FOUND' THEN RETURN NEXT; RETURN; END IF;

    IF loaded<>'LOADED' THEN
        status := 'BLOCKED';
        reason := CASE loaded WHEN 'CORRUPT' THEN 'REQUIRED_BASE_INVALID'
            WHEN 'UNSUPPORTED_SCHEMA' THEN 'ROOT_SCHEMA_UNSUPPORTED' ELSE 'CHARACTER_INACTIVE' END;
        RETURN NEXT; RETURN;
    END IF;

    -- Advisory lock observation is non-blocking. A subsequent transaction must
    -- revalidate the returned version, fence and ownership under its own locks.
    IF EXISTS (SELECT 1 FROM pg_locks l
        WHERE l.locktype='advisory' AND l.database=(SELECT d.oid FROM pg_database d WHERE d.datname=current_database())
          AND l.classid=18766 AND l.objid=wanted::oid AND l.objsubid=2 AND l.granted) THEN
        reason := 'PROTECTION_BUSY'; RETURN NEXT; RETURN;
    END IF;
    IF EXISTS (SELECT 1 FROM private.character_writer w WHERE w.character_id=wanted AND w.state='DIRTY')
       OR EXISTS (SELECT 1 FROM private.pending p WHERE p.id=wanted AND p.state='UNKNOWN') THEN
        reason := 'UNRESOLVED_WRITE'; RETURN NEXT; RETURN;
    END IF;
    IF EXISTS (SELECT 1 FROM private.character_writer w WHERE w.character_id=wanted AND w.state='HELD') THEN
        reason := 'WRITER_ACTIVE'; RETURN NEXT; RETURN;
    END IF;

    SELECT c.version,c.fence,c.ownership_version,c.account,c.value,m.schema_probe
    INTO STRICT head FROM private.character c JOIN private.module m USING(id) WHERE c.id=wanted;
    character_version := head.version::text;
    fence := head.fence::text;
    ownership_version := head.ownership_version::text;
    snapshot_state := 'NONE'; newer_issue := 'NONE'; restore_fit := 'UNKNOWN';
    probe_state := 'ABSENT';

    FOR candidate IN
        SELECT s.bundle,s.checksum,s.character_version
        FROM imperium_protection.snapshot s WHERE s.character_id=wanted
        ORDER BY s.character_version DESC,s.created_at DESC,s.snapshot_id DESC LIMIT 33
    LOOP
        examined := examined + 1;
        IF examined>32 THEN
            reason := 'SNAPSHOT_SCAN_LIMIT'; RETURN NEXT; RETURN;
        END IF;
        health := imperium_protection.bundle_status_v2(candidate.bundle,candidate.checksum,wanted,candidate.character_version);
        IF health='COMPATIBLE' AND (candidate.character_version>head.version
            OR candidate.bundle->>'account' IS DISTINCT FROM head.account
            OR candidate.bundle->>'ownership_version' IS DISTINCT FROM ownership_version) THEN
            health := 'CONTEXT_MISMATCH';
        END IF;
        IF health='COMPATIBLE' THEN
            snapshot_state := CASE
                WHEN candidate.bundle->'format'='1'::jsonb THEN 'LEGACY'
                WHEN candidate.bundle#>'{modules,schema_probe}' IS NULL THEN 'OPTIONAL_ABSENT'
                WHEN candidate.bundle#>'{modules,schema_probe,version}'='1'::jsonb THEN 'V1'
                ELSE 'V2' END;
            restore_fit := CASE WHEN head.schema_probe IS NOT NULL AND snapshot_state IN ('LEGACY','OPTIONAL_ABSENT')
                THEN 'MIGRATION_REQUIRED' ELSE 'FORMAT_COMPATIBLE' END;
            EXIT;
        END IF;
        IF newer_issue='NONE' THEN newer_issue := health; END IF;
    END LOOP;

    IF head.schema_probe IS NOT NULL AND NOT private.valid_schema_probe(head.schema_probe) THEN
        status := 'BLOCKED'; reason := 'MODULE_SCHEMA_INVALID'; probe_state := 'INVALID';
        RETURN NEXT; RETURN;
    END IF;
    IF head.schema_probe->'version'='1'::jsonb THEN probe_state := 'V1'; END IF;
    IF head.schema_probe->'version'='2'::jsonb THEN probe_state := 'V2'; END IF;

    -- At the current head version, SAVE and RESTORE are distinct, immutable proof paths.
    SELECT count(*) AS items, coalesce(bool_and(
        h.value=head.value AND h.schema_probe IS NOT DISTINCT FROM head.schema_probe
        AND r.id IS NOT DISTINCT FROM h.id AND r.account IS NOT DISTINCT FROM head.account
        AND r.result_version IS NOT DISTINCT FROM h.version
        AND r.payload->'value' IS NOT DISTINCT FROM to_jsonb(h.value)
        AND r.payload#>'{modules,schema_probe}' IS NOT DISTINCT FROM h.schema_probe),false) AS matches
    INTO evidence FROM private.history h LEFT JOIN private.receipt r ON r.op=h.op
    WHERE h.id=wanted AND h.version=head.version;
    IF evidence.items>0 THEN
        IF evidence.items<>1 OR NOT evidence.matches THEN
            status := 'BLOCKED'; reason := 'CONFLICTING_PERSISTED_EVIDENCE'; RETURN NEXT; RETURN;
        END IF;
        saved_proof := true;
    END IF;
    SELECT count(*) AS items, coalesce(bool_and(coalesce(
        r.account_id=head.account AND s.purpose='RESTORE' AND s.character_id=wanted
        AND s.character_version=head.version AND s.bundle->>'account'=head.account
        AND s.bundle->>'ownership_version'=ownership_version
        AND s.bundle#>'{root,value}'=to_jsonb(head.value)
        AND s.bundle#>'{modules,schema_probe}' IS NOT DISTINCT FROM head.schema_probe
        AND imperium_protection.bundle_status_v2(s.bundle,s.checksum,wanted,head.version)='COMPATIBLE',false)),false) AS matches
    INTO evidence FROM imperium_protection.restore_receipt r
    LEFT JOIN imperium_protection.snapshot s ON s.snapshot_id=r.result_snapshot
    WHERE r.character_id=wanted AND r.result_version=head.version;
    IF evidence.items>0 THEN
        IF saved_proof OR evidence.items<>1 OR NOT evidence.matches THEN
            status := 'BLOCKED'; reason := 'CONFLICTING_PERSISTED_EVIDENCE'; RETURN NEXT; RETURN;
        END IF;
        restore_proof := true;
    END IF;
    IF head.schema_probe IS NULL THEN
        previously_enrolled := snapshot_state IN ('V1','V2') OR EXISTS (
            SELECT 1 FROM private.history h WHERE h.id=wanted AND h.schema_probe IS NOT NULL);
        IF previously_enrolled THEN
            status := 'BLOCKED'; reason := 'REQUIRED_PROBE_MISSING'; RETURN NEXT; RETURN;
        END IF;
    ELSIF NOT (saved_proof OR restore_proof) THEN
        reason := 'HEAD_PROOF_MISSING'; RETURN NEXT; RETURN;
    END IF;
    IF snapshot_state='NONE' THEN
        IF newer_issue='NONE' THEN reason := 'SNAPSHOT_UNOBSERVED';
        ELSE status := 'BLOCKED'; reason := 'NO_VERIFIED_SNAPSHOT'; END IF;
        RETURN NEXT; RETURN;
    END IF;

    IF probe_state='ABSENT' THEN
        status := 'INPUT_REQUIRED'; reason := 'PROBE_POINTS_REQUIRED';
    ELSIF probe_state='V1' THEN
        IF private.valid_schema_probe(jsonb_build_object('version',2,'points',head.schema_probe->'points',
            'bonus',(head.schema_probe->>'points')::integer*2)) THEN
            status := 'CONVERTIBLE'; reason := 'V1_TO_V2';
        ELSE status := 'BLOCKED'; reason := 'CONVERSION_UNPROVEN'; END IF;
    ELSE
        status := 'READY'; reason := 'V2_VERIFIED';
    END IF;
    RETURN NEXT;
END $$;
REVOKE ALL ON FUNCTION imperium_writer.preflight_v1(uuid,uuid,text,text,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION imperium_writer.preflight_v1(uuid,uuid,text,text,integer) TO __WRITE_APP__;
RESET ROLE;
REVOKE CREATE ON SCHEMA imperium_writer FROM __READ_FN__;
