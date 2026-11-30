-- SPDX-License-Identifier: MPL-2.0
-- Scoped cleanup can only delete protection copies, never primary data or SQL receipts.
GRANT USAGE,CREATE ON SCHEMA imperium_protection TO __CLEAN_FN__;
GRANT SELECT,DELETE ON imperium_protection.event,imperium_protection.snapshot TO __CLEAN_FN__;
GRANT EXECUTE ON FUNCTION imperium_protection.valid_bundle_v1(jsonb,text,integer,bigint),
    imperium_protection.digest_v1(jsonb) TO __CLEAN_FN__;
SET ROLE __CLEAN_FN__;
CREATE FUNCTION imperium_protection.retention_v1(p_character integer,p_dry_run boolean DEFAULT true)
RETURNS TABLE(status text,events bigint,snapshots bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,imperium_protection,pg_temp AS $$
DECLARE
    cutoff timestamptz;
    latest uuid;
    boundary uuid;
    event_count bigint;
    snapshot_count bigint;
BEGIN
    IF p_character IS NULL OR p_character<=0 OR p_dry_run IS NULL THEN
        RETURN QUERY SELECT 'REJECTED'::text,0::bigint,0::bigint; RETURN;
    END IF;
    IF NOT pg_try_advisory_xact_lock(18766,p_character) THEN
        RETURN QUERY SELECT 'BUSY'::text,0::bigint,0::bigint; RETURN;
    END IF;
    cutoff:=transaction_timestamp()-interval '720 hours';
    SELECT s.snapshot_id INTO latest FROM imperium_protection.snapshot s WHERE s.character_id=p_character
      AND imperium_protection.valid_bundle_v1(s.bundle,s.checksum,s.character_id,s.character_version)
      ORDER BY s.character_version DESC,s.created_at DESC,s.snapshot_id LIMIT 1;
    IF latest IS NULL THEN
        RETURN QUERY SELECT 'NO_VALID_SNAPSHOT'::text,0::bigint,0::bigint; RETURN;
    END IF;
    SELECT s.snapshot_id INTO boundary FROM imperium_protection.snapshot s WHERE s.character_id=p_character
      AND s.created_at<=cutoff AND imperium_protection.valid_bundle_v1(s.bundle,s.checksum,s.character_id,s.character_version)
      ORDER BY s.character_version DESC,s.created_at DESC,s.snapshot_id LIMIT 1;

    -- Each event and snapshot is a full version. Restore anchors remain pinned.
    IF p_dry_run THEN
        SELECT count(*) INTO event_count FROM imperium_protection.event e WHERE e.character_id=p_character AND e.occurred_at<cutoff;
        SELECT count(*) INTO snapshot_count FROM imperium_protection.snapshot s WHERE s.character_id=p_character AND s.created_at<cutoff
          AND s.snapshot_id<>latest AND s.snapshot_id IS DISTINCT FROM boundary AND s.purpose NOT IN ('PRE_RESTORE','RESTORE');
        RETURN QUERY SELECT 'DRY_RUN'::text,event_count,snapshot_count;
    ELSE
        DELETE FROM imperium_protection.event e WHERE e.character_id=p_character AND e.occurred_at<cutoff;
        GET DIAGNOSTICS event_count=ROW_COUNT;
        DELETE FROM imperium_protection.snapshot s WHERE s.character_id=p_character AND s.created_at<cutoff
          AND s.snapshot_id<>latest AND s.snapshot_id IS DISTINCT FROM boundary AND s.purpose NOT IN ('PRE_RESTORE','RESTORE');
        GET DIAGNOSTICS snapshot_count=ROW_COUNT;
        RETURN QUERY SELECT 'CLEANED'::text,event_count,snapshot_count;
    END IF;
END $$;
REVOKE ALL ON FUNCTION imperium_protection.retention_v1(integer,boolean) FROM PUBLIC;
RESET ROLE;
REVOKE CREATE ON SCHEMA imperium_protection FROM __CLEAN_FN__;
GRANT USAGE ON SCHEMA imperium_protection TO __CLEAN_APP__;
GRANT EXECUTE ON FUNCTION imperium_protection.retention_v1(integer,boolean) TO __CLEAN_APP__;
