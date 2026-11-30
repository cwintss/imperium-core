-- SPDX-License-Identifier: MPL-2.0
-- LAB ONLY. M7-C P0:
-- retention must never delete the last proof of the current head. H1 reconciliation
-- (abort_orphan_save_v1) requires a valid event or snapshot at exactly the head version;
-- 0009 could age that event out while the newest retained snapshot was older.
-- New rule: when no valid snapshot exists at the head version, the event at the head
-- version is kept regardless of age. Everything else is unchanged (30-day cutoff, latest
-- valid snapshot, cutoff boundary snapshot and restore anchors stay pinned).
DO $lab$
BEGIN
    -- LAB (migration_lab_* on 55432) or a database the provisioning superuser marked
    -- imperium.deployment_profile=production. Loopback only.
    IF NOT ((current_database() ~ '^migration_lab_[a-z0-9_]+$' AND inet_server_port() = 55432)
            OR coalesce(current_setting('imperium.deployment_profile', true), '') = 'production')
       OR inet_server_addr() IS DISTINCT FROM '127.0.0.1'::inet THEN
        RAISE EXCEPTION 'RETENTION_BASELINE_LAB_REQUIRED';
    END IF;
END;
$lab$;

SET ROLE __OWNER__;
-- Read-only: the head version is the only primary fact retention needs.
GRANT SELECT(id, version) ON private.character TO __CLEAN_FN__;
RESET ROLE;

GRANT CREATE ON SCHEMA imperium_protection TO __CLEAN_FN__;
SET ROLE __CLEAN_FN__;
CREATE OR REPLACE FUNCTION imperium_protection.retention_v1(p_character integer,p_dry_run boolean DEFAULT true)
RETURNS TABLE(status text,events bigint,snapshots bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,imperium_protection,pg_temp AS $$
DECLARE
    cutoff timestamptz;
    latest uuid;
    latest_version bigint;
    boundary uuid;
    head_version bigint;
    pinned_event bigint;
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
    SELECT s.snapshot_id,s.character_version INTO latest,latest_version FROM imperium_protection.snapshot s
     WHERE s.character_id=p_character
       AND imperium_protection.valid_bundle_v1(s.bundle,s.checksum,s.character_id,s.character_version)
     ORDER BY s.character_version DESC,s.created_at DESC,s.snapshot_id LIMIT 1;
    IF latest IS NULL THEN
        RETURN QUERY SELECT 'NO_VALID_SNAPSHOT'::text,0::bigint,0::bigint; RETURN;
    END IF;
    SELECT s.snapshot_id INTO boundary FROM imperium_protection.snapshot s WHERE s.character_id=p_character
      AND s.created_at<=cutoff AND imperium_protection.valid_bundle_v1(s.bundle,s.checksum,s.character_id,s.character_version)
      ORDER BY s.character_version DESC,s.created_at DESC,s.snapshot_id LIMIT 1;
    SELECT c.version INTO head_version FROM private.character c WHERE c.id=p_character;
    -- The retained latest snapshot already proves the head when it is at the head version.
    pinned_event:=CASE WHEN head_version IS NOT NULL AND latest_version IS DISTINCT FROM head_version
                       THEN head_version END;

    -- Each event and snapshot is a full version. Restore anchors remain pinned.
    IF p_dry_run THEN
        SELECT count(*) INTO event_count FROM imperium_protection.event e WHERE e.character_id=p_character AND e.occurred_at<cutoff
          AND e.character_version IS DISTINCT FROM pinned_event;
        SELECT count(*) INTO snapshot_count FROM imperium_protection.snapshot s WHERE s.character_id=p_character AND s.created_at<cutoff
          AND s.snapshot_id<>latest AND s.snapshot_id IS DISTINCT FROM boundary AND s.purpose NOT IN ('PRE_RESTORE','RESTORE');
        RETURN QUERY SELECT 'DRY_RUN'::text,event_count,snapshot_count;
    ELSE
        DELETE FROM imperium_protection.event e WHERE e.character_id=p_character AND e.occurred_at<cutoff
          AND e.character_version IS DISTINCT FROM pinned_event;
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
