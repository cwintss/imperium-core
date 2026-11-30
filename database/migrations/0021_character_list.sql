-- SPDX-License-Identifier: MPL-2.0
-- LAB ONLY. Read-only character list for one native subject.
-- Same provenance rules as imperium_ownership.inspect_v1: mapped nanos subject, ACTIVE account,
-- ACTIVE characters only. It returns no lease or authorization data and grants nothing.
DO $lab$
BEGIN
    -- LAB (migration_lab_* on 55432) or a database the provisioning superuser marked
    -- imperium.deployment_profile=production. Loopback only.
    IF NOT ((current_database() ~ '^migration_lab_[a-z0-9_]+$' AND inet_server_port() = 55432)
            OR coalesce(current_setting('imperium.deployment_profile', true), '') = 'production')
       OR inet_server_addr() IS DISTINCT FROM '127.0.0.1'::inet THEN
        RAISE EXCEPTION 'CHARACTER_LIST_LAB_REQUIRED';
    END IF;
END;
$lab$;

GRANT CREATE ON SCHEMA imperium_ownership TO __READ_FN__;
SET ROLE __READ_FN__;
CREATE FUNCTION imperium_ownership.list_v1(p_native text)
RETURNS TABLE(character_id text, character_version text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,private,pg_temp AS $$
    SELECT c.id::text, c.version::text
      FROM private.platform_identity n
      JOIN private.account_identity a USING (account_id)
      JOIN private.character c ON c.account = a.account_id
     WHERE n.provider = 'nanos_world' AND n.subject = p_native AND a.state = 'ACTIVE'
       AND c.lifecycle = 'ACTIVE'
       AND p_native IS NOT NULL AND length(p_native) BETWEEN 1 AND 256 AND p_native !~ '[[:cntrl:]]'
     ORDER BY c.id
     LIMIT 32
$$;
REVOKE ALL ON FUNCTION imperium_ownership.list_v1(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION imperium_ownership.list_v1(text) TO __READ_APP__;
RESET ROLE;
REVOKE CREATE ON SCHEMA imperium_ownership FROM __READ_FN__;
