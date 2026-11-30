-- SPDX-License-Identifier: MPL-2.0
-- Read-only schema/API compatibility declaration; does not enable Runtime Persistence.
CREATE SCHEMA imperium_schema AUTHORIZATION __OWNER__;
GRANT CREATE ON SCHEMA imperium_schema TO __READ_FN__;
GRANT USAGE ON SCHEMA imperium_migrations,imperium_schema TO __READ_FN__;
GRANT SELECT ON imperium_migrations.history TO __READ_FN__;
CREATE FUNCTION imperium_schema.compatibility_v1(p_min bigint,p_max bigint,p_api integer) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,imperium_migrations,pg_temp AS $$
 SELECT CASE WHEN p_min IS NOT NULL AND p_min>0 AND p_max>=p_min AND p_api IS NOT NULL AND
 EXISTS(SELECT 1 FROM imperium_migrations.history h WHERE h.version=(SELECT max(x.version)FROM imperium_migrations.history x)
 AND h.version BETWEEN p_min AND p_max AND h.api=p_api) THEN 'COMPATIBLE' ELSE 'INCOMPATIBLE' END
$$;
ALTER FUNCTION imperium_schema.compatibility_v1(bigint,bigint,integer) OWNER TO __READ_FN__;
REVOKE ALL ON FUNCTION imperium_schema.compatibility_v1(bigint,bigint,integer) FROM PUBLIC;
GRANT USAGE ON SCHEMA imperium_schema TO __WRITE_APP__,__READ_APP__,__RECON_APP__;
GRANT EXECUTE ON FUNCTION imperium_schema.compatibility_v1(bigint,bigint,integer) TO __WRITE_APP__,__READ_APP__,__RECON_APP__;
REVOKE CREATE ON SCHEMA imperium_schema FROM __READ_FN__;
