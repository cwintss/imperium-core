-- SPDX-License-Identifier: MPL-2.0
-- Character payload history is distinct from the old recovery proof and receipt ledger.
CREATE SCHEMA imperium_protection AUTHORIZATION __OWNER__;
GRANT USAGE,CREATE ON SCHEMA imperium_protection TO __PROTECT_FN__;
GRANT USAGE ON SCHEMA private TO __PROTECT_FN__;
SET ROLE __OWNER__;
CREATE TABLE imperium_protection.operation_key (
    operation_id uuid PRIMARY KEY, character_id integer NOT NULL,
    kind text NOT NULL CHECK (kind IN ('CREATE','SAVE','RESTORE')),
    UNIQUE(operation_id,character_id,kind)
);
CREATE TABLE imperium_protection.event (
    operation_id uuid PRIMARY KEY, character_id integer NOT NULL, kind text NOT NULL,
    character_version bigint NOT NULL CHECK (character_version>0),
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    bundle jsonb NOT NULL, checksum text NOT NULL,
    FOREIGN KEY (operation_id,character_id,kind) REFERENCES imperium_protection.operation_key(operation_id,character_id,kind),
    UNIQUE(character_id,character_version)
);
CREATE INDEX event_retention ON imperium_protection.event(character_id,occurred_at);
CREATE TABLE imperium_protection.snapshot (
    snapshot_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    character_id integer NOT NULL, character_version bigint NOT NULL CHECK (character_version>0),
    purpose text NOT NULL CHECK (purpose IN ('CREATE','PERIODIC','PRE_RESTORE','RESTORE')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    bundle jsonb NOT NULL, checksum text NOT NULL
);
CREATE INDEX snapshot_character_version ON imperium_protection.snapshot(character_id,character_version DESC);
CREATE TABLE imperium_protection.policy (
    singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
    snapshot_every_versions bigint CHECK(snapshot_every_versions>0)
);
INSERT INTO imperium_protection.policy VALUES(true,NULL);
GRANT INSERT ON imperium_protection.operation_key,imperium_protection.event,imperium_protection.snapshot TO __PROTECT_FN__;
GRANT SELECT(operation_id) ON imperium_protection.operation_key TO __PROTECT_FN__;
GRANT SELECT(op) ON private.pending TO __PROTECT_FN__;
GRANT SELECT ON imperium_protection.policy TO __PROTECT_FN__;
GRANT SELECT(id,account,ownership_version,version,schema_version,lifecycle,value) ON private.character TO __PROTECT_FN__;
GRANT SELECT(id,value) ON private.module TO __PROTECT_FN__;
RESET ROLE;

SET ROLE __PROTECT_FN__;
CREATE FUNCTION imperium_protection.digest_v1(p_bundle jsonb) RETURNS text
LANGUAGE sql IMMUTABLE STRICT SET search_path=pg_catalog,pg_temp AS $$
    SELECT encode(sha256(convert_to(p_bundle::text,'UTF8')),'hex')
$$;

CREATE FUNCTION imperium_protection.valid_bundle_v1(p_bundle jsonb,p_hash text,p_id integer,p_version bigint)
RETURNS boolean LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,imperium_protection,pg_temp AS $$
    SELECT coalesce(
      jsonb_typeof(p_bundle)='object'
      AND p_bundle= jsonb_build_object('format',1,'schema',1,'character',p_id::text,
          'version',p_version::text,'account',p_bundle->>'account','ownership_version',p_bundle->>'ownership_version',
          'root',jsonb_build_object('value',p_bundle#>'{root,value}'),
          'modules',jsonb_build_object('required',jsonb_build_object('schema',1,'value',p_bundle#>'{modules,required,value}')))
      AND jsonb_typeof(p_bundle#>'{root,value}')='number'
      AND p_bundle#>>'{root,value}' ~ '^[0-9]{1,6}$'
      AND p_bundle#>'{root,value}'=p_bundle#>'{modules,required,value}'
      AND p_bundle->>'account' ~ '^[A-Za-z0-9_-]{1,128}$'
      AND p_bundle->>'ownership_version' ~ '^[1-9][0-9]{0,18}$'
      AND imperium_protection.digest_v1(p_bundle)=p_hash,false)
$$;

CREATE FUNCTION imperium_protection.capture_v1(p_id integer) RETURNS jsonb
LANGUAGE sql STABLE SET search_path=pg_catalog,private,pg_temp AS $$
    SELECT jsonb_build_object('format',1,'schema',c.schema_version,'character',c.id::text,'version',c.version::text,
      'account',c.account,'ownership_version',c.ownership_version::text,
      'root',jsonb_build_object('value',c.value),
      'modules',jsonb_build_object('required',jsonb_build_object('schema',1,'value',m.value)))
    FROM private.character c JOIN private.module m USING(id)
    WHERE c.id=p_id AND c.lifecycle='ACTIVE'
$$;

CREATE FUNCTION imperium_protection.record_v1(p_operation uuid,p_id integer,p_kind text,p_version bigint,p_owner text)
RETURNS void LANGUAGE plpgsql SET search_path=pg_catalog,imperium_protection,pg_temp AS $$
DECLARE body jsonb; checksum_value text; every_versions bigint;
BEGIN
    -- Writers hold their current character row before taking this lock.
    PERFORM pg_advisory_xact_lock(18766,p_id);
    PERFORM pg_advisory_xact_lock(hashtextextended('protected-operation:'||p_operation::text,0));
    IF p_kind<>'SAVE' AND EXISTS(SELECT 1 FROM private.pending j WHERE j.op=p_operation::text) THEN
        RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='operation UUID already reserved';
    END IF;
    body:=imperium_protection.capture_v1(p_id);
    checksum_value:=imperium_protection.digest_v1(body);
    IF NOT imperium_protection.valid_bundle_v1(body,checksum_value,p_id,p_version)
       OR body->>'account' IS DISTINCT FROM p_owner
    THEN RAISE EXCEPTION 'PROTECTION_BUNDLE_INVALID'; END IF;
    INSERT INTO imperium_protection.operation_key VALUES(p_operation,p_id,p_kind);
    INSERT INTO imperium_protection.event(operation_id,character_id,kind,character_version,bundle,checksum)
      VALUES(p_operation,p_id,p_kind,p_version,body,checksum_value);
    SELECT snapshot_every_versions INTO every_versions FROM imperium_protection.policy WHERE singleton;
    IF p_kind IN ('CREATE','RESTORE') OR p_version%every_versions=0 THEN
        INSERT INTO imperium_protection.snapshot(character_id,character_version,purpose,bundle,checksum)
          VALUES(p_id,p_version,CASE WHEN p_kind='SAVE' THEN 'PERIODIC' ELSE p_kind END,body,checksum_value);
    END IF;
END $$;

CREATE FUNCTION imperium_protection.capture_receipt_v1() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,imperium_protection,pg_temp AS $$
BEGIN
    IF TG_TABLE_NAME='character_creation' THEN
        PERFORM imperium_protection.record_v1(NEW.operation_id,NEW.character_id,'CREATE',1,NEW.initial_account);
    ELSE
        PERFORM imperium_protection.record_v1(NEW.op::uuid,NEW.id,'SAVE',NEW.result_version,NEW.account);
    END IF;
    RETURN NEW;
END $$;
CREATE FUNCTION imperium_protection.check_save_operation_v1() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,imperium_protection,pg_temp AS $$
BEGIN
    IF NEW.op !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN
        RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='canonical operation UUID required';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('protected-operation:'||NEW.op,0));
    IF EXISTS(SELECT 1 FROM imperium_protection.operation_key k WHERE k.operation_id=NEW.op::uuid) THEN
        RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='operation UUID already committed';
    END IF;
    RETURN NEW;
END $$;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA imperium_protection FROM PUBLIC;
RESET ROLE;
GRANT EXECUTE ON FUNCTION imperium_protection.capture_receipt_v1(),imperium_protection.check_save_operation_v1() TO __OWNER__;
SET ROLE __OWNER__;
CREATE TRIGGER protection_save_uuid BEFORE INSERT ON private.pending
FOR EACH ROW EXECUTE FUNCTION imperium_protection.check_save_operation_v1();
CREATE TRIGGER protection_create AFTER INSERT ON private.character_creation
FOR EACH ROW EXECUTE FUNCTION imperium_protection.capture_receipt_v1();
CREATE TRIGGER protection_save AFTER INSERT ON private.receipt
FOR EACH ROW EXECUTE FUNCTION imperium_protection.capture_receipt_v1();
RESET ROLE;
REVOKE CREATE ON SCHEMA imperium_protection FROM __PROTECT_FN__;
