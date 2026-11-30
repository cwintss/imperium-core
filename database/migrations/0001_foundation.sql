-- SPDX-License-Identifier: MPL-2.0
-- Experimental current-contract foundation. Empty install; NO seed data or fault injection.
-- Disposable laboratory only. Role names are substituted with a per-run suffix.

REVOKE ALL ON SCHEMA public FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE __OWNER__ REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE __FN__ REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
CREATE SCHEMA private AUTHORIZATION __OWNER__;
GRANT CREATE ON SCHEMA private TO __FN__,__READ_FN__,__WRITE_FN__,__RECON_FN__;
CREATE SCHEMA api AUTHORIZATION __OWNER__;
GRANT CREATE ON SCHEMA api TO __FN__,__READ_FN__,__WRITE_FN__,__RECON_FN__;
SET ROLE __OWNER__;
CREATE TABLE private.character(id int PRIMARY KEY, account text NOT NULL, holder text NOT NULL, fence bigint NOT NULL, version bigint NOT NULL, value int NOT NULL CHECK(value>=0));
CREATE TABLE private.module(id int PRIMARY KEY REFERENCES private.character, value int NOT NULL CHECK(value>=0));
CREATE TABLE private.history(op text PRIMARY KEY, id int NOT NULL REFERENCES private.character, version bigint NOT NULL, value int NOT NULL);
CREATE TABLE private.receipt(op text PRIMARY KEY, id int NOT NULL REFERENCES private.character, account text NOT NULL, holder text NOT NULL, fence bigint NOT NULL, expected bigint NOT NULL, payload jsonb NOT NULL, result_version bigint NOT NULL);
GRANT USAGE ON SCHEMA private,api TO __FN__;
GRANT USAGE ON SCHEMA api TO __APP__,__OTHER__;
GRANT SELECT,UPDATE ON private.character,private.module TO __FN__;
GRANT SELECT,INSERT ON private.history,private.receipt TO __FN__;
RESET ROLE;
CREATE FUNCTION api.save(p_op text,p_id int,p_account text,p_holder text,p_fence bigint,p_expected bigint,p_payload jsonb)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,private,pg_temp AS $$
DECLARE c private.character%ROWTYPE; r private.receipt%ROWTYPE; n int; v int;
BEGIN
 IF p_op IS NULL OR length(btrim(p_op))=0 OR length(p_op)>128 OR p_id IS NULL OR p_id<=0 OR p_account IS NULL OR length(btrim(p_account))=0 OR length(p_account)>128 OR p_holder IS NULL OR length(btrim(p_holder))=0 OR length(p_holder)>128 OR p_fence IS NULL OR p_fence<=0 OR p_expected IS NULL OR p_expected<=0 OR p_payload IS NULL THEN RETURN 'INVALID'; END IF;
 IF jsonb_typeof(p_payload) IS DISTINCT FROM 'object' THEN RETURN 'INVALID'; END IF;
 IF NOT (p_payload ? 'value' AND p_payload ? 'schema') OR (p_payload - 'value' - 'schema') <> '{}'::jsonb OR p_payload->'schema' IS DISTINCT FROM '1'::jsonb OR jsonb_typeof(p_payload->'value') IS DISTINCT FROM 'number' THEN RETURN 'INVALID'; END IF;
 IF (p_payload->>'value') !~ '^[0-9]{1,6}$' THEN RETURN 'INVALID'; END IF;
 v:=(p_payload->>'value')::int;
 SELECT * INTO c FROM private.character WHERE id=p_id FOR UPDATE;
 IF NOT FOUND OR c.account IS DISTINCT FROM p_account THEN RETURN 'REJECTED'; END IF;
 SELECT * INTO r FROM private.receipt WHERE op=p_op;
 IF FOUND THEN
  IF r.id IS DISTINCT FROM p_id OR r.account IS DISTINCT FROM p_account OR r.holder IS DISTINCT FROM p_holder OR r.fence IS DISTINCT FROM p_fence OR r.expected IS DISTINCT FROM p_expected OR r.payload IS DISTINCT FROM p_payload THEN RETURN 'CONFLICT'; END IF;
  RETURN 'REPLAY';
 END IF;
 IF c.holder IS DISTINCT FROM p_holder OR c.fence IS DISTINCT FROM p_fence OR c.version IS DISTINCT FROM p_expected THEN RETURN 'REJECTED'; END IF;
 PERFORM id FROM private.module WHERE id=p_id FOR UPDATE;
 IF NOT FOUND THEN RETURN 'INCOMPLETE'; END IF;
 UPDATE private.character SET value=v,version=version+1 WHERE id=p_id AND version=p_expected;
 GET DIAGNOSTICS n=ROW_COUNT; IF n<>1 THEN RAISE EXCEPTION 'LAB_MAIN_COUNT'; END IF;
 UPDATE private.module SET value=v WHERE id=p_id;
 GET DIAGNOSTICS n=ROW_COUNT; IF n<>1 THEN RAISE EXCEPTION 'LAB_MODULE_COUNT'; END IF;
 INSERT INTO private.history VALUES(p_op,p_id,c.version+1,v);
 GET DIAGNOSTICS n=ROW_COUNT; IF n<>1 THEN RAISE EXCEPTION 'LAB_HISTORY_COUNT'; END IF;
 INSERT INTO private.receipt VALUES(p_op,p_id,p_account,p_holder,p_fence,p_expected,p_payload,c.version+1);
 GET DIAGNOSTICS n=ROW_COUNT; IF n<>1 THEN RAISE EXCEPTION 'LAB_RECEIPT_COUNT'; END IF;
 IF NOT EXISTS(SELECT 1 FROM private.character a JOIN private.module b USING(id) JOIN private.history h ON h.id=a.id AND h.op=p_op JOIN private.receipt rc ON rc.id=a.id AND rc.op=p_op WHERE a.id=p_id AND a.value=b.value AND a.value=h.value AND a.version=h.version AND a.version=rc.result_version) THEN RAISE EXCEPTION 'LAB_INTEGRITY'; END IF;
 RETURN 'COMMITTED';
END $$;
-- Test-only readback surface; not a Core API or authentication implementation.
CREATE FUNCTION api.state(p_id int) RETURNS text LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,private,pg_temp AS $$
 SELECT c.value::text||','||c.version::text||','||coalesce(m.value::text,'MISSING')||','||(SELECT count(*) FROM private.history h WHERE h.id=p_id)::text||','||(SELECT count(*) FROM private.receipt r WHERE r.id=p_id)::text FROM private.character c LEFT JOIN private.module m USING(id) WHERE c.id=p_id
$$;
CREATE FUNCTION api.status(p_op text,p_id int,p_account text) RETURNS text LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,private,pg_temp AS $$
 SELECT CASE WHEN EXISTS(SELECT 1 FROM private.receipt r JOIN private.character c ON c.id=r.id WHERE r.op=p_op AND r.id=p_id AND r.account=p_account AND c.account=p_account) THEN 'COMMITTED' ELSE 'UNKNOWN' END
$$;
ALTER FUNCTION api.save(text,int,text,text,bigint,bigint,jsonb) OWNER TO __FN__;
ALTER FUNCTION api.state(int) OWNER TO __FN__;
ALTER FUNCTION api.status(text,int,text) OWNER TO __FN__;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA api,private FROM PUBLIC;
GRANT EXECUTE ON FUNCTION api.save(text,int,text,text,bigint,bigint,jsonb),api.state(int),api.status(text,int,text) TO __APP__;

CREATE SCHEMA imperium_persistence AUTHORIZATION __OWNER__;
GRANT CREATE ON SCHEMA imperium_persistence TO __FN__,__READ_FN__,__WRITE_FN__,__RECON_FN__;
CREATE FUNCTION imperium_persistence.apply_v1(text,bigint,text,text,bigint,bigint,jsonb) RETURNS text LANGUAGE sql SET search_path=pg_catalog,api,pg_temp AS $$ SELECT api.save($1,$2::int,$3,$4,$5,$6,$7) $$;
ALTER FUNCTION imperium_persistence.apply_v1(text,bigint,text,text,bigint,bigint,jsonb) OWNER TO __FN__;
REVOKE ALL ON FUNCTION imperium_persistence.apply_v1(text,bigint,text,text,bigint,bigint,jsonb) FROM PUBLIC;
GRANT USAGE ON SCHEMA imperium_persistence TO __APP__,__FN__;
GRANT EXECUTE ON FUNCTION imperium_persistence.apply_v1(text,bigint,text,text,bigint,bigint,jsonb) TO __APP__;

-- LAB ONLY: durable intent is separate from the atomic main/history/receipt write.

SET ROLE __OWNER__;
CREATE TABLE private.pending(op text PRIMARY KEY,id int NOT NULL,account text NOT NULL,holder text NOT NULL,fence bigint NOT NULL,expected bigint NOT NULL,payload jsonb NOT NULL);
RESET ROLE;
GRANT SELECT ON private.pending TO __FN__;
CREATE FUNCTION imperium_persistence.pending_v1() RETURNS TABLE(operation_id text,character_id text,account_id text,holder_id text,fence text,expected_version text,payload text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,private,pg_temp AS $$ SELECT op,id::text,account,holder,fence::text,expected::text,payload::text FROM private.pending ORDER BY op LIMIT 257 $$;
CREATE FUNCTION imperium_persistence.receipt_v1(p_op text,p_id bigint,p_account text,p_holder text,p_fence bigint,p_expected bigint,p_payload jsonb)
RETURNS TABLE(outcome text,operation_id text,character_id text,account_id text,holder_id text,fence text,expected_version text,payload_matches text,integrity_verified text,result_version text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,private,pg_temp AS $$
DECLARE r private.receipt%ROWTYPE;
BEGIN
 SELECT * INTO r FROM private.receipt WHERE op=p_op;
 IF NOT FOUND THEN RETURN QUERY SELECT 'ABSENT'::text,NULL::text,NULL::text,NULL::text,NULL::text,NULL::text,NULL::text,'UNMATCHED'::text,'UNVERIFIED'::text,NULL::text;RETURN;END IF;
 IF r.id IS DISTINCT FROM p_id OR r.account IS DISTINCT FROM p_account OR r.holder IS DISTINCT FROM p_holder OR r.fence IS DISTINCT FROM p_fence OR r.expected IS DISTINCT FROM p_expected OR r.payload IS DISTINCT FROM p_payload THEN RETURN QUERY SELECT 'MISMATCH'::text,NULL::text,NULL::text,NULL::text,NULL::text,NULL::text,NULL::text,'UNMATCHED'::text,'UNVERIFIED'::text,NULL::text;RETURN;END IF;
 RETURN QUERY SELECT 'MATCH'::text,r.op,r.id::text,r.account,r.holder,r.fence::text,r.expected::text,'MATCHED'::text,
 CASE WHEN (r.result_version=r.expected+1 AND EXISTS(SELECT 1 FROM private.history h WHERE h.op=r.op AND h.id=r.id AND h.version=r.result_version AND h.value=(r.payload->>'value')::int)) THEN 'VERIFIED' ELSE 'UNVERIFIED' END,r.result_version::text;
END $$;
ALTER FUNCTION imperium_persistence.pending_v1() OWNER TO __FN__;
ALTER FUNCTION imperium_persistence.receipt_v1(text,bigint,text,text,bigint,bigint,jsonb) OWNER TO __FN__;
REVOKE ALL ON FUNCTION imperium_persistence.pending_v1(),imperium_persistence.receipt_v1(text,bigint,text,text,bigint,bigint,jsonb) FROM PUBLIC;
GRANT USAGE ON SCHEMA imperium_persistence TO __READER__;
GRANT EXECUTE ON FUNCTION imperium_persistence.pending_v1(),imperium_persistence.receipt_v1(text,bigint,text,text,bigint,bigint,jsonb) TO __READER__;


ALTER TABLE private.pending ADD COLUMN generation text NOT NULL DEFAULT 'lab-generation', ADD COLUMN authorization_id text NOT NULL DEFAULT 'lab-grant', ADD COLUMN state text NOT NULL DEFAULT 'UNKNOWN' CHECK(state IN ('UNKNOWN','RESOLVED'));
DROP FUNCTION imperium_persistence.pending_v1();
CREATE FUNCTION imperium_persistence.pending_v1() RETURNS TABLE(operation_id text,character_id text,account_id text,holder_id text,fence text,expected_version text,payload text,generation text,authorization_id text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,private,pg_temp AS $$ SELECT op,id::text,account,holder,fence::text,expected::text,payload::text,generation,authorization_id FROM private.pending WHERE state='UNKNOWN' ORDER BY op LIMIT 257 $$;
GRANT SELECT,INSERT,UPDATE ON private.pending TO __FN__;
CREATE FUNCTION imperium_persistence.prepare_v1(p_op text,p_id bigint,p_account text,p_holder text,p_fence bigint,p_expected bigint,p_payload jsonb,p_gen text,p_auth text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,private,pg_temp AS $$
DECLARE c private.character%ROWTYPE;j private.pending%ROWTYPE;
BEGIN
 IF p_op IS NULL OR length(btrim(p_op))=0 OR p_id IS NULL OR p_account IS NULL OR p_holder IS NULL OR p_fence IS NULL OR p_expected IS NULL OR p_gen IS NULL OR length(btrim(p_gen))=0 OR p_auth IS NULL OR length(btrim(p_auth))=0 OR p_payload IS NULL THEN RETURN 'CONFLICT';END IF;
 SELECT * INTO c FROM private.character WHERE id=p_id FOR UPDATE;
 IF NOT FOUND OR c.account IS DISTINCT FROM p_account OR c.holder IS DISTINCT FROM p_holder OR c.fence IS DISTINCT FROM p_fence THEN RETURN 'CONFLICT';END IF;
 INSERT INTO private.pending(op,id,account,holder,fence,expected,payload,generation,authorization_id) VALUES(p_op,p_id,p_account,p_holder,p_fence,p_expected,p_payload,p_gen,p_auth) ON CONFLICT(op) DO NOTHING;
 SELECT * INTO j FROM private.pending WHERE op=p_op FOR UPDATE;
 IF j.id IS DISTINCT FROM p_id OR j.account IS DISTINCT FROM p_account OR j.holder IS DISTINCT FROM p_holder OR j.fence IS DISTINCT FROM p_fence OR j.expected IS DISTINCT FROM p_expected OR j.payload IS DISTINCT FROM p_payload OR j.generation IS DISTINCT FROM p_gen OR j.authorization_id IS DISTINCT FROM p_auth THEN RETURN 'CONFLICT';END IF;
 IF j.state='RESOLVED' THEN RETURN 'RESOLVED';END IF;
 RETURN 'DURABLE';
END $$;
CREATE FUNCTION imperium_persistence.acknowledge_v1(p_op text,p_id bigint,p_account text,p_holder text,p_fence bigint,p_expected bigint,p_payload jsonb,p_gen text,p_auth text,p_version bigint)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,private,pg_temp AS $$
DECLARE j private.pending%ROWTYPE;r private.receipt%ROWTYPE;
BEGIN
 PERFORM id FROM private.character WHERE id=p_id FOR UPDATE;
 SELECT * INTO j FROM private.pending WHERE op=p_op FOR UPDATE;
 IF NOT FOUND OR j.id IS DISTINCT FROM p_id OR j.account IS DISTINCT FROM p_account OR j.holder IS DISTINCT FROM p_holder OR j.fence IS DISTINCT FROM p_fence OR j.expected IS DISTINCT FROM p_expected OR j.payload IS DISTINCT FROM p_payload OR j.generation IS DISTINCT FROM p_gen OR j.authorization_id IS DISTINCT FROM p_auth THEN RETURN 'CONFLICT';END IF;
 SELECT * INTO r FROM private.receipt WHERE op=p_op;
 IF NOT FOUND OR r.id IS DISTINCT FROM j.id OR r.account IS DISTINCT FROM j.account OR r.holder IS DISTINCT FROM j.holder OR r.fence IS DISTINCT FROM j.fence OR r.expected IS DISTINCT FROM j.expected OR r.payload IS DISTINCT FROM j.payload OR r.result_version IS DISTINCT FROM p_version OR r.result_version<>j.expected+1 THEN RETURN 'UNKNOWN';END IF;
 IF NOT EXISTS(SELECT 1 FROM private.history h WHERE h.op=r.op AND h.id=r.id AND h.version=r.result_version AND h.value=(r.payload->>'value')::int) THEN RETURN 'UNKNOWN';END IF;
 UPDATE private.pending SET state='RESOLVED' WHERE op=p_op;
 RETURN 'RESOLVED';
END $$;
ALTER FUNCTION imperium_persistence.pending_v1() OWNER TO __FN__;
ALTER FUNCTION imperium_persistence.prepare_v1(text,bigint,text,text,bigint,bigint,jsonb,text,text) OWNER TO __FN__;
ALTER FUNCTION imperium_persistence.acknowledge_v1(text,bigint,text,text,bigint,bigint,jsonb,text,text,bigint) OWNER TO __FN__;
REVOKE ALL ON FUNCTION imperium_persistence.pending_v1(),imperium_persistence.prepare_v1(text,bigint,text,text,bigint,bigint,jsonb,text,text),imperium_persistence.acknowledge_v1(text,bigint,text,text,bigint,bigint,jsonb,text,text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION imperium_persistence.pending_v1() TO __APP__,__READER__;
GRANT EXECUTE ON FUNCTION imperium_persistence.prepare_v1(text,bigint,text,text,bigint,bigint,jsonb,text,text),imperium_persistence.acknowledge_v1(text,bigint,text,text,bigint,bigint,jsonb,text,text,bigint) TO __APP__;

-- LAB FOUNDATION ONLY. Prerequisite: unchanged hardened P0 fixture + recovery + durable SQL.
-- __OWNER__, __READ_FN__, __READ_APP__ are substituted by the isolated test harness.
-- No production migration runner invokes this file. One transaction; never rerun on live data.

ALTER DEFAULT PRIVILEGES FOR ROLE __READ_FN__ REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
SET ROLE __OWNER__;
CREATE TABLE private.account_identity(
 account_id text PRIMARY KEY CHECK(account_id ~ '^[A-Za-z0-9_-]{1,128}$'),
 state text NOT NULL DEFAULT 'ACTIVE' CHECK(state IN('ACTIVE','DISABLED')));
CREATE TABLE private.platform_identity(
 provider text NOT NULL CHECK(provider='nanos_world'),
 subject text NOT NULL CHECK(length(subject) BETWEEN 1 AND 256 AND subject !~ '[[:cntrl:]]'),
 account_id text NOT NULL REFERENCES private.account_identity(account_id) ON DELETE RESTRICT,
 PRIMARY KEY(provider,subject));
CREATE INDEX platform_account_idx ON private.platform_identity(account_id);
ALTER TABLE private.character ADD CONSTRAINT character_account_fk FOREIGN KEY(account) REFERENCES private.account_identity(account_id) ON DELETE RESTRICT,
 ADD CONSTRAINT character_identity_account_uq UNIQUE(id,account),
 ADD CONSTRAINT character_positive_version CHECK(version>0 AND fence>0),
 ADD COLUMN schema_version int NOT NULL DEFAULT 1 CHECK(schema_version>0),
 ADD COLUMN ownership_version bigint NOT NULL DEFAULT 1 CHECK(ownership_version>0),
 ADD COLUMN lifecycle text NOT NULL DEFAULT 'ACTIVE' CHECK(lifecycle IN('ACTIVE','DELETED'));
CREATE INDEX character_account_idx ON private.character(account);
CREATE TABLE private.character_writer(
 character_id int PRIMARY KEY,
 account_id text NOT NULL,
 session_id text NOT NULL CHECK(length(session_id) BETWEEN 1 AND 256),
 holder_id text NOT NULL CHECK(holder_id ~ '^[A-Za-z0-9_-]{1,128}$'),
 generation text NOT NULL CHECK(generation ~ '^[A-Za-z0-9_-]{1,128}$'),
 fence bigint NOT NULL CHECK(fence>0),
 authorization_id text NOT NULL UNIQUE CHECK(authorization_id ~ '^[A-Za-z0-9_-]{1,128}$'),
 state text NOT NULL CHECK(state IN('HELD','REVOKED')),
 FOREIGN KEY(character_id,account_id) REFERENCES private.character(id,account) ON DELETE RESTRICT);
-- Historical actors remain immutable; never FK receipt.account to a mutable current owner.
ALTER TABLE private.pending ADD CONSTRAINT pending_character_fk FOREIGN KEY(id) REFERENCES private.character(id) ON DELETE RESTRICT;
CREATE INDEX pending_character_idx ON private.pending(id);
CREATE INDEX history_character_idx ON private.history(id);
CREATE INDEX receipt_character_idx ON private.receipt(id);
RESET ROLE;
CREATE SCHEMA imperium_ownership AUTHORIZATION __OWNER__;
GRANT CREATE ON SCHEMA imperium_ownership TO __FN__,__READ_FN__,__WRITE_FN__,__RECON_FN__;
GRANT USAGE ON SCHEMA private,imperium_ownership TO __READ_FN__;
GRANT SELECT ON private.account_identity,private.platform_identity,private.character,private.character_writer TO __READ_FN__;
CREATE FUNCTION imperium_ownership.inspect_v1(p_native text,p_character bigint)
RETURNS TABLE(account_id text,character_id text,character_version text,ownership_version text,lifecycle text,
 lease_state text,session_id text,holder_id text,generation text,fence text,authorization_id text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,private,pg_temp AS $$
 SELECT c.account,c.id::text,c.version::text,c.ownership_version::text,c.lifecycle,
 w.state,w.session_id,w.holder_id,w.generation,w.fence::text,w.authorization_id
 FROM private.platform_identity n JOIN private.account_identity a USING(account_id)
 JOIN private.character c ON c.account=a.account_id
 LEFT JOIN private.character_writer w ON w.character_id=c.id AND w.account_id=c.account
  AND w.holder_id=c.holder AND w.fence=c.fence AND w.state='HELD'
 WHERE n.provider='nanos_world' AND n.subject=p_native AND a.state='ACTIVE'
  AND c.id=p_character AND c.lifecycle='ACTIVE'
  AND p_native IS NOT NULL AND length(p_native) BETWEEN 1 AND 256 AND p_native !~ '[[:cntrl:]]'
  AND p_character IS NOT NULL AND p_character>0
$$;
ALTER FUNCTION imperium_ownership.inspect_v1(text,bigint) OWNER TO __READ_FN__;
REVOKE ALL ON FUNCTION imperium_ownership.inspect_v1(text,bigint) FROM PUBLIC;
GRANT USAGE ON SCHEMA imperium_ownership TO __READ_APP__;
GRANT EXECUTE ON FUNCTION imperium_ownership.inspect_v1(text,bigint) TO __READ_APP__;

-- ISOLATED LAB FOUNDATION. Requires unchanged P0/D/F fixtures; NOT a production migration.

ALTER DEFAULT PRIVILEGES FOR ROLE __WRITE_FN__ REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
SET ROLE __OWNER__;
CREATE TABLE private.writer_runtime(
 id uuid PRIMARY KEY, proof uuid NOT NULL, db_start timestamptz NOT NULL,
 state text NOT NULL CHECK(state IN('ACTIVE','CLOSED')));
CREATE TABLE private.revoked_session(
 runtime_id uuid NOT NULL REFERENCES private.writer_runtime,
 session_id text NOT NULL, PRIMARY KEY(runtime_id,session_id));
CREATE TABLE private.writer_activation(
 id uuid PRIMARY KEY, runtime_id uuid NOT NULL REFERENCES private.writer_runtime,
 character_id int NOT NULL REFERENCES private.character,
 account_id text NOT NULL REFERENCES private.account_identity,
 session_id text NOT NULL, holder_id text NOT NULL, generation text NOT NULL,
 fence bigint NOT NULL CHECK(fence>0),
 state text NOT NULL CHECK(state IN('ACTIVE','REVOKED','DIRTY')),
 UNIQUE(runtime_id,character_id,session_id));
CREATE INDEX activation_character_idx ON private.writer_activation(character_id);
CREATE INDEX activation_account_idx ON private.writer_activation(account_id);
ALTER TABLE private.character_writer DROP CONSTRAINT character_writer_state_check;
ALTER TABLE private.character_writer ADD CONSTRAINT character_writer_state_check CHECK(state IN('HELD','REVOKED','DIRTY'));
-- Legacy F fixture leases have no durable activation proof; never adopt them.
UPDATE private.character_writer SET state='DIRTY';
ALTER TABLE private.character_writer ADD COLUMN runtime_id uuid REFERENCES private.writer_runtime,
 ADD COLUMN activation_id uuid REFERENCES private.writer_activation,
 ADD CONSTRAINT held_activation_required CHECK(state<>'HELD' OR(runtime_id IS NOT NULL AND activation_id IS NOT NULL));
CREATE INDEX writer_runtime_idx ON private.character_writer(runtime_id);
CREATE INDEX writer_activation_idx ON private.character_writer(activation_id);
RESET ROLE;
CREATE SCHEMA imperium_writer AUTHORIZATION __OWNER__;
GRANT CREATE ON SCHEMA imperium_writer TO __FN__,__READ_FN__,__WRITE_FN__,__RECON_FN__;
GRANT USAGE ON SCHEMA private,api,imperium_persistence,imperium_writer TO __WRITE_FN__;
GRANT SELECT,INSERT ON private.account_identity,private.platform_identity TO __WRITE_FN__;
GRANT SELECT,INSERT,UPDATE ON private.writer_runtime,private.revoked_session,private.writer_activation,private.character_writer TO __WRITE_FN__;
GRANT SELECT,UPDATE ON private.character TO __WRITE_FN__;
GRANT SELECT ON private.receipt TO __WRITE_FN__;
GRANT SELECT,UPDATE ON private.pending TO __WRITE_FN__; -- FOR UPDATE requires UPDATE privilege on the NOLOGIN function owner only.
GRANT EXECUTE ON FUNCTION api.save(text,int,text,text,bigint,bigint,jsonb),imperium_persistence.prepare_v1(text,bigint,text,text,bigint,bigint,jsonb,text,text) TO __WRITE_FN__;

CREATE FUNCTION imperium_writer.open_v1() RETURNS TABLE(runtime_id text,runtime_proof text)
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,private,pg_temp AS $$
 INSERT INTO private.writer_runtime VALUES(gen_random_uuid(),gen_random_uuid(),pg_postmaster_start_time(),'ACTIVE') RETURNING id::text,proof::text
$$;

CREATE FUNCTION imperium_writer.map_v1(p_native text) RETURNS TABLE(status text,account_id text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,private,pg_temp AS $$
DECLARE a text;
BEGIN
 IF p_native IS NULL OR length(p_native) NOT BETWEEN 1 AND 256 OR p_native ~ '[[:cntrl:]]' THEN RETURN QUERY SELECT 'REJECTED'::text,NULL::text;RETURN;END IF;
 -- Hash collisions only serialize unrelated synthetic/platform keys; uniqueness is also enforced by PK/FK.
 PERFORM pg_advisory_xact_lock(hashtextextended('nanos_world:'||p_native,0));
 SELECT n.account_id INTO a FROM private.platform_identity n JOIN private.account_identity x USING(account_id)
 WHERE n.provider='nanos_world' AND n.subject=p_native AND x.state='ACTIVE';
 IF FOUND THEN RETURN QUERY SELECT 'MAPPED'::text,a;RETURN;END IF;
 IF EXISTS(SELECT 1 FROM private.platform_identity n WHERE n.provider='nanos_world' AND n.subject=p_native) THEN RETURN QUERY SELECT 'REJECTED'::text,NULL::text;RETURN;END IF;
 a:=gen_random_uuid()::text;
 INSERT INTO private.account_identity VALUES(a,'ACTIVE');
 INSERT INTO private.platform_identity VALUES('nanos_world',p_native,a);
 RETURN QUERY SELECT 'MAPPED'::text,a;
END $$;

CREATE FUNCTION imperium_writer.valid_v1(p_runtime uuid,p_proof uuid,p_native text,p_id bigint,p_session text,p_holder text,p_gen text,p_fence bigint,p_auth text)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,private,pg_temp AS $$
 SELECT EXISTS(
 SELECT 1 FROM private.writer_runtime rt JOIN private.writer_activation a ON a.runtime_id=rt.id
 JOIN private.character_writer w ON w.activation_id=a.id AND w.runtime_id=rt.id
 JOIN private.character c ON c.id=w.character_id AND c.account=w.account_id
 JOIN private.account_identity ac ON ac.account_id=c.account AND ac.state='ACTIVE'
 JOIN private.platform_identity n ON n.account_id=ac.account_id AND n.provider='nanos_world' AND n.subject=p_native
 WHERE rt.id=p_runtime AND rt.proof=p_proof AND rt.state='ACTIVE' AND rt.db_start=pg_postmaster_start_time()
 AND c.id=p_id AND c.lifecycle='ACTIVE' AND c.fence=p_fence AND c.holder=p_holder
 AND a.id::text=p_auth AND a.state='ACTIVE' AND a.character_id=c.id AND a.account_id=c.account
 AND a.session_id=p_session AND a.holder_id=p_holder AND a.generation=p_gen AND a.fence=p_fence
 AND w.state='HELD' AND w.session_id=p_session AND w.holder_id=p_holder AND w.generation=p_gen AND w.fence=p_fence
 AND w.authorization_id=p_auth
 AND NOT EXISTS(SELECT 1 FROM private.revoked_session s WHERE s.runtime_id=rt.id AND s.session_id=p_session))
$$;

CREATE FUNCTION imperium_writer.activate_v1(p_runtime uuid,p_proof uuid,p_native text,p_id bigint,p_session text,p_holder text,p_gen text)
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
 SELECT * INTO c FROM private.character WHERE id=p_id FOR UPDATE;
 IF NOT FOUND OR c.lifecycle<>'ACTIVE' OR NOT EXISTS(SELECT 1 FROM private.platform_identity n JOIN private.account_identity ac USING(account_id) WHERE n.provider='nanos_world' AND n.subject=p_native AND n.account_id=c.account AND ac.state='ACTIVE') THEN RETURN QUERY SELECT 'REJECTED'::text,NULL::text,NULL::text,NULL::text;RETURN;END IF;
 SELECT * INTO a FROM private.writer_activation WHERE runtime_id=p_runtime AND character_id=p_id AND session_id=p_session;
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

CREATE FUNCTION imperium_writer.revoke_v1(p_runtime uuid,p_proof uuid,p_session text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,private,pg_temp AS $$
DECLARE rt private.writer_runtime%ROWTYPE;w private.character_writer%ROWTYPE;dirty boolean;
BEGIN
 IF p_session IS NULL OR length(p_session) NOT BETWEEN 1 AND 256 THEN RETURN 'REJECTED';END IF;
 SELECT * INTO rt FROM private.writer_runtime WHERE id=p_runtime FOR UPDATE;
 IF NOT FOUND OR rt.proof IS DISTINCT FROM p_proof THEN RETURN 'REJECTED';END IF;
 -- Revocation is allowed after DB restart as a safety action, never activation.
 INSERT INTO private.revoked_session VALUES(p_runtime,p_session) ON CONFLICT DO NOTHING;
 FOR w IN SELECT * FROM private.character_writer WHERE runtime_id=p_runtime AND session_id=p_session ORDER BY character_id LOOP
  PERFORM id FROM private.character WHERE id=w.character_id FOR UPDATE;
  dirty:=w.state='DIRTY' OR EXISTS(SELECT 1 FROM private.pending j WHERE j.id=w.character_id AND j.state='UNKNOWN');
  IF w.state='HELD' THEN UPDATE private.character SET fence=fence+1,holder='revoked' WHERE id=w.character_id;END IF;
  UPDATE private.character_writer SET state=CASE WHEN dirty THEN 'DIRTY' ELSE 'REVOKED' END WHERE character_id=w.character_id;
  UPDATE private.writer_activation SET state=CASE WHEN dirty THEN 'DIRTY' ELSE 'REVOKED' END WHERE id=w.activation_id;
 END LOOP;
 RETURN 'REVOKED';
END $$;

CREATE FUNCTION imperium_writer.close_v1(p_runtime uuid,p_proof uuid) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,private,imperium_writer,pg_temp AS $$
DECLARE rt private.writer_runtime%ROWTYPE;s text;
BEGIN
 SELECT * INTO rt FROM private.writer_runtime WHERE id=p_runtime FOR UPDATE;
 IF NOT FOUND OR rt.proof IS DISTINCT FROM p_proof THEN RETURN 'REJECTED';END IF;
 FOR s IN SELECT DISTINCT w.session_id FROM private.character_writer w WHERE w.runtime_id=p_runtime ORDER BY w.session_id LOOP
  PERFORM imperium_writer.revoke_v1(p_runtime,p_proof,s);
 END LOOP;
 UPDATE private.writer_runtime SET state='CLOSED' WHERE id=p_runtime;
 RETURN 'CLOSED';
END $$;

CREATE FUNCTION imperium_writer.prepare_v2(p_runtime uuid,p_proof uuid,p_native text,p_op text,p_id bigint,p_account text,p_holder text,p_fence bigint,p_expected bigint,p_payload jsonb,p_gen text,p_auth text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,private,imperium_writer,imperium_persistence,pg_temp AS $$
DECLARE a private.writer_activation%ROWTYPE;
BEGIN
 PERFORM id FROM private.writer_runtime WHERE id=p_runtime FOR UPDATE;
 PERFORM id FROM private.character WHERE id=p_id FOR UPDATE;
 SELECT * INTO a FROM private.writer_activation WHERE id::text=p_auth;
 IF NOT FOUND OR a.account_id IS DISTINCT FROM p_account OR NOT imperium_writer.valid_v1(p_runtime,p_proof,p_native,p_id,a.session_id,p_holder,p_gen,p_fence,p_auth) THEN RETURN 'CONFLICT';END IF;
 IF EXISTS(SELECT 1 FROM private.pending other WHERE other.id=p_id AND other.op<>p_op AND other.state='UNKNOWN') THEN RETURN 'UNKNOWN';END IF;
 RETURN imperium_persistence.prepare_v1(p_op,p_id,p_account,p_holder,p_fence,p_expected,p_payload,p_gen,p_auth);
END $$;

CREATE FUNCTION imperium_writer.apply_v2(p_runtime uuid,p_proof uuid,p_native text,p_op text,p_id bigint,p_account text,p_holder text,p_fence bigint,p_expected bigint,p_payload jsonb,p_gen text,p_auth text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,private,imperium_writer,api,pg_temp AS $$
DECLARE a private.writer_activation%ROWTYPE;j private.pending%ROWTYPE;
BEGIN
 PERFORM id FROM private.writer_runtime WHERE id=p_runtime FOR UPDATE;
 PERFORM id FROM private.character WHERE id=p_id FOR UPDATE;
 SELECT * INTO a FROM private.writer_activation WHERE id::text=p_auth;
 IF NOT FOUND OR a.account_id IS DISTINCT FROM p_account OR NOT imperium_writer.valid_v1(p_runtime,p_proof,p_native,p_id,a.session_id,p_holder,p_gen,p_fence,p_auth) THEN RETURN 'REJECTED';END IF;
 IF EXISTS(SELECT 1 FROM private.pending other WHERE other.id=p_id AND other.op<>p_op AND other.state='UNKNOWN') THEN RETURN 'UNKNOWN';END IF;
 SELECT * INTO j FROM private.pending WHERE op=p_op FOR UPDATE;
 IF NOT FOUND OR j.id IS DISTINCT FROM p_id OR j.account IS DISTINCT FROM p_account OR j.holder IS DISTINCT FROM p_holder OR j.fence IS DISTINCT FROM p_fence OR j.expected IS DISTINCT FROM p_expected OR j.payload IS DISTINCT FROM p_payload OR j.generation IS DISTINCT FROM p_gen OR j.authorization_id IS DISTINCT FROM p_auth THEN RETURN 'CONFLICT';END IF;
 IF j.state='RESOLVED' AND NOT EXISTS(SELECT 1 FROM private.receipt r WHERE r.op=p_op) THEN RETURN 'UNKNOWN';END IF;
 RETURN api.save(p_op,p_id::int,p_account,p_holder,p_fence,p_expected,p_payload);
END $$;

-- Ownership stays read-only. App cannot invoke legacy apply/prepare, tables or private helpers.
DO $$DECLARE f record;BEGIN
 FOR f IN SELECT p.oid::regprocedure AS signature FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='imperium_writer' LOOP
  EXECUTE format('ALTER FUNCTION %s OWNER TO __WRITE_FN__',f.signature);
  EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC',f.signature);
  EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO __WRITE_APP__',f.signature);
 END LOOP;
END $$;
GRANT USAGE ON SCHEMA imperium_writer TO __WRITE_APP__;

REVOKE CREATE ON SCHEMA private,api,imperium_persistence,imperium_ownership,imperium_writer FROM __FN__,__READ_FN__,__WRITE_FN__,__RECON_FN__;
