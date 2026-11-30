# SPDX-License-Identifier: MPL-2.0
"""Explicit v17 LAB-only acceptance cases. Importing this module runs nothing."""
from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor
from ctypes import c_char_p, c_int, c_void_p
from dataclasses import dataclass, replace
from time import monotonic, sleep
from uuid import uuid4

from migration import literal


SCHEMA = "imperium_reconciliation"
PROCEDURE = SCHEMA + ".abort_orphan_save_v1"
SIGNATURE = PROCEDURE + "(uuid,integer,text,text,bigint,bigint,jsonb,text,uuid,text)"


def sql(name, *args):
    return f"SELECT * FROM {name}(" + ",".join(literal(str(value)) for value in args) + ")"


def assert_denied(code, action):
    try:
        action()
    except Exception as error:
        assert getattr(error, "code", None) == code
    else:
        raise AssertionError("Expected SQLSTATE " + code)


def wait_for(observe):
    deadline = monotonic() + 5
    while monotonic() < deadline:
        if observe():
            return
        sleep(.025)
    raise AssertionError("Expected database observation did not arrive")


@dataclass(frozen=True)
class Save:
    owner: tuple
    epoch: int
    envelope: tuple

    @property
    def op(self):
        return self.envelope[0]

    @property
    def character(self):
        return int(self.envelope[1])

    @property
    def apply(self):
        return sql("imperium_writer.apply_v2", *self.owner[:3], *self.envelope)

    @property
    def release(self):
        return sql("imperium_writer.release_selection_v1", *self.owner[:2], self.character,
                   *self.owner[3:], self.epoch)

    @property
    def abort(self):
        return sql(PROCEDURE, *self.envelope, "h1-lab-review")


def run(database, engine, migrations, admin, query, connection, ctl, roles, check):
    # v18 (runtime liveness) must leave every v17 case unchanged.
    assert len(migrations) >= 17 and migrations[16].name == "orphan_save_reconciliation"
    fresh = database("h1_fresh")
    check("h1_clean_v17", lambda: expect(engine(fresh, migrations).apply()[-1], (len(migrations), "APPLIED")))
    db = database("h1_upgrade")

    def read(statement):
        return admin(db, statement)

    def call(statement, role="WRITE_APP"):
        return query(db, statement, role)

    def writer(name, *args):
        return call(sql("imperium_writer." + name, *args))[0]

    def abort(save):
        return call(save.abort, "RECON_APP")

    @contextmanager
    def pin(role):
        handle = connection(db, role)
        try:
            handle.q("SET statement_timeout='9s'; SET lock_timeout='7s'")
            yield handle
        finally:
            handle.close()

    def owner(label, subject=None):
        return (*writer("open_v1"), subject or "h1-synthetic-" + label,
                "session-" + label, "holder-" + label, "gen-" + label)

    def activate(who, character, epoch=1):
        return writer("activate_selection_v1", *who[:3], character, *who[3:], epoch)

    def prepare(who, character, account, grant, *, op=None, version=1, epoch=1):
        save = Save(who, epoch, (op or str(uuid4()), character, account, who[4], grant[3], version,
                                '{"schema":1,"value":57}', who[5], grant[2]))
        assert writer("prepare_v2", *who[:3], *save.envelope) == ["DURABLE"]
        return save

    def fixture(label):
        who = owner(label)
        status, account = writer("map_v1", who[2])
        assert status == "MAPPED"
        create = writer("prepare_creation_v2", *who, '{"schema":1,"value":0}')[1]
        status, character = writer("dispatch_creation_v2", *who, create)
        assert status == "CREATED"
        assert writer("ack_creation_v2", *who[:4], create) == ["ACKNOWLEDGED"]
        grant = activate(who, character)
        assert grant[0] == "ACTIVE"
        return prepare(who, character, account, grant)

    def data(save):
        return read(
            "SELECT c.version,c.fence,c.value,m.value,w.state,a.state,p.state,"
            "p.aborted_by,p.aborted_fence,p.abort_reference,p.aborted_at IS NOT NULL,"
            f"(SELECT count(*) FROM private.receipt WHERE op='{save.op}'),"
            f"(SELECT count(*) FROM private.history WHERE op='{save.op}'),"
            f"(SELECT count(*) FROM imperium_protection.event WHERE operation_id='{save.op}'),"
            f"(SELECT kind FROM imperium_protection.operation_key WHERE operation_id='{save.op}')"
            " FROM private.character c JOIN private.module m USING(id)"
            " JOIN private.character_writer w ON w.character_id=c.id"
            " JOIN private.writer_activation a ON a.id=w.activation_id"
            " JOIN private.pending p ON p.id=c.id"
            f" WHERE p.op='{save.op}' AND c.id={save.character}"
        )[0]

    def prove_abort(save):
        fence = str(int(save.envelope[4]) + 1)
        assert data(save) == ["1", fence, "0", "0", "REVOKED", "REVOKED", "ABORTED",
                              roles["RECON_APP"], fence, "h1-lab-review", "t", "0", "0", "0", "SAVE_ABORTED"]

    def race(save, first, second, first_status, second_status):
        with pin("WRITE_APP") as primary, pin("WRITE_APP") as competing:
            primary_id = int(primary.q("SELECT pg_backend_pid()")[0][0])
            competing_id = int(competing.q("SELECT pg_backend_pid()")[0][0])
            primary.q("BEGIN")
            try:
                assert primary.q(first) == [[first_status]]
                with ThreadPoolExecutor(max_workers=1) as pool:
                    job = pool.submit(competing.q, second)
                    try:
                        wait_for(lambda: read(f"SELECT {primary_id}=ANY(pg_blocking_pids({competing_id}))") == [["t"]])
                        assert data(save)[11:] == ["0", "0", "0", None]
                        assert abort(save) == [["LOCK_BUSY"]]
                        primary.q("COMMIT")
                    except BaseException:
                        primary.q("ROLLBACK")
                        raise
                    assert job.result(timeout=10) == [[second_status]]
            except BaseException:
                primary.q("ROLLBACK")
                raise

    check("h1_v16_before_upgrade", lambda: expect(engine(db, migrations[:16]).apply()[-1], (16, "APPLIED")))
    seeded = fixture("v16-seed")
    assert call(seeded.release) == [["DIRTY"]]
    old_pending = read(f"SELECT to_jsonb(p) FROM private.pending p WHERE p.op='{seeded.op}'")
    check("h1_upgrade_with_v16_pending", lambda: expect(engine(db, migrations).apply()[-1], (len(migrations), "APPLIED")))
    assert read("SELECT to_jsonb(p)-ARRAY['aborted_at','aborted_by','aborted_fence','abort_reference']"
                f" FROM private.pending p WHERE p.op='{seeded.op}'") == old_pending

    def release_first():
        save = fixture("release-first")
        snapshot_sql = ("SELECT snapshot_id,checksum,bundle FROM imperium_protection.snapshot"
                        f" WHERE character_id={save.character} ORDER BY snapshot_id")
        snapshots = read(snapshot_sql)
        assert len(snapshots) == 1
        race(save, save.release, save.apply, "DIRTY", "REJECTED")
        assert abort(save) == [["ABORTED"]]
        prove_abort(save)
        assert read(snapshot_sql) == snapshots

    def apply_first():
        save = fixture("apply-first")
        # v19: the winning SAVE resolves its own pending, so the queued release is clean.
        race(save, save.apply, save.release, "COMMITTED", "RELEASED")
        assert data(save)[4:] == ["REVOKED", "REVOKED", "RESOLVED", None, None, None, "f", "1", "1", "1", "SAVE"]
        assert abort(save)[0][0] != "ABORTED"
        assert data(save)[6] == "RESOLVED"

    def rollback_apply():
        save = fixture("apply-rollback")
        with pin("WRITE_APP") as apply:
            apply.q("BEGIN")
            assert apply.q(save.apply) == [["COMMITTED"]]
            assert abort(save) == [["LOCK_BUSY"]]
            apply.q("ROLLBACK")
        assert abort(save) == [["FENCE_UNPROVEN"]]
        assert call(save.release) == [["DIRTY"]] and abort(save) == [["ABORTED"]]
        prove_abort(save)

    def restart():
        save = fixture("restart")
        ctl("stop", "fast")
        ctl("start")
        assert call(save.apply) == [["REJECTED"]]
        assert abort(save) == [["FENCE_UNPROVEN"]]
        assert data(save)[4:7] == ["HELD", "ACTIVE", "UNKNOWN"]
        assert call(save.release) == [["DIRTY"]]
        assert abort(save) == [["ABORTED"]]
        prove_abort(save)
        assert abort(save) == [["ALREADY_ABORTED"]]

    def competing_aborts():
        with pin("RECON_APP") as first:
            first.q("BEGIN")
            assert first.q(seeded.abort) == [["ABORTED"]]
            assert abort(seeded) == [["LOCK_BUSY"]]
            assert data(seeded)[6] == "UNKNOWN"
            first.q("COMMIT")
        prove_abort(seeded)
        before = data(seeded)
        assert call(seeded.abort.replace("h1-lab-review", "h1-repeat"), "RECON_APP") == [["ALREADY_ABORTED"]]
        assert data(seeded) == before

    def lost_commit():
        save = fixture("lost-commit")
        assert call(save.release) == [["DIRTY"]]
        with pin("RECON_APP") as conn:
            conn.q("BEGIN")
            assert conn.q(save.abort) == [["ABORTED"]]
            send = conn.lib.PQsendQuery
            send.argtypes, send.restype = [c_void_p, c_char_p], c_int
            flush = conn.lib.PQflush
            flush.argtypes, flush.restype = [c_void_p], c_int
            assert send(conn.ptr, b"COMMIT") == 1 and flush(conn.ptr) == 0
            wait_for(lambda: data(save)[6] == "ABORTED")
            # Intentionally drop the connection without reading the commit result.
        prove_abort(save)
        assert abort(save) == [["ALREADY_ABORTED"]]

    def inverse_uuid_order():
        save = fixture("uuid-lock")
        assert call(save.release) == [["DIRTY"]]
        with pin("RECON_APP") as reconcile:
            with pin("WRITE_APP") as legacy:
                legacy.q("BEGIN")
                legacy.q("SELECT pg_advisory_xact_lock("
                         f"hashtextextended('protected-operation:{save.op}',0))")
                reconcile.q("BEGIN")
                assert reconcile.q(save.abort) == [["LOCK_BUSY"]]
                # The failed call must release the pending row even before caller rollback.
                read(f"SELECT op FROM private.pending WHERE op='{save.op}' FOR UPDATE NOWAIT")
                reconcile.q("ROLLBACK")
                legacy.q("ROLLBACK")
        assert abort(save) == [["ABORTED"]]

    def negative_proofs():
        save = fixture("negative-proofs")
        assert call(save.release) == [["DIRTY"]]
        before = data(save)
        wrong = replace(save, envelope=(*save.envelope[:2], "different-account", *save.envelope[3:]))
        assert abort(wrong) == [["PENDING_MISMATCH"]]
        read(f"UPDATE private.character SET fence={int(save.envelope[4])} WHERE id={save.character}")
        assert abort(save) == [["FENCE_UNPROVEN"]]
        read(f"UPDATE private.character SET fence=fence+1 WHERE id={save.character}")
        other = str(uuid4())
        read("INSERT INTO private.pending(op,id,account,holder,fence,expected,payload,generation,authorization_id)"
             f" SELECT '{other}',id,account,holder,fence,expected,payload,generation,authorization_id"
             f" FROM private.pending WHERE op='{save.op}'")
        assert abort(save) == [["OTHER_PENDING"]]
        read(f"DELETE FROM private.pending WHERE op='{other}'")  # Remove the injected fixture only.
        assert data(save) == before
        read(f"UPDATE private.module SET value=99 WHERE id={save.character}")
        assert abort(save) == [["BASELINE_UNPROVEN"]]
        read(f"UPDATE private.module SET value=0 WHERE id={save.character}")
        assert data(save) == before
        read(f"INSERT INTO private.history(op,id,version,value) VALUES('{save.op}',{save.character},2,57)")
        assert abort(save) == [["EVIDENCE_CONFLICT"]]
        assert data(save)[4:7] == ["DIRTY", "DIRTY", "UNKNOWN"]

    def audit_rollback():
        save = fixture("audit-rollback")
        assert call(save.release) == [["DIRTY"]]
        before = data(save)
        read("ALTER TABLE private.pending ADD CONSTRAINT h1_lab_reject_audit CHECK (state<>'ABORTED') NOT VALID")
        try:
            assert_denied("23514", lambda: abort(save))
            assert data(save) == before
        finally:
            read("ALTER TABLE private.pending DROP CONSTRAINT h1_lab_reject_audit")
        assert abort(save) == [["ABORTED"]]
        prove_abort(save)

    def migration_intent_guard():
        save = fixture("excluded-migration")
        assert call(save.release) == [["DIRTY"]]
        actor = read("INSERT INTO private.operator_identity(native_subject) VALUES('h1-fixture-only') RETURNING id")[0][0]
        read("INSERT INTO private.module_migration_intent(plan_id,operation_id,activation_id,character_id,"
             "operator_id,approval_revision,approval_digest,expires_at,runtime_id,session_id,ownership_version,"
             "observed_fence,activated_fence,snapshot_state,activated_fingerprint) VALUES("
             f"'{uuid4()}','{save.op}','{save.envelope[8]}',{save.character},'{actor}',1,'fixture',"
             "extract(epoch FROM clock_timestamp())::bigint+600,"
             f"'{save.owner[0]}','{save.owner[3]}',1,{int(save.envelope[4])-1},{save.envelope[4]},'fixture','fixture')")
        before = data(save)
        assert abort(save) == [["MIGRATION_INTENT"]]
        assert data(save) == before

    def acl():
        assert read("SELECT r.rolname,r.rolcanlogin::text,r.rolsuper::text,r.rolbypassrls::text"
                    " FROM pg_namespace n JOIN pg_roles r ON r.oid=n.nspowner"
                    " WHERE n.nspname='private'") == [[roles["OWNER"], "false", "false", "false"]]
        assert read("SELECT count(*) FROM pg_namespace n,"
                    " LATERAL aclexplode(coalesce(n.nspacl,acldefault('n',n.nspowner))) acl"
                    " WHERE n.nspname='private' AND"
                    " ((acl.privilege_type='CREATE' AND acl.grantee<>n.nspowner)"
                    " OR (acl.privilege_type='USAGE' AND acl.grantee=0))") == [["0"]]
        assert read("SELECT r.rolname FROM pg_roles r CROSS JOIN pg_namespace n"
                    " WHERE n.nspname='private' AND NOT r.rolsuper"
                    f" AND r.rolname NOT IN ('{roles['OWNER']}','{roles['MIGRATOR']}')"
                    " AND (has_schema_privilege(r.oid,n.oid,'CREATE')"
                    " OR pg_has_role(r.oid,n.nspowner,'MEMBER'))") == []
        assert read("SELECT has_schema_privilege("
                    f"'{roles['RECON_FN']}','private','USAGE')::text") == [["true"]]
        for key in ("APP", "WRITE_APP", "READ_APP", "RECON_APP", "OP_ACTION_APP", "RESTORE_APP"):
            expected = "true" if key == "RECON_APP" else "false"
            assert read("SELECT has_function_privilege("
                        f"'{roles[key]}','{SIGNATURE}','EXECUTE')::text") == [[expected]]
        assert read("SELECT p.prosecdef::text,pg_get_userbyid(p.proowner),"
                    "('search_path=pg_catalog, private, pg_temp'=ANY(p.proconfig))::text"
                    f" FROM pg_proc p WHERE p.oid='{SIGNATURE}'::regprocedure") == [
                        ["true", roles["RECON_FN"], "true"]]
        assert_denied("42501", lambda: call(seeded.abort))
        assert_denied("42501", lambda: call("UPDATE private.pending SET state='ABORTED'", "RECON_APP"))
        with pin("RECON_APP") as handle:
            handle.q("BEGIN")
            try:
                assert_denied("42501", lambda: handle.q("CREATE TABLE private.h1_acl_probe(id int)"))
            finally:
                handle.q("ROLLBACK")
            handle.q("BEGIN ISOLATION LEVEL REPEATABLE READ")
            assert handle.q(seeded.abort) == [["UNSAFE_CONTEXT"]]
            handle.q("ROLLBACK")

    def uuid_and_lifecycle():
        who = owner("next-writer", seeded.owner[2])
        grant = activate(who, seeded.character)
        assert grant[0] == "ACTIVE"
        assert int(grant[3]) == int(seeded.envelope[4]) + 2
        assert abort(seeded) == [["ALREADY_ABORTED"]]
        assert call(seeded.apply) == [["REJECTED"]]
        account = seeded.envelope[2]
        reused = (seeded.op, seeded.character, account, who[4], grant[3], 1,
                  '{"schema":1,"value":57}', who[5], grant[2])
        assert_denied("22023", lambda: writer("prepare_v2", *who[:3], *reused))
        assert writer("apply_v2", *who[:3], *reused) == ["CONFLICT"]

        # The legacy LAB path has no pending check. The receipt trigger's global
        # UUID collision must roll back even a write targeting another character.
        victim = fixture("legacy-other-character")
        before = data(victim)
        legacy = (seeded.op, *victim.envelope[1:7])
        assert_denied("23505", lambda: read(f'SET ROLE "{roles["APP"]}"; ' + sql("api.save", *legacy)))
        assert data(victim) == before
        count = read("SELECT count(*) FROM private.character")
        create = sql("imperium_writer.create_character_v1", *victim.owner[:4], seeded.op)
        assert_denied("22023", lambda: read(f'SET ROLE "{roles["WRITE_FN"]}"; ' + create))
        assert read("SELECT count(*) FROM private.character") == count
        new_save = prepare(who, seeded.character, account, grant)
        assert call(new_save.apply) == [["COMMITTED"]]
        assert data(new_save)[11:] == ["1", "1", "1", "SAVE"]
        assert call(new_save.apply) == [["REPLAY"]]
        assert call(new_save.release) == [["RELEASED"]]
        queued = {row[0] for row in call(sql(SCHEMA + ".load_v1"), "RECON_APP")}
        assert new_save.op not in queued and seeded.op not in queued
        assert abort(seeded) == [["ALREADY_ABORTED"]]
        assert data(seeded)[7:] == [roles["RECON_APP"], str(int(seeded.envelope[4])+1),
                                   "h1-lab-review", "t", "0", "0", "0", "SAVE_ABORTED"]

    def restore_guard():
        save = fixture("restore")
        source = read("SELECT snapshot_id FROM imperium_protection.snapshot"
                      f" WHERE character_id={save.character} AND purpose='CREATE'")[0][0]
        read("INSERT INTO imperium_protection.restore_scope VALUES("
             f"'{roles['RESTORE_APP']}','{save.envelope[2]}')")
        restore = "imperium_protection.restore_v1"
        assert call(save.release) == [["DIRTY"]]
        assert call(sql(restore, str(uuid4()), save.character, source, 1), "RESTORE_APP") == [["REJECTED", None]]
        assert abort(save) == [["ABORTED"]]
        assert call(sql(restore, save.op, save.character, source, 1), "RESTORE_APP") == [["UNKNOWN", None]]
        prove_abort(save)
        assert call(sql(restore, str(uuid4()), save.character, source, 1), "RESTORE_APP") == [["RESTORED", "2"]]
        assert abort(save) == [["ALREADY_ABORTED"]]

    for name, case in (
        ("acl", acl), ("release_first", release_first), ("apply_first", apply_first),
        ("apply_rollback", rollback_apply), ("restart", restart),
        ("competing_reconcile_and_repeat", competing_aborts), ("lost_commit_reply", lost_commit),
        ("inverse_uuid_order", inverse_uuid_order), ("negative_proofs", negative_proofs),
        ("audit_failure_rollback", audit_rollback), ("migration_intent_excluded", migration_intent_guard),
        ("uuid_and_lifecycle", uuid_and_lifecycle),
        ("restore_guard", restore_guard),
    ):
        check("h1_" + name, case)
    check("h1_v17_repeat", lambda: expect(engine(db, migrations).apply()[-1], (len(migrations), "SKIPPED")))


def expect(actual, expected):
    assert actual == expected
