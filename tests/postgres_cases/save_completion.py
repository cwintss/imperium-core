# SPDX-License-Identifier: MPL-2.0
"""v19 LAB-only normal SAVE completion acceptance cases. Importing this module runs nothing.

A regular apply_v2 that commits resolves its own pending envelope in the same
transaction. Prepared-but-unapplied saves, replays and legacy UNKNOWN pending
keep the H1 reconciliation path.
"""
from uuid import uuid4

from migration import literal


def sql(name, *args):
    return f"SELECT * FROM {name}(" + ",".join(literal(str(value)) for value in args) + ")"


def run(database, engine, migrations, admin, query, connection, ctl, roles, check):
    assert len(migrations) >= 21 and migrations[18].name == "save_completion" and migrations[20].name == "character_list"
    db = database("save_completion")
    check("sc_clean_v19", lambda: expect(engine(db, migrations).apply()[-1], (len(migrations), "APPLIED")))

    def read(statement):
        return admin(db, statement)

    def call(statement, role="WRITE_APP"):
        return query(db, statement, role)

    def writer(name, *args):
        return call(sql("imperium_writer." + name, *args))[0]

    class Runtime:
        def __init__(self, label):
            self.live = connection(db, "WRITE_APP")
            self.id, self.proof, self.key = self.live.q(sql("imperium_writer.open_v2"))[0]
            self.label = label

        def scope(self):
            return (self.id, self.proof, "sc-synthetic-" + self.label,
                    "session-" + self.label, "holder-" + self.label, "gen-" + self.label)

        def close(self):
            if self.live:
                status = writer("close_v1", self.id, self.proof)
                self.live.close()
                self.live = None
                return status

    def activate(rt):
        who = rt.scope()
        status, account = writer("map_v1", who[2])
        assert status == "MAPPED"
        create = writer("prepare_creation_v2", *who, '{"schema":1,"value":0}')[1]
        status, character = writer("dispatch_creation_v2", *who, create)
        assert status == "CREATED"
        assert writer("ack_creation_v2", *who[:4], create) == ["ACKNOWLEDGED"]
        grant = writer("activate_selection_v1", *who[:3], character, *who[3:], 1)
        assert grant[0] == "ACTIVE", grant
        return who, account, character, grant

    def envelope(who, account, character, grant, expected, value):
        return (str(uuid4()), character, account, who[4], grant[3], expected,
                '{"schema":1,"value":%d}' % value, who[5], grant[2])

    def prepare(who, env):
        return writer("prepare_v2", *who[:3], *env)[0]

    def apply(who, env):
        return writer("apply_v2", *who[:3], *env)[0]

    def release(who, character):
        return writer("release_selection_v1", *who[:2], character, *who[3:], 1)[0]

    def head(character):
        return read("SELECT c.version::text,c.value::text,w.state,a.state FROM private.character c "
                    "JOIN private.character_writer w ON w.character_id=c.id "
                    f"JOIN private.writer_activation a ON a.id=w.activation_id WHERE c.id={int(character)}")[0]

    def pending(op):
        return read("SELECT state,reconciled_version::text,reconciled_fence::text,"
                    f"reconciled_activation::text FROM private.pending WHERE op='{op}'")[0]

    def sequential_saves_then_clean_release():
        rt = Runtime("seq")
        try:
            who, account, character, grant = activate(rt)
            for expected, value in ((1, 11), (2, 22), (3, 33)):
                env = envelope(who, account, character, grant, expected, value)
                assert prepare(who, env) == "DURABLE"
                assert apply(who, env) == "COMMITTED"
                assert pending(env[0]) == ["RESOLVED", None, None, None]
                assert head(character)[:2] == [str(expected + 1), str(value)]
            assert release(who, character) == "RELEASED"
            assert head(character) == ["4", "33", "REVOKED", "REVOKED"]
        finally:
            rt.close()

    def replay_writes_nothing():
        rt = Runtime("replay")
        try:
            who, account, character, grant = activate(rt)
            env = envelope(who, account, character, grant, 1, 7)
            assert prepare(who, env) == "DURABLE" and apply(who, env) == "COMMITTED"
            before = read(f"SELECT count(*)::text FROM private.history WHERE id={int(character)}")
            assert apply(who, env) == "REPLAY"
            assert read(f"SELECT count(*)::text FROM private.history WHERE id={int(character)}") == before
            assert pending(env[0])[0] == "RESOLVED" and head(character)[:2] == ["2", "7"]
        finally:
            rt.close()

    def prepared_without_apply_stays_dirty():
        rt = Runtime("prepared")
        try:
            who, account, character, grant = activate(rt)
            env = envelope(who, account, character, grant, 1, 9)
            assert prepare(who, env) == "DURABLE"
            assert pending(env[0]) == ["UNKNOWN", None, None, None]
            assert release(who, character) == "DIRTY"
            assert head(character) == ["1", "0", "DIRTY", "DIRTY"]
        finally:
            rt.close()

    def legacy_unknown_pending_uses_h1():
        rt = Runtime("legacy")
        try:
            who, account, character, grant = activate(rt)
            env = envelope(who, account, character, grant, 1, 5)
            assert prepare(who, env) == "DURABLE" and apply(who, env) == "COMMITTED"
            # Model a SAVE committed before v19: receipt present, pending still UNKNOWN.
            read("UPDATE private.pending SET state='UNKNOWN',reconciled_version=NULL,"
                 f"reconciled_fence=NULL,reconciled_activation=NULL WHERE op='{env[0]}' RETURNING op")
            assert apply(who, env) == "REPLAY" and pending(env[0])[0] == "UNKNOWN"
            nxt = envelope(who, account, character, grant, 2, 6)
            assert apply(who, nxt) == "UNKNOWN"
            assert release(who, character) == "DIRTY"
            rows = call(sql("imperium_reconciliation.resolve_v1", *env, 2), "RECON_APP")
            assert rows[0][:3] == ["RESOLVED", "RECONCILED", "REVOKED"], rows
            assert pending(env[0])[0] == "RESOLVED" and head(character)[2:] == ["REVOKED", "REVOKED"]
        finally:
            rt.close()

    def clean_close_after_saves():
        rt = Runtime("close")
        who, account, character, grant = activate(rt)
        for expected in (1, 2):
            env = envelope(who, account, character, grant, expected, expected * 10)
            assert prepare(who, env) == "DURABLE" and apply(who, env) == "COMMITTED"
        assert rt.close() == ["CLOSED"]
        assert head(character) == ["3", "20", "REVOKED", "REVOKED"]

    def stale_activation_still_rejected():
        rt = Runtime("stale")
        try:
            who, account, character, grant = activate(rt)
            env = envelope(who, account, character, grant, 1, 3)
            assert prepare(who, env) == "DURABLE" and apply(who, env) == "COMMITTED"
            assert release(who, character) == "RELEASED"
            nxt = envelope(who, account, character, grant, 2, 4)
            assert apply(who, nxt) in ("REJECTED", "CONFLICT")
            assert head(character)[:2] == ["2", "3"]
        finally:
            rt.close()

    def completed_saves_stay_out_of_recovery_queue():
        rt = Runtime("queue")
        try:
            who, account, character, grant = activate(rt)
            ops = []
            for expected in (1, 2, 3):
                env = envelope(who, account, character, grant, expected, expected)
                assert prepare(who, env) == "DURABLE" and apply(who, env) == "COMMITTED"
                ops.append(env[0])
            queued = {row[0] for row in call(sql("imperium_reconciliation.load_v1"), "RECON_APP")}
            assert not queued.intersection(ops), queued
        finally:
            rt.close()

    def character_list_is_scoped_and_read_only():
        rt = Runtime("listing")
        try:
            who, account, character, grant = activate(rt)
            rows = query(db, sql("imperium_ownership.list_v1", who[2]), "READ_APP")
            assert [row[0] for row in rows] == [character] and rows[0][1] == "1", rows
            assert query(db, sql("imperium_ownership.list_v1", "sc-unknown-subject"), "READ_APP") == []
            assert query(db, sql("imperium_ownership.list_v1", "bad\tsubject"), "READ_APP") == []
            for role in ("WRITE_APP", "RECON_APP"):
                try:
                    query(db, sql("imperium_ownership.list_v1", who[2]), role)
                except Exception as error:
                    assert getattr(error, "code", None) == "42501", getattr(error, "code", None)
                else:
                    raise AssertionError("list_v1 must be READ_APP only")
        finally:
            rt.close()

    check("sc_character_list_scoped_and_read_only", character_list_is_scoped_and_read_only)
    check("sc_sequential_saves_then_clean_release", sequential_saves_then_clean_release)
    check("sc_replay_writes_nothing", replay_writes_nothing)
    check("sc_prepared_without_apply_stays_dirty", prepared_without_apply_stays_dirty)
    check("sc_legacy_unknown_pending_uses_h1", legacy_unknown_pending_uses_h1)
    check("sc_clean_close_after_saves", clean_close_after_saves)
    check("sc_stale_activation_still_rejected", stale_activation_still_rejected)
    check("sc_completed_saves_stay_out_of_recovery_queue", completed_saves_stay_out_of_recovery_queue)


def expect(actual, wanted):
    assert actual == wanted, (actual, wanted)
