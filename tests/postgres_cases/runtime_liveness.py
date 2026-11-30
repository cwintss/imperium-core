# SPDX-License-Identifier: MPL-2.0
"""v18 LAB-only runtime liveness acceptance cases. Importing this module runs nothing.

A runtime opened with open_v2 keeps (18768,key) on a pinned liveness connection.
Closing or terminating that connection is the crash model; PostgreSQL stays up.
"""
from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor
from time import monotonic, sleep
from uuid import uuid4

from migration import literal


PROVE = "imperium_reconciliation.prove_runtime_lost_v1"


def sql(name, *args):
    return f"SELECT * FROM {name}(" + ",".join(literal(str(value)) for value in args) + ")"


def denied(code, action):
    try:
        action()
    except Exception as error:
        assert getattr(error, "code", None) == code, getattr(error, "code", None)
    else:
        raise AssertionError("Expected SQLSTATE " + code)


def wait_for(observe, seconds=5):
    deadline = monotonic() + seconds
    while monotonic() < deadline:
        if observe():
            return
        sleep(.025)
    raise AssertionError("Expected database observation did not arrive")


def run(database, engine, migrations, admin, query, connection, ctl, roles, check):
    assert len(migrations) >= 18 and migrations[17].name == "runtime_liveness"
    db = database("liveness")
    check("lv_clean_v18", lambda: expect(engine(db, migrations).apply()[-1], (len(migrations), "APPLIED")))

    def read(statement):
        return admin(db, statement)

    def call(statement, role="WRITE_APP"):
        return query(db, statement, role)

    def writer(name, *args):
        return call(sql("imperium_writer." + name, *args))[0]

    def prove(runtime, reference="lv-review"):
        return call(sql(PROVE, runtime, reference), "RECON_APP")[0][0]

    @contextmanager
    def pin(role="WRITE_APP"):
        handle = connection(db, role)
        try:
            handle.q("SET statement_timeout='9s'; SET lock_timeout='7s'")
            yield handle
        finally:
            handle.close()

    class Runtime:
        """A writer runtime whose liveness connection stays open until crash()."""
        def __init__(self, label):
            self.live = connection(db, "WRITE_APP")
            self.pid = self.live.q("SELECT pg_backend_pid()")[0][0]
            self.id, self.proof, self.key = self.live.q(sql("imperium_writer.open_v2"))[0]
            self.label = label

        def crash(self):
            if self.live:
                self.live.close()
                self.live = None
            wait_for(lambda: not holders(self.key))

        def scope(self, subject=None):
            label = self.label
            return (self.id, self.proof, subject or "lv-synthetic-" + label,
                    "session-" + label, "holder-" + label, "gen-" + label)

    def holders(key):
        return read("SELECT pid::text FROM pg_locks WHERE locktype='advisory' AND classid=18768"
                    f" AND objid={int(key)} AND objsubid=2 AND granted")

    def runtime_row(rt):
        return read("SELECT state,liveness_key::text,liveness_pid::text,close_reason,lost_by,lost_reference,"
                    f"lost_at IS NOT NULL FROM private.writer_runtime WHERE id='{rt.id}'")[0]

    def fixture(rt, subject=None):
        who = rt.scope(subject)
        status, account = writer("map_v1", who[2])
        assert status == "MAPPED"
        create = writer("prepare_creation_v2", *who, '{"schema":1,"value":0}')[1]
        status, character = writer("dispatch_creation_v2", *who, create)
        assert status == "CREATED"
        assert writer("ack_creation_v2", *who[:4], create) == ["ACKNOWLEDGED"]
        grant = writer("activate_selection_v1", *who[:3], character, *who[3:], 1)
        assert grant[0] == "ACTIVE", grant
        envelope = (str(uuid4()), character, account, who[4], grant[3], 1,
                    '{"schema":1,"value":57}', who[5], grant[2])
        assert writer("prepare_v2", *who[:3], *envelope) == ["DURABLE"]
        return who, envelope

    def apply(who, envelope):
        return call(sql("imperium_writer.apply_v2", *who[:3], *envelope))[0][0]

    def head(character):
        return read("SELECT c.version::text,c.fence::text,c.holder,c.value::text,w.state,a.state "
                    "FROM private.character c JOIN private.character_writer w ON w.character_id=c.id "
                    f"JOIN private.writer_activation a ON a.id=w.activation_id WHERE c.id={int(character)}")[0]

    def pending(op):
        return read(f"SELECT state,aborted_fence::text,reconciled_version::text FROM private.pending WHERE op='{op}'")[0]

    def takeover(character, subject, label):
        fresh = Runtime(label)
        who = fresh.scope(subject)
        assert writer("map_v1", who[2])[0] == "MAPPED"
        grant = writer("activate_selection_v1", *who[:3], character, *who[3:], 1)
        return fresh, grant

    def open_holds_lock():
        rt = Runtime("open")
        try:
            row = runtime_row(rt)
            assert row[:3] == ["ACTIVE", rt.key, rt.pid] and row[3:] == [None, None, None, "f"]
            assert holders(rt.key) == [[rt.pid]]
            other = Runtime("open-second")
            assert other.key != rt.key and holders(other.key) == [[other.pid]]
            other.crash()
        finally:
            rt.crash()

    def alive_is_not_lost():
        rt = Runtime("alive")
        try:
            who, envelope = fixture(rt)
            assert prove(rt.id) == "ORIGIN_ACTIVE"
            assert runtime_row(rt)[0] == "ACTIVE" and holders(rt.key) == [[rt.pid]]
            assert apply(who, envelope) == "COMMITTED"
        finally:
            rt.crash()

    def scenario_prepare_without_apply():
        rt = Runtime("crash-a")
        who, envelope = fixture(rt)
        character, fence = envelope[1], int(envelope[4])
        before = head(character)
        assert before[:2] == ["1", str(fence)] and before[3:] == ["0", "HELD", "ACTIVE"], before
        rt.crash()
        assert runtime_row(rt)[0] == "ACTIVE"  # Death is not assumed without the proof call.
        assert prove(rt.id) == "LOST"
        row = runtime_row(rt)
        assert row[0] == "CLOSED" and row[3:] == ["LIVENESS_LOST", roles["RECON_APP"], "lv-review", "t"]
        assert head(character) == ["1", str(fence + 1), "revoked", "0", "DIRTY", "DIRTY"]
        assert apply(who, envelope) == "REJECTED"
        abort = call(sql("imperium_reconciliation.abort_orphan_save_v1", *envelope, "lv-review"), "RECON_APP")
        assert abort == [["ABORTED"]], abort
        assert pending(envelope[0]) == ["ABORTED", str(fence + 1), None]
        assert head(character) == ["1", str(fence + 1), "revoked", "0", "REVOKED", "REVOKED"]
        fresh, grant = takeover(character, who[2], "crash-a-new")
        try:
            assert grant[0] == "ACTIVE" and int(grant[3]) > fence + 1, grant
            assert head(character)[4:] == ["HELD", "ACTIVE"] and head(character)[0] == "1"
            assert apply(who, envelope) == "REJECTED"
        finally:
            fresh.crash()

    def scenario_commit_without_callback():
        rt = Runtime("crash-b")
        who, envelope = fixture(rt)
        character, fence = envelope[1], int(envelope[4])
        assert apply(who, envelope) == "COMMITTED"
        rt.crash()
        # v19: the committed SAVE already resolved its pending, so the death proof leaves no DIRTY writer.
        assert pending(envelope[0]) == ["RESOLVED", None, None]
        assert prove(rt.id) == "LOST"
        assert head(character) == ["2", str(fence + 1), "revoked", "57", "REVOKED", "REVOKED"]
        abort = call(sql("imperium_reconciliation.abort_orphan_save_v1", *envelope, "lv-review"), "RECON_APP")
        assert abort[0][0] != "ABORTED", abort
        assert pending(envelope[0]) == ["RESOLVED", None, None]
        fresh, grant = takeover(character, who[2], "crash-b-new")
        try:
            assert grant[0] == "ACTIVE" and int(grant[3]) > fence + 1, grant
            assert head(character)[0] == "2" and head(character)[3] == "57"
        finally:
            fresh.crash()

    def lock_connection_lost_while_alive():
        rt = Runtime("e3")
        who, envelope = fixture(rt)
        assert read(f"SELECT pg_terminate_backend({int(rt.pid)})::text") == [["true"]]
        rt.live.close()
        rt.live = None
        wait_for(lambda: not holders(rt.key))
        # The process may still write until the explicit proof; no other writer can exist yet.
        assert runtime_row(rt)[0] == "ACTIVE"
        assert prove(rt.id) == "LOST"
        assert apply(who, envelope) == "REJECTED"
        assert writer("valid_v1", *who[:3], envelope[1], who[3], who[4], who[5], envelope[4], envelope[8]) == ["f"]

    def proof_serialized_with_write():
        rt = Runtime("race")
        who, envelope = fixture(rt)
        rt.crash()
        with pin() as writing:
            writing.q("BEGIN")
            try:
                assert writing.q(sql("imperium_writer.apply_v2", *who[:3], *envelope)) == [["COMMITTED"]]
                assert prove(rt.id) == "LOCK_BUSY"
                assert runtime_row(rt)[0] == "ACTIVE"
                writing.q("COMMIT")
            except BaseException:
                writing.q("ROLLBACK")
                raise
        assert prove(rt.id) == "LOST"
        assert head(envelope[1])[:2] == ["2", str(int(envelope[4]) + 1)]
        # A write that queued behind the proof sees CLOSED and is rejected.
        assert apply(who, envelope) in ("REJECTED", "REPLAY")  # REPLAY only re-reads the receipt.

    def blocked_while_runtime_lock_waits():
        rt = Runtime("queued")
        who, envelope = fixture(rt)
        rt.crash()
        with pin("RECON_APP") as proving, pin() as writing:
            proving.q("BEGIN")
            try:
                assert proving.q(sql(PROVE, rt.id, "lv-review")) == [["LOST"]]
                with ThreadPoolExecutor(max_workers=1) as pool:
                    job = pool.submit(writing.q, sql("imperium_writer.apply_v2", *who[:3], *envelope))
                    wait_for(lambda: read("SELECT count(*) FROM pg_stat_activity WHERE wait_event_type='Lock'"
                                          f" AND usename='{roles['WRITE_APP']}'") == [["1"]])
                    proving.q("COMMIT")
                    assert job.result(timeout=10) == [["REJECTED"]]
            except BaseException:
                proving.q("ROLLBACK")
                raise
        assert head(envelope[1])[0] == "1"

    def foreign_holder_blocks_proof():
        rt = Runtime("foreign")
        rt.crash()
        with pin("READ_APP") as foreign:
            assert foreign.q(f"SELECT pg_try_advisory_lock(18768,{int(rt.key)})::text") == [["true"]]
            assert prove(rt.id) == "ORIGIN_ACTIVE" and runtime_row(rt)[0] == "ACTIVE"
        wait_for(lambda: not holders(rt.key))
        assert prove(rt.id) == "LOST"

    def negatives():
        rt = Runtime("negative")
        rt.crash()
        assert prove(rt.id, "bad ref!") == "INVALID"
        assert prove(str(uuid4())) == "NOT_FOUND"
        assert prove(rt.id) == "LOST" and prove(rt.id) == "ALREADY_LOST"
        legacy = writer("open_v1")
        assert prove(legacy[0]) == "NO_LIVENESS_KEY"
        assert writer("close_v1", *legacy) == ["CLOSED"] and prove(legacy[0]) == "ALREADY_CLOSED"
        closed = Runtime("clean-close")
        assert writer("close_v1", closed.id, closed.proof) == ["CLOSED"]
        assert prove(closed.id) == "ALREADY_CLOSED"
        closed.crash()
        denied("42501", lambda: call(sql(PROVE, rt.id, "lv-review"), "WRITE_APP"))
        denied("42501", lambda: call(sql("imperium_writer.open_v2"), "RECON_APP"))
        denied("42501", lambda: call(sql(PROVE, rt.id, "lv-review"), "READ_APP"))
        assert read("SELECT count(*) FROM private.writer_runtime WHERE close_reason='LIVENESS_LOST'"
                    " AND (state<>'CLOSED' OR lost_at IS NULL)") == [["0"]]

    for name, case in (
        ("lv_open_v2_holds_session_lock", open_holds_lock),
        ("lv_alive_runtime_not_lost", alive_is_not_lost),
        ("lv_scenario_a_prepare_without_apply", scenario_prepare_without_apply),
        ("lv_scenario_b_commit_without_callback", scenario_commit_without_callback),
        ("lv_lock_connection_lost_while_alive", lock_connection_lost_while_alive),
        ("lv_proof_waits_for_inflight_write", proof_serialized_with_write),
        ("lv_write_queued_behind_proof_rejected", blocked_while_runtime_lock_waits),
        ("lv_foreign_key_holder_blocks_proof", foreign_holder_blocks_proof),
        ("lv_negative_and_acl", negatives),
    ):
        check(name, case)


def expect(actual, expected):
    assert actual == expected, (actual, expected)
