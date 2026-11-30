# SPDX-License-Identifier: MPL-2.0
"""v23 LAB-only M7-B operations recovery cases. Importing this module runs nothing.

Crash model: the runtime's liveness connection disappears without close_v1 while
PostgreSQL stays up. The startup sweep proves it lost; the operator then settles
each UNKNOWN pending with one call (resolve when a receipt exists, abort otherwise).
"""
from time import monotonic, sleep
from uuid import uuid4

from migration import literal

R = "imperium_reconciliation."


def sql(name, *args):
    return f"SELECT * FROM {name}(" + ",".join(literal(str(value)) for value in args) + ")"


def wait_for(observe, seconds=5):
    deadline = monotonic() + seconds
    while monotonic() < deadline:
        if observe():
            return
        sleep(.025)
    raise AssertionError("Expected database observation did not arrive")


def run(database, engine, migrations, admin, query, connection, ctl, roles, check):
    assert len(migrations) >= 23 and migrations[22].name == "operations_recovery"
    db = database("operations_recovery")
    check("or_clean_v23", lambda: expect(engine(db, migrations).apply()[-1], (len(migrations), "APPLIED")))

    def read(statement):
        return admin(db, statement)

    def call(statement, role="WRITE_APP"):
        return query(db, statement, role)

    def recon(name, *args):
        return call(sql(R + name, *args), "RECON_APP")

    def writer(name, *args):
        return call(sql("imperium_writer." + name, *args))[0]

    def holders(key):
        return read("SELECT pid::text FROM pg_locks WHERE locktype='advisory' AND classid=18768"
                    f" AND objid={int(key)} AND objsubid=2 AND granted")

    class Runtime:
        def __init__(self, label):
            self.live = connection(db, "WRITE_APP")
            self.id, self.proof, self.key = self.live.q(sql("imperium_writer.open_v2"))[0]
            self.label = label + "-" + uuid4().hex[:6]

        def scope(self):
            return (self.id, self.proof, "or-synthetic-" + self.label,
                    "session-" + self.label, "holder-" + self.label, "gen-" + self.label)

        def crash(self):
            if self.live:
                self.live.close()
                self.live = None
                wait_for(lambda: not holders(self.key))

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

    def runtime_state(rt):
        return read(f"SELECT state,close_reason FROM private.writer_runtime WHERE id='{rt.id}'")[0]

    def pending(op):
        return read(f"SELECT state FROM private.pending WHERE op='{op}'")[0][0]

    def writer_state(character):
        return read(f"SELECT state FROM private.character_writer WHERE character_id={int(character)}")[0][0]

    def sweep(reference="or-startup"):
        return {row[0]: row[1] for row in recon("sweep_lost_runtimes_v1", reference)}

    def status_of(op):
        rows = [row for row in recon("recovery_status_v1") if row[0] == op]
        return rows[0] if rows else None

    def sweep_spares_live_runtime():
        rt = Runtime("live")
        try:
            assert sweep().get(rt.id) == "ORIGIN_ACTIVE"
            assert runtime_state(rt) == ["ACTIVE", None]
        finally:
            rt.close()

    def sweep_closes_crashed_runtime():
        rt = Runtime("crash")
        rt.crash()
        assert sweep().get(rt.id) == "LOST"
        assert runtime_state(rt) == ["CLOSED", "LIVENESS_LOST"]
        assert rt.id not in sweep(), "a closed runtime is never swept again"

    def settle_aborts_orphan_without_receipt():
        rt = Runtime("orphan")
        who, account, character, grant = activate(rt)
        env = envelope(who, account, character, grant, 1, 9)
        assert prepare(who, env) == "DURABLE"
        rt.crash()
        assert sweep().get(rt.id) == "LOST"
        assert status_of(env[0]) == [env[0], character, "DIRTY", "ABSENT", "CLOSED:LIVENESS_LOST"]
        assert recon("settle_v1", env[0], "or-operator") == [["ABORTED", "ABORTED"]]
        assert pending(env[0]) == "ABORTED" and writer_state(character) == "REVOKED"
        assert status_of(env[0]) is None
        assert recon("settle_v1", env[0], "or-operator") == [["UNCHANGED", "ABORTED"]]

    def settle_resolves_with_receipt():
        rt = Runtime("receipt")
        who, account, character, grant = activate(rt)
        env = envelope(who, account, character, grant, 1, 5)
        assert prepare(who, env) == "DURABLE" and apply(who, env) == "COMMITTED"
        # A SAVE committed before v19 (or interrupted before its own completion): receipt, pending UNKNOWN.
        read("UPDATE private.pending SET state='UNKNOWN',reconciled_version=NULL,"
             f"reconciled_fence=NULL,reconciled_activation=NULL WHERE op='{env[0]}' RETURNING op")
        rt.crash()
        assert sweep().get(rt.id) == "LOST"
        assert status_of(env[0])[2:4] == ["DIRTY", "PRESENT"]
        assert recon("settle_v1", env[0], "or-operator") == [["RESOLVED", "RECONCILED"]]
        assert pending(env[0]) == "RESOLVED" and writer_state(character) == "REVOKED"
        assert read(f"SELECT version::text,value::text FROM private.character WHERE id={int(character)}") == [["2", "5"]]

    def settle_refuses_live_origin():
        rt = Runtime("busy")
        try:
            who, account, character, grant = activate(rt)
            env = envelope(who, account, character, grant, 1, 4)
            assert prepare(who, env) == "DURABLE"
            assert status_of(env[0])[4] == "ACTIVE"
            outcome = recon("settle_v1", env[0], "or-operator")
            assert outcome[0][0] == "UNKNOWN" and outcome[0][1] != "ABORTED", outcome
            assert pending(env[0]) == "UNKNOWN" and writer_state(character) == "HELD"
            assert apply(who, env) == "COMMITTED", "the live owner keeps its save"
        finally:
            rt.close()

    def summary_counts():
        before = recon("recovery_summary_v1")[0]
        rt = Runtime("summary")
        who, account, character, grant = activate(rt)
        env = envelope(who, account, character, grant, 1, 2)
        assert prepare(who, env) == "DURABLE"
        during = recon("recovery_summary_v1")[0]
        assert int(during[0]) == int(before[0]) + 1 and int(during[1]) == int(before[1]) + 1
        rt.crash()
        sweep()
        after = recon("recovery_summary_v1")[0]
        assert int(after[0]) == int(before[0]) and int(after[2]) == int(before[2]) + 1
        assert recon("settle_v1", env[0], "or-operator")[0][0] == "ABORTED"
        assert recon("recovery_summary_v1")[0] == before

    def input_and_privileges():
        assert recon("settle_v1", "not-a-uuid", "or-operator") == [["REJECTED", "INVALID"]]
        assert recon("settle_v1", str(uuid4()), "bad reference") == [["REJECTED", "INVALID"]]
        assert recon("settle_v1", str(uuid4()), "or-operator") == [["REJECTED", "NOT_FOUND"]]
        assert recon("sweep_lost_runtimes_v1", "bad\treference") == [[None, "INVALID"]]
        for role in ("WRITE_APP", "READ_APP"):
            for statement in (sql(R + "sweep_lost_runtimes_v1", "x"), sql(R + "recovery_status_v1"),
                              sql(R + "recovery_summary_v1"), sql(R + "settle_v1", str(uuid4()), "x")):
                try:
                    call(statement, role)
                except Exception as error:
                    assert getattr(error, "code", None) == "42501", (role, statement, getattr(error, "code", None))
                else:
                    raise AssertionError("operations functions must be RECON_APP only: " + role)
        public = read("SELECT count(*)::text FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace "
                      "WHERE n.nspname='imperium_reconciliation' AND p.proname IN "
                      "('sweep_lost_runtimes_v1','recovery_status_v1','recovery_summary_v1','settle_v1') "
                      "AND has_function_privilege('public', p.oid, 'EXECUTE')")
        assert public == [["0"]], public

    check("or_sweep_spares_live_runtime", sweep_spares_live_runtime)
    check("or_sweep_closes_crashed_runtime", sweep_closes_crashed_runtime)
    check("or_settle_aborts_orphan_without_receipt", settle_aborts_orphan_without_receipt)
    check("or_settle_resolves_with_receipt", settle_resolves_with_receipt)
    check("or_settle_refuses_live_origin", settle_refuses_live_origin)
    check("or_summary_counts", summary_counts)
    check("or_input_and_privileges", input_and_privileges)


def expect(actual, expected):
    assert actual == expected, (actual, expected)
