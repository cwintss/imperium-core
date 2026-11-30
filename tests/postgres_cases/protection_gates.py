# SPDX-License-Identifier: MPL-2.0
"""v25 LAB-only M7-C protection gate cases. Importing this module runs nothing.

P0: retention ages protection copies out but must keep the proof of the current head,
    so H1 can still abort an orphan SAVE after a long quiet period.
P1: an expired, never-applied module migration intent no longer quarantines its
    character forever; the orphan abort closes it once the fence is proven.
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
    assert len(migrations) >= 25 and migrations[23].name == "retention_baseline" \
        and migrations[24].name == "migration_intent_expiry"
    db = database("protection_gates")
    check("pg_clean_v25", lambda: expect(engine(db, migrations).apply()[-1], (len(migrations), "APPLIED")))

    def read(statement):
        return admin(db, statement)

    def call(statement, role="WRITE_APP"):
        return query(db, statement, role)

    def recon(name, *args):
        return call(sql(R + name, *args), "RECON_APP")

    def writer(name, *args):
        return call(sql("imperium_writer." + name, *args))[0]

    def retention(character, dry):
        return call(sql("imperium_protection.retention_v1", character, str(dry).lower()), "CLEAN_APP")[0]

    def holders(key):
        return read("SELECT pid::text FROM pg_locks WHERE locktype='advisory' AND classid=18768"
                    f" AND objid={int(key)} AND objsubid=2 AND granted")

    class Runtime:
        def __init__(self, label):
            self.live = connection(db, "WRITE_APP")
            self.id, self.proof, self.key = self.live.q(sql("imperium_writer.open_v2"))[0]
            self.label = label + "-" + uuid4().hex[:6]

        def scope(self):
            return (self.id, self.proof, "pg-synthetic-" + self.label,
                    "session-" + self.label, "holder-" + self.label, "gen-" + self.label)

        def crash(self):
            if self.live:
                self.live.close()
                self.live = None
                wait_for(lambda: not holders(self.key))

    def activate(rt, epoch=1):
        who = rt.scope()
        status, account = writer("map_v1", who[2])
        assert status == "MAPPED"
        create = writer("prepare_creation_v2", *who, '{"schema":1,"value":0}')[1]
        status, character = writer("dispatch_creation_v2", *who, create)
        assert status == "CREATED"
        assert writer("ack_creation_v2", *who[:4], create) == ["ACKNOWLEDGED"]
        grant = writer("activate_selection_v1", *who[:3], character, *who[3:], epoch)
        assert grant[0] == "ACTIVE", grant
        return who, account, character, grant

    def envelope(who, account, character, grant, expected, value):
        return (str(uuid4()), character, account, who[4], grant[3], expected,
                '{"schema":1,"value":%d}' % value, who[5], grant[2])

    def save(who, env):
        assert writer("prepare_v2", *who[:3], *env)[0] == "DURABLE"
        return writer("apply_v2", *who[:3], *env)[0]

    def copies(character):
        events = read(f"SELECT character_version::text FROM imperium_protection.event WHERE character_id={int(character)}"
                      " ORDER BY character_version")
        snaps = read(f"SELECT character_version::text,purpose FROM imperium_protection.snapshot"
                     f" WHERE character_id={int(character)} ORDER BY character_version,created_at")
        return [row[0] for row in events], snaps

    def age(character, days=40):
        read(f"UPDATE imperium_protection.event SET occurred_at=clock_timestamp()-interval '{days} days'"
             f" WHERE character_id={int(character)} RETURNING 1")
        read(f"UPDATE imperium_protection.snapshot SET created_at=clock_timestamp()-interval '{days} days'"
             f" WHERE character_id={int(character)} RETURNING 1")

    def policy(every):
        read("UPDATE imperium_protection.policy SET snapshot_every_versions="
             + ("NULL" if every is None else str(int(every))) + " WHERE singleton RETURNING 1")

    def orphan_after_quiet_period(label, every):
        """Saves to v3, ages every copy past the cutoff, cleans, then crashes with an UNKNOWN SAVE."""
        policy(every)
        try:
            rt = Runtime(label)
            who, account, character, grant = activate(rt)
            for expected in (1, 2):
                assert save(who, envelope(who, account, character, grant, expected, expected * 10)) == "COMMITTED"
        finally:
            policy(None)
        age(character)
        dry = retention(character, True)
        cleaned = retention(character, False)
        assert dry[0] == "DRY_RUN" and cleaned[0] == "CLEANED" and dry[1:] == cleaned[1:], (dry, cleaned)
        env = envelope(who, account, character, grant, 3, 99)
        assert writer("prepare_v2", *who[:3], *env)[0] == "DURABLE"
        rt.crash()
        assert {row[0]: row[1] for row in recon("sweep_lost_runtimes_v1", "pg-startup")}.get(rt.id) == "LOST"
        return character, env, cleaned

    def head_event_survives_without_head_snapshot():
        character, env, cleaned = orphan_after_quiet_period("nosnap", None)
        events, snaps = copies(character)
        assert "3" in events, ("head proof must survive retention", events, snaps)
        assert all(version == "3" for version in events), events
        assert int(cleaned[1]) >= 1, cleaned
        assert recon("settle_v1", env[0], "pg-operator") == [["ABORTED", "ABORTED"]]
        assert read(f"SELECT version::text,value::text FROM private.character WHERE id={int(character)}") == [["3", "20"]]

    def head_snapshot_lets_event_go():
        character, env, cleaned = orphan_after_quiet_period("snap", 1)
        events, snaps = copies(character)
        assert ["3", "PERIODIC"] in snaps and events == [], ("snapshot at head covers the proof", events, snaps)
        assert recon("settle_v1", env[0], "pg-operator") == [["ABORTED", "ABORTED"]]

    def young_copies_untouched():
        rt = Runtime("young")
        who, account, character, grant = activate(rt)
        assert save(who, envelope(who, account, character, grant, 1, 5)) == "COMMITTED"
        before = copies(character)
        assert retention(character, False) == ["CLEANED", "0", "0"]
        assert copies(character) == before
        rt.crash()

    def intent(env, who, grant, character, expires):
        actor = read("INSERT INTO private.operator_identity(native_subject) VALUES("
                     + literal("pg-fixture-" + uuid4().hex[:8]) + ") RETURNING id")[0][0]
        read("INSERT INTO private.module_migration_intent(plan_id,operation_id,activation_id,character_id,"
             "operator_id,approval_revision,approval_digest,expires_at,runtime_id,session_id,ownership_version,"
             "observed_fence,activated_fence,snapshot_state,activated_fingerprint) VALUES("
             f"'{uuid4()}','{env[0]}','{env[8]}',{int(character)},'{actor}',1,'fixture',"
             f"extract(epoch FROM clock_timestamp())::bigint{expires:+d},"
             f"'{who[0]}','{who[3]}',1,{int(grant[3]) - 1},{grant[3]},'fixture','fixture') RETURNING plan_id")

    def migration_intent(expires):
        rt = Runtime("intent")
        who, account, character, grant = activate(rt)
        env = envelope(who, account, character, grant, 1, 7)
        assert writer("prepare_v2", *who[:3], *env)[0] == "DURABLE"
        intent(env, who, grant, character, expires)
        rt.crash()
        assert {row[0]: row[1] for row in recon("sweep_lost_runtimes_v1", "pg-startup")}.get(rt.id) == "LOST"
        return env, character

    def live_intent_still_blocks():
        env, character = migration_intent(+600)
        assert recon("settle_v1", env[0], "pg-operator") == [["UNKNOWN", "MIGRATION_INTENT"]]
        assert read(f"SELECT state FROM private.pending WHERE op='{env[0]}'") == [["UNKNOWN"]]

    def expired_intent_is_closed():
        env, character = migration_intent(-5)
        assert recon("settle_v1", env[0], "pg-operator") == [["ABORTED", "ABORTED"]]
        assert read(f"SELECT p.state,p.abort_reference,w.state FROM private.pending p JOIN private.character_writer w"
                    f" ON w.character_id=p.id WHERE p.op='{env[0]}'") == [["ABORTED", "pg-operator", "REVOKED"]]
        assert recon("settle_v1", env[0], "pg-operator") == [["UNCHANGED", "ABORTED"]]

    def expired_intent_with_receipt_resolves():
        """A lost apply COMMIT keeps its receipt: never aborted, always resolve_v1."""
        rt = Runtime("intent-commit")
        who, account, character, grant = activate(rt)
        env = envelope(who, account, character, grant, 1, 8)
        assert save(who, env) == "COMMITTED"
        read("UPDATE private.pending SET state='UNKNOWN',reconciled_version=NULL,reconciled_fence=NULL,"
             f"reconciled_activation=NULL WHERE op='{env[0]}' RETURNING op")
        intent(env, who, grant, character, -5)
        rt.crash()
        recon("sweep_lost_runtimes_v1", "pg-startup")
        direct = call(sql(R + "abort_orphan_save_v1", env[0], character, *env[2:8], env[8], "pg-operator"), "RECON_APP")
        assert direct == [["RECEIPT_PRESENT"]], direct
        assert recon("settle_v1", env[0], "pg-operator") == [["RESOLVED", "RECONCILED"]]

    def lab_profile_and_forged_setting():
        assert read("SELECT count(*)::text FROM private.deployment_profile") == [["0"]], "LAB never gets a profile row"
        h = connection(db, "RECON_APP")
        try:
            # A session can set any custom GUC; run-time guards must ignore it.
            h.q("SET imperium.deployment_profile = 'production'")
            outcome = h.q("SELECT imperium_reconciliation.abort_orphan_save_v1(gen_random_uuid(),1,'a','h',1,1,"
                          "'{}'::jsonb,'g',gen_random_uuid(),'pg-forged')")[0][0]
        finally:
            h.close()
        assert outcome == "INVALID_ENVELOPE", outcome  # LAB passes the guard; envelope is rejected
        assert read("SELECT count(*)::text FROM private.deployment_profile") == [["0"]]
        for role in ("WRITE_APP", "READ_APP", "RECON_APP"):
            try:
                call("SELECT private.deployment_allowed()", role)
            except Exception as error:
                assert getattr(error, "code", None) == "42501", (role, getattr(error, "code", None))
            else:
                raise AssertionError("deployment_allowed is internal: " + role)

    check("pg_lab_profile_and_forged_setting", lab_profile_and_forged_setting)
    check("pg_retention_keeps_head_event_without_head_snapshot", head_event_survives_without_head_snapshot)
    check("pg_retention_head_snapshot_lets_event_go", head_snapshot_lets_event_go)
    check("pg_retention_young_copies_untouched", young_copies_untouched)
    check("pg_live_migration_intent_still_blocks", live_intent_still_blocks)
    check("pg_expired_migration_intent_is_closed", expired_intent_is_closed)
    check("pg_expired_intent_with_receipt_resolves", expired_intent_with_receipt_resolves)


def expect(actual, expected):
    assert actual == expected, (actual, expected)
