# SPDX-License-Identifier: MPL-2.0
"""v27 LAB-only character slot and administrator delete cases. Importing this module runs nothing."""
from uuid import uuid4

from migration import literal


def sql(name, *args):
    return f"SELECT * FROM {name}(" + ",".join(literal(str(value)) for value in args) + ")"


def run(database, engine, migrations, admin, query, connection, ctl, roles, check):
    assert len(migrations) >= 27 and migrations[26].name == "character_slots"
    db = database("character_slots")
    check("cs_clean_v27", lambda: expect(engine(db, migrations).apply()[-1], (len(migrations), "APPLIED")))

    def read(statement):
        return admin(db, statement)

    def call(statement, role="WRITE_APP"):
        return query(db, statement, role)

    def writer(name, *args):
        return call(sql("imperium_writer." + name, *args))[0]

    def recon(name, *args):
        return call(sql("imperium_admission." + name, *args), "RECON_APP")

    def owner(name, *args):
        return call(sql("imperium_ownership." + name, *args), "READ_APP")

    class Runtime:
        def __init__(self):
            self.live = connection(db, "WRITE_APP")
            self.id, self.proof, _ = self.live.q(sql("imperium_writer.open_v2"))[0]

        def close(self):
            writer("close_v1", self.id, self.proof)
            self.live.close()

    def scope(rt, subject, label):
        return (rt.id, rt.proof, subject, "session-" + label, "holder-" + label, "gen-" + label)

    def create(who):
        assert writer("map_v1", who[2])[0] == "MAPPED"
        op = writer("prepare_creation_v2", *who, '{"schema":1,"value":0}')[1]
        try:
            status, character = writer("dispatch_creation_v2", *who, op)
        except Exception as error:
            return "ERROR:" + str(getattr(error, "code", error))
        assert status == "CREATED", status
        assert writer("ack_creation_v2", *who[:4], op) == ["ACKNOWLEDGED"]
        return character

    def policy(slots):
        read("UPDATE private.character_policy SET default_slots=" + ("NULL" if slots is None else str(int(slots)))
             + " WHERE singleton RETURNING 1")

    def subject():
        return "cs-synthetic-" + uuid4().hex[:10]

    def unlimited_by_default():
        rt = Runtime()
        try:
            who = scope(rt, subject(), "free")
            assert create(who).isdigit() and create(who).isdigit()
            assert owner("slots_v1", who[2]) == [["2", None]]
        finally:
            rt.close()

    def default_one_blocks_second():
        policy(1)
        rt = Runtime()
        try:
            who = scope(rt, subject(), "one")
            first = create(who)
            assert first.isdigit()
            assert owner("slots_v1", who[2]) == [["1", "1"]]
            assert create(who) == "ERROR:P0001", "the second character must be refused in SQL"
            assert read(f"SELECT count(*)::text FROM private.character c JOIN private.platform_identity n "
                        f"ON n.account_id=c.account WHERE n.subject='{who[2]}'") == [["1"]]
            # Unmapped subject: nothing used, default allowance.
            assert owner("slots_v1", "cs-never-seen") == [["0", "1"]]
        finally:
            rt.close()
            policy(None)

    def admin_raises_slots_to_three():
        policy(1)
        rt = Runtime()
        try:
            who = scope(rt, subject(), "three")
            assert create(who).isdigit()
            assert recon("set_slots_v1", who[2], 3, "cs-admin") == [["CHANGED"]]
            assert recon("set_slots_v1", who[2], 3, "cs-admin") == [["UNCHANGED"]]
            assert create(who).isdigit() and create(who).isdigit()
            assert create(who) == "ERROR:P0001"
            assert owner("slots_v1", who[2]) == [["3", "3"]]
            assert recon("set_slots_v1", who[2], 4, "cs-admin") == [["REJECTED"]]
            assert recon("set_slots_v1", who[2], 0, "cs-admin") == [["REJECTED"]]
            assert recon("set_slots_v1", "cs-unknown", 2, "cs-admin") == [["NOT_FOUND"]]
            assert recon("set_slots_v1", who[2], 2, "bad ref") == [["REJECTED"]]
        finally:
            rt.close()
            policy(None)

    def list_shows_identity_block():
        rt = Runtime()
        try:
            who = scope(rt, subject(), "list")
            character = create(who)
            read("UPDATE private.module SET document='{\"core\":{\"name\":\"Ayaka\",\"surname\":\"Senju\","
                 "\"gender\":\"F\",\"age\":19},\"modules\":{}}'::jsonb WHERE id=" + character + " RETURNING 1")
            rows = owner("list_v2", who[2])
            assert len(rows) == 1 and rows[0][0] == character and rows[0][1] == "1", rows
            assert '"name": "Ayaka"' in rows[0][2] and '"surname": "Senju"' in rows[0][2], rows
            assert owner("list_v2", "cs-unknown") == [] and owner("list_v2", "bad\tsubject") == []
        finally:
            rt.close()

    def delete_and_restore():
        policy(1)
        rt = Runtime()
        try:
            who = scope(rt, subject(), "del")
            character = create(who)
            grant = writer("activate_selection_v1", *who[:3], character, *who[3:], 1)
            assert grant[0] == "ACTIVE", grant
            assert recon("delete_character_v1", character, "cs-admin") == [["IN_USE"]], "held characters stay"
            assert writer("release_selection_v1", *who[:2], character, *who[3:], 1)[0] == "RELEASED"
            assert recon("delete_character_v1", character, "cs-admin") == [["DELETED"]]
            assert recon("delete_character_v1", character, "cs-admin") == [["ALREADY_DELETED"]]
            assert owner("list_v2", who[2]) == [] and owner("slots_v1", who[2]) == [["0", "1"]]
            listed = recon("account_characters_v1", who[2])
            assert listed[0][0] == character and listed[0][1] == "DELETED" and listed[0][4] == "1", listed
            # The freed slot can be used; the deleted one cannot come back while the slot is taken.
            replacement = create(who)
            assert replacement.isdigit()
            assert recon("restore_character_v1", character, "cs-admin") == [["SLOTS_FULL"]]
            assert recon("set_slots_v1", who[2], 2, "cs-admin") == [["CHANGED"]]
            assert recon("restore_character_v1", character, "cs-admin") == [["RESTORED"]]
            assert recon("restore_character_v1", character, "cs-admin") == [["NOT_DELETED"]]
            assert len(owner("list_v2", who[2])) == 2
            assert recon("delete_character_v1", 999999999, "cs-admin") == [["NOT_FOUND"]]
            assert recon("delete_character_v1", character, "bad ref") == [["REJECTED"]]
            audit = read("SELECT action,outcome FROM private.character_admin_audit WHERE target IN "
                         f"('{character}') ORDER BY id")
            assert ["DELETE", "IN_USE"] in audit and ["DELETE", "DELETED"] in audit and ["RESTORE", "RESTORED"] in audit
        finally:
            rt.close()
            policy(None)

    def privileges():
        admin_calls = (sql("imperium_admission.set_slots_v1", "x", 1, "r"),
                       sql("imperium_admission.delete_character_v1", 1, "r"),
                       sql("imperium_admission.restore_character_v1", 1, "r"),
                       sql("imperium_admission.account_characters_v1", "x"))
        for role in ("WRITE_APP", "READ_APP"):
            for statement in admin_calls:
                denied(lambda: call(statement, role))
        for role in ("WRITE_APP", "RECON_APP"):
            denied(lambda: call(sql("imperium_ownership.list_v2", "x"), role))
            denied(lambda: call(sql("imperium_ownership.slots_v1", "x"), role))
        for role in ("WRITE_APP", "READ_APP", "RECON_APP"):
            denied(lambda: call("UPDATE private.character_policy SET default_slots=3", role))
            denied(lambda: call("UPDATE private.character SET lifecycle='DELETED'", role))

    check("cs_unlimited_by_default", unlimited_by_default)
    check("cs_default_one_blocks_second", default_one_blocks_second)
    check("cs_admin_raises_slots_to_three", admin_raises_slots_to_three)
    check("cs_list_shows_identity_block", list_shows_identity_block)
    check("cs_delete_and_restore", delete_and_restore)
    check("cs_privileges", privileges)


def denied(action):
    try:
        action()
    except Exception as error:
        assert getattr(error, "code", None) == "42501", getattr(error, "code", None)
    else:
        raise AssertionError("expected permission denied")


def expect(actual, expected):
    assert actual == expected, (actual, expected)
