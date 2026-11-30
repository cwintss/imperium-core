# SPDX-License-Identifier: MPL-2.0
"""v22 LAB-only character document acceptance cases. Importing this module runs nothing."""
import json
from time import monotonic, sleep
from uuid import uuid4

from migration import literal


def sql(name, *args):
    return f"SELECT * FROM {name}(" + ",".join(literal(str(value)) for value in args) + ")"


def payload(value, document):
    return json.dumps({"schema": 2, "value": value, "document": document}, separators=(",", ":"))


def doc(name, pool, extra=None):
    body = {"core": {"name": name}, "modules": {"sample": {"version": 1, "data": {"pool": pool}}}}
    if extra:
        body["modules"].update(extra)
    return body


def run(database, engine, migrations, admin, query, connection, ctl, roles, check):
    assert len(migrations) >= 22 and migrations[21].name == "character_document"
    db = database("character_document")
    check("doc_clean_v22", lambda: expect(engine(db, migrations).apply()[-1], (len(migrations), "APPLIED")))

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
            return (self.id, self.proof, "doc-synthetic-" + self.label,
                    "session-" + self.label, "holder-" + self.label, "gen-" + self.label)

        def crash(self):
            if self.live:
                self.live.close()
                self.live = None
            deadline = monotonic() + 5
            while read("SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND classid=18768"
                       f" AND objid={int(self.key)} AND objsubid=2 AND granted") != [["0"]]:
                assert monotonic() < deadline, "LIVENESS_LOCK_STILL_HELD"
                sleep(.05)

        def close(self):
            if self.live:
                status = writer("close_v1", self.id, self.proof)
                self.live.close()
                self.live = None
                return status

    def activate(rt, subject=None):
        who = rt.scope()
        if subject:
            who = (who[0], who[1], subject) + who[3:]
        status, account = writer("map_v1", who[2])
        assert status == "MAPPED"
        rows = call(sql("imperium_ownership.list_v1", who[2]), "READ_APP")
        if rows:
            character = rows[0][0]
        else:
            create = writer("prepare_creation_v2", *who, '{"schema":1,"value":0}')[1]
            status, character = writer("dispatch_creation_v2", *who, create)
            assert status == "CREATED"
            assert writer("ack_creation_v2", *who[:4], create) == ["ACKNOWLEDGED"]
        grant = writer("activate_selection_v1", *who[:3], character, *who[3:], 1)
        assert grant[0] == "ACTIVE", grant
        return who, account, character, grant

    def envelope(who, account, character, grant, expected, body):
        return (str(uuid4()), character, account, who[4], grant[3], expected, body, who[5], grant[2])

    def save(who, env):
        prepared = writer("prepare_v2", *who[:3], *env)[0]
        if prepared != "DURABLE":
            return prepared
        return writer("apply_v2", *who[:3], *env)[0]

    def release(who, character):
        return writer("release_selection_v1", *who[:2], character, *who[3:], 1)[0]

    def load(who, character):
        return writer("load_character_v3", *who[:4], character)

    def module(character):
        return read(f"SELECT value::text, document::text FROM private.module WHERE id={int(character)}")[0]

    def save_and_load_document():
        rt = Runtime("save")
        try:
            who, account, character, grant = activate(rt)
            first = doc("Example", 120)
            env = envelope(who, account, character, grant, 1, payload(7, first))
            assert save(who, env) == "COMMITTED"
            status, version, value, stored = load(who, character)
            assert (status, version, value) == ("LOADED", "2", "7") and json.loads(stored) == first
            assert json.loads(module(character)[1]) == first
            history = read(f"SELECT document::text FROM private.history WHERE op='{env[0]}'")
            assert json.loads(history[0][0]) == first
            receipt = read(sql("imperium_persistence.receipt_v1", *env[:7]))[0]
            assert receipt[0] == "MATCH" and receipt[8] == "VERIFIED", receipt
            second = doc("Example", 150, {"extra": {"version": 2, "data": {"known": ["example"]}}})
            assert save(who, envelope(who, account, character, grant, 2, payload(8, second))) == "COMMITTED"
            assert json.loads(load(who, character)[3]) == second
            assert release(who, character) == "RELEASED"
        finally:
            rt.close()

    def invalid_documents_are_rejected():
        rt = Runtime("invalid")
        try:
            who, account, character, grant = activate(rt)
            bad_documents = [
                {"core": {}, "modules": {}, "extra": {}},
                {"core": [], "modules": {}},
                {"core": {}},
                {"core": {}, "modules": {"Bad-Key": {"version": 1, "data": {}}}},
                {"core": {}, "modules": {"sample": {"version": 0, "data": {}}}},
                {"core": {}, "modules": {"sample": {"version": 70000, "data": {}}}},
                {"core": {}, "modules": {"sample": {"version": 1.5, "data": {}}}},
                {"core": {}, "modules": {"sample": {"version": 1, "data": []}}},
                {"core": {}, "modules": {"sample": {"version": 1, "data": {}, "x": 1}}},
                {"core": {"blob": "x" * 70000}, "modules": {}},
                {"core": {}, "modules": {f"m{i}": {"version": 1, "data": {}} for i in range(33)}},
            ]
            for index, body in enumerate(bad_documents):
                env = envelope(who, account, character, grant, 1, payload(1, body))
                assert save(who, env) == "CONFLICT", index
            extra_root = json.dumps({"schema": 2, "value": 1, "document": doc("x", 1), "modules": {}})
            assert save(who, envelope(who, account, character, grant, 1, extra_root)) == "CONFLICT"
            assert module(character) == ["0", None]
            assert read("SELECT private.valid_document('{\"core\":{},\"modules\":{}}'::jsonb)::text") == [["true"]]
        finally:
            rt.close()

    def documented_character_never_returns_to_scalar():
        rt = Runtime("forward")
        try:
            who, account, character, grant = activate(rt)
            assert save(who, envelope(who, account, character, grant, 1, payload(3, doc("a", 1)))) == "COMMITTED"
            scalar = '{"schema":1,"value":4}'
            assert save(who, envelope(who, account, character, grant, 2, scalar)) == "CONFLICT"
            assert json.loads(module(character)[1]) == doc("a", 1)
        finally:
            rt.close()

    def snapshot_bundle_format_three():
        rt = Runtime("bundle")
        try:
            who, account, character, grant = activate(rt)
            env = envelope(who, account, character, grant, 1, payload(5, doc("b", 2)))
            assert save(who, env) == "COMMITTED"
            row = read("SELECT bundle::text, checksum FROM imperium_protection.event "
                       f"WHERE operation_id='{env[0]}' AND kind='SAVE'")[0]
            bundle = json.loads(row[0])
            assert bundle["format"] == 3 and bundle["modules"]["document"] == doc("b", 2), bundle
            valid = read(f"SELECT imperium_protection.valid_bundle_v1(bundle,checksum,{int(character)},2)::text "
                         f"FROM imperium_protection.event WHERE operation_id='{env[0]}' AND kind='SAVE'")
            assert valid == [["true"]]
            tampered = read("SELECT imperium_protection.bundle_status_v2(t.b,imperium_protection.digest_v1(t.b),"
                            f"{int(character)},2) FROM (SELECT jsonb_set(bundle,'{{modules,document,core}}','[]') b "
                            f"FROM imperium_protection.event WHERE operation_id='{env[0]}' AND kind='SAVE') t")
            assert tampered == [["CORRUPTED"]], tampered
            stray = read("SELECT imperium_protection.bundle_status_v2(t.b,imperium_protection.digest_v1(t.b),"
                         f"{int(character)},2) FROM (SELECT jsonb_set(bundle,'{{format}}','1') b "
                         f"FROM imperium_protection.event WHERE operation_id='{env[0]}' AND kind='SAVE') t")
            assert stray == [["CORRUPTED"]], stray
        finally:
            rt.close()

    def restore_carries_document():
        # Snapshot every version so that each SAVE leaves a restorable source in this LAB DB.
        read("UPDATE imperium_protection.policy SET snapshot_every_versions=1 WHERE singleton RETURNING 1")
        rt = Runtime("restore")
        who, account, character, grant = activate(rt)
        first, second = doc("r", 10), doc("r", 20)
        assert save(who, envelope(who, account, character, grant, 1, payload(1, first))) == "COMMITTED"
        assert save(who, envelope(who, account, character, grant, 2, payload(2, second))) == "COMMITTED"
        assert release(who, character) == "RELEASED"
        rt.close()
        read("INSERT INTO imperium_protection.restore_scope VALUES("
             f"'{roles['RESTORE_APP']}','{account}')")
        sources = {r[0]: r[1] for r in read("SELECT character_version::text, snapshot_id::text FROM imperium_protection.snapshot "
                                           f"WHERE character_id={int(character)} ORDER BY character_version")}
        restore = "imperium_protection.restore_v1"
        assert {"1", "2", "3"} <= set(sources), sources
        # The CREATE snapshot has no document; restoring it would silently drop the document.
        assert call(sql(restore, str(uuid4()), character, sources["1"], 3), "RESTORE_APP")[0][0] == "MIGRATION_REQUIRED"
        result = call(sql(restore, str(uuid4()), character, sources["2"], 3), "RESTORE_APP")[0]
        assert result == ["RESTORED", "4"], result
        assert json.loads(module(character)[1]) == first

    def orphan_abort_with_document_baseline():
        rt = Runtime("abort")
        who, account, character, grant = activate(rt)
        assert save(who, envelope(who, account, character, grant, 1, payload(1, doc("h", 1)))) == "COMMITTED"
        pending = envelope(who, account, character, grant, 2, payload(2, doc("h", 2)))
        assert writer("prepare_v2", *who[:3], *pending)[0] == "DURABLE"
        rt.crash()
        assert call(sql("imperium_reconciliation.prove_runtime_lost_v1", rt.id, "doc-review"), "RECON_APP")[0][0] == "LOST"
        aborted = call(sql("imperium_reconciliation.abort_orphan_save_v1", *pending, "doc-review"), "RECON_APP")
        assert aborted == [["ABORTED"]], aborted
        assert json.loads(module(character)[1]) == doc("h", 1)
        rt.live = None

    check("doc_save_and_load", save_and_load_document)
    check("doc_invalid_documents_rejected", invalid_documents_are_rejected)
    check("doc_never_returns_to_scalar", documented_character_never_returns_to_scalar)
    check("doc_snapshot_bundle_format_three", snapshot_bundle_format_three)
    check("doc_restore_carries_document", restore_carries_document)
    check("doc_orphan_abort_with_document_baseline", orphan_abort_with_document_baseline)


def expect(actual, wanted):
    assert actual == wanted, (actual, wanted)
