# SPDX-License-Identifier: MPL-2.0
"""v20 LAB-only mandatory registration acceptance cases. Importing this module runs nothing."""
from concurrent.futures import ThreadPoolExecutor
import re

from migration import literal


def sql(name, *args):
    return f"SELECT * FROM {name}(" + ",".join(literal(str(value)) for value in args) + ")"


def denied(code, action):
    try:
        action()
    except Exception as error:
        assert getattr(error, "code", None) == code, getattr(error, "code", None)
    else:
        raise AssertionError("Expected SQLSTATE " + code)


def run(database, engine, migrations, admin, query, connection, ctl, roles, check):
    assert len(migrations) >= 20 and migrations[19].name == "registration"
    db = database("registration")
    check("reg_clean_v20", lambda: expect(engine(db, migrations).apply()[-1], (len(migrations), "APPLIED")))

    def read(statement):
        return admin(db, statement)

    def ask(subject):
        return query(db, sql("imperium_admission.check_v1", subject), "WRITE_APP")[0]

    def decide(target, action, reference="reg-review"):
        return query(db, sql("imperium_admission.decide_v1", target, action, reference), "RECON_APP")[0][0]

    def audit(outcome):
        return int(read(f"SELECT count(*) FROM private.registration_audit WHERE outcome='{outcome}'")[0][0])

    def first_request_issues_stable_code():
        status, code = ask("subject-first")
        assert status == "PENDING" and re.fullmatch("[0-9A-F]{8}", code), (status, code)
        assert ask("subject-first") == ["PENDING", code]
        assert read("SELECT count(*) FROM private.registration WHERE subject='subject-first'") == [["1"]]

    def approve_by_code_then_registered():
        code = ask("subject-code")[1]
        assert decide(code, "APPROVE") == "CHANGED"
        assert ask("subject-code") == ["REGISTERED", None]
        assert decide("subject-code", "APPROVE") == "UNCHANGED"
        row = read("SELECT state, decided_by, reference FROM private.registration WHERE subject='subject-code'")[0]
        assert row == ["APPROVED", roles["RECON_APP"], "reg-review"], row

    def revoke_and_reapprove_by_subject():
        code = ask("subject-revoke")[1]
        assert decide(code, "APPROVE") == "CHANGED"
        assert decide("subject-revoke", "REVOKE") == "CHANGED"
        assert ask("subject-revoke") == ["REVOKED", None]
        # A revoked code is no longer a pending code; only the subject can be re-approved.
        assert decide(code, "APPROVE") == "NOT_FOUND"
        assert decide("subject-revoke", "APPROVE") == "CHANGED"
        assert ask("subject-revoke") == ["REGISTERED", None]

    def pre_registration_by_subject():
        assert decide("subject-pre", "APPROVE", "staff-import") == "CHANGED"
        assert ask("subject-pre") == ["REGISTERED", None]
        assert decide("subject-never", "REVOKE") == "NOT_FOUND"
        assert read("SELECT count(*) FROM private.registration WHERE subject='subject-never'") == [["0"]]

    def invalid_inputs_are_rejected_and_audited():
        before_rejected = audit("REJECTED")
        assert ask("") == ["INVALID", None]
        assert ask("bad\nsubject") == ["INVALID", None]
        assert decide("subject-first", "DELETE") == "REJECTED"
        assert decide("subject-first", "APPROVE", "bad reference!") == "REJECTED"
        assert decide("0000ZZZZ", "APPROVE") == "CHANGED"  # Not a code: treated as a subject pre-registration.
        assert decide("DEADBEEF", "APPROVE") == "NOT_FOUND"
        assert audit("REJECTED") == before_rejected + 2
        assert ask("subject-first")[0] == "PENDING"

    def concurrent_first_requests_share_one_row():
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(lambda _: ask("subject-race"), range(4)))
        assert len({tuple(result) for result in results}) == 1 and results[0][0] == "PENDING", results
        assert read("SELECT count(*) FROM private.registration WHERE subject='subject-race'") == [["1"]]

    def pending_listing_for_console():
        rows = query(db, sql("imperium_admission.pending_v1"), "RECON_APP")
        listed = {row[1] for row in rows}
        assert {"subject-first", "subject-race"} <= listed and "subject-code" not in listed, listed

    def acl():
        denied("42501", lambda: query(db, sql("imperium_admission.decide_v1", "subject-first", "APPROVE", "x"), "WRITE_APP"))
        denied("42501", lambda: query(db, sql("imperium_admission.check_v1", "subject-first"), "RECON_APP"))
        denied("42501", lambda: query(db, sql("imperium_admission.pending_v1"), "WRITE_APP"))
        for role in ("WRITE_APP", "RECON_APP", "READ_APP"):
            denied("42501", lambda role=role: query(db, "SELECT count(*) FROM private.registration", role))
            denied("42501", lambda role=role: query(db, "UPDATE private.registration SET state='APPROVED'", role))
        assert read("SELECT has_function_privilege('public','imperium_admission.check_v1(text)','EXECUTE')::text") == [["false"]]

    check("reg_first_request_issues_stable_code", first_request_issues_stable_code)
    check("reg_approve_by_code_then_registered", approve_by_code_then_registered)
    check("reg_revoke_and_reapprove_by_subject", revoke_and_reapprove_by_subject)
    check("reg_pre_registration_by_subject", pre_registration_by_subject)
    check("reg_invalid_inputs_rejected_and_audited", invalid_inputs_are_rejected_and_audited)
    check("reg_concurrent_first_requests_share_one_row", concurrent_first_requests_share_one_row)
    check("reg_pending_listing_for_console", pending_listing_for_console)
    check("reg_acl", acl)


def expect(actual, wanted):
    assert actual == wanted, (actual, wanted)
