"""Deadlines, CISO step and risk acceptance."""
from datetime import date, datetime, timedelta, timezone
from types import SimpleNamespace as NS

from test_product import app, login, wait_scan  # sets up the demo database
from fastapi.testclient import TestClient

from paysec import sla


def ev(action, to, y, m, d):
    return NS(action=action, to_status=to, at=datetime(y, m, d, 15, tzinfo=timezone.utc))


def finding(sev, status, *events, **extra):
    return NS(severity=sev, status=status, events=list(events), extra=extra)


def test_working_days_skip_weekends_and_holidays(monkeypatch):
    assert sla.add_workdays(date(2026, 12, 31), 5) == date(2027, 1, 7)      # Thursday + 5
    assert sla.add_workdays(date(2027, 1, 2), 1) == date(2027, 1, 4)        # confirmed on a Saturday
    monkeypatch.setattr(sla, "HOLIDAYS", {date(2027, 1, 1)})
    assert sla.add_workdays(date(2026, 12, 31), 5) == date(2027, 1, 8)
    assert sla.workdays_between(date(2027, 1, 4), date(2027, 1, 8)) == 4
    assert sla.workdays_between(date(2027, 1, 8), date(2027, 1, 4)) == -4


def test_fix_clock_is_not_reset_by_a_failed_retest():
    f = finding("critical", "confirmed", ev("report", "reported", 2027, 1, 4), ev("tiso_confirm", "confirmed", 2027, 1, 5),
                ev("mark_fixed", "fixed", 2027, 1, 7), ev("retest_fail", "confirmed", 2027, 1, 8))
    c = sla.clock(f, date(2027, 1, 8))
    assert c["due"] == "2027-01-12" and c["state"] == "due_soon"
    assert sla.clock(f, date(2027, 1, 12))["state"] == "due_soon"           # still in time on the day itself
    late = sla.clock(f, date(2027, 1, 13))
    assert late["state"] == "overdue" and late["days_left"] == -1 and late["escalate_to"] == "CISO"


def test_late_fix_is_recorded_as_missed_and_signoffs_have_their_own_clock():
    evs = [ev("report", "reported", 2027, 1, 4), ev("tiso_confirm", "confirmed", 2027, 1, 4), ev("mark_fixed", "fixed", 2027, 1, 12),
           ev("retest_pass", "retest_passed", 2027, 1, 13)]
    c = sla.clock(finding("critical", "retest_passed", *evs), date(2027, 1, 14))
    assert c["stage"] == "Sign-offs" and c["due"] == "2027-01-20" and c["fix"]["met"] is False
    assert sla.clock(finding("critical", "closed", *evs))["state"] == "missed"


def test_new_and_false_positives_have_no_deadline():
    assert sla.clock(finding("critical", "new")) is None
    assert sla.clock(finding("critical", "fp_proposed", ev("tiso_confirm", "confirmed", 2027, 1, 4))) is None


def test_medium_closes_with_itao_and_risk_acceptance_needs_three_people():
    with TestClient(app) as c:
        login(c, "sree")
        aid = c.get("/api/applications").json()[0]["id"]
        sid = c.post("/api/scans", json={"application_id": aid, "kind": "sample", "authorised_by": "SP Sankar",
                                         "authorisation_ref": "DEMO-SLA", "confirm_authorised": True}).json()["id"]
        wait_scan(c, sid)
        fs = c.get(f"/api/findings?scan_id={sid}&status=new").json()
        med = [f["id"] for f in fs if f["severity"] == "medium"][:2]

        def do(who, fid, action, **kw):
            login(c, who)
            return c.post(f"/api/findings/{fid}/action", json={"action": action, **kw})

        for who, a, kw in [("sree", "report", {}), ("tiso", "tiso_confirm", {}), ("dev", "mark_fixed", {"comment": "Fixed in PR 7"}),
                           ("sree", "retest_pass", {}), ("tiso", "tiso_approve", {})]:
            assert do(who, med[0], a, **kw).status_code == 200, a
        assert do("itao", med[0], "itao_close").json()["status"] == "closed"

        do("sree", med[1], "report")
        do("tiso", med[1], "tiso_confirm")
        today = datetime.now(timezone.utc).date()
        why = {"comment": "Vendor patch due next month; WAF rule in place"}
        assert do("tiso", med[1], "ra_raise", **why).status_code == 400                                        # needs an end date
        assert do("tiso", med[1], "ra_raise", until=str(today + timedelta(days=400)), **why).status_code == 400  # too long
        assert do("tiso", med[1], "ra_raise", until=str(today + timedelta(days=30)), **why).json()["status"] == "ra_raised"
        assert do("tiso", med[1], "ra_accept", comment="I accept it").status_code == 409                       # not the TISO's call
        assert do("itao", med[1], "ra_accept", comment="Accepted for go-live").json()["status"] == "ra_accepted"
        r = do("iso", med[1], "ra_endorse").json()
        assert r["status"] == "risk_accepted" and r["clock"]["state"] == "accepted"
        d = c.get(f"/api/dashboard?application_id={c.get(f'/api/scans/{sid}').json()['application_id']}").json()
        assert d["sla"]["risk_accepted"] == 1 and d["sla"]["fixed_on_time"] >= 1
        assert do("tiso", med[1], "ra_end", comment="Patch arrived").json()["status"] == "confirmed"
        html = c.get(f"/api/scans/{sid}/report").text
        assert "Critical 5, High 15, Medium 30, Low 40" in html and "Fixed on time" in html
        assert "within 5 working days" in c.get(f"/api/scans/{sid}/board").text
        assert "deadline_state" in c.get(f"/api/scans/{sid}/export.csv").text
