"""Fix deadlines (SLA), counted in working days.

Three clocks, one at a time:
  TISO confirmation   from "reported" until the TISO confirms the finding is real
  Fix                 from TISO confirmation until the re-test passes (a failed re-test does not reset it)
  Sign-offs           from the passed re-test until the finding is closed (TISO, ITAO and, for Critical and High, CISO)

Nothing is stored: the clocks are worked out from the sign-off record, so they can't drift from it.
Settings (all optional):
  PAYSEC_SLA_FIX="critical=5,high=15,medium=30,low=40"
  PAYSEC_SLA_CONFIRM="critical=1,high=3,medium=3,low=3"
  PAYSEC_SLA_SIGNOFF=5
  PAYSEC_HOLIDAYS="2027-01-01,2027-01-18"      days that don't count, as well as weekends
"""
from __future__ import annotations

import os
from datetime import date, datetime, timedelta, timezone


def _days(env: str, default: dict) -> dict:
    out = dict(default)
    for part in os.environ.get(env, "").split(","):
        k, _, v = part.partition("=")
        if k.strip() in out and v.strip().isdigit() and int(v) > 0:
            out[k.strip()] = int(v)
    return out


FIX = _days("PAYSEC_SLA_FIX", {"critical": 5, "high": 15, "medium": 30, "low": 40})
CONFIRM = _days("PAYSEC_SLA_CONFIRM", {"critical": 1, "high": 3, "medium": 3, "low": 3})
SIGNOFF = max(1, int(os.environ.get("PAYSEC_SLA_SIGNOFF", "5")))
HOLIDAYS = {date.fromisoformat(x.strip()) for x in os.environ.get("PAYSEC_HOLIDAYS", "").split(",") if x.strip()}
ESCALATE = {"critical": "CISO", "high": "TISO, then CISO", "medium": "ITAO and TISO", "low": "ITAO"}

FIXING = {"confirmed", "fixed", "ra_raised", "ra_accepted"}
SIGNING = {"retest_passed", "tiso_approved", "itao_signed"}


def is_workday(d: date) -> bool:
    return d.weekday() < 5 and d not in HOLIDAYS


def add_workdays(d: date, n: int) -> date:
    while n > 0:
        d += timedelta(days=1)
        n -= is_workday(d)
    return d


def workdays_between(a: date, b: date) -> int:
    """Working days after a, up to and including b. Negative when b is before a."""
    if b < a:
        return -workdays_between(b, a)
    n = 0
    while a < b:
        a += timedelta(days=1)
        n += is_workday(a)
    return n


def _day(at: datetime) -> date:
    return (at if at.tzinfo else at.replace(tzinfo=timezone.utc)).astimezone(timezone.utc).date()


def clock(f, today: date | None = None) -> dict | None:
    """The clock running on a finding now, plus how its fix deadline went. None if nothing is due."""
    today = today or datetime.now(timezone.utc).date()
    events = [e for e in (getattr(f, "events", None) or []) if e.action != "comment"]
    first_confirm = next((e.at for e in events if e.to_status == "confirmed"), None)
    passed = next((e.at for e in reversed(events) if e.action == "retest_pass"), None)
    reported = next((e.at for e in reversed(events) if e.action == "report"), None)
    fix = None
    if first_confirm and f.status not in ("dismissed", "fp_proposed", "fp_tiso_approved"):
        due = add_workdays(_day(first_confirm), FIX[f.severity])
        done = passed if passed and f.status in SIGNING | {"closed"} else None
        fix = {"started": _day(first_confirm).isoformat(), "due": due.isoformat(), "days": FIX[f.severity],
               "fixed": _day(done).isoformat() if done else None, "met": (_day(done) <= due) if done else None}

    def running(stage, due, waiting_state="on_track"):
        left = workdays_between(today, due)
        state = "overdue" if today > due else "due_soon" if left <= 2 else waiting_state
        return {"stage": stage, "due": due.isoformat(), "days_left": left, "state": state,
                "escalate_to": ESCALATE[f.severity] if state == "overdue" else "", "fix": fix}

    if f.status == "reported" and reported:
        return running("TISO to confirm", add_workdays(_day(reported), CONFIRM[f.severity]))
    if f.status in FIXING and fix:
        return running("Fix and re-test", date.fromisoformat(fix["due"]))
    if f.status in SIGNING and passed:
        return running("Sign-offs", add_workdays(_day(passed), SIGNOFF))
    if f.status == "risk_accepted" and (f.extra or {}).get("ra_until"):
        return running("Risk accepted until", date.fromisoformat(f.extra["ra_until"]), "accepted")
    if f.status == "closed" and fix and fix["fixed"]:
        return {"stage": "Fixed", "due": fix["due"], "days_left": 0, "state": "met" if fix["met"] else "missed", "escalate_to": "", "fix": fix}
    return None


def policy() -> dict:
    return {"fix": FIX, "confirm": CONFIRM, "signoff": SIGNOFF, "holidays": sorted(d.isoformat() for d in HOLIDAYS), "escalate": ESCALATE}
