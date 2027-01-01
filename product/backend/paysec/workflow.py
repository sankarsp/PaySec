"""Role-based sign-off workflow with segregation of duties.

Real issue:      Security tester reports -> TISO confirms it is real (the fix clock starts) -> Dev fixes
                 -> Security tester re-tests (the clock stops) -> TISO approves -> ITAO signs off.
                 Critical and High then go to the CISO for the final audit, who closes them or sends them
                 back to the TISO. Medium and Low close with the ITAO. A failed re-test goes back to Dev.
Risk acceptance: If a fix can't make its date, the TISO raises it with an end date, the ITAO accepts it
                 and the ISO endorses it. When it ends, the finding goes back to Dev.
False positive:  Security tester proposes with reason + evidence -> TISO approves or rejects.
                 A Critical also needs the ISO (second line) to endorse the dismissal.
                 The ISO can challenge any dismissal, which sends it back to the TISO.
Suppression:     An approved false positive isn't raised again while its code is unchanged.
Segregation:     One person can't act in two different roles on the same finding.
"""
from __future__ import annotations

ROLES = {
    "pentester": "Security tester", "dev": "Dev", "tiso": "TISO", "itao": "ITAO", "ciso": "CISO", "iso": "ISO",
    "admin": "Admin", "viewer": "Viewer",
}

STATUS_LABEL = {
    "new": "New · awaiting security tester review",
    "reported": "Reported · awaiting TISO confirmation",
    "confirmed": "Confirmed by TISO · with Dev to fix",
    "fixed": "Fixed by Dev · awaiting re-test",
    "retest_passed": "Re-test passed · awaiting TISO approval",
    "tiso_approved": "TISO approved · awaiting ITAO sign-off",
    "itao_signed": "ITAO signed off · awaiting CISO final audit",
    "closed": "Closed",
    "ra_raised": "Risk acceptance raised · awaiting ITAO",
    "ra_accepted": "Risk accepted by ITAO · awaiting ISO",
    "risk_accepted": "Risk accepted · time-limited",
    "fp_proposed": "False positive proposed · awaiting TISO",
    "fp_tiso_approved": "TISO approved dismissal · awaiting ISO endorsement",
    "dismissed": "Dismissed as false positive · stays on record",
}

FP_REASONS = [
    "Test or sample data, not used in production",
    "Code path never runs (traced every call site)",
    "Blocked by another control (firewall, WAF, policy)",
    "Duplicate of another finding",
    "Validated by hand as not a real issue",
]

# action: (allowed from statuses, role, to status or callable, needs_comment)
ACTIONS = {
    "report":       ({"new"}, "pentester", "reported", False),
    "tiso_confirm": ({"reported"}, "tiso", "confirmed", False),
    "mark_fixed":   ({"confirmed"}, "dev", "fixed", True),
    "retest_pass":  ({"fixed"}, "pentester", "retest_passed", False),
    "retest_fail":  ({"fixed"}, "pentester", "confirmed", True),
    "tiso_approve": ({"retest_passed"}, "tiso", "tiso_approved", False),
    "itao_close":   ({"tiso_approved"}, "itao", None, False),  # -> closed, or itao_signed for Critical and High
    "ciso_close":   ({"itao_signed"}, "ciso", "closed", False),
    "ciso_return":  ({"itao_signed"}, "ciso", "retest_passed", True),
    "ra_raise":     ({"confirmed"}, "tiso", "ra_raised", True),
    "ra_accept":    ({"ra_raised"}, "itao", "ra_accepted", True),
    "ra_decline":   ({"ra_raised"}, "itao", "confirmed", True),
    "ra_endorse":   ({"ra_accepted"}, "iso", "risk_accepted", False),
    "ra_refuse":    ({"ra_accepted"}, "iso", "confirmed", True),
    "ra_end":       ({"risk_accepted"}, "tiso", "confirmed", True),
    "fp_propose":   ({"new", "reported", "confirmed"}, "pentester", "fp_proposed", True),
    "fp_approve":   ({"fp_proposed"}, "tiso", None, False),  # -> dismissed, or fp_tiso_approved for criticals
    "fp_reject":    ({"fp_proposed"}, "tiso", "confirmed", True),
    "iso_endorse":  ({"fp_tiso_approved"}, "iso", "dismissed", False),
    "iso_challenge": ({"fp_tiso_approved", "dismissed"}, "iso", "fp_proposed", True),
}

ACTION_LABEL = {
    "report": "Identified and reported to TISO", "tiso_confirm": "TISO confirmed it is real", "mark_fixed": "Fixed by Dev", "retest_pass": "Re-test passed",
    "retest_fail": "Re-test failed · back to Dev", "tiso_approve": "TISO approved", "itao_close": "ITAO final sign-off",
    "ciso_close": "CISO final audit passed · closed", "ciso_return": "CISO sent back to TISO",
    "ra_raise": "Risk acceptance raised", "ra_accept": "ITAO accepted the risk", "ra_decline": "ITAO declined the risk",
    "ra_endorse": "ISO endorsed the risk acceptance", "ra_refuse": "ISO refused the risk acceptance", "ra_end": "Risk acceptance ended",
    "fp_propose": "False positive proposed", "fp_approve": "TISO approved dismissal", "fp_reject": "TISO rejected dismissal",
    "iso_endorse": "ISO endorsed dismissal", "iso_challenge": "ISO challenged dismissal", "comment": "Comment",
}

OPEN_STATUSES = {"new", "reported", "confirmed", "fixed", "retest_passed", "tiso_approved", "itao_signed",
                 "ra_raised", "ra_accepted", "risk_accepted", "fp_proposed", "fp_tiso_approved"}
# Things a person may do at any time while the finding waits on someone else. They never put it in that person's queue.
OPTIONAL = {"fp_propose", "ra_raise", "ra_end", "iso_challenge"}
CISO_SEVERITIES = {"critical", "high"}


class WorkflowError(Exception):
    pass


def available_actions(finding, user_roles: list[str]) -> list[str]:
    return [a for a, (frm, role, _, _) in ACTIONS.items() if finding.status in frm and role in user_roles]


def check_segregation(finding, user_id: int, role: str):
    for e in finding.events:
        if e.user_id == user_id and e.role != role and e.action != "comment":
            raise WorkflowError(
                f"Segregation of duties: you already acted as {ROLES.get(e.role, e.role)} on this finding, "
                f"so you can't also sign as {ROLES.get(role, role)}.")


def next_status(action: str, finding) -> str:
    frm, role, to, _ = ACTIONS[action]
    if action == "fp_approve":
        return "fp_tiso_approved" if finding.severity == "critical" else "dismissed"
    if action == "itao_close":
        return "itao_signed" if finding.severity in CISO_SEVERITIES else "closed"
    return to


def validate(action: str, finding, user_id: int, user_roles: list[str], comment: str):
    if action not in ACTIONS:
        raise WorkflowError(f"Unknown action {action}")
    frm, role, _, needs_comment = ACTIONS[action]
    if finding.status not in frm:
        raise WorkflowError(f"'{ACTION_LABEL[action]}' isn't possible while the finding is: {STATUS_LABEL.get(finding.status, finding.status)}")
    if role not in user_roles:
        raise WorkflowError(f"Only the {ROLES[role]} can do this.")
    if needs_comment and len((comment or "").strip()) < 5:
        raise WorkflowError("Add a short sentence of evidence or explanation.")
    check_segregation(finding, user_id, role)
    return role
