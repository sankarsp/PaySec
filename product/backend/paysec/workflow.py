"""Role-based sign-off workflow with segregation of duties.

Real issue:      Pen tester reports -> Dev fixes -> Pen tester re-tests -> TISO approves -> ITAO closes.
                 A failed re-test goes back to Dev.
False positive:  Pen tester proposes with reason + evidence -> TISO approves or rejects.
                 A Critical also needs the ISO (second line) to endorse the dismissal.
                 The ISO can challenge any dismissal, which sends it back to the TISO.
Suppression:     An approved false positive isn't raised again while its code is unchanged.
Segregation:     One person can't act in two different roles on the same finding.
"""
from __future__ import annotations

ROLES = {
    "pentester": "Pen tester", "dev": "Dev", "tiso": "TISO", "itao": "ITAO", "iso": "ISO",
    "admin": "Admin", "viewer": "Viewer",
}

STATUS_LABEL = {
    "new": "New · awaiting pen tester review",
    "reported": "Reported to TISO · with Dev to fix",
    "fixed": "Fixed by Dev · awaiting re-test",
    "retest_passed": "Re-test passed · awaiting TISO approval",
    "tiso_approved": "TISO approved · awaiting ITAO sign-off",
    "closed": "ITAO sign-off · closed",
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
    "mark_fixed":   ({"reported"}, "dev", "fixed", True),
    "retest_pass":  ({"fixed"}, "pentester", "retest_passed", False),
    "retest_fail":  ({"fixed"}, "pentester", "reported", True),
    "tiso_approve": ({"retest_passed"}, "tiso", "tiso_approved", False),
    "itao_close":   ({"tiso_approved"}, "itao", "closed", False),
    "fp_propose":   ({"new", "reported"}, "pentester", "fp_proposed", True),
    "fp_approve":   ({"fp_proposed"}, "tiso", None, False),  # -> dismissed, or fp_tiso_approved for criticals
    "fp_reject":    ({"fp_proposed"}, "tiso", "reported", True),
    "iso_endorse":  ({"fp_tiso_approved"}, "iso", "dismissed", False),
    "iso_challenge": ({"fp_tiso_approved", "dismissed"}, "iso", "fp_proposed", True),
}

ACTION_LABEL = {
    "report": "Identified and reported to TISO", "mark_fixed": "Fixed by Dev", "retest_pass": "Re-test passed",
    "retest_fail": "Re-test failed · back to Dev", "tiso_approve": "TISO approved", "itao_close": "ITAO sign-off · closed",
    "fp_propose": "False positive proposed", "fp_approve": "TISO approved dismissal", "fp_reject": "TISO rejected dismissal",
    "iso_endorse": "ISO endorsed dismissal", "iso_challenge": "ISO challenged dismissal", "comment": "Comment",
}

OPEN_STATUSES = {"new", "reported", "fixed", "retest_passed", "tiso_approved", "fp_proposed", "fp_tiso_approved"}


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
