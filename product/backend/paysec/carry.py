"""Keeps work in progress when an application is scanned again.

A problem has one record for its whole life: one number, one status, one history. When a new scan finishes, every finding that
someone has worked on moves to it. The earlier scan keeps an unchanging copy, so its report never changes.
"""
from __future__ import annotations

from collections import defaultdict

from . import areas
from . import db as D

CHECK_OF = {name: check for name, how, check, _ in areas.AREAS if check}
DONE = ("closed", "dismissed")
COPY = ("project", "rule_id", "area", "severity", "title", "file", "line", "snippet", "fix", "meaning", "impact", "cwe", "fingerprint", "code_hash",
        "status", "fp_reason", "fp_evidence", "ticket_ref", "created_at", "updated_at")
REFRESH = ("project", "file", "line", "snippet", "title", "fix", "meaning", "impact", "fingerprint", "code_hash")


def group(kind: str) -> tuple[str, ...]:
    """Website checks are compared with website checks, code with code. Hand-made and network findings have their own lasting record."""
    return ("url",) if kind == "url" else ("path", "git", "upload", "sample")


def is_copy(f) -> bool:
    return bool((f.extra or {}).get("continued_as"))


def _worked_on(f) -> bool:
    return f.status != "new" or bool(f.events) or bool(f.ticket_ref)


def _keep_copy(db, f: D.Finding):
    c = D.Finding(scan_id=f.scan_id, application_id=f.application_id, extra={**(f.extra or {}), "continued_as": f.id}, **{k: getattr(f, k) for k in COPY})
    c.events = [D.Event(user_id=e.user_id, user_name=e.user_name, role=e.role, action=e.action, from_status=e.from_status, to_status=e.to_status, comment=e.comment, at=e.at) for e in f.events]
    db.add(c)


def _pair(old: list, new: list, key_old, key_new) -> list[tuple]:
    """Same problem, same place first; then in order down the file, because lines move when code is added above them."""
    a, b, out = defaultdict(list), defaultdict(list), []
    for f in old:
        a[key_old(f)].append(f)
    for n in new:
        b[key_new(n)].append(n)
    for k in a.keys() & b.keys():
        left, right = sorted(a[k], key=lambda f: f.line), sorted(b[k], key=lambda n: n["line"])
        for f in list(left):
            if same := next((n for n in right if n["line"] == f.line and n["file"] == f.file), None):
                out.append((f, same))
                left.remove(f)
                right.remove(same)
        out += zip(left, right)
    return out


def carry_over(db, scan: D.Scan, fresh: list[dict], same_source: bool, engines: dict) -> tuple[list[dict], dict]:
    """Moves worked-on findings to this scan. Returns what is really new, and how many were kept, not seen, or came back."""
    rows = [f for f in db.query(D.Finding).join(D.Scan, D.Finding.scan_id == D.Scan.id).filter(
        D.Finding.application_id == scan.application_id, D.Finding.scan_id != scan.id, D.Scan.kind.in_(group(scan.kind))).order_by(D.Finding.id)
        if not is_copy(f) and _worked_on(f)]
    # Before 1.5.5 the same problem could be worked on under several scans. The one touched last goes on; the others become copies.
    last = {}
    for f in rows:
        if f.fingerprint not in last or f.updated_at >= last[f.fingerprint].updated_at:
            last[f.fingerprint] = f
    for f in rows:
        if f.scan_id != last[f.fingerprint].scan_id:
            f.extra = {**(f.extra or {}), "continued_as": last[f.fingerprint].id}
    rows = [f for f in rows if f.scan_id == last[f.fingerprint].scan_id]

    left, names = list(fresh), {n["project"] for n in fresh}
    pairs = _pair(rows, left, lambda f: f.fingerprint, lambda n: n["fingerprint"])

    def rest():
        used_old, used_new = {id(f) for f, _ in pairs}, {id(n) for _, n in pairs}
        return [f for f in rows if id(f) not in used_old and f.status not in DONE], [n for n in left if id(n) not in used_new]
    o, n = rest()  # the same package and version, with a newly published weakness added to the list
    pairs += _pair([f for f in o if (f.extra or {}).get("package")], [x for x in n if (x.get("extra") or {}).get("package")],
                   lambda f: (f.project, f.file, f.extra["package"], f.extra.get("version")), lambda x: (x["project"], x["file"], x["extra"]["package"], x["extra"].get("version")))
    o, n = rest()  # the project itself was renamed
    pairs += _pair([f for f in o if f.project not in names], n, lambda f: (f.rule_id, f.file, f.code_hash), lambda x: (x["rule_id"], x["file"], x["code_hash"]))

    seen, count, new = {id(f): n for f, n in pairs}, {"kept": 0, "not_seen": 0, "back": 0}, []
    day = D.now().date().isoformat()
    for f in rows:
        _keep_copy(db, f)
        f.scan_id = scan.id
        n = seen.get(id(f))
        if n is not None and f.status not in DONE:
            count["kept"] += 1
            for k in REFRESH:
                setattr(f, k, n[k])
            f.extra = {**(f.extra or {}), **{k: v for k, v in (n.get("extra") or {}).items()}, "not_seen": ""}
        elif n is None and f.status not in DONE and same_source and _was_checked(f, scan, engines):
            count["not_seen"] += 1
            f.extra = {**(f.extra or {}), "not_seen": day}
    for n in left:
        f = next((f for f, x in pairs if x is n), None)
        if f is None:
            new.append(n)
        elif f.status == "closed":  # fixed and signed off, but it is back: it needs its own sign-off
            count["back"] += 1
            new.append({**n, "extra": {**(n.get("extra") or {}), "came_back_from": f.id}})
        elif f.status == "dismissed":  # the dismissal no longer holds (withdrawn), or the scan would have left it out
            new.append(n)
    return new, count


def _was_checked(f, scan, engines: dict) -> bool:
    """Only say "not seen" when this scan really looked: the check was switched on, and the tool that found it ran."""
    tool = (f.extra or {}).get("engine", "paysec")
    if tool != "paysec" and not str(engines.get(tool, "")).startswith("ok"):
        return False
    return scan.kind == "url" or CHECK_OF.get(f.area) in (scan.checks or [])
