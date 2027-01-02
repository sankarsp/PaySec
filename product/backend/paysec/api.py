"""PaySec Review API server."""
from __future__ import annotations

import csv
import io
import json
import os
import re
import secrets
import zipfile
import shutil
import threading
import time
from collections import Counter, defaultdict
from contextlib import asynccontextmanager
from datetime import date, timedelta
from ipaddress import ip_address
from pathlib import Path
from urllib.parse import urlsplit

from fastapi.concurrency import run_in_threadpool
from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, Response, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.orm import selectinload

from . import areas, auth, carry, cto, db as D, integrations, licence, netguard, network, report, runner, sla, sso, triage, webtests, workflow
from .auth import current_user, get_db, require
from .engine import ALL_CHECKS, to_sarif
from .scanners.base import hide
from .scanners import external, rules, sca
from .scanners.base import Finding as RawFinding

VERSION = "1.9.0"
DEMO = os.environ.get("PAYSEC_DEMO") == "1"


@asynccontextmanager
async def lifespan(app: FastAPI):
    startup()
    yield


app = FastAPI(title="PaySec Review", version=VERSION, docs_url="/api/docs", openapi_url="/api/openapi.json",
              lifespan=lifespan)
SEC_HEADERS = {"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
               "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:"}


PROXY_HOPS = int(os.environ.get("PAYSEC_PROXY_HOPS", "0"))


def client_ip(peer: str, forwarded: str, hops: int | None = None) -> str:
    """The address of the person's computer. X-Forwarded-For is believed only for the load balancers the administrator says are in front
    (PAYSEC_PROXY_HOPS), counted from the right, because anyone can write the rest of that header."""
    hops = PROXY_HOPS if hops is None else hops
    chain = [x.strip() for x in forwarded.split(",") if x.strip()]
    for value in ([chain[-hops]] if 0 < hops <= len(chain) else []) + [peer]:
        try:
            ip = ip_address(value.split("%")[0])
            return str(getattr(ip, "ipv4_mapped", None) or ip)
        except ValueError:
            continue
    return ""


@app.middleware("http")
async def headers(request: Request, call_next):
    D.current_ip.set(client_ip(request.client.host if request.client else "", request.headers.get("x-forwarded-for", "")))
    resp = await call_next(request)
    for k, v in SEC_HEADERS.items():
        resp.headers.setdefault(k, v)
    return resp


def _cookie(resp: Response, tok: str):
    resp.set_cookie("paysec_session", tok, httponly=True, samesite="strict",
                    secure=os.environ.get("PAYSEC_SECURE_COOKIE", "0") == "1", max_age=auth.SESSION_HOURS * 3600)


def user_out(u: D.User):
    return {"id": u.id, "username": u.username, "name": u.name, "email": u.email, "roles": u.roles, "active": u.active,
            "signs_in": "Google" if (u.sso_subject or "").startswith("google:") else "Single sign-on" if u.sso_subject or not u.password_hash else "Password"}


# ---------------- startup / seeding ----------------
DEMO_USERS = [
    ("sree", "Sree", ["pentester"]), ("sam", "Sam Okafor", ["pentester"]), ("dev", "Diego Alvarez", ["dev"]),
    ("tiso", "Tara Singh", ["tiso"]), ("itao", "Ian Brooks", ["itao"]), ("ciso", "Karin Lind", ["ciso"]), ("iso", "Grace Lin", ["iso"]),
    ("admin", "PaySec Admin", ["admin"]), ("viewer", "Board Viewer", ["viewer"]),
]


def startup():
    D.init_db()
    db = D.SessionLocal()
    if not db.query(D.User).count():
        if DEMO:
            for u, n, r in DEMO_USERS:
                db.add(D.User(username=u, name=n, roles=r, password_hash=auth.hash_password("demo")))
        else:
            pw = os.environ.get("PAYSEC_ADMIN_PASSWORD") or secrets.token_urlsafe(12)
            db.add(D.User(username="admin", name="Administrator", roles=["admin"], password_hash=auth.hash_password(pw)))
            if not os.environ.get("PAYSEC_ADMIN_PASSWORD"):
                note = Path(D.DATA_DIR, "first-sign-in.txt")
                with os.fdopen(os.open(note, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as fh:
                    fh.write(f"User: admin\nPassword: {pw}\n\nChange it after signing in, then delete this file.\n")
                print(f"\n*** First run: the sign-in details are in {note} (only this user can read it) ***\n", flush=True)
        db.commit()
    if DEMO and (old := db.query(D.User).filter_by(username="priya").first()) and not db.query(D.User).filter_by(username="sree").first():
        old.username, old.name = "sree", "Sree"  # the demo Security tester was called Priya Raman before
        db.query(D.Event).filter_by(user_id=old.id).update({"user_name": "Sree"})
        db.commit()
    if DEMO:  # an older demo database gets any demo people added since
        for u, n, r in DEMO_USERS:
            if not db.query(D.User).filter_by(username=u).first():
                db.add(D.User(username=u, name=n, roles=r, password_hash=auth.hash_password("demo")))
        db.commit()
    if DEMO and not db.query(D.Application).count():
        answers = {q["id"]: True for q in triage.QUESTIONS if q["id"] not in ("eol", "admin", "nomfa", "lapsed")}
        answers = triage.clean(answers)
        a = D.Application(name="SamplePay", description="Deliberately vulnerable demo estate: payments API, mobile wallet, website.",
                          business_owner="Head of Payments (demo)", triage=answers, tier=triage.label(answers))
        db.add(a)
        db.flush()
        for x in db.query(D.User).filter(D.User.username.in_(["sree", "sam", "dev", "viewer"])):
            db.add(D.AppAccess(application_id=a.id, user_id=x.id, given_by="demo"))
        db.commit()
    for a in db.query(D.Application):  # the questions changed in 1.5.5; earlier answers are kept and scored again
        if a.tier != (t := triage.label(a.triage)):
            a.tier = t
    db.commit()
    for f in db.query(D.Finding):  # before 1.6.0 some examples kept a short password or a card number
        if f.snippet != (safe := hide(f.snippet)):
            f.snippet = safe
    db.commit()
    runner.stop_lost_scans(db)
    db.close()
    runner.poll_sandbox()
    threading.Thread(target=external.available, daemon=True).start()  # so Settings opens at once
    runner.trivy_db_updater()
    threading.Thread(target=_forget_ips_daily, daemon=True).start()


def _forget_ips_daily():
    while True:
        try:
            with D.SessionLocal() as db:
                D.forget_old_ips(db)
        except Exception as e:  # try again tomorrow; reading the audit log also does it
            print(f"Could not remove old addresses from the audit log: {type(e).__name__}", flush=True)
        time.sleep(86400)


# ---------------- auth ----------------
class LoginIn(BaseModel):
    username: str
    password: str


def _demo_people(db) -> list[dict]:
    """Demo only: everyone who can sign in, the built-in people first. Outside the demo the sign-in page never lists anyone."""
    order = [x[0] for x in DEMO_USERS]
    people = [x for x in db.query(D.User).filter(D.User.active.is_(True)).order_by(D.User.id) if x.roles]
    people.sort(key=lambda x: order.index(x.username) if x.username in order else len(order))
    return [{"username": x.username, "name": x.name, "role": x.roles[0]} for x in people]


@app.get("/api/auth/config")
def auth_config(db=Depends(get_db)):
    return {"sso": [{"key": k, "name": p["name"]} for k, p in sso.providers().items()], "sso_problems": sso.PROBLEMS, "demo": DEMO,
            "demo_users": _demo_people(db) if DEMO else []}


@app.post("/api/auth/login")
def login(body: LoginIn, response: Response, db=Depends(get_db)):
    u = db.query(D.User).filter_by(username=body.username.strip().lower()).first()
    if not u or not u.active or not u.password_hash or not auth.verify_password(body.password, u.password_hash):
        D.audit(db, body.username, "login_failed")
        db.commit()
        raise HTTPException(401, "Wrong username or password")
    _cookie(response, auth.new_session(db, u))
    D.audit(db, u.username, "login")
    db.commit()
    return user_out(u)


@app.post("/api/auth/demo-switch")
def demo_switch(body: dict, response: Response, db=Depends(get_db)):
    """Demo mode only: switch person in one click so the sign-off flow can be shown end to end."""
    if not DEMO:
        raise HTTPException(404)
    u = db.query(D.User).filter_by(username=body.get("username")).first()
    if not u:
        raise HTTPException(404)
    if not u.active:
        raise HTTPException(400, f"{u.name}'s access was removed. An Admin can give it back under Settings.")
    _cookie(response, auth.new_session(db, u))
    D.audit(db, u.username, "login", "demo: switched person")
    db.commit()
    return user_out(u)


@app.post("/api/auth/logout")
def logout(request: Request, response: Response, db=Depends(get_db)):
    tok = request.cookies.get("paysec_session")
    if tok and (st := db.get(D.SessionToken, tok)):
        db.delete(st)
        db.commit()
    response.delete_cookie("paysec_session")
    return {"ok": True}


@app.get("/api/me")
def me(u=Depends(current_user)):
    return user_out(u)


SIGNIN_COOKIE = "paysec_signin"


def _signin_problem(db, key: str, e: sso.Refused) -> RedirectResponse:
    D.audit(db, "", "sso_refused", f"{key}: {e.code}" + (f" ({e.detail})" if e.detail else ""))
    db.commit()
    r = RedirectResponse(f"/?signin={e.code}", status_code=303)
    r.delete_cookie(SIGNIN_COOKIE, path="/api/auth")
    return r


@app.get("/api/auth/{key}/login")
def sso_login(key: str, db=Depends(get_db)):
    if key not in sso.providers():
        raise HTTPException(404, "This sign-in is not set up")
    try:
        url, keep = sso.start(key)
    except sso.Refused as e:
        return _signin_problem(db, key, e)
    r = RedirectResponse(url, status_code=303)
    r.set_cookie(SIGNIN_COOKIE, keep, httponly=True, samesite="lax", max_age=600, path="/api/auth", secure=os.environ.get("PAYSEC_SECURE_COOKIE", "0") == "1")
    return r


@app.get("/api/auth/{key}/callback")
def sso_callback(key: str, request: Request, code: str = "", state: str = "", error: str = "", db=Depends(get_db)):
    if key not in sso.providers():
        raise HTTPException(404, "This sign-in is not set up")
    try:
        kept = (request.cookies.get(SIGNIN_COOKIE, "").split(".") + [""] * 4)[:4]
        if kept[0] != key or not kept[1] or not secrets.compare_digest(state.encode(), kept[1].encode()):
            raise sso.Refused("address")
        if error or not code:
            raise sso.Refused("cancelled" if error in ("access_denied", "") else "provider", re.sub(r"[^a-z_]", "", error)[:40])
        said = sso.finish(key, code, kept[2], kept[3])
        u = _google_user(db, sso.google_person(said)) if key == "google" else _company_user(db, sso.company_person(said))
        if u.active is False:
            raise sso.Refused("removed", u.username)
    except sso.Refused as e:
        db.rollback()
        return _signin_problem(db, key, e)
    D.audit(db, u.username, "login_sso", sso.providers()[key]["name"])
    db.commit()
    r = RedirectResponse("/", status_code=303)
    r.delete_cookie(SIGNIN_COOKIE, path="/api/auth")
    _cookie(r, auth.new_session(db, u))
    return r


def _company_user(db, info: dict) -> D.User:
    """The company sign-in may bring new people. Its groups set the role each time, if groups are mapped."""
    if info["roles"] is not None and (given := info["roles"]) != (kept := auth.keep_duties_apart(given)):
        D.audit(db, info["username"], "sso_admin_role_ignored", f"The directory gives {given}. An Admin can't also have a review role.")
        info["roles"] = kept
    u = db.query(D.User).filter_by(sso_subject=info["sub"]).first()
    if not u and (u := db.query(D.User).filter_by(username=info["username"]).first()):
        if u.sso_subject or u.password_hash:  # never hand over an account somebody else may be using
            raise sso.Refused("other_account", info["username"])
        u.sso_subject = info["sub"]
    if not u:
        u = D.User(username=info["username"], name=info["name"], email=info["email"], roles=info["roles"] or ["viewer"], sso_subject=info["sub"])
        db.add(u)
    u.name = info["name"]
    if info["roles"] is not None:
        u.roles = info["roles"]
    db.flush()
    return u


def _google_user(db, info: dict) -> D.User:
    """Only people an Admin has added, by email. Roles are never taken from Google."""
    u = db.query(D.User).filter_by(sso_subject=info["sub"]).first()
    if u:
        return u
    same = db.query(D.User).filter((func.lower(D.User.email) == info["email"]) | (D.User.username == info["email"])).all()
    if len(same) != 1:
        raise sso.Refused("not_added" if not same else "other_account", info["email"])
    if same[0].sso_subject:  # the address now belongs to somebody else, or this person uses the company sign-in
        raise sso.Refused("other_account", info["email"])
    same[0].sso_subject = info["sub"]
    return same[0]


# ---------------- applications & triage ----------------
class AppIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    description: str = ""
    business_owner: str = ""
    triage: dict = {}


@app.get("/api/triage/questions")
def triage_questions(u=Depends(current_user)):
    return {"questions": triage.QUESTIONS, "levels": triage.LEVELS, "max": triage.MAX_SCORE, "must": triage.MUST}


SIDE = ("manual", "network", "url")  # shown next to the code scan; they never replace it


def latest_scan(db, application_id: int) -> D.Scan | None:
    """The newest finished scan. Findings added by hand sit in their own record, used on its own only if nothing was scanned yet."""
    q = db.query(D.Scan).filter_by(application_id=application_id, status="done").order_by(D.Scan.id.desc())
    return q.filter(D.Scan.kind.notin_(SIDE)).first() or q.filter(D.Scan.kind != "manual").first() or q.first()


def with_manual(db, s: D.Scan) -> list[int]:
    """This scan plus the newest website check, network results and findings added by hand, if it is the application's latest scan. A new code scan never drops them."""
    latest = latest_scan(db, s.application_id)
    if not latest or latest.id != s.id:
        return [s.id]
    side = [db.query(D.Scan).filter_by(application_id=s.application_id, kind=k, status="done").order_by(D.Scan.id.desc()).first() for k in SIDE if k != s.kind]
    return [s.id] + [x.id for x in side if x]


def current_scans(db, u, application_id: int | None = None) -> list[D.Scan]:
    """The newest finished scan of each application this person may see. The Dashboard and the Findings page both use it, so they always agree."""
    seen = auth.visible_apps(db, u)
    apps = [a for a in db.query(D.Application) if (seen is None or a.id in seen) and application_id in (None, 0, a.id)]
    return [s for a in apps if (s := latest_scan(db, a.id))]


def app_out(db, a: D.Application):
    last = latest_scan(db, a.id)
    ids = with_manual(db, last) if last else []
    open_counts = Counter(f.severity for f in db.query(D.Finding).filter(D.Finding.application_id == a.id,
                          D.Finding.status.in_(workflow.OPEN_STATUSES)).all() if f.scan_id in ids)
    return {"id": a.id, "name": a.name, "description": a.description, "business_owner": a.business_owner, "triage": a.triage,
            "tier": a.tier, "risk": triage.result(a.triage), "created_at": a.created_at, "last_scan": last.id if last else None,
            "last_scan_at": last.finished_at if last else None, "open": {s: open_counts.get(s, 0) for s in report.SEVS}}


@app.get("/api/applications")
def list_apps(u=Depends(current_user), db=Depends(get_db)):
    seen = auth.visible_apps(db, u)
    return [app_out(db, a) for a in db.query(D.Application).order_by(D.Application.name) if seen is None or a.id in seen]


@app.post("/api/applications")
def create_app(body: AppIn, u=Depends(require("pentester", "tiso", "itao")), db=Depends(get_db)):
    name = " ".join(body.name.split())
    if not name:
        raise HTTPException(400, "Give the application a name")
    seen = auth.visible_apps(db, u)  # only names this person can already see, so it gives nothing away
    if any(x.name.lower() == name.lower() for x in db.query(D.Application) if seen is None or x.id in seen):
        raise HTTPException(400, f"There is already an application called {name}. Use that one, or choose another name.")
    answers = triage.clean(body.triage) if body.triage else {}
    a = D.Application(name=name, description=body.description, business_owner=body.business_owner, triage=answers, tier=triage.label(answers))
    db.add(a)
    db.flush()
    db.add(D.AppAccess(application_id=a.id, user_id=u.id, given_by=u.username))
    D.audit(db, u.username, "application_created", name)
    db.commit()
    return app_out(db, a)


class TriageIn(BaseModel):
    answers: dict[str, bool]


@app.put("/api/applications/{aid}/triage")
def set_triage(aid: int, body: TriageIn, u=Depends(require("pentester", "tiso", "itao")), db=Depends(get_db)):
    a = db.get(D.Application, aid) or _404()
    auth.check_app(db, u, aid)
    if unknown := set(body.answers) - {q["id"] for q in triage.QUESTIONS}:
        raise HTTPException(400, f"Unknown question: {sorted(unknown)[0]}")
    before = triage.result(a.triage)
    a.triage = triage.clean(body.answers)
    a.tier, r = triage.label(a.triage), triage.result(a.triage)
    was = f"{before['level']} ({before['score']})" if before else "not answered"
    yes = ", ".join(k for k, v in a.triage.items() if v) or "none"
    D.audit(db, u.username, "triage_answered", f"{a.name}: {was} -> {r['level']} ({r['score']}). Yes to: {yes}")
    db.commit()
    return app_out(db, a)


# ---------------- who can see an application ----------------
can_give_access = require("admin", "tiso", "itao")


class AccessIn(BaseModel):
    user_ids: list[int]


@app.get("/api/access")
def access_overview(u=Depends(can_give_access), db=Depends(get_db)):
    """Application names and people only. No findings, so an administrator can manage access without seeing results."""
    given = defaultdict(list)
    for x in db.query(D.AppAccess):
        given[x.application_id].append(x.user_id)
    people = [x for x in db.query(D.User).filter_by(active=True).order_by(D.User.name)]
    return {"applications": [{"id": a.id, "name": a.name, "user_ids": sorted(given[a.id])} for a in db.query(D.Application).order_by(D.Application.name)],
            "people": [{"id": x.id, "name": x.name, "roles": x.roles} for x in people
                       if not auth.OVERSIGHT & set(x.roles) and set(x.roles) & {"pentester", "dev", "viewer"}]}


@app.put("/api/applications/{aid}/access")
def set_access(aid: int, body: AccessIn, u=Depends(can_give_access), db=Depends(get_db)):
    a = db.get(D.Application, aid) or _404()
    want, have = set(body.user_ids), {x.user_id: x for x in db.query(D.AppAccess).filter_by(application_id=aid)}
    names = {x.id: x.username for x in db.query(D.User)}
    if not want <= set(names):
        raise HTTPException(400, "Unknown person")
    for i in want - set(have):
        db.add(D.AppAccess(application_id=aid, user_id=i, given_by=u.username))
        D.audit(db, u.username, "access_given", f"{names[i]} -> {a.name}")
    for i in set(have) - want:
        db.delete(have[i])
        D.audit(db, u.username, "access_removed", f"{names.get(i, i)} -> {a.name}")
    db.commit()
    return {"id": aid, "user_ids": sorted(want)}


# ---------------- scans ----------------
class ScanIn(BaseModel):
    application_id: int | None = None  # left out: the application is named after what is scanned
    kind: str  # path | url | sample
    target: str = ""
    checks: list[str] = ALL_CHECKS
    authorised_by: str = Field(min_length=3)
    authorisation_ref: str = Field(min_length=2)
    authorisation_scope: str = ""
    confirm_authorised: bool


def scan_out(s: D.Scan):
    return {"id": s.id, "application_id": s.application_id, "application": s.application.name, "kind": s.kind, "target": s.target,
            "checks": s.checks, "status": s.status, "progress": s.progress, "error": s.error, "authorised_by": s.authorised_by,
            "authorisation_ref": s.authorisation_ref, "summary": s.summary, "engines": (s.summary or {}).get("engines", {}), "created_at": s.created_at, "finished_at": s.finished_at,
            "components": len(s.sbom.get("components", [])) if s.sbom else 0}


def _names(kind: str, target: str) -> list[str]:
    """What to call the application, shortest first. The longer one is used if the short one already means something else."""
    if kind == "sample":
        return ["SamplePay"]
    if kind == "url":
        x = urlsplit(target)
        return [(x.hostname or target).removeprefix("www.") + (f":{x.port}" if x.port and x.port not in (80, 443) else "")]
    parts = [x for x in re.sub(r"^https?://[^/]+/", "", target.strip().replace("\\", "/")).split("/") if x]
    parts = [re.sub(r"\.(git|zip)$", "", x, flags=re.I) if i == len(parts) - 1 else x for i, x in enumerate(parts)] or ["Scan"]
    return [parts[-1][:200]] + (["/".join(parts[-2:])[:200]] if len(parts) > 1 else [])


def _same_thing(kind: str, a: str, b: str) -> bool:
    if kind == "url":  # any page of one site
        return _names("url", a) == _names("url", b)
    tidy = lambda t: re.sub(r"\.git$", "", t.strip().rstrip("/"), flags=re.I).lower()
    return tidy(a) == tidy(b)


def _application_for(db, u, kind: str, target: str) -> int:
    """Finds the application this repository, site or folder was scanned under before, or adds one with its name."""
    seen = auth.visible_apps(db, u)
    mine = [a for a in db.query(D.Application).order_by(D.Application.id) if seen is None or a.id in seen]
    names = _names(kind, target)
    for name in names:
        for a in (x for x in mine if x.name.lower() == name.lower()):
            before = [x.target for x in db.query(D.Scan).filter(D.Scan.application_id == a.id, D.Scan.kind == kind)]
            if kind in ("sample", "upload") or not before or any(_same_thing(kind, t, target) for t in before):
                return a.id
    taken = {x.name.lower() for x in mine}
    name = next((n for n in names if n.lower() not in taken), f"{names[-1]} ({len(taken) + 1})")
    a = D.Application(name=name, description=f"Added by a scan of {target}"[:500], triage={}, tier="")
    db.add(a)
    db.flush()
    db.add(D.AppAccess(application_id=a.id, user_id=u.id, given_by=u.username))
    D.audit(db, u.username, "application_created", f"{name} (named after the scan)")
    return a.id


def _new_scan(db, u, body: ScanIn, target: str):
    if not body.confirm_authorised:
        raise HTTPException(400, "Written authorisation from the system owner is required before scanning.")
    if not body.application_id:
        body.application_id = _application_for(db, u, body.kind, body.target or target)
    auth.check_app(db, u, body.application_id)
    checks = [c for c in body.checks if c in ALL_CHECKS] or ALL_CHECKS
    s = D.Scan(application_id=body.application_id, kind=body.kind, target=target, checks=checks if body.kind != "url" else ["https"],
               authorised_by=body.authorised_by, authorisation_ref=body.authorisation_ref,
               authorisation_scope=body.authorisation_scope, started_by=u.id)
    db.add(s)
    D.audit(db, u.username, "scan_started", f"{body.kind} {target} authorised by {body.authorised_by} ({body.authorisation_ref})")
    db.commit()
    return s


@app.post("/api/scans")
def create_scan(body: ScanIn, u=Depends(require("pentester")), db=Depends(get_db)):
    body.target = (body.target or "").strip()
    if not body.confirm_authorised:  # before any address is contacted
        raise HTTPException(400, "Written authorisation from the system owner is required before scanning.")
    if body.application_id:
        auth.check_app(db, u, body.application_id)
    if body.kind == "path":
        try:
            target = runner.check_path_allowed(body.target)
        except ValueError as e:
            raise HTTPException(400, str(e))
    elif body.kind == "url":
        if not body.target.startswith(("https://", "http://")):
            raise HTTPException(400, "Enter a full URL starting with https://")
        host = (urlsplit(body.target).hostname or "").lower()
        if any(host == h or host.endswith("." + h) for h in ("github.com", "gitlab.com", "bitbucket.org", "dev.azure.com")):
            raise HTTPException(400, "This is a code site, not your application. To scan the code, choose Git repository and enter the full address, "
                                     "for example https://github.com/your-name/your-project")
        try:
            netguard.resolve(body.target)
        except netguard.Blocked as e:
            D.audit(db, u.username, "scan_refused", f"url {body.target}: {e}")
            db.commit()
            raise HTTPException(400, str(e))
        target = body.target
    elif body.kind == "git":
        try:
            runner.check_git_repo(body.target)
        except ValueError as e:
            raise HTTPException(400, str(e))
        target = body.target
    elif body.kind == "sample":
        target = "SamplePay (built-in deliberately vulnerable demo estate)"
    else:
        raise HTTPException(400, "Unknown scan type")
    s = _new_scan(db, u, body, target)
    runner.start(s.id)
    return scan_out(s)


@app.post("/api/scans/upload")
async def upload_scan(application_id: int = Form(0), authorised_by: str = Form(...), authorisation_ref: str = Form(...),
                      confirm_authorised: bool = Form(...), checks: str = Form(",".join(ALL_CHECKS)), file: UploadFile = File(...),
                      u=Depends(require("pentester")), db=Depends(get_db)):
    if not (file.filename or "").lower().endswith(".zip"):
        raise HTTPException(400, "Upload the code as a .zip file")
    body = ScanIn(application_id=application_id, kind="upload", authorised_by=authorised_by, authorisation_ref=authorisation_ref,
                  confirm_authorised=confirm_authorised, checks=checks.split(","))
    if not confirm_authorised:
        raise HTTPException(400, "Written authorisation from the system owner is required before scanning.")
    if application_id:
        auth.check_app(db, u, application_id)  # before the file is opened
    up = Path(D.DATA_DIR, "uploads", "in-" + secrets.token_hex(8))  # checked before an application or scan is created
    up.mkdir(parents=True, exist_ok=True)
    zp, size = up / "upload.zip", 0
    try:
        with open(zp, "wb") as out:
            while chunk := await file.read(1 << 20):
                size += len(chunk)
                if size > runner.MAX_UPLOAD:
                    raise HTTPException(413, "Upload too large")
                out.write(chunk)
        dest = up / runner.folder_name(file.filename)
        try:
            runner.safe_extract(str(zp), str(dest))
        except zipfile.BadZipFile:
            raise HTTPException(400, "This is not a working .zip file. Make the zip again and retry.")
        except Exception as e:
            raise HTTPException(400, str(e))
        if not any(names for _, _, names in os.walk(dest)):
            raise HTTPException(400, "This .zip file is empty.")
        s = _new_scan(db, u, body, file.filename)
    except Exception:
        shutil.rmtree(up, ignore_errors=True)
        raise
    zp.unlink()
    final = Path(D.DATA_DIR, "uploads", str(s.id))
    shutil.rmtree(final, ignore_errors=True)
    up.rename(final)
    runner.start(s.id)
    return scan_out(s)


NEEDS_NEW_FINDING = ("closed",)  # fixed and signed off, but it is back


@app.post("/api/network-import")
async def network_import(application_id: int = Form(...), authorised_by: str = Form(..., min_length=3), authorisation_ref: str = Form(..., min_length=2),
                         confirm_authorised: bool = Form(...), file: UploadFile = File(...), u=Depends(require("pentester")), db=Depends(get_db)):
    """Results from Nessus or Nmap. Importing again updates what is there: work in progress is kept, and a problem that was closed and is back gets a new finding."""
    if not confirm_authorised:
        raise HTTPException(400, "Written authorisation from the network's owner is required for the scan these results came from.")
    auth.check_app(db, u, application_id)
    data = await file.read(network.MAX_MB * 1024 * 1024 + 1)
    if len(data) > network.MAX_MB * 1024 * 1024:
        raise HTTPException(413, f"The file is larger than {network.MAX_MB} MB. Split it by network or application.")
    try:
        res = await run_in_threadpool(network.read, data)
    except network.BadFile as e:
        raise HTTPException(400, str(e))
    return await run_in_threadpool(_save_network, db, u, application_id, res, (file.filename or "results")[:200], authorised_by, authorisation_ref)


def _save_network(db, u, application_id, res, filename, by, ref):
    s = db.query(D.Scan).filter_by(application_id=application_id, kind="network").first()
    if not s:
        s = D.Scan(application_id=application_id, kind="network", target="Network results", status="done", checks=[], started_by=u.id, summary={},
                   authorised_by=by, authorisation_ref=ref, finished_at=D.now())
        db.add(s)
        db.flush()
    s.authorised_by, s.authorisation_ref, s.finished_at = by, ref, D.now()
    old = {f.fingerprint: f for f in db.query(D.Finding).filter_by(scan_id=s.id).order_by(D.Finding.id)}  # the newest one wins
    day, n = D.now().date().isoformat(), Counter()
    for raw in res["findings"]:
        if _has_secret(raw.snippet):
            raw.snippet = "The tool's output looked like it held a real key or card number, so it is not stored here. See the original results."
        raw.extra.update(last_seen=day, authorised_by=by, authorisation_ref=ref)
        f = old.get(raw.fingerprint)
        if f and f.status not in NEEDS_NEW_FINDING:
            n["known"] += 1
            f.file, f.snippet, f.extra = raw.file, raw.snippet, {**(f.extra or {}), **raw.extra, "not_seen": ""}
            if f.status == "new":
                f.severity = raw.severity
            continue
        if f:
            n["back"] += 1
            raw.extra["came_back_from"] = f.id
        else:
            n["added"] += 1
        db.add(D.Finding(scan_id=s.id, application_id=application_id, **{k: getattr(raw, k) for k in (
            "project", "rule_id", "area", "severity", "title", "file", "line", "snippet", "fix", "meaning", "impact", "cwe", "fingerprint", "code_hash", "extra")}))
    now_seen, hosts = {r.fingerprint for r in res["findings"]}, set(res["hosts"])
    for fp, f in old.items():  # only machines that were in this file, and only the same tool: silence about the rest proves nothing
        x = f.extra or {}
        if fp not in now_seen and x.get("engine") == res["tool"] and x.get("host") in hosts and f.status not in ("closed", "dismissed"):
            n["not_seen"] += 1
            f.extra = {**x, "not_seen": day}
    db.flush()
    c = Counter(x for (x,) in db.query(D.Finding.severity).filter_by(scan_id=s.id))
    last = {"file": filename, "tool": res["tool"], "at": D.now().isoformat(), "by": u.name, "hosts": len(res["hosts"]), "info": res["info"],
            **{k: n[k] for k in ("added", "known", "back", "not_seen")}}
    s.summary = {"counts": {v: c.get(v, 0) for v in report.SEVS}, "projects": [{"name": "Network", "types": ["Imported"], "files": 0}], "project_order": ["Network"], "seconds": 0,
                 "engines": {}, "suppressed": [], "last_import": last, "imports": ([last] + list((s.summary or {}).get("imports", [])))[:50]}
    D.audit(db, u.username, "network_results_imported", f"application #{application_id} {filename} ({res['tool']}, {len(res['hosts'])} machines, {n['added']} new) authorised by {by} ({ref})")
    db.commit()
    return scan_out(s)


@app.get("/api/scans")
def list_scans(application_id: int | None = None, u=Depends(current_user), db=Depends(get_db)):
    q = db.query(D.Scan)
    if (seen := auth.visible_apps(db, u)) is not None:
        q = q.filter(D.Scan.application_id.in_(seen))
    if application_id:
        q = q.filter_by(application_id=application_id)
    return [scan_out(s) for s in q.order_by(D.Scan.id.desc()).limit(200)]


@app.get("/api/scans/{sid}")
def get_scan(sid: int, u=Depends(current_user), db=Depends(get_db)):
    return scan_out(_scan(db, u, sid))


def _404():
    raise HTTPException(404, "Not found")


def _scan(db, u, sid: int) -> D.Scan:
    s = db.get(D.Scan, sid) or _404()
    auth.check_app(db, u, s.application_id)
    return s


def _finding(db, u, fid: int) -> D.Finding:
    f = db.get(D.Finding, fid) or _404()
    auth.check_app(db, u, f.application_id)
    return f


def _live(db, u, fid: int) -> D.Finding:
    f = _finding(db, u, fid)
    if carry.is_copy(f):
        raise HTTPException(409, f"This is the record kept with scan #{f.scan_id}. The work continues on finding #{f.extra['continued_as']}.")
    return f


# ---------------- findings & workflow ----------------
def finding_out(f: D.Finding, u: D.User | None = None, full=False):
    d = {"id": f.id, "scan_id": f.scan_id, "application_id": f.application_id, "project": f.project, "rule_id": f.rule_id,
         "area": f.area, "severity": f.severity, "title": f.title, "file": f.file, "line": f.line, "status": f.status,
         "status_label": workflow.STATUS_LABEL.get(f.status, f.status), "ticket_ref": f.ticket_ref, "cwe": f.cwe,
         "engine": (f.extra or {}).get("engine", "paysec"), "confirmed_by": (f.extra or {}).get("confirmed_by", []), "extra": f.extra or {},
         "clock": sla.clock(f)}
    if full:
        d.update({"snippet": hide(f.snippet), "fix": f.fix, "meaning": f.meaning, "impact": f.impact, "fp_reason": f.fp_reason,
                  "fp_evidence": f.fp_evidence, "fingerprint": f.fingerprint, "extra": f.extra,
                  "events": [{"at": e.at, "user": e.user_name, "role": workflow.ROLES.get(e.role, e.role), "action": e.action,
                              "label": workflow.ACTION_LABEL.get(e.action, e.action), "comment": e.comment} for e in f.events],
                  "actions": workflow.available_actions(f, u.roles) if u and not carry.is_copy(f) else []})
    return d


@app.get("/api/findings")
def list_findings(scan_id: int | None = None, application_id: int | None = None, status: str | None = None, severity: str | None = None,
                  area: str | None = None, q: str | None = None, current: bool = False, u=Depends(current_user), db=Depends(get_db)):
    qq = db.query(D.Finding).options(selectinload(D.Finding.events))
    if (seen := auth.visible_apps(db, u)) is not None:
        qq = qq.filter(D.Finding.application_id.in_(seen))
    if scan_id:
        s = db.get(D.Scan, scan_id)
        qq = qq.filter(D.Finding.scan_id.in_(with_manual(db, s) if s else [scan_id]))
    if current:
        qq = qq.filter(D.Finding.scan_id.in_([i for s in current_scans(db, u, application_id) for i in with_manual(db, s)]))
    if application_id:
        qq = qq.filter_by(application_id=application_id)
    if status == "open":
        qq = qq.filter(D.Finding.status.in_(workflow.OPEN_STATUSES))
    elif status and status != "overdue":
        qq = qq.filter_by(status=status)
    if severity:
        qq = qq.filter_by(severity=severity)
    if area:
        qq = qq.filter_by(area=area)
    rows = qq.limit(5000).all()
    if status == "overdue":
        rows = [f for f in rows if (sla.clock(f) or {}).get("state") == "overdue"]
    if q:
        ql = q.lower()
        rows = [f for f in rows if ql in f"{f.title} {f.file} {f.project} {f.rule_id}".lower()]
    order = {s: i for i, s in enumerate(report.SEVS)}
    rows.sort(key=lambda f: (order[f.severity], f.project, f.file, f.line))
    return [finding_out(f) for f in rows]


class ManualIn(BaseModel):
    application_id: int
    area: str
    severity: str
    title: str = Field(min_length=5, max_length=300)
    location: str = Field(min_length=2, max_length=500)
    evidence: str = Field(min_length=10, max_length=8000)
    meaning: str = Field(default="", max_length=2000)
    impact: str = Field(min_length=5, max_length=2000)
    fix: str = Field(min_length=5, max_length=2000)
    authorised_by: str = Field(min_length=3, max_length=200)
    authorisation_ref: str = Field(min_length=2, max_length=200)
    confirm_authorised: bool
    topic: str = ""   # set when it was found while working through the web and API checklist


def web_tests(db, application_id: int) -> list[dict]:
    """Each attack type, with what the newest scans say and, if there is one, the result a person recorded. The two are kept apart."""
    rows = {r.topic: r for r in db.query(D.WebTest).filter_by(application_id=application_id)}
    last, by_rule, closed, code, site = latest_scan(db, application_id), defaultdict(list), Counter(), None, False
    if last:
        ids = with_manual(db, last)
        for f in db.query(D.Finding).filter(D.Finding.scan_id.in_(ids)).order_by(D.Finding.id):
            if f.status in ("closed", "dismissed"):
                closed[f.rule_id] += 1
            else:
                by_rule[f.rule_id].append(f)
        site = bool(db.query(D.Scan).filter(D.Scan.id.in_(ids), D.Scan.kind == "url").first())
        if last.kind not in SIDE and "code" in (last.checks or []):
            ps = last.summary.get("projects", [])
            code = {"langs": sorted({x for p in ps for x in p["langs"]}) if all("langs" in p for p in ps) else None,
                    "semgrep": str(last.summary.get("engines", {}).get("semgrep", "")).startswith("ok")}
    out = []
    for t in webtests.as_dicts():
        r, ids = rows.get(t["key"]), webtests.KEYS[t["key"]][4]
        found = [f for rule in ids for f in by_rule.get(rule, [])]
        scan = webtests.auto(t["key"], len(found), sum(closed[x] for x in ids), code, site)
        st = r.status if r else "todo"
        out.append({**t, "found": len(found), "found_first": [{"id": f.id, "scan_id": f.scan_id, "title": f.title, "file": f.file, "line": f.line} for f in found[:5]],
                    "scan": scan, "status": st, "status_label": webtests.STATUSES.get(st, scan["label"]), "note": r.note if r else "", "tester": r.tester if r else "",
                    "authorised_by": r.authorised_by if r else "", "authorisation_ref": r.authorisation_ref if r else "", "at": r.at if r else None})
    return out


def _save_web_test(db, u, application_id: int, topic: str, status: str, note: str, by: str, ref: str):
    r = db.get(D.WebTest, (application_id, topic)) or D.WebTest(application_id=application_id, topic=topic)
    r.status, r.note, r.tester, r.authorised_by, r.authorisation_ref, r.at = status, note, u.name, by, ref, D.now()
    db.add(r)
    D.audit(db, u.username, "web_test_recorded", f"application #{application_id} {topic}: {status} authorised by {by} ({ref})")


@app.get("/api/applications/{aid}/web-tests")
def get_web_tests(aid: int, u=Depends(current_user), db=Depends(get_db)):
    auth.check_app(db, u, aid)
    return web_tests(db, aid)


class WebTestIn(BaseModel):
    status: str
    note: str = Field(default="", max_length=2000)
    authorised_by: str = Field(default="", max_length=200)
    authorisation_ref: str = Field(default="", max_length=200)


@app.put("/api/applications/{aid}/web-tests/{topic}")
def set_web_test(aid: int, topic: str, body: WebTestIn, u=Depends(require("pentester")), db=Depends(get_db)):
    auth.check_app(db, u, aid)
    if topic not in webtests.KEYS or body.status not in ("todo", "pass", "na"):
        raise HTTPException(400, "Choose a result. If you found a problem, add it as a finding.")
    if body.status != "todo" and len(body.note.strip()) < 10:
        raise HTTPException(400, "Say what you tried, or why it does not apply. An auditor will read this.")
    if body.status == "pass" and (len(body.authorised_by.strip()) < 3 or len(body.authorisation_ref.strip()) < 2):
        raise HTTPException(400, "Fill in who authorised the testing, and the reference.")
    if _has_secret(body.note):
        raise HTTPException(400, SECRET_MSG)
    _save_web_test(db, u, aid, topic, body.status, body.note.strip(), body.authorised_by.strip(), body.authorisation_ref.strip())
    db.commit()
    return web_tests(db, aid)


REAL_SECRETS = [r for r in rules.SECRETS if r.id in ("SEC-001", "SEC-002", "SEC-003", "SEC-004", "SEC-005", "SEC-010")]
CARD_NUMBER = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")


def _is_card(text: str) -> bool:
    for m in CARD_NUMBER.finditer(text):
        d = [int(c) for c in m.group() if c.isdigit()][::-1]
        if str(d[-1]) in "23456" and (sum(d[0::2]) + sum(sum(divmod(2 * x, 10)) for x in d[1::2])) % 10 == 0 and len(set(d)) > 1:
            return True
    return False


SECRET_MSG = "This looks like it contains a real key or card number. Blank it out first, then save."


def _has_secret(text: str) -> bool:
    return any(r._re.search(text) for r in REAL_SECRETS) or _is_card(text)


@app.post("/api/findings/manual")
def add_manual_finding(body: ManualIn, u=Depends(require("pentester")), db=Depends(get_db)):
    """A problem found by hands-on testing. It goes straight to the TISO, with the same deadlines and sign-off as any other."""
    auth.check_app(db, u, body.application_id)
    if body.area not in areas.NAMES or body.severity not in report.SEVS:
        raise HTTPException(400, "Choose an area and a severity.")
    if not body.confirm_authorised:
        raise HTTPException(400, "Written authorisation from the system owner is required before testing.")
    text = "\n".join((body.title, body.location, body.evidence, body.meaning, body.impact, body.fix))
    if _has_secret(text):
        raise HTTPException(400, SECRET_MSG)
    if body.topic and body.topic not in webtests.KEYS:
        raise HTTPException(400, "Unknown checklist topic")
    s = db.query(D.Scan).filter_by(application_id=body.application_id, kind="manual").first()
    if not s:
        s = D.Scan(application_id=body.application_id, kind="manual", target="Hands-on testing", status="done", checks=[], started_by=u.id,
                   authorised_by=body.authorised_by, authorisation_ref=body.authorisation_ref, finished_at=D.now(), summary={})
        db.add(s)
        db.flush()
    raw = RawFinding(f"HAND-{areas.NAMES.index(body.area) + 1:02d}", body.area, body.severity, body.title.strip(), body.location.strip(), 0,
                     body.evidence.strip(), body.fix.strip(), body.meaning.strip(), body.impact.strip(), "Hands-on testing",
                     extra={"engine": "manual", "tester": u.name, "authorised_by": body.authorised_by, "authorisation_ref": body.authorisation_ref}).finalise()
    f = D.Finding(scan_id=s.id, application_id=s.application_id, status="reported", **{k: getattr(raw, k) for k in (
        "project", "rule_id", "area", "severity", "title", "file", "line", "snippet", "fix", "meaning", "impact", "cwe", "fingerprint", "code_hash", "extra")})
    db.add(f)
    db.flush()
    db.add(D.Event(finding_id=f.id, user_id=u.id, user_name=u.name, role="pentester", action="report", from_status="new", to_status="reported",
                   comment="Found by hand"))
    n = Counter(x for (x,) in db.query(D.Finding.severity).filter_by(scan_id=s.id))
    s.summary = {"counts": {v: n.get(v, 0) for v in report.SEVS}, "projects": [{"name": "Hands-on testing", "types": ["By hand"], "files": 0}],
                 "project_order": ["Hands-on testing"], "seconds": 0, "engines": {}, "suppressed": []}
    s.finished_at = D.now()
    if body.topic:
        _save_web_test(db, u, body.application_id, body.topic, "issue", f"Finding #{f.id}: {f.title}", body.authorised_by, body.authorisation_ref)
    D.audit(db, u.username, "finding_added_by_hand", f"#{f.id} {body.area} {body.severity} authorised by {body.authorised_by} ({body.authorisation_ref})")
    db.commit()
    db.refresh(f)
    integrations.emit("finding_added", {"finding_id": f.id, "area": f.area, "severity": f.severity, "by": u.username})
    return finding_out(f, u, full=True)


@app.get("/api/findings/{fid}")
def get_finding(fid: int, u=Depends(current_user), db=Depends(get_db)):
    return finding_out(_finding(db, u, fid), u, full=True)


MAX_RISK_DAYS = int(os.environ.get("PAYSEC_MAX_RISK_ACCEPTANCE_DAYS", "90"))


class ActionIn(BaseModel):
    action: str
    comment: str = ""
    reason: str = ""
    until: str = ""   # risk acceptance end date, YYYY-MM-DD


@app.post("/api/findings/{fid}/action")
def do_action(fid: int, body: ActionIn, u=Depends(current_user), db=Depends(get_db)):
    f = _live(db, u, fid)
    if body.action == "fp_propose" and body.reason not in workflow.FP_REASONS:
        raise HTTPException(400, "Choose a reason for the false positive.")
    try:
        role = workflow.validate(body.action, f, u.id, u.roles, body.comment)
    except workflow.WorkflowError as e:
        raise HTTPException(409, str(e))
    if body.action == "ra_raise":
        try:
            until = date.fromisoformat(body.until)
        except ValueError:
            raise HTTPException(400, "Choose the date the risk acceptance ends.")
        if not D.now().date() < until <= D.now().date() + timedelta(days=MAX_RISK_DAYS):
            raise HTTPException(400, f"The end date must be in the future, and no more than {MAX_RISK_DAYS} days away.")
        f.extra = {**(f.extra or {}), "ra_until": until.isoformat(), "ra_reason": body.comment.strip()}
    frm, to = f.status, workflow.next_status(body.action, f)
    if body.action == "fp_propose":
        f.fp_reason, f.fp_evidence = body.reason, body.comment
    f.status, f.updated_at = to, D.now()
    db.add(D.Event(finding_id=f.id, user_id=u.id, user_name=u.name, role=role, action=body.action, from_status=frm, to_status=to,
                   comment=body.comment.strip()))
    if to == "dismissed":
        db.add(D.Suppression(application_id=f.application_id, fingerprint=f.fingerprint, code_hash=f.code_hash, finding_id=f.id,
                             title=f.title, reason=f.fp_reason))
    if body.action == "iso_challenge":
        for s in db.query(D.Suppression).filter_by(finding_id=f.id, active=True):
            s.active = False
    D.audit(db, u.username, f"finding_{body.action}", f"#{f.id} {frm} -> {to}")
    db.commit()
    db.refresh(f)
    integrations.emit("finding_signoff", {"finding_id": f.id, "action": body.action, "by": u.username, "role": role, "status": to})
    return finding_out(f, u, full=True)


@app.post("/api/findings/{fid}/comment")
def comment(fid: int, body: dict, u=Depends(current_user), db=Depends(get_db)):
    f = _live(db, u, fid)
    text = (body.get("comment") or "").strip()
    if not text:
        raise HTTPException(400, "Empty comment")
    db.add(D.Event(finding_id=f.id, user_id=u.id, user_name=u.name, role=(u.roles or ["viewer"])[0], action="comment",
                   from_status=f.status, to_status=f.status, comment=text[:4000]))
    db.commit()
    db.refresh(f)
    return finding_out(f, u, full=True)


@app.post("/api/findings/{fid}/ticket")
def ticket(fid: int, body: dict, u=Depends(require("pentester", "tiso", "dev")), db=Depends(get_db)):
    f = _live(db, u, fid)
    system = body.get("system")
    if not integrations.configured().get(system):
        raise HTTPException(400, f"{system} is not configured on this server")
    try:
        ref = integrations.jira_create(f) if system == "jira" else integrations.servicenow_create(f)
    except Exception as e:
        raise HTTPException(502, f"{system} refused the ticket: {e}")
    f.ticket_ref = f"{system}:{ref}"
    D.audit(db, u.username, "ticket_created", f"#{f.id} {f.ticket_ref}")
    db.commit()
    return {"ticket": f.ticket_ref}


@app.get("/api/queue")
def my_queue(u=Depends(current_user), db=Depends(get_db)):
    wanted = {st for a, (frm, role, _, _) in workflow.ACTIONS.items() if role in u.roles and a not in workflow.OPTIONAL for st in frm} - {"dismissed", "risk_accepted"}
    if not wanted:
        return []
    seen = auth.visible_apps(db, u)
    rows = [f for f in db.query(D.Finding).options(selectinload(D.Finding.events)).filter(D.Finding.status.in_(wanted))
            if (seen is None or f.application_id in seen) and not carry.is_copy(f)]
    # "New" findings count only in an application's current scans. Older scans still list theirs, but a newer scan has looked since.
    current = {}
    for aid in {f.application_id for f in rows if f.status == "new"}:
        s = latest_scan(db, aid)
        current[aid] = set(with_manual(db, s)) if s else set()
    rows = [f for f in rows if f.status != "new" or f.scan_id in current[f.application_id]]
    order = {s: i for i, s in enumerate(report.SEVS)}
    # security testers see "new" items as the bulk of their queue; show actionable non-new items first
    rows.sort(key=lambda f: (f.status == "new", (sla.clock(f) or {}).get("state") != "overdue", order[f.severity], f.id))
    return [finding_out(f) for f in rows[:500]]


@app.get("/api/suppressions")
def suppressions(u=Depends(current_user), db=Depends(get_db)):
    seen = auth.visible_apps(db, u)
    return [{"id": s.id, "application_id": s.application_id, "title": s.title, "reason": s.reason, "active": s.active,
             "finding_id": s.finding_id, "created_at": s.created_at} for s in db.query(D.Suppression).order_by(D.Suppression.id.desc())
            if seen is None or s.application_id in seen]


# ---------------- dashboard ----------------
@app.get("/api/dashboard")
def dashboard(application_id: int | None = None, u=Depends(current_user), db=Depends(get_db)):
    if application_id:
        auth.check_app(db, u, application_id)
    seen = auth.visible_apps(db, u)
    apps = [a for a in db.query(D.Application) if (seen is None or a.id in seen) and application_id in (None, 0, a.id)]
    latest = current_scans(db, u, application_id)
    ids = [i for s in latest for i in with_manual(db, s)]
    fs = db.query(D.Finding).options(selectinload(D.Finding.events)).filter(D.Finding.scan_id.in_(ids)).all() if ids else []
    clocks = [(f, c) for f in fs if (c := sla.clock(f))]
    judged = [c["fix"]["met"] for _, c in clocks if c["fix"] and c["fix"]["met"] is not None]
    live = [f for f in fs if f.status in workflow.OPEN_STATUSES]  # fixed and dismissed ones are counted on their own
    sev = Counter(f.severity for f in live)
    area = defaultdict(lambda: {s: 0 for s in report.SEVS})
    for f in live:
        area[f.area][f.severity] += 1
    status = Counter(f.status for f in fs)
    projects = defaultdict(lambda: {"risk": 0, **{s: 0 for s in report.SEVS}})
    for f in live:
        projects[f.project]["risk"] += report.W[f.severity]
        projects[f.project][f.severity] += 1
    trend = []
    for s in db.query(D.Scan).filter(D.Scan.status == "done", D.Scan.kind.notin_(SIDE), D.Scan.application_id.in_([a.id for a in apps])).order_by(D.Scan.id).all()[-12:]:
        trend.append({"scan": s.id, "app": s.application.name, "at": s.finished_at, **s.summary.get("counts", {})})
    lic = licence.status()
    return {
        "severity": {s: sev.get(s, 0) for s in report.SEVS},
        "areas": [{"area": k, **v} for k, v in sorted(area.items(), key=lambda x: -sum(report.W[s] * n for s, n in x[1].items()))],
        "status": {k: status.get(k, 0) for k in workflow.STATUS_LABEL},
        "status_labels": workflow.STATUS_LABEL,
        "projects": sorted([{"project": k, **v} for k, v in projects.items()], key=lambda x: -x["risk"])[:10],
        "trend": trend, "raised": len(fs), "dismissed": status.get("dismissed", 0), "closed": status.get("closed", 0),
        "open": len(live), "not_seen": sum(1 for f in live if (f.extra or {}).get("not_seen")), "at": D.now(),
        "choices": [{"id": a.id, "name": a.name} for a in db.query(D.Application).order_by(D.Application.name) if seen is None or a.id in seen],
        "sla": {"overdue": sum(c["state"] == "overdue" for _, c in clocks), "due_soon": sum(c["state"] == "due_soon" for _, c in clocks),
                "overdue_by_severity": {s: sum(f.severity == s and c["state"] == "overdue" for f, c in clocks) for s in report.SEVS},
                "fixed_on_time": sum(judged), "fixed_total": len(judged), "risk_accepted": status.get("risk_accepted", 0)},
        "running": [{"id": s.id, "application": s.application.name} for s in db.query(D.Scan).filter(D.Scan.status.notin_(("done", "failed")), D.Scan.application_id.in_([a.id for a in apps]))],
        "applications": len(apps), "latest_scans": [{**scan_out(s), "open": app_out(db, s.application)["open"]} for s in latest], "licence": lic,
    }


# ---------------- reports & exports ----------------
def _scan_bundle(db, u, sid):
    s = _scan(db, u, sid)
    fs = db.query(D.Finding).options(selectinload(D.Finding.events)).filter(D.Finding.scan_id.in_(with_manual(db, s))).all()
    evs = db.query(D.Event).filter(D.Event.finding_id.in_([f.id for f in fs])).order_by(D.Event.at).all() if fs else []
    return s, fs, evs


@app.get("/api/scans/{sid}/report", response_class=HTMLResponse)
def scan_report(sid: int, u=Depends(current_user), db=Depends(get_db)):
    s, fs, evs = _scan_bundle(db, u, sid)
    D.audit(db, u.username, "report_generated", f"scan {sid}")
    db.commit()
    return report.render_report(s.application, s, fs, s.summary.get("suppressed", []), evs, web_tests(db, s.application_id))


@app.get("/api/reports/cto", response_class=HTMLResponse)
def cto_report(application_id: int | None = None, u=Depends(current_user), db=Depends(get_db)):
    """Every application this person may see, or one of them, as it stands now."""
    if application_id:
        auth.check_app(db, u, application_id)
    rows = []
    for s in current_scans(db, u, application_id):
        ids = with_manual(db, s)
        scans = db.query(D.Scan).filter(D.Scan.id.in_(ids)).all()
        rows.append({"app": s.application, "kinds": {x.kind for x in scans}, "checks": {c for x in scans if x.kind not in SIDE for c in x.checks}, "sample": s.kind == "sample",
                     "findings": db.query(D.Finding).options(selectinload(D.Finding.events)).filter(D.Finding.scan_id.in_(ids)).all(),
                     "web": web_tests(db, s.application_id), "risk": triage.result(s.application.triage), "scanned": s.finished_at})
    if not rows:
        raise HTTPException(404, "There is no finished scan to report on yet")
    scope = rows[0]["app"].name if application_id else "All applications"
    D.audit(db, u.username, "report_generated", f"CTO report: {scope}")
    db.commit()
    return cto.render(rows, scope)


@app.get("/api/scans/{sid}/board", response_class=HTMLResponse)
def board(sid: int, u=Depends(current_user), db=Depends(get_db)):
    s, fs, _ = _scan_bundle(db, u, sid)
    return report.render_board(s.application, s, fs)


@app.get("/api/scans/{sid}/sbom")
def sbom(sid: int, u=Depends(current_user), db=Depends(get_db)):
    s = _scan(db, u, sid)
    return JSONResponse(s.sbom or {}, headers={"Content-Disposition": f'attachment; filename="sbom-scan-{sid}.cdx.json"'})


@app.get("/api/scans/{sid}/sarif")
def sarif(sid: int, u=Depends(current_user), db=Depends(get_db)):
    s, fs, _ = _scan_bundle(db, u, sid)
    projs = defaultdict(list)
    for f in fs:
        if f.status != "dismissed":
            projs[f.project].append(f)
    res = {"root": s.target, "projects": [type("P", (), {"path": s.target, "findings": v}) for v in projs.values()]}
    return JSONResponse(to_sarif(res), headers={"Content-Disposition": f'attachment; filename="paysec-scan-{sid}.sarif"'})


@app.get("/api/scans/{sid}/export.csv")
def export_csv(sid: int, u=Depends(current_user), db=Depends(get_db)):
    _, fs, _ = _scan_bundle(db, u, sid)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "severity", "area", "project", "title", "file", "line", "status", "fix", "fingerprint", "ticket", "deadline_for", "due", "deadline_state"])
    for f in fs:
        c = sla.clock(f) or {}
        w.writerow([f.id, f.severity, f.area, f.project, f.title, f.file, f.line, f.status, f.fix, f.fingerprint, f.ticket_ref,
                    c.get("stage", ""), c.get("due", ""), c.get("state", "")])
    return Response(buf.getvalue(), media_type="text/csv", headers={"Content-Disposition": f'attachment; filename="paysec-scan-{sid}.csv"'})


# ---------------- admin ----------------
class UserIn(BaseModel):
    username: str
    name: str
    email: str = ""
    roles: list[str]
    password: str = ""


@app.get("/api/users")
def users(u=Depends(require("admin")), db=Depends(get_db)):
    return [user_out(x) for x in db.query(D.User).order_by(D.User.username)]


def _check_roles(roles: list[str]) -> list[str]:
    roles = list(dict.fromkeys(roles))
    if not roles or any(r not in workflow.ROLES for r in roles):
        raise HTTPException(400, "Choose at least one role.")
    if "admin" in roles and set(roles) - {"admin", "viewer"}:
        raise HTTPException(400, "An Admin can't also have a review role. Whoever manages accounts must not sign findings off.")
    return roles


def _check_password(pw: str):
    if len(pw) < 12:
        raise HTTPException(400, "Passwords need at least 12 characters")


def _end_sessions(db, uid: int, keep: str = ""):
    db.query(D.SessionToken).filter(D.SessionToken.user_id == uid, D.SessionToken.token != keep).delete(synchronize_session=False)


def _keep_an_admin(db, x: D.User, me: D.User, what: str):
    if x.id == me.id:
        raise HTTPException(400, f"You can't {what} yourself. Ask another Admin.")
    if "admin" in x.roles and not any("admin" in o.roles for o in db.query(D.User).filter(D.User.active.is_(True), D.User.id != x.id)):
        raise HTTPException(400, "This is the last Admin. Add another one first.")


@app.post("/api/users")
def create_user(body: UserIn, u=Depends(require("admin")), db=Depends(get_db)):
    roles, username = _check_roles(body.roles), body.username.strip().lower()
    if not re.fullmatch(r"[a-z0-9][a-z0-9._@+-]{1,99}", username):
        raise HTTPException(400, "Use letters, numbers, dots, dashes or an email address for the username.")
    if db.query(D.User).filter_by(username=username).first():
        raise HTTPException(409, "Username taken")
    if body.password:
        _check_password(body.password)
    x = D.User(username=username, name=body.name.strip(), email=body.email.strip().lower(), roles=roles, password_hash=auth.hash_password(body.password) if body.password else "")
    db.add(x)
    D.audit(db, u.username, "user_created", f"{x.username} {roles}")
    db.commit()
    return user_out(x)


class UserChange(BaseModel):
    roles: list[str] | None = None
    active: bool | None = None
    password: str | None = None
    sso_only: bool = False   # no password any more; the next single sign-on with this name or email is joined to the account


@app.patch("/api/users/{uid}")
def update_user(uid: int, body: UserChange, u=Depends(require("admin")), db=Depends(get_db)):
    x = db.get(D.User, uid) or _404()
    if body.roles is not None:
        roles = _check_roles(body.roles)
        if "admin" not in roles:
            if "admin" in x.roles:
                _keep_an_admin(db, x, u, "remove the Admin role from")
        D.audit(db, u.username, "user_roles_changed", f"{x.username} {x.roles} -> {roles}")
        x.roles = roles
    if body.active is not None and body.active != x.active:
        if not body.active:
            _keep_an_admin(db, x, u, "remove access from")
            _end_sessions(db, x.id)
        x.active = body.active
        D.audit(db, u.username, "user_access_given_back" if body.active else "user_access_removed", x.username)
    if body.password is not None:
        _check_password(body.password)
        x.password_hash = auth.hash_password(body.password)
        _end_sessions(db, x.id)
        D.audit(db, u.username, "user_password_reset", x.username)
    elif body.sso_only:
        if not sso.providers():
            raise HTTPException(400, "Single sign-on is not set up yet.")
        if x.id == u.id:
            raise HTTPException(400, "You can't do this to yourself, because you could be locked out. Ask another Admin.")
        x.password_hash, x.sso_subject = "", ""
        _end_sessions(db, x.id)
        D.audit(db, u.username, "user_switched_to_sso", x.username)
    db.commit()
    return user_out(x)


@app.delete("/api/users/{uid}")
def delete_user(uid: int, u=Depends(require("admin")), db=Depends(get_db)):
    """Only for accounts that never did anything, such as one added by mistake. Anyone who scanned or signed something stays on record."""
    x = db.get(D.User, uid) or _404()
    _keep_an_admin(db, x, u, "delete")
    if (db.query(D.Event).filter_by(user_id=uid).first() or db.query(D.Scan).filter_by(started_by=uid).first()
            or db.query(D.WebTest).filter_by(tester=x.name).first()):
        raise HTTPException(409, f"{x.name} has scans or sign-offs on record, so the account can't be deleted. Remove access instead: they can't sign in, and the history stays.")
    _end_sessions(db, uid)
    db.query(D.AppAccess).filter_by(user_id=uid).delete(synchronize_session=False)
    db.delete(x)
    D.audit(db, u.username, "user_deleted", f"{x.username} {x.roles}")
    db.commit()
    return {"ok": True}


class PasswordIn(BaseModel):
    current: str
    new: str


@app.post("/api/me/password")
def change_my_password(body: PasswordIn, request: Request, u=Depends(current_user), db=Depends(get_db)):
    if DEMO:
        raise HTTPException(400, "This is the demo. Everyone's password is the same here, so it can't be changed.")
    x = db.get(D.User, u.id)
    if not x.password_hash:
        raise HTTPException(400, "You sign in with your company account, so change your password there.")
    if not auth.verify_password(body.current, x.password_hash):
        D.audit(db, x.username, "password_change_failed")
        db.commit()
        raise HTTPException(400, "The current password is wrong.")
    _check_password(body.new)
    if body.new == body.current:
        raise HTTPException(400, "Choose a different password.")
    x.password_hash = auth.hash_password(body.new)
    _end_sessions(db, x.id, keep=request.cookies.get("paysec_session", ""))
    D.audit(db, x.username, "password_changed")
    db.commit()
    return {"ok": True}


@app.get("/api/settings")
def settings(u=Depends(current_user)):
    return {"version": VERSION, "weakness_list": {k: sca.advisories()[k] for k in ("as_of", "count", "source")}, "licence": licence.status(), "integrations": integrations.configured(),
            "sso": [{"name": p["name"], "issuer": p["issuer"], "note": ("Roles come from groups" if k == "oidc" and sso.group_roles() else "Roles are set here by an Admin")} for k, p in sso.providers().items()],
            "sandbox": bool(runner.SANDBOX), "git_token": bool(os.environ.get("PAYSEC_GIT_TOKEN")), "scan_roots": runner.SCAN_ROOTS, "database": D.engine.url.get_backend_name(),
            "engines": external.available(), "roles": workflow.ROLES, "fp_reasons": workflow.FP_REASONS, "checks": ALL_CHECKS, "demo": DEMO,
            "ip_days": D.IP_DAYS, "areas": areas.as_dicts(), "sla": sla.policy(), "max_risk_days": MAX_RISK_DAYS}


@app.get("/api/audit")
def audit_log(u=Depends(require("tiso", "iso", "itao", "ciso", "admin")), db=Depends(get_db)):
    D.forget_old_ips(db)
    return [{"at": a.at, "user": a.user, "action": a.action, "detail": a.detail, "ip": a.ip}
            for a in db.query(D.AuditLog).order_by(D.AuditLog.id.desc()).limit(500)]


@app.get("/api/health")
def health():
    return {"ok": True, "version": VERSION}


# ---------------- front-end ----------------
STATIC = Path(os.environ.get("PAYSEC_STATIC", Path(__file__).parent / "static"))
if STATIC.exists():
    app.mount("/assets", StaticFiles(directory=STATIC / "assets"), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    def spa(path: str):
        if path.startswith("api/"):
            raise HTTPException(404)
        p = STATIC / path
        if path and p.is_file() and STATIC in p.resolve().parents:
            return FileResponse(p)
        return FileResponse(STATIC / "index.html")
