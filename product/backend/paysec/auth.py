"""Local accounts, sessions and who may do what. Single sign-on is in sso.py."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
from datetime import timedelta

from fastapi import Depends, HTTPException, Request

from . import db as D

SESSION_HOURS = int(os.environ.get("PAYSEC_SESSION_HOURS", "10"))


def hash_password(pw: str) -> str:
    salt = os.urandom(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=2**14, r=8, p=1)
    return "scrypt$" + base64.b64encode(salt).decode() + "$" + base64.b64encode(h).decode()


def verify_password(pw: str, stored: str) -> bool:
    try:
        _, s, h = stored.split("$")
        calc = hashlib.scrypt(pw.encode(), salt=base64.b64decode(s), n=2**14, r=8, p=1)
        return hmac.compare_digest(calc, base64.b64decode(h))
    except Exception:
        return False


def new_session(db, user: D.User) -> str:
    tok = secrets.token_urlsafe(32)
    db.add(D.SessionToken(token=tok, user_id=user.id, expires_at=D.now() + timedelta(hours=SESSION_HOURS)))
    db.commit()
    return tok


def get_db():
    s = D.SessionLocal()
    try:
        yield s
    finally:
        s.close()


def current_user(request: Request, db=Depends(get_db)) -> D.User:
    tok = request.cookies.get("paysec_session") or request.headers.get("Authorization", "").removeprefix("Bearer ").strip()
    if not tok:
        raise HTTPException(401, "Sign in required")
    st = db.get(D.SessionToken, tok)
    if not st:
        raise HTTPException(401, "Session expired")
    exp = st.expires_at if st.expires_at.tzinfo else st.expires_at.replace(tzinfo=D.now().tzinfo)
    if exp < D.now():
        raise HTTPException(401, "Session expired")
    u = db.get(D.User, st.user_id)
    if not u or not u.active:
        raise HTTPException(401, "Account disabled")
    return u


# These roles look across every application. Everyone else sees only the applications they were given.
OVERSIGHT = {"tiso", "itao", "ciso", "iso"}


def visible_apps(db, u: D.User) -> set[int] | None:
    """Application ids this person may see. None means all of them."""
    if OVERSIGHT & set(u.roles or []):
        return None
    return {i for (i,) in db.query(D.AppAccess.application_id).filter_by(user_id=u.id)}


def check_app(db, u: D.User, application_id: int):
    """Same answer whether the application doesn't exist or isn't theirs, so ids can't be probed."""
    seen = visible_apps(db, u)
    if (seen is not None and application_id not in seen) or not db.get(D.Application, application_id):
        raise HTTPException(404, "Not found")


def require(*roles):
    """Admin gets no shortcut: administrators manage accounts and access, not reviews."""
    def dep(u: D.User = Depends(current_user)):
        if any(r in u.roles for r in roles):
            return u
        raise HTTPException(403, "Your role can't do this")
    return dep


def keep_duties_apart(roles: list[str]) -> list[str]:
    """Someone in both an Admin and a review group gets the review roles only. Accounts and sign-offs must stay with different people."""
    review = [r for r in roles if r not in ("admin", "viewer")]
    return [r for r in roles if r != "admin"] if "admin" in roles and review else roles
