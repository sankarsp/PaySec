"""Local accounts and single sign-on (OpenID Connect: Entra ID, Okta, Ping, Keycloak and others)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
from datetime import timedelta
from urllib.parse import urlencode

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


# ---------------- OIDC single sign-on ----------------
OIDC = {
    "issuer": os.environ.get("PAYSEC_OIDC_ISSUER", ""),          # e.g. https://login.microsoftonline.com/<tenant>/v2.0
    "client_id": os.environ.get("PAYSEC_OIDC_CLIENT_ID", ""),
    "client_secret": os.environ.get("PAYSEC_OIDC_CLIENT_SECRET", ""),
    "redirect_uri": os.environ.get("PAYSEC_OIDC_REDIRECT_URI", ""),  # https://paysec.bank.internal/api/auth/oidc/callback
    "name": os.environ.get("PAYSEC_OIDC_NAME", "Single sign-on"),
}
# Map IdP group names (or IDs) to PaySec roles: "PaySec-Testers=pentester,PaySec-TISO=tiso"
GROUP_ROLE_MAP = dict(x.split("=", 1) for x in os.environ.get("PAYSEC_OIDC_GROUP_ROLES", "").split(",") if "=" in x)


def oidc_enabled() -> bool:
    return bool(OIDC["issuer"] and OIDC["client_id"] and OIDC["redirect_uri"])


def _discovery():
    import httpx
    return httpx.get(OIDC["issuer"].rstrip("/") + "/.well-known/openid-configuration", timeout=10).json()


def oidc_login_url(state: str, nonce: str) -> str:
    d = _discovery()
    q = {"response_type": "code", "client_id": OIDC["client_id"], "redirect_uri": OIDC["redirect_uri"],
         "scope": "openid profile email", "state": state, "nonce": nonce}
    return d["authorization_endpoint"] + "?" + urlencode(q)


def keep_duties_apart(roles: list[str]) -> list[str]:
    """Someone in both an Admin and a review group gets the review roles only. Accounts and sign-offs must stay with different people."""
    review = [r for r in roles if r not in ("admin", "viewer")]
    return [r for r in roles if r != "admin"] if "admin" in roles and review else roles


def oidc_exchange(code: str) -> dict:
    import httpx
    d = _discovery()
    tok = httpx.post(d["token_endpoint"], data={"grant_type": "authorization_code", "code": code,
                     "redirect_uri": OIDC["redirect_uri"], "client_id": OIDC["client_id"],
                     "client_secret": OIDC["client_secret"]}, timeout=15).json()
    if "access_token" not in tok:
        raise HTTPException(401, "Sign-in was not completed by the identity provider")
    # userinfo is fetched over TLS from the IdP with the access token, so claims are trustworthy
    info = httpx.get(d["userinfo_endpoint"], headers={"Authorization": f"Bearer {tok['access_token']}"}, timeout=10).json()
    groups = info.get("groups") or info.get("roles") or []
    roles = sorted({GROUP_ROLE_MAP[g] for g in groups if g in GROUP_ROLE_MAP}) or ["viewer"]
    return {"sub": info["sub"], "name": info.get("name") or info.get("preferred_username") or info["sub"],
            "email": info.get("email", ""), "username": info.get("preferred_username") or info.get("email") or info["sub"], "roles": roles}
