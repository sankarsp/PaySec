"""Single sign-on with OpenID Connect: the company's own sign-in (Entra ID, Okta, Ping, Keycloak and others) and Google.

The company sign-in decides who gets in and, through its groups, what they may do. Google says only who someone is, so
only people an Admin has already added can use it, and their roles stay as set in PaySec.
"""
from __future__ import annotations

import base64
import hashlib
import os
import secrets
from urllib.parse import urlencode, urlsplit

from .workflow import ROLES

E = os.environ.get
GOOGLE = "https://accounts.google.com"
ALGS = ("RS256", "RS384", "RS512", "PS256", "ES256", "ES384")  # signed with the provider's private key. Never "none" or a shared secret.
# Shown on the sign-in page. The address carries the short code only, so nobody can put their own words on the page.
PROBLEMS = {
    "cancelled": "Sign-in was cancelled.",
    "address": "The sign-in could not be matched to this browser. Open PaySec at the same address as the one set up for single sign-on, then try again.",
    "provider": "The sign-in service could not be reached, or did not accept PaySec. Ask an Admin to check the single sign-on settings.",
    "token": "The answer from the sign-in service could not be trusted, so you were not signed in. Try again.",
    "not_added": "This Google account is not on the PaySec list. Ask an Admin to add you with this email address.",
    "domain": "Use your company Google account.",
    "removed": "Your access to PaySec was removed. Ask an Admin.",
    "other_account": "This name already belongs to another PaySec account. Ask an Admin to switch that account to single sign-on.",
    "many_groups": "You are in too many groups for the sign-in service to send them all. IT should send only the groups assigned to PaySec.",
}


class Refused(Exception):
    def __init__(self, code: str, detail: str = ""):
        super().__init__(code)
        self.code, self.detail = code, detail


def providers() -> dict[str, dict]:
    """The sign-ins that are set up. Read each time, so a test or a restart sees the current settings."""
    out = {}
    if E("PAYSEC_OIDC_ISSUER") and E("PAYSEC_OIDC_CLIENT_ID") and E("PAYSEC_OIDC_REDIRECT_URI"):
        out["oidc"] = {"name": E("PAYSEC_OIDC_NAME") or "single sign-on", "issuer": E("PAYSEC_OIDC_ISSUER").strip(), "client_id": E("PAYSEC_OIDC_CLIENT_ID").strip(),
                       "client_secret": E("PAYSEC_OIDC_CLIENT_SECRET", "").strip(), "redirect_uri": E("PAYSEC_OIDC_REDIRECT_URI").strip()}
    if E("PAYSEC_GOOGLE_CLIENT_ID") and E("PAYSEC_GOOGLE_REDIRECT_URI"):
        out["google"] = {"name": "Google", "issuer": GOOGLE, "client_id": E("PAYSEC_GOOGLE_CLIENT_ID").strip(),
                         "client_secret": E("PAYSEC_GOOGLE_CLIENT_SECRET", "").strip(), "redirect_uri": E("PAYSEC_GOOGLE_REDIRECT_URI").strip()}
    return out


def google_domains() -> set[str]:
    return {d.strip().lower().lstrip("@") for d in E("PAYSEC_GOOGLE_DOMAIN", "").split(",") if d.strip()}


def group_roles() -> dict[str, str]:
    """Group name or ID from the company sign-in, and the PaySec role it gives: "PaySec-TISO=tiso,PaySec-CISO=ciso"."""
    return {g.strip(): r.strip() for g, _, r in (x.rpartition("=") for x in E("PAYSEC_OIDC_GROUP_ROLES", "").split(",")) if g.strip() and r.strip() in ROLES}


def _ask(method: str, url: str, **kw) -> dict:
    import httpx
    u = urlsplit(url)
    if u.scheme != "https" and u.hostname not in ("localhost", "127.0.0.1"):
        raise Refused("provider", "The sign-in service must use https")
    try:
        r = httpx.request(method, url, timeout=15, **kw)
        body = r.json()
    except Exception as e:
        raise Refused("provider", type(e).__name__) from None
    if r.status_code >= 400 or not isinstance(body, dict):
        code = body.get("error") if isinstance(body, dict) else ""
        raise Refused("provider", f"{u.hostname} answered {r.status_code} {str(code or '')[:60]}".strip())
    return body


def _discover(p: dict) -> dict:
    d = _ask("GET", p["issuer"].rstrip("/") + "/.well-known/openid-configuration")
    if str(d.get("issuer", "")).rstrip("/") != p["issuer"].rstrip("/"):  # also stops Microsoft's "common" address, which lets any company in
        raise Refused("provider", "The issuer address is not the one the sign-in service gives for itself")
    return d


def start(key: str) -> tuple[str, str]:
    """Where to send the browser, and the value of the short-lived cookie that ties the answer to this browser."""
    p = providers()[key]
    state, nonce, verifier = secrets.token_urlsafe(24), secrets.token_urlsafe(24), secrets.token_urlsafe(48)
    q = {"response_type": "code", "client_id": p["client_id"], "redirect_uri": p["redirect_uri"], "scope": "openid profile email", "state": state, "nonce": nonce,
         "code_challenge": base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode(), "code_challenge_method": "S256"}
    if key == "google":
        q["prompt"] = "select_account"
        if len(google_domains()) == 1:
            q["hd"] = next(iter(google_domains()))  # only a hint to Google. The answer is checked in google_person().
    return _discover(p)["authorization_endpoint"] + "?" + urlencode(q), ".".join((key, state, nonce, verifier))


def _claims(p: dict, d: dict, id_token: str, nonce: str) -> dict:
    """Check the signature, who made the token, who it is for, its time and that it answers this sign-in."""
    import jwt
    try:
        head = jwt.get_unverified_header(id_token)
        keys = [k for k in _ask("GET", d["jwks_uri"]).get("keys", []) if k.get("use", "sig") == "sig" and ("kid" not in head or k.get("kid") == head["kid"])]
        if head.get("alg") not in ALGS or len(keys) != 1:
            raise Refused("token", "No matching signing key")
        alg = head["alg"]
        c = jwt.decode(id_token, jwt.PyJWK(keys[0], algorithm=alg).key, algorithms=[alg], audience=p["client_id"], leeway=60,
                       options={"require": ["exp", "iat", "iss", "aud", "sub"], "verify_iss": False})
    except (jwt.PyJWTError, KeyError, TypeError, ValueError) as e:
        raise Refused("token", type(e).__name__) from None
    allowed = {d["issuer"]} | ({"accounts.google.com"} if p["issuer"] == GOOGLE else set())
    if c["iss"] not in allowed or not secrets.compare_digest(str(c.get("nonce", "")), nonce):
        raise Refused("token", "Wrong issuer or nonce")
    if isinstance(c["aud"], list) and len(c["aud"]) > 1 and c.get("azp") != p["client_id"]:
        raise Refused("token", "Made for another application")
    return c


def finish(key: str, code: str, nonce: str, verifier: str) -> dict:
    """Swap the one-time code for the person's details. Returns what the sign-in service said, already checked."""
    p = providers()[key]
    d = _discover(p)
    tok = _ask("POST", d["token_endpoint"], data={"grant_type": "authorization_code", "code": code, "redirect_uri": p["redirect_uri"],
                                                  "client_id": p["client_id"], "client_secret": p["client_secret"], "code_verifier": verifier})
    if not isinstance(tok.get("id_token"), str):
        raise Refused("token", "No ID token")
    c = _claims(p, d, tok["id_token"], nonce)
    # Microsoft sends groups in the token only. Some others send them, or the username, only on the user-info page.
    if key == "oidc" and not ("preferred_username" in c and ("groups" in c or "roles" in c)) and d.get("userinfo_endpoint") and tok.get("access_token"):
        more = _ask("GET", d["userinfo_endpoint"], headers={"Authorization": f"Bearer {tok['access_token']}"})
        if more.get("sub") == c["sub"]:
            c = {**more, **c}
    return c


def company_person(c: dict) -> dict:
    """roles is None when no groups are mapped: an Admin then sets roles in PaySec."""
    mapped, roles = group_roles(), None
    if mapped:
        if "groups" not in c and ("groups" in (c.get("_claim_names") or {}) or c.get("hasgroups")):
            raise Refused("many_groups")
        as_list = lambda v: [v] if isinstance(v, str) else list(v or [])
        roles = sorted({mapped[g] for g in as_list(c.get("groups")) + as_list(c.get("roles")) if isinstance(g, str) and g in mapped}) or ["viewer"]
    username = str(c.get("preferred_username") or c.get("email") or c["sub"]).strip().lower()[:120]
    return {"sub": c["sub"], "name": str(c.get("name") or username)[:200], "email": str(c.get("email") or "")[:200], "username": username, "roles": roles}


def google_person(c: dict) -> dict:
    """Google vouches for an address only if it is a Gmail one or belongs to a Google Workspace company (hd)."""
    email, hd = str(c.get("email") or "").strip().lower(), str(c.get("hd") or "").lower()
    if c.get("email_verified") not in (True, "true") or not email or not (hd or email.endswith("@gmail.com")):
        raise Refused("not_added", "Google does not vouch for this address")
    if google_domains() and hd not in google_domains():
        raise Refused("domain", email)
    return {"sub": "google:" + c["sub"], "name": str(c.get("name") or email)[:200], "email": email}
