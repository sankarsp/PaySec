"""Single sign-on, against a stand-in sign-in service that signs real tokens."""
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from test_product import TestClient, app, login
from paysec import auth, sso

KEY, OTHER = (rsa.generate_private_key(public_exponent=65537, key_size=2048) for _ in range(2))


class Service:
    """Answers like Entra ID, Okta or Google. `token` and `info` are what it says about the person."""
    def __init__(self):
        me = self

        class H(BaseHTTPRequestHandler):
            def send(self, body, status=200):
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(body).encode())

            def do_GET(self):
                if self.path.endswith("openid-configuration"):
                    self.send({"issuer": me.says_issuer or me.url, "authorization_endpoint": me.url + "/authorize", "token_endpoint": me.url + "/token", "jwks_uri": me.url + "/keys", "userinfo_endpoint": me.url + "/me"})
                elif self.path == "/keys":
                    self.send({"keys": [{**json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(KEY.public_key())), "kid": "k1", "use": "sig"}]})
                else:
                    self.send(me.info)

            def do_POST(self):
                me.form = {k: v[0] for k, v in parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode()).items()}
                if me.fail:
                    return self.send({"error": "invalid_client", "error_description": "secret s3cret is wrong"}, 401)
                c = {"iss": me.url, "aud": "app-1", "iat": int(time.time()), "exp": int(time.time()) + 300, "nonce": me.nonce, **me.token}
                self.send({"access_token": "a", "id_token": jwt.encode({k: v for k, v in c.items() if v is not None}, me.key, algorithm=me.alg, headers={"kid": "k1"})})

            def log_message(self, *a):
                pass
        self.http = HTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.http.server_port}"
        self.key, self.alg, self.fail, self.says_issuer, self.token, self.info, self.nonce, self.form = KEY, "RS256", False, "", {}, {}, "", {}
        threading.Thread(target=self.http.serve_forever, daemon=True).start()

    def sign_in(self, c, key="oidc", **token):
        self.token = token
        c.cookies.delete("paysec_session")
        r = c.get(f"/api/auth/{key}/login", follow_redirects=False)
        if r.headers["location"].startswith("/"):
            return r.headers["location"]  # refused before the browser was sent away
        q = {k: v[0] for k, v in parse_qs(urlsplit(r.headers["location"]).query).items()}
        self.nonce, self.asked = q.get("nonce", ""), q
        return c.get(f"/api/auth/{key}/callback", params={"code": "c", "state": q.get("state", "")}, follow_redirects=False).headers["location"]


@pytest.fixture
def svc(monkeypatch):
    s = Service()
    for k, v in {"OIDC_ISSUER": s.url, "OIDC_CLIENT_ID": "app-1", "OIDC_CLIENT_SECRET": "s3cret", "OIDC_REDIRECT_URI": "http://testserver/api/auth/oidc/callback", "OIDC_NAME": "Company sign-in",
                 "OIDC_GROUP_ROLES": "g-tiso=tiso,g-dev=dev,g-admin=admin,g-bad=king", "GOOGLE_CLIENT_ID": "app-1", "GOOGLE_CLIENT_SECRET": "g", "GOOGLE_REDIRECT_URI": "http://testserver/api/auth/google/callback"}.items():
        monkeypatch.setenv("PAYSEC_" + k, v)
    monkeypatch.setattr(sso, "GOOGLE", s.url)
    yield s
    s.http.shutdown()


def me(c):
    return c.get("/api/me").json()


def test_microsoft_style_groups_in_the_token_give_the_role(svc):
    with TestClient(app) as c:
        svc.info = {"sub": "ms-1", "name": "Tia Zed"}  # what Microsoft's user-info page sends: no groups
        assert svc.sign_in(c, sub="ms-1", name="Tia Zed", preferred_username="Tia@Bank.test", groups=["g-tiso", "other"]) == "/"
        assert me(c)["roles"] == ["tiso"] and me(c)["username"] == "tia@bank.test"
        assert svc.asked["code_challenge_method"] == "S256" and svc.form["code_verifier"] and "verifier" not in svc.asked
        svc.sign_in(c, sub="ms-1", name="Tia Zed", preferred_username="tia@bank.test", groups=["g-dev"])
        assert me(c)["roles"] == ["dev"]  # moved to another group
        svc.sign_in(c, sub="ms-1", name="Tia Zed", preferred_username="tia@bank.test", groups=["g-admin", "g-tiso"])
        assert me(c)["roles"] == ["tiso"]
        svc.sign_in(c, sub="ms-1", name="Tia Zed", preferred_username="tia@bank.test", groups=["g-bad"])
        assert me(c)["roles"] == ["viewer"]
        assert "many_groups" in svc.sign_in(c, sub="ms-1", preferred_username="tia@bank.test", _claim_names={"groups": "src1"})
        login(c, "admin")
        assert "sso_admin_role_ignored" in c.get("/api/audit").text
    assert auth.keep_duties_apart(["admin", "viewer"]) == ["admin", "viewer"] and auth.keep_duties_apart(["dev", "iso"]) == ["dev", "iso"]


def test_groups_on_the_user_info_page_still_work(svc, monkeypatch):
    with TestClient(app) as c:
        svc.info = {"sub": "ok-1", "preferred_username": "omar.zed", "name": "Omar Zed", "groups": ["g-dev"]}
        assert svc.sign_in(c, sub="ok-1") == "/" and me(c)["roles"] == ["dev"] and me(c)["name"] == "Omar Zed"
        svc.info = {**svc.info, "sub": "somebody-else", "groups": ["g-tiso"]}
        svc.sign_in(c, sub="ok-1", preferred_username="omar.zed")
        assert me(c)["roles"] == ["viewer"]  # details about another person are not used
        monkeypatch.setenv("PAYSEC_OIDC_GROUP_ROLES", "")  # no groups mapped: an Admin sets roles in PaySec
        login(c, "admin")
        uid = next(x["id"] for x in c.get("/api/users").json() if x["username"] == "omar.zed")
        c.patch(f"/api/users/{uid}", json={"roles": ["itao"]})
        svc.sign_in(c, sub="ok-1", preferred_username="omar.zed")
        assert me(c)["roles"] == ["itao"]


@pytest.mark.parametrize("bad", ["key", "aud", "iss", "exp", "nonce", "alg", "issuer"])
def test_a_token_that_cannot_be_trusted_is_refused(svc, bad):
    token = {"aud": {"aud": "another-app"}, "iss": {"iss": "https://evil.example"}, "exp": {"exp": int(time.time()) - 600}, "nonce": {"nonce": "old"}}.get(bad, {})
    if bad == "key":
        svc.key = OTHER
    if bad == "alg":
        svc.key, svc.alg = "x" * 40, "HS256"
    if bad == "issuer":
        svc.says_issuer = "https://login.microsoftonline.com/{tenantid}/v2.0"
    with TestClient(app) as c:
        assert svc.sign_in(c, sub="bad-1", preferred_username="zed-bad", groups=["g-admin"], **token) in ("/?signin=token", "/?signin=provider")
        assert c.get("/api/me").status_code == 401


def test_the_answer_must_belong_to_this_browser(svc):
    with TestClient(app) as c:
        go = lambda key="oidc", **q: c.get(f"/api/auth/{key}/callback", params=q, follow_redirects=False).headers["location"]
        assert go(code="c", state="") == "/?signin=address" and go(code="c", state="é") == "/?signin=address"
        st = parse_qs(urlsplit(c.get("/api/auth/oidc/login", follow_redirects=False).headers["location"]).query)["state"][0]
        assert go("google", code="c", state=st) == "/?signin=address"  # started with the company, answered as Google
        st = parse_qs(urlsplit(c.get("/api/auth/oidc/login", follow_redirects=False).headers["location"]).query)["state"][0]
        assert go(error="access_denied", state=st) == "/?signin=cancelled"
        svc.fail = True
        assert svc.sign_in(c, sub="x") == "/?signin=provider"
        login(c, "admin")
        log = c.get("/api/audit").text
        assert "invalid_client" in log and "s3cret" not in log
        assert c.get("/api/auth/nope/login").status_code == 404


def test_google_lets_in_only_people_who_were_added(svc, monkeypatch):
    g = {"sub": "111", "email": "Gita@Zed.test", "email_verified": True, "hd": "zed.test", "name": "Gita"}
    with TestClient(app) as c:
        go = lambda **x: svc.sign_in(c, "google", **{**g, **x})
        assert go() == "/?signin=not_added"  # a stranger does not even get an account
        login(c, "admin")
        assert "gita" not in c.get("/api/users").text.lower()
        uid = c.post("/api/users", json={"username": "gita", "name": "Gita Zed", "email": " gita@zed.test ", "roles": ["ciso"]}).json()["id"]
        assert go(email_verified=False) == "/?signin=not_added" and go(hd=None) == "/?signin=not_added"  # Google does not vouch for these
        assert go(groups=["g-admin"], roles=["admin"]) == "/"
        assert me(c)["roles"] == ["ciso"] and me(c)["signs_in"] == "Google" and svc.asked["prompt"] == "select_account"
        assert go(email="new@zed.test") == "/" and me(c)["username"] == "gita"       # changed her address, still the same person
        assert go(sub="222") == "/?signin=other_account"                             # the old address given to somebody new
        monkeypatch.setenv("PAYSEC_GOOGLE_DOMAIN", "bank.test, other.test")
        assert go() == "/?signin=domain"
        monkeypatch.setenv("PAYSEC_GOOGLE_DOMAIN", "zed.test")
        assert go() == "/" and svc.asked["hd"] == "zed.test"
        login(c, "admin")
        c.patch(f"/api/users/{uid}", json={"active": False})
        assert go() == "/?signin=removed" and c.get("/api/me").status_code == 401


def test_a_password_account_is_never_handed_over(svc):
    with TestClient(app) as c:
        login(c, "admin")
        uid = c.post("/api/users", json={"username": "zed-pw", "name": "Zed Pw", "roles": ["dev"], "password": "a-long-password-1"}).json()["id"]
        who = {"sub": "pw-1", "preferred_username": "zed-pw", "groups": ["g-tiso"]}
        assert svc.sign_in(c, **who) == "/?signin=other_account"
        login(c, "admin")
        assert c.patch(f"/api/users/{me(c)['id']}", json={"sso_only": True}).status_code == 400  # not yourself
        assert c.patch(f"/api/users/{uid}", json={"sso_only": True}).json()["signs_in"] == "Single sign-on"
        assert svc.sign_in(c, **who) == "/" and me(c)["id"] == uid and me(c)["roles"] == ["tiso"]
        assert c.post("/api/auth/login", json={"username": "zed-pw", "password": "a-long-password-1"}).status_code == 401
        assert svc.sign_in(c, **{**who, "sub": "pw-2"}) == "/?signin=other_account"
        assert svc.sign_in(c, **who) == "/" and [x["key"] for x in c.get("/api/auth/config").json()["sso"]] == ["oidc", "google"]
