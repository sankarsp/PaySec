"""An Admin adds, changes and removes people. History is never lost, and nobody can lock everyone out."""
from test_product import TestClient, app, login, wait_scan
from paysec import api, auth, db as D

PW, PW2 = "Long-enough-" + "pass-1", "Another-good-" + "pass-2"


def add(c, username, roles, pw=PW):
    return c.post("/api/users", json={"username": username, "name": username.title(), "roles": roles, "password": pw})


def sign_in(c, username, pw):
    return c.post("/api/auth/login", json={"username": username, "password": pw}).status_code


def test_add_change_remove_and_delete():
    with TestClient(app) as c, TestClient(app) as other:
        login(c, "admin")
        assert add(c, "zed-mix", ["admin", "tiso"]).status_code == 400 and add(c, "zed-none", []).status_code == 400 and add(c, "zed space", ["dev"]).status_code == 400
        assert add(c, "zed-short", ["dev"], "short").status_code == 400
        p = add(c, "Zed-Ann", ["dev"]).json()
        assert p["username"] == "zed-ann" and add(c, "zed-ann", ["dev"]).status_code == 409 and sign_in(other, "zed-ann", PW) == 200
        url = f"/api/users/{p['id']}"
        assert c.patch(url, json={"roles": ["pentester", "dev"]}).json()["roles"] == ["pentester", "dev"] and c.patch(url, json={"roles": ["admin", "iso"]}).status_code == 400
        assert other.get("/api/me").status_code == 200
        assert c.patch(url, json={"active": False}).json()["active"] is False
        assert other.get("/api/me").status_code == 401 and sign_in(other, "zed-ann", PW) == 401  # signed out at once
        c.patch(url, json={"active": True})
        assert other.get("/api/me").status_code == 401 and sign_in(other, "zed-ann", PW) == 200  # the old session does not come back
        assert c.patch(url, json={"password": "short"}).status_code == 400 and c.patch(url, json={"password": PW2}).status_code == 200
        assert other.get("/api/me").status_code == 401 and sign_in(other, "zed-ann", PW) == 401 and sign_in(other, "zed-ann", PW2) == 200
        assert PW2 not in c.get("/api/audit").text and "user_password_reset" in c.get("/api/audit").text
        assert other.delete(url).status_code == 403 and other.patch(url, json={"roles": ["admin"]}).status_code == 403  # only an Admin
        assert c.delete(url).status_code == 200 and sign_in(other, "zed-ann", PW2) == 401 and c.delete(url).status_code == 404


def test_people_with_history_are_kept():
    with TestClient(app) as c:
        login(c, "admin")
        p = add(c, "zed-tester", ["pentester"]).json()
        sign_in(c, "zed-tester", PW)
        aid = c.post("/api/applications", json={"name": "Zed People App"}).json()["id"]
        wait_scan(c, c.post("/api/scans", json={"application_id": aid, "kind": "sample", "authorised_by": "SP Sankar", "authorisation_ref": "T-1", "confirm_authorised": True}).json()["id"])
        login(c, "admin")
        r = c.delete(f"/api/users/{p['id']}")
        assert r.status_code == 409 and "Remove access instead" in r.json()["detail"] and c.patch(f"/api/users/{p['id']}", json={"active": False}).status_code == 200


def test_nobody_can_lock_everyone_out():
    with TestClient(app) as c:
        login(c, "admin")
        me = c.get("/api/me").json()
        for r in (c.delete(f"/api/users/{me['id']}"), c.patch(f"/api/users/{me['id']}", json={"active": False}), c.patch(f"/api/users/{me['id']}", json={"roles": ["dev"]})):
            assert r.status_code == 400 and "yourself" in r.json()["detail"]
        p = add(c, "zed-admin", ["admin"]).json()
        with D.SessionLocal() as db:  # the other Admin's access goes away while still signed in
            x = db.get(D.User, me["id"])
            class Me: id = p["id"]
            y = db.get(D.User, p["id"])
            y.active = False
            db.flush()
            try:
                api._keep_an_admin(db, x, Me, "delete")
                raise AssertionError("the last Admin could be deleted")
            except api.HTTPException as e:
                assert "last Admin" in e.detail
            db.rollback()
        assert c.delete(f"/api/users/{p['id']}").status_code == 200


def test_change_my_own_password(monkeypatch):
    with TestClient(app) as c, TestClient(app) as phone:
        login(c, "admin")
        pid = add(c, "zed-own", ["dev"]).json()["id"]
        body = {"current": PW, "new": PW2}
        sign_in(c, "zed-own", PW), sign_in(phone, "zed-own", PW)
        assert c.post("/api/me/password", json=body).status_code == 400  # not in the demo
        monkeypatch.setattr(api, "DEMO", False)
        assert c.post("/api/me/password", json={**body, "current": "wrong"}).status_code == 400 and c.post("/api/me/password", json={**body, "new": "short"}).status_code == 400
        assert c.post("/api/me/password", json=body).status_code == 200
        assert c.get("/api/me").status_code == 200 and phone.get("/api/me").status_code == 401  # this one stays signed in, others don't
        assert sign_in(phone, "zed-own", PW) == 401 and sign_in(phone, "zed-own", PW2) == 200
        monkeypatch.undo()
        login(c, "admin")
        assert c.delete(f"/api/users/{pid}").status_code == 200


def test_new_people_are_on_the_demo_home_page_and_removed_ones_are_not(monkeypatch):
    with TestClient(app) as c:
        names = lambda: [x["username"] for x in c.get("/api/auth/config").json()["demo_users"]]
        login(c, "admin")
        pid = add(c, "zed-home", ["ciso", "viewer"]).json()["id"]
        assert names()[0] == "sree" and "zed-home" in names() and c.post("/api/auth/demo-switch", json={"username": "zed-home"}).status_code == 200
        login(c, "admin")
        c.patch(f"/api/users/{pid}", json={"active": False})
        assert "zed-home" not in names() and c.post("/api/auth/demo-switch", json={"username": "zed-home"}).status_code == 400
        monkeypatch.setattr(api, "DEMO", False)
        assert names() == []  # a real installation never shows who has an account
        monkeypatch.undo()
        assert c.delete(f"/api/users/{pid}").status_code == 200


def test_single_sign_on_cannot_give_admin_and_review_together(monkeypatch):
    who = {"sub": "zed-sso-1", "name": "Zed Sso", "email": "", "username": "zed-sso", "roles": ["admin", "tiso"]}
    monkeypatch.setattr(auth, "oidc_exchange", lambda code: dict(who))
    with TestClient(app) as c:
        def arrive():
            c.cookies.set("paysec_oidc_state", "s")
            c.get("/api/auth/oidc/callback?code=x&state=s", follow_redirects=False)
            return c.get("/api/me").json()["roles"]
        assert arrive() == ["tiso"] and "sso_admin_role_ignored" in c.get("/api/audit").text
        who["roles"] = ["admin"]
        assert arrive() == ["admin"]
    assert auth.keep_duties_apart(["admin", "viewer"]) == ["admin", "viewer"] and auth.keep_duties_apart(["dev", "iso"]) == ["dev", "iso"]
