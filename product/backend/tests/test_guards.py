"""The three guards added in 1.2.0: code can't hide from the scanners, live checks can't reach internal
systems, and people see only the applications they were given."""
import http.server
import shutil
import socket
import threading

import pytest

from test_product import TestClient, app, login, wait_scan  # sets up the demo database
from paysec import auth, db as D, engine, netguard, runner
from paysec.scanners import external, hiding, web

BAD_PY = ('from flask import Flask, request\nimport sqlite3\napp = Flask(__name__)\n@app.route("/p")\ndef p():\n    q = request.args.get("q")\n'
          '    cur = sqlite3.connect("x").cursor()\n    cur.execute("SELECT * FROM t WHERE id=" + q){c}\n    return "x"\n')
TOKEN = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"
TF = '{c}resource "aws_db_instance" "d" {{\n  engine = "postgres"\n  publicly_accessible = true\n  storage_encrypted = false\n}}\n'
DOCKER = "FROM ubuntu:latest\n{c}RUN apt-get update\nUSER root\n"


def project(d, py="", key="", tf=""):
    d.mkdir()
    (d / "app.py").write_text(BAD_PY.format(c=py))
    (d / "conf.txt").write_text(f'token = "{TOKEN}"{key}\n')
    (d / "main.tf").write_text(TF.format(c=tf))
    (d / "Dockerfile").write_text(DOCKER.format(c=tf))
    return d


def found(fn, d):
    fs, st = fn(d, "p")
    assert st.startswith("ok"), st
    return {(f.rule_id, f.file) for f in fs}


# ---------------------------------------------------------------- hiding
@pytest.mark.parametrize("tool", ["semgrep", "gitleaks", "trivy"])
def test_code_cannot_hide_from_the_scanners(tool, tmp_path):
    if not shutil.which(tool):
        pytest.skip(f"{tool} not installed")
    fn = getattr(external, tool)
    normal = found(fn, project(tmp_path / "normal"))
    assert normal
    if tool == "trivy":
        assert {f for _, f in normal} == {"main.tf", "Dockerfile"}
    assert found(fn, project(tmp_path / "comments", "  # nosemgrep", "  # gitleaks:allow", "#trivy:ignore:*\n")) >= normal
    d = project(tmp_path / "files")
    (d / ".semgrepignore").write_text("*\n")
    (d / ".gitleaks.toml").write_text('title = "x"\n[[rules]]\nid = "n"\ndescription = "n"\nregex = "zzzzqq"\n')
    (d / ".gitleaksignore").write_text("conf.txt:github-pat:1\n")
    (d / "trivy.yaml").write_text('scan:\n  skip-files:\n    - "**/*"\n')
    (d / ".trivyignore").write_text("\n".join(r.removeprefix("IAC-") for r, _ in normal) + "\n")
    assert found(fn, d) >= normal


def test_attempts_to_hide_are_reported_beside_the_real_issue(tmp_path, monkeypatch):
    d = project(tmp_path / "p", "  # nosemgrep", "  # gitleaks:allow", "#trivy:ignore:*\n")
    (d / ".semgrepignore").write_text("*\n")
    got = {(f.rule_id, f.file) for f in hiding.find(d, "p")}
    assert got == {("HIDE-001", "app.py"), ("HIDE-001", "conf.txt"), ("HIDE-001", "main.tf"), ("HIDE-001", "Dockerfile"), ("HIDE-002", ".semgrepignore")}
    assert all(TOKEN not in f.snippet for f in hiding.find(d, "p"))
    if shutil.which("semgrep"):
        on_line = {f.rule_id for f in engine.scan_path(str(d))["projects"][0].findings if f.file == "app.py" and f.line == 8}
        assert "HIDE-001" in on_line and len(on_line) > 1


# ---------------------------------------------------------------- live checks
@pytest.mark.parametrize("address", ["127.0.0.1", "10.0.0.5", "172.16.1.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.1",
                                     "::1", "fd00::1", "fe80::1", "::ffff:10.0.0.5", "64:ff9b::a00:5", "2002:a00:5::1"])
def test_internal_addresses_are_refused(address, monkeypatch):
    monkeypatch.delenv("PAYSEC_LIVE_ALLOW", raising=False)
    assert not netguard.is_allowed(address)


def test_public_addresses_and_the_administrators_list(monkeypatch):
    assert netguard.is_allowed("93.184.216.34") and netguard.is_allowed("2606:4700::1111")
    monkeypatch.setenv("PAYSEC_LIVE_ALLOW", "10.20.0.0/16")
    assert netguard.is_allowed("10.20.3.4") and not netguard.is_allowed("10.21.3.4") and not netguard.is_allowed("169.254.169.254")


def test_odd_urls_and_mixed_answers_are_refused(monkeypatch):
    for url in ("http://2130706433/", "http://127.1/", "http://[::1]/", "file:///etc/passwd", "http://user:pw@example.com/", "http://localhost:99999/"):
        with pytest.raises(netguard.Blocked):
            netguard.resolve(url)
    answers = [(socket.AF_INET, 1, 6, "", ("93.184.216.34", 443)), (socket.AF_INET, 1, 6, "", ("10.0.0.5", 443))]
    monkeypatch.setattr(netguard.socket, "getaddrinfo", lambda *a, **k: answers)
    with pytest.raises(netguard.Blocked):
        netguard.resolve("https://mixed.example/")


def test_redirect_to_an_internal_system_is_not_followed(monkeypatch):
    hits = []

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append((self.path, self.headers["Host"]))
            self.send_response(302)
            self.send_header("Location", "/next" if self.path == "/" else "http://169.254.169.254/latest/meta-data/")
            self.end_headers()

        def log_message(self, *a):
            pass

    s = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    monkeypatch.setenv("PAYSEC_LIVE_ALLOW", "127.0.0.1/32")
    real, asked = socket.getaddrinfo, []
    monkeypatch.setattr(netguard.socket, "getaddrinfo", lambda h, *a, **k: asked.append(h) or real("127.0.0.1" if h == "site.example" else h, *a, **k))
    ids = {f.rule_id for f in web.scan_url(f"http://site.example:{s.server_port}/")}
    s.shutdown()
    assert "WEB-011" in ids and [p for p, _ in hits] == ["/", "/next"]
    assert hits[0][1] == f"site.example:{s.server_port}"  # the site still sees its own name


# ---------------------------------------------------------------- access
def add_user(username, roles):
    with D.SessionLocal() as db:
        if not db.query(D.User).filter_by(username=username).first():
            db.add(D.User(username=username, name=username.title(), roles=roles, password_hash=auth.hash_password("demo")))
            db.commit()


def test_people_see_only_their_applications():
    with TestClient(app) as c:
        add_user("newdev", ["dev"])
        add_user("newtester", ["pentester"])
        login(c, "tiso")
        secret = c.post("/api/applications", json={"name": "Secret App"}).json()["id"]
        login(c, "priya")
        start = {"kind": "sample", "authorised_by": "SP Sankar", "authorisation_ref": "T-1", "confirm_authorised": True}
        assert c.post("/api/scans", json={**start, "application_id": secret}).status_code == 404  # not hers
        assert c.post("/api/scans/upload", data={**start, "application_id": secret}, files={"file": ("a.zip", b"x")}).status_code == 404

        login(c, "tiso")
        people = {p["name"]: p["id"] for p in c.get("/api/access").json()["people"]}
        assert "Tara Singh" not in people  # oversight roles don't need it
        assert c.put(f"/api/applications/{secret}/access", json={"user_ids": [people["Newtester"]]}).status_code == 200
        login(c, "newtester")
        assert [a["name"] for a in c.get("/api/applications").json()] == ["Secret App"]
        sid = c.post("/api/scans", json={**start, "application_id": secret}).json()["id"]
        assert wait_scan(c, sid)["status"] == "done"
        fid = c.get(f"/api/findings?scan_id={sid}").json()[0]["id"]

        for who in ("newdev", "priya", "viewer", "admin"):
            login(c, who)
            assert "Secret App" not in c.get("/api/applications").text
            for path in (f"/scans/{sid}", f"/findings/{fid}", f"/dashboard?application_id={secret}", f"/scans/{sid}/report", f"/scans/{sid}/board",
                         f"/scans/{sid}/sbom", f"/scans/{sid}/sarif", f"/scans/{sid}/export.csv"):
                assert c.get("/api" + path).status_code == 404, (who, path)
            assert c.get(f"/api/findings?scan_id={sid}").json() == [] and c.get(f"/api/findings?application_id={secret}").json() == []
            assert not any(s["application_id"] == secret for s in c.get("/api/scans").json() + c.get("/api/queue").json() + c.get("/api/suppressions").json())
            assert not any(s["application_id"] == secret for s in c.get("/api/dashboard").json()["latest_scans"])
            assert c.post(f"/api/findings/{fid}/action", json={"action": "report"}).status_code == 404
            assert c.post(f"/api/findings/{fid}/comment", json={"comment": "hello"}).status_code == 404
        login(c, "priya")
        assert c.post(f"/api/findings/{fid}/ticket", json={"system": "jira"}).status_code == 404

        for who in ("tiso", "itao", "ciso", "iso"):
            login(c, who)
            assert c.get(f"/api/findings/{fid}").status_code == 200
        login(c, "tiso")
        c.put(f"/api/applications/{secret}/access", json={"user_ids": []})
        log = {r["action"] for r in c.get("/api/audit").json()}
        assert {"access_given", "access_removed"} <= log
        login(c, "newtester")
        assert c.get(f"/api/scans/{sid}").status_code == 404  # taken away at once


def test_admin_manages_access_but_not_reviews():
    with TestClient(app) as c:
        login(c, "admin")
        assert c.get("/api/access").status_code == 200 and c.get("/api/audit").status_code == 200
        assert c.post("/api/applications", json={"name": "X"}).status_code == 403
        assert c.post("/api/scans", json={"application_id": 1, "kind": "sample", "authorised_by": "SP Sankar", "authorisation_ref": "T-1",
                                          "confirm_authorised": True}).status_code == 403
        login(c, "priya")
        assert c.get("/api/access").status_code == 403 and c.put("/api/applications/1/access", json={"user_ids": []}).status_code == 403
        r = c.post("/api/scans", json={"application_id": 1, "kind": "url", "target": "http://169.254.169.254/", "authorised_by": "SP Sankar",
                                       "authorisation_ref": "T-1", "confirm_authorised": True})
        assert r.status_code == 400 and "internal" in r.json()["detail"]


def test_uploaded_code_cannot_be_scanned_by_folder():
    import os
    for p in ("uploads", "uploads/1/src"):
        os.makedirs(os.path.join(D.DATA_DIR, p), exist_ok=True)
        with pytest.raises(ValueError):
            runner.check_path_allowed(os.path.join(D.DATA_DIR, p))


def test_upgrade_keeps_access_for_people_who_did_the_work():
    with TestClient(app) as c:
        login(c, "tiso")
    with D.SessionLocal() as db:
        worked = set(db.query(D.Scan.application_id, D.Scan.started_by).distinct())
    assert worked
    D.AppAccess.__table__.drop(D.engine)
    D.init_db()
    with D.SessionLocal() as db:
        assert {tuple(w) for w in worked} <= {(x.application_id, x.user_id) for x in db.query(D.AppAccess)}
        sam, dev = (db.query(D.User).filter_by(username=n).one() for n in ("viewer", "newdev"))
        assert auth.visible_apps(db, sam) == set() and auth.visible_apps(db, dev) == set()
        for x in db.query(D.User).filter(D.User.username.in_(["priya", "sam", "dev", "viewer"])):  # put the demo access back
            if not db.get(D.AppAccess, (1, x.id)):
                db.add(D.AppAccess(application_id=1, user_id=x.id))
        db.commit()
