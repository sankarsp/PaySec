import os
import tempfile
import time

os.environ["PAYSEC_DATA"] = tempfile.mkdtemp()
os.environ["PAYSEC_DEMO"] = "1"

from fastapi.testclient import TestClient  # noqa: E402

from paysec.api import app  # noqa: E402
from paysec import engine, sample  # noqa: E402


def login(c, user):
    r = c.post("/api/auth/login", json={"username": user, "password": "demo"})
    assert r.status_code == 200, r.text


def wait_scan(c, sid):
    for _ in range(1200):  # real engines take longer
        s = c.get(f"/api/scans/{sid}").json()
        if s["status"] in ("done", "failed"):
            return s
        time.sleep(0.1)
    raise AssertionError("scan did not finish")


def test_engine_finds_known_issues(monkeypatch):
    from paysec.scanners import external
    monkeypatch.setattr(external, "DISABLED", {"semgrep", "trivy", "gitleaks"})  # built-in rules on their own
    root = sample.create(tempfile.mkdtemp())
    res = engine.scan_path(str(root))
    names = {p.name for p in res["projects"]}
    assert names == {"payments-api", "mobile-app", "website"}
    rules = {f.rule_id for p in res["projects"] for f in p.findings}
    for r in ("SAST-PY-002", "SAST-JS-001", "SEC-001", "SEC-007", "SCA-CVE-2021-44228", "IAC-001", "GH-001", "MOB-001", "CON-001"):
        assert r in rules, r
    # secrets are masked in snippets
    aws = [f for p in res["projects"] for f in p.findings if f.rule_id == "SEC-001"][0]
    assert ("AKIA" + "IOSFODNN7EXAMPLE") not in aws.snippet


def test_full_signoff_and_false_positive_flow():
    with TestClient(app) as c:
        login(c, "viewer")
        assert c.post("/api/scans", json={}).status_code in (403, 422)
        login(c, "sree")
        app_id = c.get("/api/applications").json()[0]["id"]
        r = c.post("/api/scans", json={"application_id": app_id, "kind": "sample", "authorised_by": "SP Sankar",
                                       "authorisation_ref": "DEMO-001", "confirm_authorised": False})
        assert r.status_code == 400  # authorisation must be confirmed
        r = c.post("/api/scans", json={"application_id": app_id, "kind": "sample", "authorised_by": "SP Sankar",
                                       "authorisation_ref": "DEMO-001", "confirm_authorised": True})
        sid = r.json()["id"]
        s = wait_scan(c, sid)
        assert s["status"] == "done" and s["summary"]["counts"]["critical"] > 10

        fs = c.get(f"/api/findings?scan_id={sid}").json()
        real = next(f for f in fs if f["severity"] == "high")
        crit = next(f for f in fs if f["severity"] == "critical" and f["rule_id"] == "SEC-002")

        # Real issue: security tester -> dev -> security tester -> TISO -> ITAO
        assert c.post(f"/api/findings/{real['id']}/action", json={"action": "report"}).status_code == 200
        login(c, "dev")
        assert c.post(f"/api/findings/{real['id']}/action", json={"action": "mark_fixed", "comment": "Too early"}).status_code == 409  # TISO confirms first
        login(c, "tiso")
        r = c.post(f"/api/findings/{real['id']}/action", json={"action": "tiso_confirm"}).json()
        assert r["status"] == "confirmed" and r["clock"]["stage"] == "Fix and re-test" and r["clock"]["fix"]["days"] == 15
        login(c, "dev")
        assert c.post(f"/api/findings/{real['id']}/action", json={"action": "mark_fixed", "comment": ""}).status_code == 409
        assert c.post(f"/api/findings/{real['id']}/action", json={"action": "mark_fixed", "comment": "Parameterised the query in PR 42"}).status_code == 200
        login(c, "sree")
        assert c.post(f"/api/findings/{real['id']}/action", json={"action": "retest_fail", "comment": "Still injectable via sort param"}).json()["status"] == "confirmed"
        login(c, "dev")
        c.post(f"/api/findings/{real['id']}/action", json={"action": "mark_fixed", "comment": "Fixed sort param too"})
        login(c, "sree")
        c.post(f"/api/findings/{real['id']}/action", json={"action": "retest_pass"})
        login(c, "tiso")
        c.post(f"/api/findings/{real['id']}/action", json={"action": "tiso_approve"})
        login(c, "itao")
        f = c.post(f"/api/findings/{real['id']}/action", json={"action": "itao_close"}).json()
        assert f["status"] == "itao_signed"  # a high also needs the CISO
        login(c, "ciso")
        assert c.post(f"/api/findings/{real['id']}/action", json={"action": "ciso_return", "comment": "Re-test log missing"}).json()["status"] == "retest_passed"
        login(c, "tiso")
        c.post(f"/api/findings/{real['id']}/action", json={"action": "tiso_approve"})
        login(c, "itao")
        c.post(f"/api/findings/{real['id']}/action", json={"action": "itao_close"})
        assert c.post(f"/api/findings/{real['id']}/action", json={"action": "ciso_close"}).status_code == 409  # ITAO can't audit
        login(c, "ciso")
        f = c.post(f"/api/findings/{real['id']}/action", json={"action": "ciso_close"}).json()
        assert f["status"] == "closed" and len(f["events"]) == 12 and f["clock"]["state"] == "met"

        # False positive on a critical needs TISO + ISO
        login(c, "sree")
        r = c.post(f"/api/findings/{crit['id']}/action", json={"action": "fp_propose", "reason": "Test or sample data, not used in production",
                                                               "comment": "Demo key file, never deployed"})
        assert r.json()["status"] == "fp_proposed"
        login(c, "tiso")
        assert c.post(f"/api/findings/{crit['id']}/action", json={"action": "fp_approve"}).json()["status"] == "fp_tiso_approved"
        login(c, "iso")
        assert c.post(f"/api/findings/{crit['id']}/action", json={"action": "iso_endorse"}).json()["status"] == "dismissed"

        # Re-scan: dismissed critical is suppressed while code is unchanged
        login(c, "sam")
        sid2 = c.post("/api/scans", json={"application_id": app_id, "kind": "sample", "authorised_by": "SP Sankar",
                                          "authorisation_ref": "DEMO-002", "confirm_authorised": True}).json()["id"]
        s2 = wait_scan(c, sid2)
        assert len(s2["summary"]["suppressed"]) == 1
        assert {x["status"] for x in c.get(f"/api/findings?scan_id={sid2}").json() if x["rule_id"] == "SEC-002"} == {"dismissed"}  # on record, not raised again

        # Reports render
        html = c.get(f"/api/scans/{sid}/report").text
        assert "Dismissed as false positives" in html and "Grace Lin" in html
        assert "Overall position" in c.get(f"/api/scans/{sid}/board").text
        assert c.get(f"/api/scans/{sid}/sbom").json()["bomFormat"] == "CycloneDX"
        assert c.get(f"/api/scans/{sid}/sarif").json()["version"] == "2.1.0"
        d = c.get("/api/dashboard").json()
        assert d["closed"] >= 0 and d["severity"]["critical"] > 0


def test_segregation_of_duties():
    from paysec.db import SessionLocal, User
    from paysec import auth
    with TestClient(app) as c:
        db = SessionLocal()
        if not db.query(User).filter_by(username="multi").first():
            db.add(User(username="multi", name="Multi Role", roles=["pentester", "tiso"], password_hash=auth.hash_password("demo")))
            db.commit()
        db.close()
        login(c, "multi")
        fs = c.get("/api/findings?status=new").json()
        fid = fs[0]["id"]
        assert c.post(f"/api/findings/{fid}/action", json={"action": "report"}).status_code == 200
        r = c.post(f"/api/findings/{fid}/action", json={"action": "tiso_confirm"})
        assert r.status_code == 409 and "Segregation" in r.json()["detail"]


def test_licence_roundtrip(tmp_path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization as s
    from paysec import licence
    import json
    k = Ed25519PrivateKey.generate().private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption())
    lic = licence.issue(k, "Acme Bank", "30-day trial", "2099-01-01")
    p = tmp_path / "l.json"
    p.write_text(json.dumps(lic))
    os.environ["PAYSEC_LICENCE"] = str(p)
    assert licence.status()["state"] == "invalid"  # signed by a key that isn't SP Sankar's
    del os.environ["PAYSEC_LICENCE"]


def test_old_demo_pen_tester_is_renamed():
    from paysec.db import SessionLocal, User
    from paysec import api
    with TestClient(app) as c:
        login(c, "sree")
    with SessionLocal() as db:
        u = db.query(User).filter_by(username="sree").one()
        uid, u.username, u.name = u.id, "priya", "Priya Raman"
        db.commit()
    api.startup()
    with SessionLocal() as db:
        assert db.get(User, uid).name == "Sree" and not db.query(User).filter_by(username="priya").first()
