"""All 19 review areas: automated ones map to a real check, the rest can be entered by hand and signed off."""
from test_product import TestClient, app, login, wait_scan
from paysec import areas, engine, sample
from paysec.scanners import lookalike

GOOD = {"area": "2FA", "severity": "high", "title": "Payment approval API skips the 2FA step", "location": "POST /v1/payments/{id}/approve",
        "evidence": "Approved a payment with only the session cookie. No code was asked for.", "impact": "One stolen session can release payments.",
        "fix": "Check the second factor on the server for every approval.", "authorised_by": "Jane Doe", "authorisation_ref": "CHG-1", "confirm_authorised": True}


def test_every_area_is_covered_by_a_check_or_by_hand():
    assert len(areas.AREAS) == 19 and len(set(areas.NAMES)) == 19
    for name, how, check, covers in areas.AREAS:
        assert covers and (check in engine.ALL_CHECKS + ["url"] if how == areas.AUTO else not check), name


def test_fake_packages():
    def names(eco, *n):
        return [(f.rule_id, f.title.split(": ")[-1]) for f in lookalike.find([{"name": x, "version": "1", "ecosystem": eco, "file": "f"} for x in n], "p")]
    assert names("npm", "lodash", "express", "color", "react", "preact", "nuxt", "@acme/lodahs") == []
    assert names("npm", "crossenv", "lodahs") == [("MAL-001", "crossenv"), ("MAL-002", "lodahs")]
    assert names("PyPI", "requests", "python_dateutil", "psycopg", "reqests") == [("MAL-002", "reqests")]


def test_finding_by_hand_gets_the_full_sign_off_and_survives_a_new_scan():
    with TestClient(app) as c:
        login(c, "sree")
        aid = c.post("/api/applications", json={"name": "Zed Hands-on App"}).json()["id"]
        bad = lambda **k: c.post("/api/findings/manual", json={**GOOD, "application_id": aid, **k}).status_code
        assert bad(area="Nope") == 400 and bad(confirm_authorised=False) == 400 and bad(application_id=9999) == 404 and bad(title="x") == 422
        assert bad(evidence=f"Used card {sample.test_card()} to pay") == 400  # card number
        assert bad(evidence="Key found: AKIA" + "ABCDEFGHIJKLMNOP") == 400  # cloud key
        start = {"application_id": aid, "kind": "sample", "authorised_by": "SP Sankar", "authorisation_ref": "T-9", "confirm_authorised": True}
        wait_scan(c, c.post("/api/scans", json=start).json()["id"])
        f = c.post("/api/findings/manual", json={**GOOD, "application_id": aid}).json()
        assert f["status"] == "reported" and f["area"] == "2FA" and f["extra"]["engine"] == "manual"

        sid = wait_scan(c, c.post("/api/scans", json=start).json()["id"])["id"]  # a newer scan
        assert f["id"] in [x["id"] for x in c.get(f"/api/findings?scan_id={sid}").json()]
        assert "2FA" in {a["area"] for a in c.get("/api/dashboard").json()["areas"]}
        for path in ("report", "board", "sarif", "export.csv"):
            r = c.get(f"/api/scans/{sid}/{path}")
            assert r.status_code == 200 and (path == "board" or GOOD["title"] in r.text), path
        assert any(x["area"] == "Malware" for x in c.get(f"/api/findings?scan_id={sid}").json())  # SamplePay has a look-alike package

        def do(who, action, comment=""):
            login(c, who)
            r = c.post(f"/api/findings/{f['id']}/action", json={"action": action, "comment": comment})
            assert r.status_code == 200, r.text
            return r.json()
        assert do("tiso", "tiso_confirm")["clock"]["fix"]["days"] == 15
        login(c, "tiso")
        dev = next(p["id"] for p in c.get("/api/access").json()["people"] if p["name"] == "Diego Alvarez")
        sree = next(p["id"] for p in c.get("/api/access").json()["people"] if p["name"] == "Sree")
        c.put(f"/api/applications/{aid}/access", json={"user_ids": [dev, sree]})
        do("dev", "mark_fixed", "Second factor now checked on the server")
        do("sree", "retest_pass"), do("tiso", "tiso_approve"), do("itao", "itao_close")
        assert do("ciso", "ciso_close")["status"] == "closed"
        login(c, "ciso")
        assert bad() == 403  # only a security tester can add one
