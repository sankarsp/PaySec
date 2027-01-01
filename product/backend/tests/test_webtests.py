"""The web and API checklist, and the code rules that help with it."""
from test_product import TestClient, app, login, wait_scan
from paysec import webtests
from paysec.scanners import base, rules

SAMPLES = {  # rule: (file, unsafe line, safe line)
    "SAST-ANY-010": ("a.py", "p = etree.XMLParser(resolve_entities=True)", "p = etree.XMLParser(resolve_entities=False)"),
    "SAST-ANY-011": ("S.java", "http.csrf(c -> c.disable());", "http.csrf(c -> c.csrfTokenRepository(repo));"),
    "SAST-ANY-012": ("g.js", "new ApolloServer({ schema, introspection: true })", "new ApolloServer({ schema, introspection: false })"),
    "SAST-PY-010": ("t.py", "return render_template_string(f'<h1>{name}</h1>')", "return render_template_string(PAGE, name=name)"),
    "SAST-JS-010": ("n.js", "const u = await users.findOne(req.body);", "const u = await users.findOne({ id: String(req.body.id) });"),
    "SAST-JS-011": ("h.js", "const link = `https://${req.headers.host}/reset`;", "const link = `${SITE_URL}/reset`;"),
    "SAST-JS-012": ("p.js", "_.merge(settings, req.body);", "_.merge(settings, defaults);"),
}


def test_new_rules_find_the_unsafe_line_only(tmp_path):
    for rid, (name, bad, good) in SAMPLES.items():
        f = tmp_path / name
        for text, want in ((bad, True), (good, False)):
            f.write_text(text + "\n")
            assert (rid in {x.rule_id for x in base.run_rules(rules.SAST, tmp_path, "p", [f])}) is want, (rid, text)
    f = tmp_path / "x.java"
    for text, want in (('f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", false);', True),
                       ('f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);', False)):
        f.write_text(text)
        assert ("SAST-ANY-010" in {x.rule_id for x in base.run_rules(rules.SAST, tmp_path, "p", [f])}) is want


def test_checklist_is_complete_and_points_to_real_rules():
    assert len(webtests.TOPICS) == 31 and len(webtests.KEYS) == 31
    from pathlib import Path
    from paysec.scanners import external, web
    known = {r.id for r in rules.SAST} | {"SG-" + x.split("paysec.")[1].strip() for y in external.RULES_DIR.glob("*.yml") for x in y.read_text().splitlines() if "- id: paysec." in x}
    src = Path(web.__file__).read_text()
    for t in webtests.TOPICS:
        for r in t[4]:
            assert r in known or f'"{r}"' in src or r == "WEB-H-X-FRAME-", r


def test_results_are_recorded_and_reach_the_report():
    with TestClient(app) as c:
        login(c, "sree")
        aid = c.post("/api/applications", json={"name": "Zed Web App"}).json()["id"]
        url = f"/api/applications/{aid}/web-tests"
        ok = {"status": "pass", "note": "Tried operators in all search fields, all rejected", "authorised_by": "Jane Doe", "authorisation_ref": "CHG-2"}
        assert len(c.get(url).json()) == 31
        assert c.put(url + "/csrf", json={**ok, "note": "fine"}).status_code == 400  # needs evidence
        assert c.put(url + "/csrf", json={**ok, "authorised_by": ""}).status_code == 400  # needs permission
        assert c.put(url + "/csrf", json={**ok, "status": "issue"}).status_code == 400 and c.put(url + "/nope", json=ok).status_code == 400
        assert c.put(url + "/sql-injection", json=ok).status_code == 200
        assert c.put(url + "/graphql", json={"status": "na", "note": "This application has no GraphQL API"}).status_code == 200
        f = c.post("/api/findings/manual", json={"application_id": aid, "area": "DAST & API", "severity": "critical", "topic": "access-control",
                   "title": "Another customer's payment can be opened", "location": "GET /v1/payments/{id}", "evidence": "Changed the id and got another customer's payment.",
                   "impact": "Customer data leak.", "fix": "Check ownership on the server.", "authorised_by": "Jane Doe", "authorisation_ref": "CHG-2", "confirm_authorised": True}).json()
        got = {t["key"]: t["status"] for t in c.get(url).json()}
        assert got["sql-injection"] == "pass" and got["graphql"] == "na" and got["access-control"] == "issue" and list(got.values()).count("todo") == 28
        sid = wait_scan(c, c.post("/api/scans", json={"application_id": aid, "kind": "sample", "authorised_by": "SP Sankar", "authorisation_ref": "T-3", "confirm_authorised": True}).json()["id"])["id"]
        html = c.get(f"/api/scans/{sid}/report").text
        assert "ruled out <b>3</b>" in html and "Needs a person" in html and "Scan found" in html and f"Finding #{f['id']}" in html and "Tried operators in all search fields" in html
        login(c, "sam")
        assert c.get(url).status_code == 404 and c.put(url + "/csrf", json=ok).status_code == 404  # not his application
        login(c, "tiso")
        assert c.get(url).status_code == 200 and c.put(url + "/csrf", json=ok).status_code == 403  # can read, not record


def test_a_scan_result_is_only_claimed_for_what_was_read():
    auto = lambda key, langs, sg=True, site=False, n=0, closed=0: webtests.auto(key, n, closed, langs and {"langs": langs, "semgrep": sg}, site)
    assert auto("sql-injection", ["py"])["label"] == "Scanned, nothing found" and auto("sql-injection", ["py"], closed=2)["label"] == "Scanned, nothing open"
    assert "no check for the Go code" in auto("sql-injection", ["py", "go"])["why"]
    assert auto("sql-injection", ["go"])["state"] == "person" and "Go" in auto("sql-injection", ["go"])["why"]
    assert auto("prototype-pollution", ["java"])["state"] == "person"                    # only JavaScript has this check
    assert auto("ssrf", ["py"], sg=False)["state"] == "waiting" and auto("ssrf", ["py"])["state"] == "clear"   # Semgrep has to have run
    assert auto("clickjacking", ["py"])["state"] == "waiting" and auto("clickjacking", ["py"], site=True)["state"] == "clear"
    assert auto("xss", None)["state"] == "waiting" and webtests.auto("xss", 0, 0, {"langs": None, "semgrep": True}, False)["why"].endswith("fill this in.")
    assert auto("access-control", ["py"], site=True)["state"] == "person" and auto("jwt", ["js"], n=3)["label"] == "Scan found 3"
    assert webtests.languages(["a.PY", "b.tsx", "pom.xml"]) == ["js", "py"]
