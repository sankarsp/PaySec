"""Fewer false alarms, no quiet misses. The cases come from running PaySec on public practice apps."""
import http.server
import threading

from test_product import TestClient, app, login, wait_scan
from paysec import engine
from paysec.scanners import lookalike

GOOD_CODE = {
    "app.js": "const password = req.body.password;\nif (token == md5(x)) {}\nuser.password = bCrypt.hashSync(pw);\nlet secret = config.secretValue;\n",
    "app.py": "password = form.password_value\nx = User(password=new_password)\n",
}
PW = "Winter" + "2026!"  # made up, and put together here so no password is written in the code
BAD_CODE = {
    "pw.js": "const password = '" + PW + "';\n", "pw.py": "db_pass = \"" + PW + "\"\n", "app.properties": "db.password=" + PW + "\n",
    "view.ejs": "<%- include('head') %>\n<b><%= safe %></b>\n<p><%- output.searchTerm %></p>\n",
    "up.js": "var p = serialize.unserialize(req.files.a.data)\n", "calc.js": "res.send(mathjs.eval(req.body.eqn))\n",
    "s.js": "app.use(session({ cookie: { secure: false } }))\n", "j.py": "d = jwt.decode(token, verify = False)\n",
}


def scan(tmp_path, files):
    for n, t in files.items():
        (tmp_path / n).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / n).write_text(t)
    return [f for p in engine.scan_path(str(tmp_path))["projects"] for f in p.findings]


def test_ordinary_variables_are_not_passwords(tmp_path):
    assert [f for f in scan(tmp_path, GOOD_CODE) if f.area == "Passwords"] == []


def test_real_problems_are_found(tmp_path):
    got = {(f.rule_id, f.file, f.line) for f in scan(tmp_path, BAD_CODE)}
    for want in [("SEC-006", "pw.js", 1), ("SEC-006", "pw.py", 1), ("SEC-006", "app.properties", 1), ("SAST-JS-013", "view.ejs", 3),
                 ("SAST-JS-014", "up.js", 1), ("SAST-JS-015", "calc.js", 1), ("SAST-JS-016", "s.js", 1), ("SAST-PY-011", "j.py", 1)]:
        assert want in got, want
    assert not {(r, f, n) for r, f, n in got if f == "view.ejs" and n != 3} and ("SAST-PY-005", "j.py", 1) not in got


def test_test_code_is_rated_low_but_real_keys_are_not(tmp_path):
    fs = scan(tmp_path, {"tests/test_a.py": "password = '" + PW + "'\neval(x)\nk = 'AKIA" + "ABCDEFGHIJKLMNOP'\n", "latest/b.py": "eval(x)\n"})
    sev = {(f.rule_id, f.file): f.severity for f in fs}
    assert sev[("SEC-006", "tests/test_a.py")] == "low" and sev[("SAST-PY-004", "tests/test_a.py")] == "low"
    assert sev[("SEC-001", "tests/test_a.py")] == "critical" and sev[("SAST-PY-004", "latest/b.py")] != "low"


def test_real_packages_are_not_called_fake():
    for eco, n in (("PyPI", "grequests"), ("npm", "gaxios")):
        assert not lookalike.find([{"name": n, "version": "1", "ecosystem": eco, "file": "f"}], "p")


def test_live_check_says_what_it_did_not_check(monkeypatch):
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"hi")
        do_OPTIONS = do_GET

        def log_message(self, *a):
            pass
    s = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    monkeypatch.setenv("PAYSEC_LIVE_ALLOW", "127.0.0.1/32")
    with TestClient(app) as c:
        login(c, "sree")
        aid = c.post("/api/applications", json={"name": "Zed Live App"}).json()["id"]
        body = {"application_id": aid, "kind": "url", "authorised_by": "SP Sankar", "authorisation_ref": "T-1", "confirm_authorised": True}
        r = wait_scan(c, c.post("/api/scans", json={**body, "target": f"http://127.0.0.1:{s.server_port}/"}).json()["id"])
        assert r["status"] == "done" and "Forms and search boxes" in r["summary"]["coverage"]["not_checked"] and r["summary"]["counts"]["high"] >= 1
        sid = c.post("/api/scans", json={**body, "target": f"https://127.0.0.1:{s.server_port}/"}).json()["id"]
        import time
        for _ in range(60):
            r = c.get(f"/api/scans/{sid}").json()
            if r["status"] in ("done", "failed"):
                break
            time.sleep(0.5)
        assert r["status"] == "failed" and "could not be read" in r["error"] and "http://" in r["error"]
    s.shutdown()


def _https(names):
    """A small https site with its own certificate. Returns (server, certificate file)."""
    import datetime
    import ipaddress
    import ssl
    import tempfile
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    k = ec.generate_private_key(ec.SECP256R1())
    n = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "test")])
    t = datetime.datetime.now(datetime.timezone.utc)
    c = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()).serial_number(1).not_valid_before(t - datetime.timedelta(1))
         .not_valid_after(t + datetime.timedelta(90)).add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(names))]), False)
         .add_extension(x509.BasicConstraints(True, None), True).sign(k, hashes.SHA256()))
    d = tempfile.mkdtemp()
    open(d + "/c.pem", "wb").write(c.public_bytes(serialization.Encoding.PEM))
    open(d + "/k.pem", "wb").write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
        do_OPTIONS = do_GET

        def log_message(self, *a):
            pass
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(d + "/c.pem", d + "/k.pem")
    s.socket = ctx.wrap_socket(s.socket, server_side=True, do_handshake_on_connect=False)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s, d + "/c.pem"


def test_good_certificates_are_trusted_on_a_computer_with_no_issuer_list(monkeypatch):
    import certifi
    from paysec.scanners import web
    monkeypatch.setenv("SSL_CERT_FILE", "/none")  # what Python on a Mac often looks like
    monkeypatch.setenv("SSL_CERT_DIR", "/none")
    monkeypatch.setenv("PAYSEC_LIVE_ALLOW", "127.0.0.1/32")
    assert len(web.trusted().get_ca_certs()) > 100
    s, pem = _https("127.0.0.1")
    url = f"https://127.0.0.1:{s.server_port}/"
    bad = web.scan_url(url)  # not issued by anyone we know
    assert [f.rule_id for f in bad] == ["WEB-003"]
    assert web.coverage(url, bad)["checked"] == ["Encryption and certificate"] and "Cookies" in web.coverage(url, bad)["not_checked"]
    monkeypatch.setattr(certifi, "where", lambda: pem)  # now the issuer is on the list
    good = web.scan_url(url)
    s.shutdown()
    ids = {f.rule_id for f in good}
    assert not ids & {"WEB-003", "WEB-009", "WEB-010"} and any(i.startswith("WEB-H-") for i in ids)
    assert all(f.impact for f in good)  # the board summary never has an empty "What could happen"


def test_reports_say_what_was_not_checked_and_code_sites_are_redirected_to_git(monkeypatch):
    s, _ = _https("127.0.0.1")
    monkeypatch.setenv("PAYSEC_LIVE_ALLOW", "127.0.0.1/32")
    with TestClient(app) as c:
        login(c, "sree")
        aid = c.post("/api/applications", json={"name": "Zed Report App"}).json()["id"]
        body = {"application_id": aid, "kind": "url", "authorised_by": "SP Sankar", "authorisation_ref": "T-1", "confirm_authorised": True}
        r = c.post("/api/scans", json={**body, "target": "https://github.com"})
        assert r.status_code == 400 and "Git repository" in r.json()["detail"]
        sid = wait_scan(c, c.post("/api/scans", json={**body, "target": f"https://127.0.0.1:{s.server_port}/"}).json()["id"])["id"]
        for page in ("report", "board"):
            t = c.get(f"/api/scans/{sid}/{page}").text
            assert "This is not a full test of the site" in t and "Sign-in and anything behind it" in t
        assert "Rotate every exposed password" not in t
    s.shutdown()


def test_one_page_check_is_never_called_green():
    from types import SimpleNamespace as N
    from datetime import datetime
    from paysec import report
    scan = N(id=1, kind="url", target="https://a.example/", created_at=datetime(2026, 1, 1), sbom={}, checks=["https"], authorised_by="A", authorisation_ref="B",
             summary={"project_order": ["a"], "projects": [{"name": "a", "types": [], "files": 0}], "coverage": {"checked": ["x"], "not_checked": ["y"]}})
    html = report.render_board(N(name="Zed", tier=""), scan, [])
    assert "Not fully tested" in html and ">Green<" not in html


def test_examples_and_notes_in_python_are_not_running_code(tmp_path):
    fs = scan(tmp_path, {"a.py": '"""Never call eval(x) or use verify=False."""\nRULE = "eval(body)"\n# DEBUG = True in old versions\nhelp = f"run os.system({x}) here"\n',
                         "b.py": 'eval(x)\napp.config["WTF_CSRF_ENABLED"] = False\nr = requests.get(u, verify=False)  # old partner\ncur.execute(f"SELECT * FROM t WHERE id={i}")\n'})
    assert [f for f in fs if f.file == "a.py"] == []
    assert {f.line for f in fs if f.file == "b.py"} == {1, 2, 3, 4}


def test_named_placeholders_are_not_keys(tmp_path):
    name = "jasypt.encryptor." + "password"
    fs = scan(tmp_path, {"a.properties": name + "=@master@\n", "b.properties": name + "=S3ttlement-Key-9\n"})
    assert {f.file for f in fs if f.severity == "critical"} == {"b.properties"}
