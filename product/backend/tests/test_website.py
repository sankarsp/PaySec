"""Website findings are rated fairly and say what was seen."""
import http.server
import threading

import pytest

from test_product import TestClient, app, login, wait_scan
from paysec.scanners import web


def site(monkeypatch, headers, host="site.example"):
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            for k, v in headers:
                self.send_header(k, v)
            self.end_headers()
        do_OPTIONS = do_GET

        def log_message(self, *a):
            pass
    s = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    monkeypatch.setenv("PAYSEC_LIVE_ALLOW", "127.0.0.1/32")
    found = {f.rule_id: f for f in web.scan_url(f"http://127.0.0.1:{s.server_port}/")}
    s.shutdown()
    return found


def test_the_browsers_own_list():
    yes = ["github.com", "gist.github.com", "www.paypal.com", "accounts.google.com", "shop.dev", "GITHUB.com."]
    no = ["www.google.com", "google.com", "paymentconsultant.top", "notgithub.com", "sub.paypal.com", "example", ""]
    assert all(web.on_browser_list(h) for h in yes) and not any(web.on_browser_list(h) for h in no)


@pytest.mark.parametrize("listed,sev", [(True, "low"), (False, "medium")])
def test_missing_hsts_depends_on_the_list(monkeypatch, listed, sev):
    from test_accuracy import _https
    import certifi
    s, pem = _https("127.0.0.1")
    monkeypatch.setenv("PAYSEC_LIVE_ALLOW", "127.0.0.1/32")
    monkeypatch.setattr(certifi, "where", lambda: pem)
    monkeypatch.setattr(web, "on_browser_list", lambda h: listed)
    f = next(x for x in web.scan_url(f"https://127.0.0.1:{s.server_port}/") if x.title.startswith("HSTS"))
    s.shutdown()
    assert f.severity == sev and ("built into" in f.meaning) == listed


def test_policy_that_only_reports(monkeypatch):
    f = site(monkeypatch, [("Content-Security-Policy-Report-Only", "script-src 'self'")])["WEB-H-CONTENT-"]
    assert f.severity == "low" and "does not block" in f.title and "script-src" in f.snippet
    assert site(monkeypatch, [])["WEB-H-CONTENT-"].severity == "medium"
    assert "WEB-H-CONTENT-" not in site(monkeypatch, [("Content-Security-Policy", "default-src 'self'")])


def test_cookies_are_named_grouped_and_rated(monkeypatch):
    f = site(monkeypatch, [("Set-Cookie", "JSESSIONID=abc123; Secure"), ("Set-Cookie", "lang=en"), ("Set-Cookie", "theme=dark; HttpOnly"),
                           ("Set-Cookie", "XSRF-TOKEN=x; Secure"), ("Set-Cookie", "ok_session=1; Secure; HttpOnly; Path=/")])
    assert f["WEB-007"].severity == "medium" and f["WEB-007"].snippet == "JSESSIONID: no HttpOnly"
    assert f["WEB-012"].severity == "low" and f["WEB-012"].snippet == "lang: no Secure or HttpOnly\ntheme: no Secure"
    assert "abc123" not in repr(f)  # the value is never kept


def test_the_checklist_shows_what_the_scans_found():
    with TestClient(app) as c:
        login(c, "sree")
        aid = c.post("/api/applications", json={"name": "Zed Checklist App"}).json()["id"]
        rows = lambda: {t["key"]: t for t in c.get(f"/api/applications/{aid}/web-tests").json()}
        assert {t["scan"]["state"] for t in rows().values()} == {"waiting", "person"}  # nothing is claimed before a scan
        wait_scan(c, c.post("/api/scans", json={"application_id": aid, "kind": "sample", "authorised_by": "SP Sankar", "authorisation_ref": "T-1", "confirm_authorised": True}).json()["id"])
        t = rows()
        assert t["sql-injection"]["found"] >= 2 and t["sql-injection"]["found_first"][0]["title"] and t["sql-injection"]["status"] == "todo"  # shown as a scan result, never as a person's
        assert t["sql-injection"]["scan"]["label"] == f"Scan found {t['sql-injection']['found']}"
        assert t["race-conditions"]["scan"]["state"] == "person" and t["xxe"]["scan"]["state"] == "clear" and "Looked at the" in t["xxe"]["scan"]["why"]
        assert t["clickjacking"]["scan"]["state"] == "waiting" and "website check" in t["clickjacking"]["scan"]["why"]
