"""The live website check reads what one page sends, and asks about other websites in both ways a browser does."""
import http.server
import threading

import httpx
import pytest

from paysec.scanners import web


@pytest.fixture
def weak(monkeypatch):
    """A small website. Set .body, .status, .get and .options before scanning."""
    class H(http.server.BaseHTTPRequestHandler):
        body, status, get, options, asked = "", 200, {}, {}, []

        def _go(self, extra):
            H.asked.append((self.command, self.path))
            self.send_response(H.status)
            self.send_header("Content-Type", "text/html")
            for k, v in extra.items():
                self.send_header(k, self.headers.get("Origin", "*") if v == "REFLECT" else v)
            self.end_headers()
            self.wfile.write(H.body.encode())

        def do_GET(self):
            self._go(H.get)

        def do_OPTIONS(self):
            self._go(H.options)

        def log_message(self, *a):
            pass
    H.asked = []
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    monkeypatch.setenv("PAYSEC_LIVE_ALLOW", "127.0.0.1/32")
    H.scan = staticmethod(lambda: {f.rule_id: f for f in web.scan_url(f"http://127.0.0.1:{s.server_port}/")})
    yield H
    s.shutdown()


def test_cross_website_access_is_asked_in_both_ways(weak):
    assert "WEB-008" not in weak.scan()
    weak.get = {"Access-Control-Allow-Origin": "REFLECT", "Access-Control-Allow-Credentials": "true"}  # only the page itself is wrong
    assert weak.scan()["WEB-008"].severity == "high"
    weak.get = {"Access-Control-Allow-Origin": "*", "Access-Control-Allow-Credentials": "true"}        # browsers never send a sign-in to "*"
    assert weak.scan()["WEB-008"].severity == "low"
    weak.get, weak.options = {"Access-Control-Allow-Origin": "https://shop.example"}, {"Access-Control-Allow-Origin": "*"}
    assert weak.scan()["WEB-008"].severity == "medium"


def test_old_libraries_and_password_forms(weak):
    weak.body = ('<script src="/js/jquery-1.8.3.min.js"></script><script src="/js/jquery-1.8.3.min.js"></script><script src="/jquery-ui-1.9.2.js"></script>'
                 '<form method="GET" action="/in"><input type="password" name="p"></form><form method="get"><input name="q"></form>')
    f = weak.scan()
    assert "CVE-2020-11023" in f["WEB-LIB-jquery"].snippet and "3.5.0" in f["WEB-LIB-jquery"].fix and f["WEB-014"].severity == "medium"
    weak.body = '<script src="/wp/jquery.min.js?ver=3.7.1"></script><form method="post"><input type="password"></form><form><input type="password"></form>'
    assert not {"WEB-LIB-jquery", "WEB-014", "WEB-015"} & set(weak.scan())


def test_error_pages_and_few_requests(weak):
    weak.body = "You have an error in your SQL syntax near"
    assert "WEB-015" not in weak.scan()  # an article about databases is not an error page
    weak.status, weak.asked[:] = 500, []
    assert "WEB-015" in weak.scan()
    assert len(weak.asked) == 3 and {p for _, p in weak.asked} == {"/"}  # one page, ordinary requests only


def test_plain_http_on_an_https_page():
    html = '<script src="http://cdn.example/a.js"></script><form method="post" action="http://pay.example/in"><input type="password"></form>'
    r = httpx.Response(200, html=html, extensions={"paysec_url": "https://pay.example/"})
    assert {(f.rule_id, f.severity) for f in web._page(r, "https://pay.example/")} == {("WEB-012", "medium"), ("WEB-013", "high")}
