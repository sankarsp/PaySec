"""The CTO report, and the promise that no report shows a password, key or card number."""
import re

from test_product import TestClient, app, login, wait_scan
from test_rescan import CLOSE, CONFIRM, Work, give_dev
from paysec.scanners.base import hide


def words(html):
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", html))


def test_values_are_hidden_and_code_stays_readable():
    card = "4111 1111 " + "1111 1111"
    weak = ["Winter" + "2026!", "change" + "me", "P@ss.w0" + "rd$", "Pass.wo" + "rd1", "Ab" + "c1"]
    hexkey = "9f0d1234" * 4
    samples = [(f'{{"testCard": "{card}"}}', card), (f"postgres://app:{weak[2]}@db/x", weak[2]), (f'KEY_HEX = "{hexkey}"', hexkey)]
    for w in weak:
        samples += [(f"ENV DB_PASS" + f"WORD={w}", w), (f"pass" + f"word: {w}", w), (f'String pwd = "{w}";', w)]
    for text, secret in samples:
        assert secret not in hide(text) and "•" in hide(text) and hide(hide(text)) == hide(text), text
    for text in ('password = os.environ["DB"]', "API_TOKEN: ${{ secrets.X }}", "if (password == null)", "passwords = load()", "def login(username, password):", "amount: 1234567890123", "mapping = a1"):
        assert hide(text) == text


def test_no_report_shows_a_secret_and_every_number_agrees():
    with TestClient(app) as c:
        login(c, "sree")
        s = wait_scan(c, c.post("/api/scans", json={"kind": "sample", "authorised_by": "SP Sankar", "authorisation_ref": "T-1", "confirm_authorised": True}).json()["id"])
        aid = s["application_id"]
        pages = [c.get(u).text for u in (f"/api/reports/cto?application_id={aid}", f"/api/scans/{s['id']}/report", f"/api/scans/{s['id']}/board", f"/api/scans/{s['id']}/sarif", f"/api/scans/{s['id']}/export.csv")]
        pages += [c.get(f"/api/findings/{f['id']}").text for f in c.get(f"/api/findings?scan_id={s['id']}").json()]
        for secret in ("4111 1111 " + "1111 1111", "Winter" + "2026", "AKIA" + "IOSFODNN7EXAMPLE"):
            assert not any(secret in p for p in pages), secret
        d, t = c.get(f"/api/dashboard?application_id={aid}").json(), words(pages[0])
        for k in d["severity"]:
            assert f"{d['severity'][k]} {k}, open" in t
        assert f"{d['open']} all open" in t and "What we need from you" in t and "Not tested" in t and "Red" in t


def test_cto_report_follows_the_fix_and_respects_access(tmp_path):
    with TestClient(app) as c:
        w = Work(c, "Zed Cto A", tmp_path / "a")
        give_dev(w)
        w.write(a="eval(x)\n")
        s = w.scan()
        fid = w.rows(s)[0]["id"]
        cto = lambda: words(c.get(f"/api/reports/cto?application_id={w.app}").text)
        assert "Amber" in cto() and "1 high, open" in cto() and "Not reviewed yet" in cto()
        w.do(fid, *CONFIRM)
        assert "Developers 1 1 0" in cto()
        w.do(fid, *CLOSE)
        t = cto()
        assert "No critical or high finding is open" in t and "0 all open 1 fixed and signed off" in t and "1 fix passed a re-test so far, 1 on time" in t
        board = words(c.get(f"/api/scans/{s['id']}/board").text)
        assert "Overall position: Green" in board and "1 have been fixed" in board
        login(c, "sam")
        assert c.get(f"/api/reports/cto?application_id={w.app}").status_code in (403, 404)
        assert "Zed Cto A" not in c.get("/api/reports/cto").text
        login(c, "admin")
        assert c.get("/api/reports/cto").status_code == 404


def test_cto_report_escapes_what_people_type(tmp_path):
    with TestClient(app) as c:
        w = Work(c, "Zed <script>alert(1)</script>", tmp_path / "x")
        w.write(a="ok = 1\n")
        w.scan()
        assert "<script>alert" not in c.get(f"/api/reports/cto?application_id={w.app}").text


def test_a_variable_in_a_database_url_is_not_a_password():
    from paysec.scanners import rules
    rule = next(r for r in rules.ALL_RULES if r.id == "SEC-009") if hasattr(rules, "ALL_RULES") else next(r for v in vars(rules).values() if isinstance(v, list) for r in v if getattr(r, "id", "") == "SEC-009")
    hit = lambda t: bool(rule._re.search(t) and not (rule._ex and rule._ex.search(t)))
    base = "postgres" + "://app:"
    assert hit(base + "S3cr" + "etX@db/x") and hit(base + "{abc" + "!x@db/x")
    assert not hit(base + "{password}@db/x") and not hit(base + "{cfg.db_pw}@db/x") and not hit(base + "{weak[2]}@db/x")
