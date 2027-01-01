"""Scanning again never loses anyone's work, and never changes an earlier report."""
import time

from datetime import timedelta

from test_product import TestClient, app, login, wait_scan
from paysec import db as D

AUTH = {"authorised_by": "SP Sankar", "authorisation_ref": "T-1", "confirm_authorised": True}
TEXT = {"ra_raise": "Waiting for the supplier", "mark_fixed": "Changed the query", "ra_accept": "Accepted for go-live"}


class Work:
    def __init__(self, c, name, folder):
        self.c, self.folder = c, folder
        folder.mkdir(exist_ok=True)
        login(c, "sree")
        self.app = c.post("/api/applications", json={"name": name}).json()["id"]

    def write(self, **files):
        for f in self.folder.iterdir():
            f.unlink()
        for n, t in files.items():
            (self.folder / f"{n}.py").write_text(t)

    def scan(self, checks=("code", "passwords"), **k):
        login(self.c, "sree")
        return wait_scan(self.c, self.c.post("/api/scans", json={**AUTH, "application_id": self.app, "kind": "path", "target": str(self.folder), "checks": list(checks), **k}).json()["id"])

    def rows(self, scan, rule="SAST-PY-004"):
        return sorted((f for f in self.c.get(f"/api/findings?scan_id={scan['id']}").json() if f["rule_id"] == rule), key=lambda f: (f["line"], f["id"]))

    def do(self, fid, *steps):
        for who, action in steps:
            login(self.c, who)
            r = self.c.post(f"/api/findings/{fid}/action", json={"action": action, "comment": TEXT.get(action, "Looked at it again"), "reason": "Validated by hand as not a real issue"})
            assert r.status_code == 200, r.text
        return r.json()


CONFIRM = (("sree", "report"), ("tiso", "tiso_confirm"))
CLOSE = (("dev", "mark_fixed"), ("sree", "retest_pass"), ("tiso", "tiso_approve"), ("itao", "itao_close"), ("ciso", "ciso_close"))


def give_dev(w):
    login(w.c, "tiso")
    ids = [p["id"] for p in w.c.get("/api/access").json()["people"] if p["name"] in ("Sree", "Diego Alvarez")]
    w.c.put(f"/api/applications/{w.app}/access", json={"user_ids": ids})


def test_progress_survives_and_old_report_stays(tmp_path):
    with TestClient(app) as c:
        w = Work(c, "Zed Rescan A", tmp_path / "a")
        w.write(a="eval(x)\n")
        s1 = w.scan()
        fid = w.rows(s1)[0]["id"]
        w.do(fid, *CONFIRM)
        w.write(a="import os\n\n\neval(x)\n")  # code added above, so the line moved
        s2 = w.scan()
        (f,) = w.rows(s2)
        assert (f["id"], f["status"], f["line"]) == (fid, "confirmed", 4) and f["clock"]["fix"]["days"] == 15 and s2["summary"]["carried"]["kept"] == 1
        full = c.get(f"/api/findings/{fid}").json()
        assert [e["action"] for e in full["events"]] == ["report", "tiso_confirm"] and full["actions"] is not None
        (old,) = w.rows(s1)
        assert old["id"] != fid and old["status"] == "confirmed" and old["line"] == 1 and old["extra"]["continued_as"] == fid
        login(c, "tiso")
        r = c.post(f"/api/findings/{old['id']}/action", json={"action": "ra_raise", "comment": "x"})
        assert r.status_code == 409 and f"#{fid}" in r.json()["detail"] and c.post(f"/api/findings/{old['id']}/comment", json={"comment": "hello"}).status_code == 409
        assert "TISO" in c.get(f"/api/scans/{s1['id']}/report").text and c.get(f"/api/scans/{s2['id']}/report").status_code == 200
        login(c, "dev")
        give_dev(w)
        login(c, "dev")
        mine = [x["id"] for x in c.get("/api/queue").json()]
        assert fid in mine and old["id"] not in mine  # once in the queue, not once for every scan


def test_gone_closed_and_back(tmp_path):
    with TestClient(app) as c:
        w = Work(c, "Zed Rescan B", tmp_path / "b")
        give_dev(w)
        w.write(a="eval(x)\n", b="ok = 1\n")
        fid = w.rows(w.scan())[0]["id"]
        w.do(fid, *CONFIRM)
        assert w.rows(w.scan(checks=["passwords"]))[0]["extra"].get("not_seen", "") == ""  # that check was off, so nothing can be said
        w.write(b="ok = 1\n")
        s = w.scan()
        (f,) = w.rows(s)
        assert f["status"] == "confirmed" and f["extra"]["not_seen"] and s["summary"]["carried"]["not_seen"] == 1  # marked, not closed
        assert w.do(fid, *CLOSE)["status"] == "closed"
        assert w.rows(w.scan())[0]["status"] == "closed"  # the sign-off stays on the current record
        w.write(a="eval(x)\n")
        s = w.scan()
        a, b = sorted(w.rows(s), key=lambda f: f["id"])
        assert (a["id"], a["status"]) == (fid, "closed") and b["status"] == "new" and b["extra"]["came_back_from"] == fid and s["summary"]["carried"]["back"] == 1


def test_two_the_same_in_one_file_stay_apart(tmp_path):
    with TestClient(app) as c:
        w = Work(c, "Zed Rescan C", tmp_path / "c")
        w.write(a="eval(x)\ny = 1\neval(x)\n")
        first, second = w.rows(w.scan())
        w.do(second["id"], *CONFIRM)
        again = w.rows(w.scan())
        assert [(f["line"], f["status"]) for f in again] == [(1, "new"), (3, "confirmed")] and again[1]["id"] == second["id"]


def test_untouched_findings_are_simply_replaced(tmp_path):
    with TestClient(app) as c:
        w = Work(c, "Zed Rescan D", tmp_path / "d")
        w.write(a="eval(x)\n")
        one = w.rows(w.scan())[0]["id"]
        w.write(a="ok = 1\n")
        assert w.rows(w.scan()) == []
        login(c, "sree")
        assert one not in [x["id"] for x in c.get("/api/queue").json()]


def test_risk_acceptance_and_dismissal_are_kept(tmp_path):
    with TestClient(app) as c:
        w = Work(c, "Zed Rescan E", tmp_path / "e")
        w.write(a="eval(x)\n", b="exec(y)\n")
        a, b = sorted(w.rows(w.scan()), key=lambda f: f["file"])
        w.do(a["id"], *CONFIRM)
        login(c, "tiso")
        until = (D.now().date() + timedelta(days=30)).isoformat()
        assert c.post(f"/api/findings/{a['id']}/action", json={"action": "ra_raise", "comment": "Waiting for the supplier", "until": until}).status_code == 200
        w.do(a["id"], ("itao", "ra_accept"), ("iso", "ra_endorse"))
        assert w.do(b["id"], ("sree", "fp_propose"), ("tiso", "fp_approve"))["status"] == "dismissed"
        s = w.scan()
        got = {f["id"]: f for f in w.rows(s)}
        assert got[a["id"]]["status"] == "risk_accepted" and got[a["id"]]["clock"]["due"] == until and got[b["id"]]["status"] == "dismissed" and len(got) == 2
        assert s["summary"]["counts"]["high"] == 1  # the dismissed one is not counted again


def test_work_left_under_older_scans_is_picked_up(tmp_path):
    """Before 1.5.5 each scan had its own rows, so work could be stuck under an older scan."""
    with TestClient(app) as c:
        w = Work(c, "Zed Rescan F", tmp_path / "f")
        w.write(a="eval(x)\n")
        s1 = w.scan()
        fid = w.rows(s1)[0]["id"]
        w.scan()
        w.do(fid, *CONFIRM)  # worked on under the older scan
        (f,) = w.rows(w.scan())
        assert f["id"] == fid and f["status"] == "confirmed"


def test_website_progress_and_dismissals(tmp_path, monkeypatch):
    import http.server
    import threading

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
        do_OPTIONS = do_GET

        def log_message(self, *a):
            pass
    s = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    monkeypatch.setenv("PAYSEC_LIVE_ALLOW", "127.0.0.1/32")
    with TestClient(app) as c:
        w = Work(c, "Zed Rescan G", tmp_path / "g")
        w.write(a="eval(x)\n")
        code = w.rows(w.scan())[0]["id"]
        w.do(code, *CONFIRM)
        site = lambda: w.scan(kind="url", target=f"http://127.0.0.1:{s.server_port}/")
        r = site()
        http1, csp = w.rows(r, "WEB-001")[0]["id"], w.rows(r, "WEB-H-CONTENT-")[0]["id"]
        w.do(http1, *CONFIRM)
        w.do(csp, ("sree", "fp_propose"), ("tiso", "fp_approve"))
        r = site()
        assert [(f["id"], f["status"]) for f in w.rows(r, "WEB-001")] == [(http1, "confirmed")] and [(f["id"], f["status"]) for f in w.rows(r, "WEB-H-CONTENT-")] == [(csp, "dismissed")]
        assert w.rows(w.scan())[0]["id"] == code  # a website check does not disturb the code's findings
    s.shutdown()


def test_dashboard_goes_down_when_things_are_fixed(tmp_path):
    with TestClient(app) as c:
        w = Work(c, "Zed Rescan H", tmp_path / "h")
        give_dev(w)
        dash = lambda: c.get(f"/api/dashboard?application_id={w.app}").json()
        w.write(a="eval(x)\n", b="exec(y)\n")
        one, two = w.rows(w.scan())
        d = dash()
        assert d["severity"]["high"] == 2 and d["open"] == 2 and d["projects"][0]["high"] == 2
        w.do(one["id"], *CONFIRM)
        w.do(one["id"], *CLOSE)
        d = dash()
        assert d["severity"]["high"] == 1 and d["open"] == 1 and d["closed"] == 1 and d["projects"][0]["high"] == 1 and sum(a["high"] for a in d["areas"]) == 1
        w.do(two["id"], *CONFIRM)
        w.write(a="ok = 1\n")
        w.scan()
        d = dash()
        assert (d["open"], d["not_seen"], d["closed"]) == (1, 1, 1)  # gone from the code, but still needs its sign-off
        w.do(two["id"], *CLOSE)
        d = dash()
        assert (d["open"], d["not_seen"], d["closed"]) == (0, 0, 2) and sum(d["severity"].values()) == 0 and d["projects"] == [] and sum(d["latest_scans"][0]["open"].values()) == 0
        assert {"id": w.app, "name": "Zed Rescan H"} in d["choices"]
        assert d["latest_scans"][0]["finished_at"].endswith(("Z", "+00:00"))  # says which time zone it is


def test_wrong_repository_address_is_refused_before_a_scan_starts():
    with TestClient(app) as c:
        c.post("/api/auth/demo-switch", json={"username": "sree"})
        before = len(c.get("/api/scans").json()), len(c.get("/api/applications").json())
        for target, says in (("https://www.example.com", "choose Live URL / API"), ("https://github.com", "not a repository"), (" https://github.com/someone ", "not a repository"),
                             ("www.example.com", "full address"), ("", "full address"), ("https://github.com.example.com/a/b", "not one of the code sites")):
            r = c.post("/api/scans", json={"kind": "git", "target": target, "authorised_by": "SP Sankar", "authorisation_ref": "T-1", "confirm_authorised": True})
            assert r.status_code == 400 and says in r.json()["detail"], (target, r.text)
        assert before == (len(c.get("/api/scans").json()), len(c.get("/api/applications").json()))  # nothing left behind


def test_every_application_can_say_whether_it_needs_a_security_test(tmp_path):
    with TestClient(app) as c:
        w = Work(c, "Zed Rescan T", tmp_path / "t")
        w.write(a="eval(x)\n")
        c.post("/api/auth/demo-switch", json={"username": "sree"})
        r = c.post("/api/scans", json={"kind": "path", "target": str(w.folder), "authorised_by": "SP Sankar", "authorisation_ref": "T-1", "confirm_authorised": True}).json()
        aid = r["application_id"]
        get = lambda: next(a for a in c.get("/api/applications").json() if a["id"] == aid)
        assert get()["risk"] is None and get()["tier"] == ""  # a scan does not answer for you
        put = lambda **a: c.put(f"/api/applications/{aid}/triage", json={"answers": a})
        assert put().json()["risk"]["level"] == "low"  # answered: none of these
        assert put(pci=True, mobile=True).json()["risk"] == {**get()["risk"], "score": 5, "level": "medium"}
        assert put(internet=True, payments=True).json()["risk"]["level"] == "high"  # score 7, but it is internet-facing and moves money
        assert put(**{q["id"]: True for q in c.get("/api/triage/questions").json()["questions"]}).json()["risk"]["level"] == "critical"
        assert put(nonsense=True).status_code == 400
        c.post("/api/auth/demo-switch", json={"username": "dev"})
        assert put(pci=False).status_code == 403
        c.post("/api/auth/demo-switch", json={"username": "ciso"})
        assert any(x["action"] == "triage_answered" and "high (7) -> critical (43)" in x["detail"] for x in c.get("/api/audit").json())


def test_dashboard_numbers_and_their_lists_always_agree(tmp_path):
    with TestClient(app) as c:
        busy, clean = Work(c, "Zed Rescan J", tmp_path / "j"), Work(c, "Zed Rescan K", tmp_path / "k")
        give_dev(busy)
        busy.write(a="eval(x)\n", b="exec(y)\n")
        one, _ = busy.rows(busy.scan())
        busy.do(one["id"], *CONFIRM)
        busy.do(one["id"], *CLOSE)
        clean.write(a="ok = 1\n")
        clean.scan()  # the newest scan of all is clean, which used to make every list empty
        login(c, "sree")
        for scope in ("", f"&application_id={busy.app}", f"&application_id={clean.app}"):
            d = c.get("/api/dashboard?x=1" + scope).json()
            n = lambda q: len(c.get(f"/api/findings?current=true{scope}&{q}").json())
            assert d["open"] == n("status=open") and d["closed"] == n("status=closed")
            assert all(d["severity"][s] == n(f"status=open&severity={s}") for s in d["severity"])
            assert all(sum(a[s] for s in d["severity"]) == n(f"status=open&area={a['area']}") for a in d["areas"])
        assert c.get(f"/api/dashboard?application_id={busy.app}").json()["open"] == 1


def test_my_queue_lists_only_what_waits_on_me(tmp_path):
    with TestClient(app) as c:
        w = Work(c, "Zed Rescan L", tmp_path / "l")
        give_dev(w)
        w.write(a="eval(x)\n")
        fid = w.rows(w.scan())[0]["id"]

        def waiting():
            out = []
            for who in ("sree", "dev", "tiso", "itao", "ciso", "iso"):
                login(c, who)
                out += [who] if fid in [x["id"] for x in c.get("/api/queue").json()] else []
            return out
        order = [["sree"]]
        assert waiting() == ["sree"]
        for step in (*CONFIRM, *CLOSE):
            w.do(fid, step)
            order.append(waiting())
        assert order == [["sree"], ["tiso"], ["dev"], ["sree"], ["tiso"], ["itao"], ["ciso"], []]


def test_nothing_is_created_for_a_wrong_name_file_or_folder(tmp_path):
    import io
    import zipfile
    with TestClient(app) as c:
        login(c, "sree")
        names = lambda: [a["name"] for a in c.get("/api/applications").json()]
        scans = lambda: len(c.get("/api/scans").json())
        before = names(), scans()
        ok = {"authorised_by": "SP Sankar", "authorisation_ref": "T-1", "confirm_authorised": True}
        (tmp_path / "empty").mkdir()
        assert "empty" in c.post("/api/scans", json={"kind": "path", "target": str(tmp_path / "empty"), **ok}).json()["detail"]
        nothing = io.BytesIO()
        zipfile.ZipFile(nothing, "w").close()
        for data, says in ((b"not a zip", "not a working .zip"), (nothing.getvalue(), "empty")):
            r = c.post("/api/scans/upload", data={**ok, "confirm_authorised": "true"}, files={"file": ("code.zip", data)})
            assert r.status_code == 400 and says in r.json()["detail"]
        assert c.post("/api/applications", json={"name": "   "}).status_code == 400
        assert (names(), scans()) == before
        assert c.post("/api/applications", json={"name": " Zed  Rescan M "}).json()["name"] == "Zed Rescan M"
        assert "already" in c.post("/api/applications", json={"name": "zed rescan m"}).json()["detail"]


def test_a_scan_that_read_nothing_or_was_cut_off_is_never_shown_as_clean(tmp_path):
    from paysec import db as D, runner
    with TestClient(app) as c:
        w = Work(c, "Zed Rescan N", tmp_path / "n")
        (w.folder / "photo.jpg").write_bytes(b"\xff\xd8\xff")
        r = c.post("/api/scans", json={**AUTH, "application_id": w.app, "kind": "path", "target": str(w.folder)}).json()
        for _ in range(60):
            r = c.get(f"/api/scans/{r['id']}").json()
            if r["status"] in ("done", "failed"):
                break
            time.sleep(0.5)
        assert r["status"] == "failed" and "nothing was checked" in r["error"]
        db = D.SessionLocal()
        x = D.Scan(application_id=w.app, kind="path", target="x", checks=["code"], authorised_by="SP", authorisation_ref="T", authorisation_scope="", started_by=1, status="running")
        db.add(x)
        db.commit()
        runner.stop_lost_scans(db)
        assert x.status == "failed" and "stopped while" in x.error
        db.close()
