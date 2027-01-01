"""A report is named after what was scanned, without the person having to do anything."""
import io
import zipfile

from test_product import TestClient, app, login, wait_scan
from paysec import api

AUTH = {"authorised_by": "SP Sankar", "authorisation_ref": "T-1", "confirm_authorised": True}


def test_names():
    n = api._names
    assert n("git", "https://github.com/appsecco/dvna") == ["dvna", "appsecco/dvna"] and n("git", "https://github.com/a/Pay-API.git/") == ["Pay-API", "a/Pay-API"]
    assert n("url", "https://www.paymentconsultant.top/PaySec/?a=1") == ["paymentconsultant.top"] and n("url", "http://10.1.1.1:8443/") == ["10.1.1.1:8443"]
    assert n("upload", "my app.zip") == ["my app"] and n("path", "C:\\Projects\\wallet\\")[0] == "wallet" and n("path", "/srv/code/core/")[0] == "core" and n("sample", "x") == ["SamplePay"]


def test_each_scan_gets_its_own_report_name(tmp_path, monkeypatch):
    monkeypatch.setattr(api.runner, "start", lambda sid: None)  # only the naming matters here
    monkeypatch.setattr(api.runner, "check_git_repo", api.runner.check_git_url)  # these repositories are made up
    with TestClient(app) as c:
        login(c, "sree")
        go = lambda kind, target, **k: c.post("/api/scans", json={**AUTH, "kind": kind, "target": target, **k}).json()
        a = go("git", "https://github.com/one/zed-pay")
        assert a["application"] == "zed-pay"
        assert go("git", "https://github.com/one/zed-pay.git")["application_id"] == a["application_id"]  # the same repository again
        b = go("git", "https://github.com/two/zed-pay")
        assert b["application"] == "two/zed-pay" and go("git", "https://github.com/two/zed-pay/")["application_id"] == b["application_id"]  # another one with the same name
        assert go("git", "https://github.com/one/other", application_id=a["application_id"])["application"] == "zed-pay"  # a choice is respected
        (tmp_path / "zed-folder").mkdir()
        (tmp_path / "zed-folder" / "a.py").write_text("ok = 1\n")
        assert go("path", str(tmp_path / "zed-folder"))["application"] == "zed-folder"
        assert go("sample", "")["application"] == "SamplePay"
        count = len(c.get("/api/applications").json())
        assert c.post("/api/scans", json={**AUTH, "kind": "git", "target": "ftp://x/zed-bad"}).status_code == 400
        assert c.post("/api/scans", json={**AUTH, "kind": "git", "target": "https://github.com/a/zed-no", "confirm_authorised": False}).status_code == 400
        assert len(c.get("/api/applications").json()) == count  # a refused scan adds nothing
        login(c, "sam")  # can't see Sree's applications, so gets his own
        assert go("git", "https://github.com/one/zed-pay")["application_id"] not in (a["application_id"], b["application_id"])


def test_uploaded_zip_and_its_report():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("a.py", "eval(x)\n")
    with TestClient(app) as c:
        login(c, "sree")
        s = c.post("/api/scans/upload", data={"authorised_by": "SP Sankar", "authorisation_ref": "T-1", "confirm_authorised": "true"}, files={"file": ("Zed Wallet.zip", buf.getvalue())}).json()
        s = wait_scan(c, s["id"])
        assert s["application"] == "Zed Wallet"
        for page in ("report", "board"):
            t = c.get(f"/api/scans/{s['id']}/{page}").text
            assert "<b>Zed Wallet</b>" in t and "SamplePay" not in t


def test_the_change_log_has_this_version():
    """So a new version never goes out without saying what changed."""
    from pathlib import Path
    root = Path(__file__).parents[3]
    readme = (root / "README.md").read_text(encoding="utf-8")
    assert f"**Latest version: {api.VERSION}**" in readme and f"### {api.VERSION} · " in readme
