"""Nessus and Nmap results, and where people act from."""
import pytest

from test_product import TestClient, app, login, wait_scan
from paysec import db as D, network
from paysec.api import client_ip


def nessus(*items, host="10.1.2.3"):
    rows = "".join(f'<ReportItem port="{p}" svc_name="x" protocol="tcp" severity="{s}" pluginID="{i}" pluginName="{t}" pluginFamily="F"><description>Long text</description><synopsis>Short text</synopsis>'
                   f'<solution>Update it.</solution><cve>CVE-2024-0001</cve><cwe>326</cwe><plugin_output>{o}</plugin_output></ReportItem>' for p, s, i, t, o in items)
    return (f'<?xml version="1.0" ?><NessusClientData_v2><Policy><Preferences><ServerPreferences><preference><name>login</name><value>scan-login-detail</value></preference></ServerPreferences></Preferences></Policy>'
            f'<Report name="r"><ReportHost name="{host}"><HostProperties><tag name="host-ip">{host}</tag><tag name="host-fqdn">db01.bank.test</tag></HostProperties>{rows}</ReportHost></Report></NessusClientData_v2>').encode()


OLD_TLS, SMB = (443, 2, 104743, "TLS 1.0 in use", "TLSv1 is enabled"), (445, 4, 97833, "Windows update missing", "KB missing")
NMAP = b'''<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun scanner="nmap"><host><status state="up"/><address addr="10.1.2.9" addrtype="ipv4"/><hostnames><hostname name="old.bank.test"/></hostnames><ports>
<port protocol="tcp" portid="23"><state state="open"/><service name="telnet"/></port><port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port>
<port protocol="tcp" portid="3389"><state state="filtered"/></port><port protocol="udp" portid="161"><state state="open|filtered"/></port>
<port protocol="tcp" portid="8443"><state state="open"/><service name="https"/><script id="ssl-check" output="&#10;  VULNERABLE:&#10;  Old flaw in TLS library&#10;    State: VULNERABLE&#10;    IDs:  CVE:CVE-2014-0160"/></port>
</ports></host><host><status state="down"/><address addr="10.1.2.10" addrtype="ipv4"/></host></nmaprun>'''


def test_nessus_file():
    r = network.read(nessus(OLD_TLS, SMB, (8443, 2, 104743, "TLS 1.0 in use", "x"), (0, 0, 19506, "Scan information", "x")))
    by = {f.rule_id: f for f in r["findings"]}
    assert r["tool"] == "nessus" and r["hosts"] == ["10.1.2.3"] and r["info"] == 1 and len(by) == 2
    f = by["NET-nessus-104743"]
    assert f.severity == "medium" and f.file == "10.1.2.3 (db01.bank.test) · 443/tcp, 8443/tcp" and f.cwe == "CWE-326" and "CVE-2024-0001" in f.snippet and f.fix == "Update it."
    assert by["NET-nessus-97833"].severity == "critical" and "scan-login-detail" not in repr(r)


def test_nmap_file():
    r = network.read(NMAP)
    assert {(f.rule_id, f.severity) for f in r["findings"]} == {("NET-nmap-tcp-23", "high"), ("NET-nmap-ssl-check", "high")}
    assert r["hosts"] == ["10.1.2.9"] and r["info"] == 2  # 443 and 8443 are open, which is not a problem by itself
    assert next(f for f in r["findings"] if "ssl" in f.rule_id).title == "Old flaw in TLS library"


@pytest.mark.parametrize("data,words", [(b"hello", "isn't a Nessus or Nmap"), (b"<html></html>", "isn't a Nessus or Nmap"), (NMAP[:400], "damaged or incomplete"),
                                        (b'<!DOCTYPE a [<!ENTITY b "c">]><nmaprun></nmaprun>', "XML entities"), (b"<nmaprun></nmaprun>", "No machines"), ("<nmaprun/>".encode("utf-16"), "isn't a Nessus or Nmap")])
def test_bad_files_get_a_clear_answer(data, words):
    with pytest.raises(network.BadFile, match=words):
        network.read(data)


def test_import_again_keeps_the_work_and_sits_next_to_the_code_scan():
    with TestClient(app) as c:
        login(c, "sree")
        aid = c.post("/api/applications", json={"name": "Zed Network App"}).json()["id"]
        form = {"application_id": aid, "authorised_by": "SP Sankar", "authorisation_ref": "NET-1", "confirm_authorised": "true"}

        def send(data, **k):
            return c.post("/api/network-import", data={**form, **k}, files={"file": ("scan.nessus", data)})
        assert send(nessus(OLD_TLS), confirm_authorised="false").status_code == 400 and send(b"nope").status_code == 400
        code = wait_scan(c, c.post("/api/scans", json={"application_id": aid, "kind": "sample", "authorised_by": "SP Sankar", "authorisation_ref": "T-1", "confirm_authorised": True}).json()["id"])
        r = send(nessus(OLD_TLS, SMB)).json()
        assert r["summary"]["last_import"]["added"] == 2 and r["summary"]["counts"]["critical"] == 1
        assert next(a for a in c.get("/api/applications").json() if a["id"] == aid)["last_scan"] == code["id"]  # the code scan is still the main one
        both = c.get(f"/api/findings?scan_id={code['id']}").json()
        assert {"SAST", "On-prem"} <= {f["area"] for f in both}
        f = next(x for x in both if x["rule_id"] == "NET-nessus-97833")
        assert c.post(f"/api/findings/{f['id']}/action", json={"action": "report", "comment": ""}).status_code == 200

        r = send(nessus(OLD_TLS, SMB)).json()["summary"]["last_import"]
        assert (r["added"], r["known"]) == (0, 2) and c.get(f"/api/findings/{f['id']}").json()["status"] == "reported"  # progress kept
        r = send(nessus(OLD_TLS)).json()["summary"]["last_import"]
        x = c.get(f"/api/findings/{f['id']}").json()
        assert r["not_seen"] == 1 and x["extra"]["not_seen"] and x["status"] == "reported"  # marked, never closed by itself
        assert send(nessus(OLD_TLS, host="10.9.9.9")).json()["summary"]["last_import"]["not_seen"] == 0  # another machine says nothing about this one
        with D.SessionLocal() as db:
            db.query(D.Finding).filter_by(id=f["id"]).update({"status": "closed"})
            db.commit()
        r = send(nessus(OLD_TLS, SMB)).json()
        assert r["summary"]["last_import"]["back"] == 1
        again = [y for y in c.get(f"/api/findings?scan_id={r['id']}").json() if y["rule_id"] == "NET-nessus-97833"]
        assert sorted(y["status"] for y in again) == ["closed", "new"]
        assert send(nessus((1, 3, 5, "Key shown", "AKIA" + "ABCDEFGHIJKLMNOP"), host="10.8.8.8")).status_code == 200
        assert not any("ABCDEFGHIJKLMNOP" in str(c.get(f"/api/findings/{y['id']}").json()) for y in c.get(f"/api/findings?scan_id={r['id']}").json())
        for page in ("report", "board", "export.csv"):
            assert c.get(f"/api/scans/{code['id']}/{page}").status_code == 200
        login(c, "dev")
        assert send(nessus(OLD_TLS)).status_code == 403


def test_address_behind_a_load_balancer():
    assert client_ip("10.0.0.5", "", 0) == "10.0.0.5" and client_ip("10.0.0.5", "1.2.3.4", 0) == "10.0.0.5"  # not trusted unless set up
    assert client_ip("172.18.0.1", "6.6.6.6, 10.20.1.7", 1) == "10.20.1.7"  # the made-up first value is ignored
    assert client_ip("10.0.0.5", "rubbish", 1) == "10.0.0.5" and client_ip("testclient", "", 0) == "" and client_ip("::ffff:10.1.1.1", "", 0) == "10.1.1.1"


def test_audit_log_has_the_address_and_forgets_it(monkeypatch):
    from datetime import timedelta
    with TestClient(app, client=("10.44.5.6", 5000)) as c:
        c.post("/api/auth/login", json={"username": "zed-nobody", "password": "x"})
        login(c, "tiso")
        rows = c.get("/api/audit").json()
        assert next(r for r in rows if r["action"] == "login_failed" and r["user"] == "zed-nobody")["ip"] == "10.44.5.6"
        with D.SessionLocal() as db:
            row = db.query(D.AuditLog).filter_by(user="zed-nobody").first()
            row.at = D.now() - timedelta(days=D.IP_DAYS + 1)
            db.commit()
        row = next(r for r in c.get("/api/audit").json() if r["user"] == "zed-nobody")
        assert row["ip"] == "" and row["action"] == "login_failed"  # the entry stays
        monkeypatch.setattr(D, "IP_DAYS", 0)
        c.post("/api/auth/login", json={"username": "zed-private", "password": "x"})
        with D.SessionLocal() as db:
            assert db.query(D.AuditLog).filter_by(user="zed-private").first().ip == ""


def test_older_database_gets_the_new_column(tmp_path):
    import os
    import sqlite3
    import subprocess
    import sys
    con = sqlite3.connect(tmp_path / "paysec.db")
    con.execute("CREATE TABLE audit_log (id INTEGER PRIMARY KEY, at DATETIME, user VARCHAR(200), action VARCHAR(100), detail TEXT)")
    con.execute("INSERT INTO audit_log (at, user, action, detail) VALUES ('2026-12-01 10:00:00', 'old', 'login', '')")
    con.commit(), con.close()
    env = {**os.environ, "PAYSEC_DATA": str(tmp_path), "DATABASE_URL": f"sqlite:///{tmp_path / 'paysec.db'}"}
    out = subprocess.run([sys.executable, "-c", "from paysec import db as D; D.init_db(); D.init_db(); s=D.SessionLocal(); r=s.query(D.AuditLog).filter_by(user='old').one(); print(repr(r.ip))"], env=env, capture_output=True, text=True)
    assert out.stdout.strip() == "''", out.stderr
