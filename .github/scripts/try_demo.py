"""Starts the laptop demo with its own start file, signs in, scans the sample app and checks the result."""
import http.cookiejar
import json
import os
import pathlib
import subprocess
import sys
import time
import urllib.request

WIN, PORT = os.name == "nt", "8090"
ROOT = f"http://127.0.0.1:{PORT}/api"
jar = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))


def call(path, body=None):
    req = urllib.request.Request(ROOT + path, data=json.dumps(body).encode() if body is not None else None, headers={"Content-Type": "application/json"})
    return json.loads(jar.open(req, timeout=60).read())


if "--again" in sys.argv:  # as after a git pull: a source file is newer than the installed copy
    time.sleep(1)
    pathlib.Path("backend/paysec/api.py").touch()
log = open("../demo.log", "w")
p = subprocess.Popen(["cmd", "/c", "start-demo.bat"] if WIN else ["./start-demo.sh"], stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
try:
    for _ in range(600):
        try:
            version = call("/health")["version"]
            break
        except OSError:
            if p.poll() is not None:
                raise SystemExit("The start file stopped:\n" + pathlib.Path("../demo.log").read_text(errors="replace"))
            time.sleep(1)
    else:
        raise SystemExit("It did not start in 10 minutes:\n" + pathlib.Path("../demo.log").read_text(errors="replace"))
    call("/auth/demo-switch", {"username": "sree"})
    app = call("/applications")[0]["id"]
    s = call("/scans", {"application_id": app, "kind": "sample", "authorised_by": "Automatic test", "authorisation_ref": "CI", "confirm_authorised": True})
    while s["status"] not in ("done", "failed"):
        time.sleep(1)
        s = call(f"/scans/{s['id']}")
    text = pathlib.Path("../demo.log").read_text(errors="replace")
    print("version", version, "|", s["status"], s["error"], "|", s["summary"].get("counts"), "|", s["engines"])
    print("--- start file said ---\n" + text[-1500:])
    assert s["status"] == "done" and s["summary"]["counts"]["critical"] >= 20, "the sample app should give at least 20 criticals"
    assert s["engines"]["semgrep"].startswith("ok"), "Semgrep was installed but not used"
    assert "Installing this version" in text, "the start file did not install this version"
finally:
    subprocess.run(["taskkill", "/F", "/T", "/PID", str(p.pid)] if WIN else ["pkill", "-f", "paysec serve"], capture_output=True)
    time.sleep(3)
