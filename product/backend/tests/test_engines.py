"""Engine adapters: Semgrep runs for real when installed; Trivy and Gitleaks are exercised with
stand-in executables that emit their documented JSON (field names from Trivy v0.77.0 pkg/types and
Gitleaks v8.30.1 report/finding.go)."""
import json
import os
import shutil
import stat
import tempfile
from pathlib import Path

import pytest

from paysec import engine, sample
from paysec.scanners import external

TRIVY_JSON = {
    "SchemaVersion": 2, "ArtifactName": ".", "ArtifactType": "filesystem",
    "Results": [
        {"Target": "package-lock.json", "Class": "lang-pkgs", "Type": "npm", "Vulnerabilities": [
            {"VulnerabilityID": "CVE-2021-44906", "PkgName": "minimist", "InstalledVersion": "1.2.5", "FixedVersion": "1.2.6",
             "Severity": "CRITICAL", "Title": "Prototype Pollution in minimist", "CweIDs": ["CWE-1321"],
             "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2021-44906"},
            {"VulnerabilityID": "CVE-2099-0001", "PkgName": "left-pad", "InstalledVersion": "1.0.0", "FixedVersion": "",
             "Severity": "MEDIUM", "Description": "Made-up advisory only Trivy knows about."}]},
        {"Target": "Dockerfile", "Class": "config", "Type": "dockerfile", "Misconfigurations": [
            {"Type": "Dockerfile Security Check", "ID": "DS-0002", "Title": "Image user should not be 'root'", "Severity": "HIGH",
             "Message": "Last USER command in Dockerfile should not be 'root'", "Resolution": "Add 'USER <non root user name>' line to the Dockerfile",
             "Status": "FAIL", "CauseMetadata": {"StartLine": 5, "EndLine": 5}},
            {"ID": "DS-0026", "Title": "No HEALTHCHECK defined", "Severity": "LOW", "Status": "PASS"}]},
    ],
}

GITLEAKS_JSON = [
    {"RuleID": "aws-access-token", "Description": "Identified a pattern that may indicate AWS credentials", "StartLine": 1, "EndLine": 1,
     "StartColumn": 40, "EndColumn": 60, "Match": "REDACTED", "Secret": "REDACTED", "File": "config/prod.json", "Entropy": 3.6,
     "Fingerprint": "config/prod.json:aws-access-token:1"},
    {"RuleID": "generic-api-key", "Description": "Detected a Generic API Key", "StartLine": 2, "File": "src/storage.js",
     "Match": "REDACTED", "Secret": "REDACTED", "Fingerprint": "x"},
]


def _stub(dirpath: Path, name: str, payload, out_flag: str, version: str):
    """Fake CLI: writes payload to the path after out_flag; prints a version otherwise."""
    p = dirpath / name
    p.write_text(f"""#!/usr/bin/env python3
import sys, json
a = sys.argv[1:]
if a and a[0] in ("--version", "version"):
    print("{version}"); sys.exit(0)
if "--offline-scan" in a or "dir" in a:
    assert "--disable-telemetry" in a or "--no-banner" in a
out = a[a.index("{out_flag}") + 1]
json.dump(json.loads({json.dumps(payload)!r}), open(out, "w"))
""")
    p.chmod(p.stat().st_mode | stat.S_IEXEC)


@pytest.fixture()
def fake_tools(monkeypatch, tmp_path):
    if os.name == "nt":
        pytest.skip("the stand-in tools are shell scripts")
    bindir = tmp_path / "bin"
    bindir.mkdir()
    _stub(bindir, "trivy", TRIVY_JSON, "--output", "Version: 0.77.0")
    _stub(bindir, "gitleaks", GITLEAKS_JSON, "--report-path", "8.30.1")
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    cache = tmp_path / "trivy-cache" / "db"
    cache.mkdir(parents=True)
    (cache / "trivy.db").write_text("stub")
    (cache / "metadata.json").write_text("{}")
    monkeypatch.setattr(external, "TRIVY_CACHE", str(tmp_path / "trivy-cache"))
    return bindir


def test_parse_trivy_maps_vulns_and_misconfig():
    fs = external.parse_trivy(TRIVY_JSON, Path("."), "p")
    ids = {f.rule_id: f for f in fs}
    assert ids["SCA-CVE-2021-44906"].severity == "critical" and ids["SCA-CVE-2021-44906"].extra["fixed"] == "1.2.6"
    assert "No fixed version" in ids["SCA-CVE-2099-0001"].fix
    assert ids["IAC-DS-0002"].area == "Container" and ids["IAC-DS-0002"].line == 5
    assert "IAC-DS-0026" not in ids  # passed checks are not findings


def test_parse_gitleaks_masks_and_ranks():
    root = sample.create(tempfile.mkdtemp())
    fs = external.parse_gitleaks(GITLEAKS_JSON, root / "payments-api", "payments-api")
    aws = next(f for f in fs if "aws" in f.rule_id)
    assert aws.severity == "critical" and ("AKIA" + "IOSFODNN7EXAMPLE") not in aws.snippet
    assert next(f for f in fs if "generic" in f.rule_id).severity == "high"


def test_engines_merge_into_scan(fake_tools):
    root = sample.create(tempfile.mkdtemp())
    res = engine.scan_path(str(root / "payments-api"))
    p = res["projects"][0]
    assert p.engines["trivy"].startswith("ok") and p.engines["gitleaks"].startswith("ok")
    # Same CVE found by built-in advisories and Trivy -> one finding, marked confirmed
    minimist = [f for f in p.findings if f.rule_id == "SCA-CVE-2021-44906"]
    assert len(minimist) == 1 and "trivy" in minimist[0].extra.get("confirmed_by", [])
    # Advisory only Trivy knows -> added
    assert any(f.rule_id == "SCA-CVE-2099-0001" for f in p.findings)
    # Same root-user Dockerfile line found by built-in rule and Trivy -> one finding
    assert len([f for f in p.findings if f.file == "Dockerfile" and f.line == 5]) == 1
    # Gitleaks AWS key on the line the built-in rule also flagged -> one finding, confirmed
    aws = [f for f in p.findings if f.file == "config/prod.json" and f.line == 1 and f.area == "Passwords"]
    assert len(aws) == 1 and "gitleaks" in aws[0].extra.get("confirmed_by", [])


@pytest.mark.skipif(os.name == "nt", reason="the stand-in tool is a shell script")
def test_engine_failure_never_stops_scan(monkeypatch, tmp_path):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    bad = bindir / "gitleaks"
    bad.write_text("#!/bin/sh\necho boom >&2\nexit 3\n")
    bad.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    root = sample.create(tempfile.mkdtemp())
    res = engine.scan_path(str(root / "payments-api"), ["passwords"])
    assert res["engines"]["gitleaks"].startswith("failed")
    assert any(f.area == "Passwords" for f in res["projects"][0].findings)  # built-in rules still ran


@pytest.mark.skipif(not shutil.which("semgrep"), reason="semgrep not installed")
def test_semgrep_dataflow_real():
    root = sample.create(tempfile.mkdtemp())
    fs, st = external.semgrep(root / "payments-api", "payments-api")
    assert st.startswith("ok")
    got = {(f.rule_id, f.file) for f in fs}
    assert ("SG-py.sqli", "py/app.py") in got
    assert ("SG-js.command-injection", "src/routes/refunds.js") in got
    assert ("SG-java.sqli", "creds/PasswordUtil.java") in got
    assert ("SG-js.amount-from-client", "src/routes/refunds.js") in got


@pytest.mark.skipif(not shutil.which("semgrep"), reason="semgrep not installed")
def test_semgrep_no_false_positive_on_safe_code(tmp_path):
    (tmp_path / "safe.py").write_text(
        "from flask import Flask, request\napp = Flask(__name__)\n"
        "@app.route('/p/<pid>')\ndef p(pid):\n    db.execute('SELECT * FROM payments WHERE id = ?', (pid,))\n"
        "    n = int(request.args.get('n'))\n    db.execute(f'SELECT * FROM t LIMIT {n}')\n")
    (tmp_path / "safe.js").write_text(
        "router.get('/r/:id', async (req, res) => { const rows = await db.query('SELECT * FROM r WHERE id = $1', [req.params.id]); });\n")
    fs, st = external.semgrep(tmp_path, "safe")
    assert st.startswith("ok") and fs == [], [(f.rule_id, f.line) for f in fs]


def test_names_that_start_with_a_dot_keep_it():
    assert external._rel("./.env") == ".env" and external._rel(".github/workflows/a.yml") == ".github/workflows/a.yml" and external._rel("././a/b.py") == "a/b.py"


@pytest.mark.skipif(not shutil.which("gitleaks"), reason="gitleaks not installed")
def test_gitleaks_real(tmp_path):
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "a.env").write_text("token=ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5\n")
    fs, st = external.gitleaks(tmp_path, "p")
    assert st.startswith("ok") and [f.file for f in fs] == ["sub/a.env"] and (tmp_path / "sub" / "a.env").exists()
