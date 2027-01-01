"""Command line: run the server, scan a drive/folder, PR check, sandbox worker, sample app, licences."""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from types import SimpleNamespace as NS

from . import engine, report, sample
from .scanners import base


def _standalone_report(res, path, authorised_by, ref, board=False) -> str:
    fid = 0
    findings = []
    for p in res["projects"]:
        for f in p.findings:
            fid += 1
            f.snippet = base.hide(f.snippet)
            findings.append(NS(id=fid, events=[], status="new", fp_reason="", fp_evidence="", **{k: getattr(f, k) for k in (
                "project", "rule_id", "area", "severity", "title", "file", "line", "snippet", "fix", "meaning", "impact", "fingerprint")}))
    comps = [c for p in res["projects"] for c in p.components]
    scan = NS(id="CLI", kind="sample" if "samplepay" in path.lower() else "path", target=path, checks=res["checks"],
              authorised_by=authorised_by, authorisation_ref=ref, created_at=datetime.now(timezone.utc),
              summary={"project_order": [p.name for p in res["projects"]], "engines": res.get("engines", {})}, sbom={"components": comps})
    app = NS(name=os.path.basename(os.path.normpath(path)) or path, tier="")
    supp = [{"title": f.title, "project": f.project, "file": f.file, "line": f.line, "reason": "Approved false positive"} for f in res["suppressed"]]
    return report.render_board(app, scan, findings) if board else report.render_report(app, scan, findings, supp, [])


def main(argv=None):
    if argv is None and os.name == "nt" and not sys.flags.utf8_mode:  # Windows reads files in an old local encoding unless told otherwise
        import subprocess
        sys.exit(subprocess.call([sys.executable, "-X", "utf8", "-m", "paysec.cli", *sys.argv[1:]]))
    ap = argparse.ArgumentParser(prog="paysec", description="PaySec Review — payments security review platform")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("serve", help="Run the web app and API")
    s.add_argument("--host", default=os.environ.get("PAYSEC_HOST", "127.0.0.1"))
    s.add_argument("--port", type=int, default=int(os.environ.get("PAYSEC_PORT", "8080")))
    s.add_argument("--demo", action="store_true", help="Seed demo people for every role and the SamplePay app")

    sc = sub.add_parser("scan", help="Scan a drive or folder and write a shareable report (no server needed)")
    sc.add_argument("path")
    sc.add_argument("--authorised-by", required=True, help='Name of the system owner who authorised the scan')
    sc.add_argument("--ref", required=True, help="Authorisation reference (ticket, email or change number)")
    sc.add_argument("--checks", default=",".join(engine.ALL_CHECKS))
    sc.add_argument("--out", default="paysec-report.html")
    sc.add_argument("--board", help="Also write a one-page board summary to this file")
    sc.add_argument("--json", help="Also write findings as JSON")
    sc.add_argument("--sarif", help="Also write SARIF 2.1 (GitHub code scanning, Azure DevOps)")
    sc.add_argument("--sbom", help="Also write a CycloneDX SBOM")
    sc.add_argument("--suppressions", help="JSON file of approved false positives {fingerprint: code_hash}")

    pr = sub.add_parser("pr-check", help="Fail a pull request when new findings at or above a severity are present")
    pr.add_argument("path", nargs="?", default=".")
    pr.add_argument("--fail-on", default="high", choices=base.SEVERITIES)
    pr.add_argument("--sarif", default="paysec.sarif")
    pr.add_argument("--suppressions")

    sub.add_parser("engines", help="Show which open-source engines are installed")
    sub.add_parser("update-db", help="Download or refresh Trivy's vulnerability database (needs network)")

    w = sub.add_parser("worker", help="Run the sealed scan sandbox worker")
    w.add_argument("--dir", default=os.environ.get("PAYSEC_SANDBOX_DIR", "/sandbox"))

    sm = sub.add_parser("sample", help="Write the SamplePay deliberately vulnerable app to a folder")
    sm.add_argument("dest", nargs="?", default="./samplepay")

    li = sub.add_parser("licence", help="Licence tools")
    lsub = li.add_subparsers(dest="lcmd", required=True)
    iss = lsub.add_parser("issue", help="(Vendor only) issue a signed licence")
    iss.add_argument("--key", required=True)
    iss.add_argument("--customer", required=True)
    iss.add_argument("--edition", default="30-day trial")
    iss.add_argument("--expires", required=True)
    iss.add_argument("--seats", type=int, default=25)
    iss.add_argument("--out", default="licence.json")
    lsub.add_parser("status", help="Show the installed licence")

    a = ap.parse_args(argv)

    if a.cmd == "serve":
        import uvicorn
        if a.demo:
            os.environ["PAYSEC_DEMO"] = "1"
        print(f"PaySec Review on http://{a.host}:{a.port}", flush=True)
        uvicorn.run("paysec.api:app", host=a.host, port=a.port, log_level="warning", proxy_headers=False)  # see client_ip in api.py

    elif a.cmd == "scan":
        supp = json.load(open(a.suppressions)) if a.suppressions else {}
        def prog(i, n, name):
            print(f"  [{i + 1}/{n}] {name}", flush=True)
        print(f"Scanning {a.path} (authorised by {a.authorised_by}, {a.ref})")
        res = engine.scan_path(a.path, a.checks.split(","), supp, prog)
        open(a.out, "w").write(_standalone_report(res, a.path, a.authorised_by, a.ref))
        if a.board:
            open(a.board, "w").write(_standalone_report(res, a.path, a.authorised_by, a.ref, board=True))
        if a.json:
            json.dump({"root": res["root"], "projects": [{"name": p.name, "types": p.types, "risk": p.risk,
                       "findings": [f.to_dict() for f in p.findings]} for p in res["projects"]]}, open(a.json, "w"), indent=1)
        if a.sarif:
            json.dump(engine.to_sarif(res), open(a.sarif, "w"), indent=1)
        if a.sbom:
            from .scanners import sca
            json.dump(sca.sbom(os.path.basename(os.path.normpath(a.path)), [c for p in res["projects"] for c in p.components]), open(a.sbom, "w"), indent=1)
        tot = {s: sum(p.counts()[s] for p in res["projects"]) for s in base.SEVERITIES}
        print(f"Done in {res['seconds']}s: {len(res['projects'])} projects · " + " · ".join(f"{v} {k}" for k, v in tot.items()))
        for eng, st in res.get("engines", {}).items():
            print(f"  {eng}: {st}")
        print(f"Report: {os.path.abspath(a.out)}")

    elif a.cmd == "pr-check":
        supp = json.load(open(a.suppressions)) if a.suppressions else {}
        res = engine.scan_path(a.path, None, supp)
        json.dump(engine.to_sarif(res), open(a.sarif, "w"), indent=1)
        limit = base.SEVERITIES.index(a.fail_on)
        bad = [f for p in res["projects"] for f in p.findings if base.SEVERITIES.index(f.severity) <= limit]
        for f in bad[:50]:
            print(f"::error file={f.file},line={max(1, f.line)},title=PaySec {f.severity}::{f.title}. {f.fix}")
        print(f"PaySec Review: {len(bad)} finding(s) at {a.fail_on} or above. SARIF written to {a.sarif}")
        sys.exit(1 if bad else 0)

    elif a.cmd == "engines":
        from .scanners import external
        print(json.dumps(external.available(), indent=1))

    elif a.cmd == "update-db":
        from .scanners import external
        print(external.trivy_update_db())

    elif a.cmd == "worker":
        from .runner import worker
        worker(a.dir)

    elif a.cmd == "sample":
        print(f"SamplePay written to {sample.create(a.dest)}")

    elif a.cmd == "licence":
        from . import licence
        if a.lcmd == "issue":
            json.dump(licence.issue(open(a.key, "rb").read(), a.customer, a.edition, a.expires, a.seats), open(a.out, "w"), indent=1)
            print(f"Licence written to {a.out}")
        else:
            print(json.dumps(licence.status(), indent=1, default=str))


if __name__ == "__main__":
    main()
