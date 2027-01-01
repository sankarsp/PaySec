"""Runs scans, either in-process (laptop demo) or through the sealed scan sandbox.

Sandbox mode (PAYSEC_SANDBOX_DIR set): the API writes a job file; the `paysec worker` container,
which has no network and read-only access to code, runs the scan and writes results back.
"""
from __future__ import annotations

import json
import os
import shutil
import threading
import time
import traceback
import zipfile
from pathlib import Path

from . import db as D
from . import carry, engine, integrations, sample
from .scanners import sca, web
from .scanners.base import Finding as RawFinding

SANDBOX = os.environ.get("PAYSEC_SANDBOX_DIR", "")
SCAN_ROOTS = [r for r in os.environ.get("PAYSEC_SCAN_ROOTS", "").split(",") if r]
MAX_UPLOAD = int(os.environ.get("PAYSEC_MAX_UPLOAD_MB", "500")) * 1024 * 1024


def check_path_allowed(path: str):
    real = os.path.realpath(os.path.expanduser(path))
    if SCAN_ROOTS and not any(real == os.path.realpath(r) or real.startswith(os.path.realpath(r) + os.sep) for r in SCAN_ROOTS):
        raise ValueError(f"Scanning is limited to: {', '.join(SCAN_ROOTS)}")
    uploads = os.path.realpath(os.path.join(D.DATA_DIR, "uploads"))
    if real == uploads or real.startswith(uploads + os.sep):  # code uploaded for other applications
        raise ValueError("Uploaded code can't be scanned by folder. Upload it to its own application instead.")
    if not os.path.isdir(real):
        raise ValueError(f"Folder not found on the server: {path}")
    if not any(names for _, _, names in os.walk(real)):
        raise ValueError(f"This folder is empty: {path}")
    return real


def folder_name(target: str) -> str:
    """The folder a repository or upload is unpacked into. It becomes the project's name in the results."""
    import re
    name = re.sub(r"(\.(git|zip))+$", "", target.rstrip("/").replace("\\", "/").split("/")[-1], flags=re.I)
    return re.sub(r"[^\w.-]+", "-", name).strip(".-")[:60] or "src"


def safe_extract(zip_path: str, dest: str):
    total = 0
    with zipfile.ZipFile(zip_path) as z:
        for m in z.infolist():
            total += m.file_size
            if total > MAX_UPLOAD * 4:
                raise ValueError("Archive expands too large")
            target = os.path.realpath(os.path.join(dest, m.filename))
            if not target.startswith(os.path.realpath(dest) + os.sep) and target != os.path.realpath(dest):
                raise ValueError("Archive contains unsafe paths")
            if m.external_attr >> 16 & 0o170000 == 0o120000:
                continue  # skip symlinks
        z.extractall(dest)


def check_git_url(url: str) -> None:
    """Say what is wrong with a repository address before a scan starts."""
    from urllib.parse import urlparse
    u = urlparse(url)
    if u.scheme != "https" or not u.hostname:
        raise ValueError("Enter the full address of the repository, for example https://github.com/your-name/your-project")
    allowed = [h for h in os.environ.get("PAYSEC_GIT_HOSTS", "github.com,gitlab.com,dev.azure.com,bitbucket.org").split(",") if h]
    if not any(u.hostname == h or u.hostname.endswith("." + h) for h in allowed):
        raise ValueError(f"{u.hostname} is not one of the code sites PaySec can read ({', '.join(allowed)}). To check a website, choose Live URL / API. "
                         "To scan code kept somewhere else, ask your admin to add the site to PAYSEC_GIT_HOSTS.")
    if len([x for x in u.path.split("/") if x]) < 2:
        raise ValueError("That is the code site, not a repository. Enter the full address, for example https://github.com/your-name/your-project")


def _git(args: list[str], timeout: int):
    """Runs git over HTTPS only. Private repos use PAYSEC_GIT_TOKEN, never stored with the scan."""
    import subprocess
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
    base = ["git", "-c", "core.symlinks=false", "-c", "protocol.allow=never", "-c", "protocol.https.allow=always"]
    tok = os.environ.get("PAYSEC_GIT_TOKEN")
    if tok:
        base += ["-c", f"http.extraHeader=Authorization: Basic {__import__('base64').b64encode(('x-access-token:' + tok).encode()).decode()}"]
    r = subprocess.run(base + args, env=env, capture_output=True, text=True, timeout=timeout)
    if r.returncode != 0:
        why = ((r.stderr or "").strip().splitlines() or ["no reason given"])[-1][:200]
        if any(x in why for x in ("could not read Username", "Authentication failed", "not found")):
            raise ValueError("The repository was not found, or it is private. Check the address. For a private one, your admin sets PAYSEC_GIT_TOKEN on the server.")
        raise ValueError("The code could not be downloaded: " + why)


def check_git_repo(url: str) -> None:
    """Asks the code site if the repository is there, so a typing mistake is caught before anything is created."""
    import subprocess
    check_git_url(url)
    try:
        _git(["ls-remote", "--", url, "HEAD"], 20)
    except (subprocess.TimeoutExpired, OSError):
        pass  # slow or no git: let the scan itself say what happened


def clone_repo(url: str, dest: str) -> str:
    check_git_url(url)
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    _git(["clone", "--depth", "1", "--no-tags", "--", url, dest], 600)
    return dest


def _suppressions(db, app_id):
    return {s.fingerprint: s.code_hash for s in db.query(D.Suppression).filter_by(application_id=app_id, active=True)}


def _same_source(a: D.Scan, b: D.Scan) -> bool:
    """The same repository, folder or site as last time. Zip files get new names with each version, so they count as the same."""
    tidy = lambda t: t.strip().rstrip("/").removesuffix(".git").lower()
    return a.kind == b.kind and (a.kind in ("upload", "sample") or tidy(a.target) == tidy(b.target))


def _ingest(db, scan: D.Scan, projects: list[dict], suppressed: list[dict], seconds: float, more: dict | None = None):
    supp_meta = {s.fingerprint: s.reason for s in db.query(D.Suppression).filter_by(application_id=scan.application_id, active=True)}
    if scan.kind in ("path", "git", "upload") and not sum(p.get("files_scanned", 0) for p in projects):
        raise ValueError("There is no code or settings file here that PaySec can read, so nothing was checked.")
    comps_all = []
    order = []
    for p in projects:
        order.append(p["name"])
        comps_all += p.get("components", [])
    engines = engine.summarise_engines([type("P", (), {"engines": p.get("engines", {})}) for p in projects])
    before = db.query(D.Scan).filter(D.Scan.application_id == scan.application_id, D.Scan.id != scan.id, D.Scan.status == "done", D.Scan.kind.in_(carry.group(scan.kind))).order_by(D.Scan.id.desc()).first()
    found = [f for p in projects for f in p["findings"]]
    new, carried = carry.carry_over(db, scan, found, bool(before) and _same_source(before, scan), engines)
    for f in new:
        db.add(D.Finding(scan_id=scan.id, application_id=scan.application_id, **{k: f[k] for k in (
            "project", "rule_id", "area", "severity", "title", "file", "line", "snippet", "fix", "meaning", "impact",
            "cwe", "fingerprint", "code_hash", "extra")}))
    counts = {s: 0 for s in ("critical", "high", "medium", "low")}
    for p in projects:
        for f in p["findings"]:
            counts[f["severity"]] += 1
    scan.summary = {"counts": counts, "projects": [{"name": p["name"], "types": p["types"], "files": p["files_scanned"], "langs": p.get("langs", [])} for p in projects],
                    "project_order": order, "seconds": seconds,
                    "engines": engines, "carried": carried,
                    "suppressed": [{"title": f["title"], "project": f["project"], "file": f["file"], "line": f["line"],
                                    "reason": supp_meta.get(f["fingerprint"], "Approved false positive")} for f in suppressed]}
    if more:  # saved together with "done", so a finished scan is always complete
        scan.summary = {**scan.summary, **more}
    if comps_all:
        scan.sbom = sca.sbom(scan.application.name, comps_all)
    scan.status, scan.progress, scan.finished_at = "done", "Finished", D.now()
    db.commit()
    integrations.emit("scan_finished", {"scan_id": scan.id, "application": scan.application.name, **counts})


def _ser_projects(result):
    return [{"name": p.name, "types": p.types, "files_scanned": p.files_scanned, "langs": p.langs, "components": p.components, "engines": p.engines,
             "findings": [f.to_dict() for f in p.findings]} for p in result["projects"]], [f.to_dict() for f in result["suppressed"]]


def run_scan(scan_id: int):
    db = D.SessionLocal()
    scan = db.get(D.Scan, scan_id)
    try:
        scan.status = "running"
        db.commit()
        if scan.kind == "url":
            fs = web.scan_url(scan.target)
            missed = next((f for f in fs if f.rule_id in web.NOT_REACHED), None)
            if missed:  # never show a site we could not read as a finished scan with almost no findings
                hint = " If the site has no encryption, enter it with http:// instead." if scan.target.startswith("https://") else ""
                raise web.NotReached(f"The site could not be read, so the checks were not completed. {missed.snippet}.{hint}")
            one = type("P", (), {"findings": fs})
            hidden = [f.to_dict() for f in engine.apply_suppressions([one], _suppressions(db, scan.application_id))]
            fs = one.findings
            projects = [{"name": scan.target, "types": ["Live URL"], "files_scanned": 0, "components": [], "findings": [f.to_dict() for f in fs]}]
            _ingest(db, scan, projects, hidden, 0, {"coverage": web.coverage(scan.target, fs)})
            return
        path = scan.target
        if scan.kind == "upload":
            path = os.path.join(D.DATA_DIR, "uploads", str(scan.id), folder_name(scan.target))
        elif scan.kind == "git":
            path = clone_repo(scan.target, os.path.join(D.DATA_DIR, "uploads", str(scan.id), folder_name(scan.target)))
        elif scan.kind == "sample":
            path = str(sample.create(os.path.join(D.DATA_DIR, "samplepay")))
        supp = _suppressions(db, scan.application_id)
        if SANDBOX and scan.kind != "url":
            job = {"id": scan.id, "path": path, "checks": scan.checks, "suppressions": supp}
            Path(SANDBOX, "pending").mkdir(parents=True, exist_ok=True)
            Path(SANDBOX, "pending", f"{scan.id}.json").write_text(json.dumps(job))
            scan.progress = "Queued in the scan sandbox"
            db.commit()
            return  # results picked up by poll_sandbox()

        def prog(i, n, name):
            scan.progress = f"Scanning {name} ({i + 1} of {n})"
            db.commit()
        res = engine.scan_path(path, scan.checks, supp, prog)
        projects, suppressed = _ser_projects(res)
        _ingest(db, scan, projects, suppressed, res["seconds"])
    except web.NotReached as e:
        db.rollback()
        scan = db.get(D.Scan, scan_id)
        scan.status, scan.error = "failed", str(e)
        db.commit()
    except Exception as e:
        db.rollback()
        scan = db.get(D.Scan, scan_id)
        scan.status, scan.error = "failed", _why(e)
        db.commit()
        traceback.print_exc()
    finally:
        db.close()


def _why(e: Exception) -> str:
    return str(e) if isinstance(e, ValueError) else f"{type(e).__name__}: {e}"


def stop_lost_scans(db):
    """In laptop mode a scan lives inside the server, so one that was running when it stopped will never finish."""
    if not SANDBOX:
        for s in db.query(D.Scan).filter(D.Scan.status.notin_(("done", "failed"))):
            s.status, s.error = "failed", "PaySec was stopped while this scan was running. Start it again."
        db.commit()


def start(scan_id: int):
    threading.Thread(target=run_scan, args=(scan_id,), daemon=True).start()


def trivy_db_updater():
    """Keep Trivy's vulnerability DB fresh (app side only: the sandbox has no network)."""
    if os.environ.get("PAYSEC_TRIVY_DB_UPDATE", "1") != "1":
        return
    from .scanners import external
    def loop():
        while True:
            st = external.trivy_update_db()
            print(f"Trivy vulnerability DB update: {st}", flush=True)
            time.sleep(int(os.environ.get("PAYSEC_TRIVY_DB_HOURS", "12")) * 3600)
    threading.Thread(target=loop, daemon=True).start()


def poll_sandbox():
    """API side: ingest results written by the sandbox worker."""
    if not SANDBOX:
        return
    def loop():
        done = Path(SANDBOX, "done")
        done.mkdir(parents=True, exist_ok=True)
        while True:
            for f in done.glob("*.json"):
                db = D.SessionLocal()
                try:
                    r = json.loads(f.read_text())
                    scan = db.get(D.Scan, r["id"])
                    if scan and scan.status == "running":
                        if r.get("error"):
                            scan.status, scan.error = "failed", r["error"]
                            db.commit()
                        else:
                            try:
                                _ingest(db, scan, r["projects"], r["suppressed"], r["seconds"])
                            except Exception as e:  # never leave a scan running for ever
                                traceback.print_exc()
                                db.rollback()
                                scan = db.get(D.Scan, r["id"])
                                scan.status, scan.error = "failed", _why(e)
                                db.commit()
                    f.unlink()
                except Exception:
                    traceback.print_exc()
                finally:
                    db.close()
            time.sleep(2)
    threading.Thread(target=loop, daemon=True).start()


def worker(sandbox_dir: str):
    """Sandbox side: runs with no network. Reads pending jobs, writes results."""
    pend, done = Path(sandbox_dir, "pending"), Path(sandbox_dir, "done")
    pend.mkdir(parents=True, exist_ok=True)
    done.mkdir(parents=True, exist_ok=True)
    print(f"PaySec scan sandbox watching {pend}", flush=True)
    while True:
        for jf in sorted(pend.glob("*.json")):
            job = json.loads(jf.read_text())
            jf.unlink()
            try:
                res = engine.scan_path(job["path"], job["checks"], job["suppressions"])
                projects, suppressed = _ser_projects(res)
                out = {"id": job["id"], "projects": projects, "suppressed": suppressed, "seconds": res["seconds"]}
            except Exception as e:
                out = {"id": job["id"], "error": _why(e)}
            tmp = done / f".{job['id']}.tmp"
            tmp.write_text(json.dumps(out))
            tmp.rename(done / f"{job['id']}.json")
        time.sleep(1)
