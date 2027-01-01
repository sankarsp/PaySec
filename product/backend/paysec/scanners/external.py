"""Open-source engines behind PaySec's workflow and reports.

  Semgrep CE (LGPL-2.1)  data-flow code analysis with PaySec's own rules (scanners/semgrep/*.yml)
  Trivy      (Apache-2.0) open-source vulnerabilities (full advisory DB) and IaC / container misconfiguration
  Gitleaks   (MIT)        secrets, 150+ provider-specific patterns

Each engine runs as a separate process, offline, with telemetry and update checks off.
The code under review can't switch checks off: ignore comments, ignore lists and settings files
inside it are not obeyed. The only way to dismiss a finding is the PaySec sign-off flow.
If an engine isn't installed, PaySec's built-in rules still cover that area and the
scan summary says which engines ran.
"""
from __future__ import annotations

import threading
import time
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from .base import Finding, mask, walk_all

TIMEOUT = int(os.environ.get("PAYSEC_ENGINE_TIMEOUT", "900"))
RULES_DIR = Path(__file__).parent / "semgrep"
# Optional extra Semgrep rule packs the bank has rights to (comma-separated paths)
EXTRA_SEMGREP = [p for p in os.environ.get("PAYSEC_SEMGREP_EXTRA_RULES", "").split(",") if p]
# Trivy's vulnerability DB: refreshed by the app (which has network) into this folder; the sandbox reads it.
TRIVY_CACHE = os.environ.get("PAYSEC_TRIVY_CACHE", os.path.join(os.environ.get("PAYSEC_DATA", os.path.expanduser("~/.paysec")), "trivy-cache"))
DISABLED = {e.strip() for e in os.environ.get("PAYSEC_ENGINES_DISABLED", "").split(",") if e.strip()}

QUIET_ENV = {
    "SEMGREP_ENABLE_VERSION_CHECK": "0", "SEMGREP_SEND_METRICS": "off",
    "TRIVY_DISABLE_TELEMETRY": "true", "TRIVY_SKIP_VERSION_CHECK": "true", "NO_COLOR": "1",
}

SEV_SEMGREP = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
# Outgoing traffic left open is worth tightening, but nobody can get in through it, so it is not critical.
OUR_RATING = {"AWS-0104": "medium"}
SEV_TRIVY = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low", "UNKNOWN": "low"}
CRIT_SECRETS = ("aws", "private-key", "stripe", "gcp-service-account", "azure", "square", "paypal", "adyen", "braintree", "github-pat", "gitlab-pat")


# Tools installed next to PaySec (in its own .venv) are found even if that folder isn't on the PATH.
_HERE = str(Path(sys.executable).parent)
if _HERE not in os.environ.get("PATH", "").split(os.pathsep):
    os.environ["PATH"] = os.environ.get("PATH", "") + os.pathsep + _HERE


def _rel(path: str) -> str:
    """A tool's file path in the one form PaySec uses: forward slashes, no leading "./". A name such as .env keeps its dot."""
    path = path.replace("\\", "/") if os.name == "nt" else path
    while path.startswith("./"):
        path = path[2:]
    return path.lstrip("/")


def _second_way_in(root: Path, there: str):
    """The same files at a path the code can't know in advance. Windows: a copy, because Gitleaks doesn't look inside links there."""
    if os.name != "nt":
        os.symlink(root, there, target_is_directory=True)
        return
    for p in walk_all(root):
        to = Path(there) / p.relative_to(root)
        to.parent.mkdir(parents=True, exist_ok=True)
        try:
            shutil.copyfile(p, to)
        except OSError:  # locked or no permission
            continue


def _bin(name):
    return None if name in DISABLED else shutil.which(name)


def _version(cmd):
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=30, env={**os.environ, **QUIET_ENV})
        line = (out.stdout or out.stderr).strip().splitlines()
        return line[0][:60] if line else "unknown"
    except Exception:
        return "unknown"


_seen: dict = {"at": 0.0, "path": None, "engines": None, "busy": False}


def _look():
    try:
        _seen.update(engines=_available(), path=os.environ.get("PATH"), at=time.time())
    finally:
        _seen["busy"] = False


def available() -> dict:
    """Which engines this host or sandbox has. Asking each one takes seconds, so the last answer is shown while a newer one is fetched."""
    if _seen["engines"] is None or _seen["path"] != os.environ.get("PATH"):
        _look()
    elif time.time() - _seen["at"] > 300 and not _seen["busy"]:
        _seen["busy"] = True
        threading.Thread(target=_look, daemon=True).start()
    out = {k: dict(v) for k, v in _seen["engines"].items()}
    out["trivy"]["db"] = (Path(TRIVY_CACHE) / "db" / "trivy.db").exists()
    return out


def _available() -> dict:
    out = {}
    for name, cmd in (("semgrep", ["semgrep", "--version"]), ("trivy", ["trivy", "--version"]), ("gitleaks", ["gitleaks", "version"])):
        b = _bin(name)
        out[name] = {"installed": bool(b), "version": _version(cmd) if b else "", "disabled": name in DISABLED}
    return out


def _run(args, cwd, timeout=TIMEOUT, env_extra=None):
    return subprocess.run(args, cwd=cwd, capture_output=True, text=True, timeout=timeout,
                          env={**os.environ, **QUIET_ENV, **(env_extra or {})})


def _line_text(root: Path, rel: str, line: int) -> str:
    try:
        with open(root / rel, errors="replace") as fh:
            for i, t in enumerate(fh, 1):
                if i == line:
                    return t.strip()[:240]
    except OSError:
        pass
    return ""


# ------------------------------------------------------------------ Semgrep
def semgrep(root: Path, project: str) -> tuple[list[Finding], str]:
    if not _bin("semgrep"):
        return [], "not installed"
    configs = [str(p) for p in sorted(RULES_DIR.glob("*.yml"))] + EXTRA_SEMGREP
    args = ["semgrep", "scan", "--json", "--metrics=off", "--disable-version-check", "--quiet", "--no-git-ignore",
            "--disable-nosem", "--x-ignore-semgrepignore-files",
            "--timeout", "30", "--max-target-bytes", "1500000",
            "--exclude", "node_modules", "--exclude", "vendor", "--exclude", "dist", "--exclude", "build"]
    for c in configs:
        args += ["--config", c]
    with tempfile.TemporaryDirectory() as home:  # semgrep writes settings to $HOME; keep the sandbox read-only elsewhere
        r = _run(args + ["."], cwd=root, env_extra={"HOME": home, "XDG_CONFIG_HOME": home})
    if r.returncode not in (0, 1) or not r.stdout.strip().startswith("{"):
        return [], f"failed (exit {r.returncode}): {(r.stderr or '').strip()[-200:]}"
    data = json.loads(r.stdout)
    out = []
    for res in data.get("results", []):
        md = res.get("extra", {}).get("metadata", {}) or {}
        m = re.search(r"paysec\.((?:py|js|java|go|php|rb|any)\..+)$", res["check_id"])
        rid = m.group(1) if m else res["check_id"].split(".")[-1]
        rel, line = _rel(res["path"]), res["start"]["line"]
        sev = md.get("paysec_severity") or SEV_SEMGREP.get(res.get("extra", {}).get("severity", ""), "medium")
        cwe = md.get("cwe", "")
        if isinstance(cwe, list):
            cwe = (cwe[0] if cwe else "").split(":")[0]
        out.append(Finding(f"SG-{rid}", "SAST", sev, md.get("paysec_title") or res["extra"].get("message", rid), rel, line,
                           _line_text(root, rel, line), md.get("fix") or res["extra"].get("message", ""),
                           md.get("meaning", res["extra"].get("message", "")), md.get("impact", ""), project, cwe,
                           extra={"engine": "semgrep", "dataflow": True}).finalise())
    return out, f"ok · {len(out)} findings"


# ------------------------------------------------------------------ Trivy
def _trivy_cache_for_scan() -> str | None:
    """The sandbox mounts the shared cache read-only; Trivy needs a writable copy."""
    src = Path(TRIVY_CACHE)
    if not (src / "db" / "trivy.db").exists():
        return None
    if os.access(src, os.W_OK):
        return str(src)
    dst = Path(tempfile.gettempdir()) / "paysec-trivy-cache"
    stamp = (src / "db" / "metadata.json")
    if not (dst / "db" / "metadata.json").exists() or (stamp.exists() and stamp.stat().st_mtime > (dst / "db" / "metadata.json").stat().st_mtime):
        shutil.rmtree(dst, ignore_errors=True)
        shutil.copytree(src, dst, ignore=shutil.ignore_patterns("fanal"))
    return str(dst)


IGNORE_COMMENT = re.compile(rb"(trivy|tfsec|cfsec)(\s*:\s*ignore)", re.I)
IAC_FILES = {".tf", ".tfvars", ".hcl", ".yaml", ".yml", ".json", ".template", ".tpl", ".bicep"}


def _copy_without_ignores(root: Path, dst: Path) -> Path | None:
    """Copy the infrastructure files with ignore comments made harmless. Line numbers stay the same. None if there are none."""
    files, found = [], False
    for p in walk_all(root):
        if p.suffix.lower() in IAC_FILES or "dockerfile" in p.name.lower() or "containerfile" in p.name.lower():
            data = p.read_bytes()
            found = found or bool(IGNORE_COMMENT.search(data))
            files.append((p, data))
    if not found:
        return None
    for p, data in files:
        out = dst / p.relative_to(root)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(IGNORE_COMMENT.sub(rb"\1 not-\2", data))
    return dst


def trivy(root: Path, project: str) -> tuple[list[Finding], str]:
    if not _bin("trivy"):
        return [], "not installed"
    cache = _trivy_cache_for_scan()
    scanners = "vuln,misconfig" if cache else "misconfig"
    with tempfile.TemporaryDirectory() as tmp:
        report = os.path.join(tmp, "trivy.json")
        args = ["trivy", "fs", "--quiet", "--format", "json", "--output", report, "--scanners", scanners,
                "--skip-db-update", "--skip-java-db-update", "--skip-check-update", "--offline-scan",
                "--disable-telemetry", "--skip-version-check", "--cache-backend", "memory",
                "--config", "", "--ignorefile", "", "--secret-config", "",
                "--cache-dir", cache or os.path.join(tmp, "cache"), "--timeout", f"{TIMEOUT}s", "."]
        r = _run(args, cwd=root)
        if r.returncode != 0 or not os.path.exists(report):
            return [], f"failed (exit {r.returncode}): {(r.stderr or '').strip()[-200:]}"
        data = json.load(open(report))
        findings = parse_trivy(data, root, project)
        # Trivy has no option to disobey ignore comments, so check a copy with those comments neutralised.
        if copy := _copy_without_ignores(root, Path(tmp, "copy")):
            report2 = os.path.join(tmp, "trivy2.json")
            args[args.index(report)] = report2
            args[args.index(scanners)] = "misconfig"
            r = _run(args, cwd=copy)
            if r.returncode != 0 or not os.path.exists(report2):
                return findings, f"failed on files with ignore comments (exit {r.returncode}): {(r.stderr or '').strip()[-200:]}"
            seen = {(f.rule_id, f.file, f.line, f.title) for f in findings}
            findings += [f for f in parse_trivy(json.load(open(report2)), root, project) if (f.rule_id, f.file, f.line, f.title) not in seen]
    note = "" if cache else " · vulnerability DB not loaded yet (misconfiguration only)"
    return findings, f"ok · {len(findings)} findings{note}"


def parse_trivy(data: dict, root: Path, project: str) -> list[Finding]:
    out = []
    for res in data.get("Results") or []:
        target = _rel(res.get("Target") or "")
        for v in res.get("Vulnerabilities") or []:
            pkg, ver, fixed = v.get("PkgName", ""), v.get("InstalledVersion", ""), v.get("FixedVersion", "")
            vid = v.get("VulnerabilityID", "")
            title = (v.get("Title") or (v.get("Description") or "known vulnerability")[:90]).rstrip(".")
            cwes = v.get("CweIDs") or []
            out.append(Finding(
                f"SCA-{vid}", "Third-party", SEV_TRIVY.get(v.get("Severity", "UNKNOWN"), "low"), f"{pkg} {ver}: {title}", target, 1,
                f"{pkg}@{ver}",
                f"Upgrade {pkg} to {fixed} or later, then re-run the scan." if fixed else f"No fixed version of {pkg} yet. Replace it, or reduce exposure and track {vid}.",
                f"A library the app depends on has a published vulnerability ({vid}).",
                "Attackers use public exploits for known library flaws.", project, cwes[0] if cwes else "",
                extra={"engine": "trivy", "advisory": vid, "package": pkg, "version": ver, "fixed": fixed, "url": v.get("PrimaryURL", "")}).finalise())
        for m in res.get("Misconfigurations") or []:
            if m.get("Status", "FAIL") != "FAIL":
                continue
            cm = m.get("CauseMetadata") or {}
            line = cm.get("StartLine") or 1
            typ = (res.get("Type") or m.get("Type") or "").lower()
            area = "Container" if typ in ("dockerfile", "docker-compose", "compose") else "Cloud"
            mid = m.get("ID") or m.get("AVDID", "")
            out.append(Finding(
                f"IAC-{mid}", area, OUR_RATING.get(mid.replace("AVD-", "")) or SEV_TRIVY.get(m.get("Severity", "UNKNOWN"), "low"), m.get("Title") or m.get("Message", mid), target, line,
                _line_text(root, target, line) or (m.get("Message") or "")[:240],
                m.get("Resolution") or "See the referenced guidance.", m.get("Message") or m.get("Description", ""), m.get("Description", ""), project,
                extra={"engine": "trivy", "check": mid, "url": m.get("PrimaryURL", "")}).finalise())
    return out


def trivy_update_db() -> str:
    """Run where the network is allowed (the app container), never in the sandbox."""
    if not _bin("trivy"):
        return "trivy not installed"
    os.makedirs(TRIVY_CACHE, exist_ok=True)
    r = _run(["trivy", "image", "--download-db-only", "--cache-dir", TRIVY_CACHE, "--quiet", "--disable-telemetry", "--skip-version-check"], cwd=TRIVY_CACHE, timeout=1800)
    r2 = _run(["trivy", "image", "--download-java-db-only", "--cache-dir", TRIVY_CACHE, "--quiet", "--disable-telemetry", "--skip-version-check"], cwd=TRIVY_CACHE, timeout=1800)
    return "ok" if r.returncode == 0 else f"failed: {(r.stderr or '')[-200:]}" + ("" if r2.returncode == 0 else " (java DB failed)")


# ------------------------------------------------------------------ Gitleaks
def gitleaks(root: Path, project: str) -> tuple[list[Finding], str]:
    if not _bin("gitleaks"):
        return [], "not installed"
    with tempfile.TemporaryDirectory() as tmp:
        report = os.path.join(tmp, "gitleaks.json")
        config = os.path.join(tmp, "paysec-gitleaks.toml")
        Path(config).write_text("[extend]\nuseDefault = true\n")
        # Gitleaks always reads a .gitleaksignore in the code. Its entries match on file path, so scan through a
        # link with a random name: nothing written in advance inside the code can match.
        link = os.path.join(tmp, secrets.token_hex(8))
        _second_way_in(root.resolve(), link)
        prefix = link + os.sep
        r = _run(["gitleaks", "dir", prefix + ".", "--config", config, "--ignore-gitleaks-allow", "--gitleaks-ignore-path", tmp, "--report-format", "json", "--report-path", report, "--redact", "--no-banner",
                  "--exit-code", "0", "--log-level", "error", "--max-target-megabytes", "2"], cwd=tmp)
        if os.name != "nt":
            os.unlink(link)  # only the link, never what it points to
        if r.returncode != 0 or not os.path.exists(report):
            return [], f"failed (exit {r.returncode}): {(r.stderr or '').strip()[-200:]}"
        data = json.loads(Path(report).read_text(encoding="utf-8")) or []
    for g in data:
        g["File"] = _rel((g.get("File") or "")).split(os.path.basename(link) + "/", 1)[-1]  # everything after the random folder name
    findings = parse_gitleaks(data, root, project)
    return findings, f"ok · {len(findings)} findings"


def parse_gitleaks(data: list, root: Path, project: str) -> list[Finding]:
    out = []
    for g in data:
        rid = g.get("RuleID", "secret")
        rel = _rel(g.get("File") or "")
        line = g.get("StartLine") or 1
        sev = "critical" if any(k in rid.lower() for k in CRIT_SECRETS) else "high"
        snippet = mask(_line_text(root, rel, line) or g.get("Match", ""))
        out.append(Finding(
            f"GL-{rid}", "Passwords", sev, g.get("Description") or f"Secret detected ({rid})", rel, line, snippet,
            "Revoke and rotate this secret now, remove it from the code and its history, and load it at runtime from a vault, KMS or HSM.",
            "A credential or key is written in the code.", "Anyone with access to the code can use it to reach that system.", project, "CWE-798",
            extra={"engine": "gitleaks", "rule": rid}).finalise())
    return out


ENGINES = {"code": [("semgrep", semgrep)], "passwords": [("gitleaks", gitleaks)], "third_party": [("trivy", trivy)], "infra": [("trivy", trivy)]}
