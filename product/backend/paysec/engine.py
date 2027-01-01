"""Scan orchestration: find projects in a drive/folder, run every check, apply suppressions."""
from __future__ import annotations

import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import webtests
from .scanners import base, external, hiding, lookalike, rules, sca
from .scanners.base import Finding, SEV_WEIGHT

CHECKS = {
    "code": ("SAST", rules.SAST),
    "passwords": ("Passwords", rules.SECRETS),
    "infra": ("IaC", rules.IAC),
    "github": ("GitHub", rules.GITHUB),
    "mobile": ("Mobile", rules.MOBILE),
}
ALL_CHECKS = list(CHECKS) + ["third_party"]

PROJECT_MARKERS = {
    ".git": "Git repository", "package.json": "Node.js", "requirements.txt": "Python", "pyproject.toml": "Python",
    "Pipfile": "Python", "poetry.lock": "Python", "Gemfile": "Ruby", "Gemfile.lock": "Ruby", "composer.json": "PHP", "composer.lock": "PHP", "index.php": "PHP",
    "yarn.lock": "Node.js", "build.gradle.kts": "Java/Kotlin (Gradle)", "packages.config": ".NET", "pom.xml": "Java (Maven)", "build.gradle": "Java/Kotlin (Gradle)", "go.mod": "Go", "Dockerfile": "Container",
    "main.tf": "Terraform", "AndroidManifest.xml": "Mobile (Android)", "Info.plist": "Mobile (iOS)", "Podfile": "Mobile (iOS)",
}


@dataclass
class ProjectResult:
    name: str
    path: str
    types: list[str]
    findings: list[Finding] = field(default_factory=list)
    components: list[dict] = field(default_factory=list)
    files_scanned: int = 0
    langs: list[str] = field(default_factory=list)
    engines: dict = field(default_factory=dict)

    @property
    def risk(self) -> int:
        return sum(SEV_WEIGHT[f.severity] for f in self.findings)

    def counts(self) -> dict:
        c = {s: 0 for s in base.SEVERITIES}
        for f in self.findings:
            c[f.severity] += 1
        return c


def _types_for(d: Path) -> list[str]:
    t = []
    for marker, label in PROJECT_MARKERS.items():
        if (d / marker).exists() and label not in t:
            t.append(label)
    if ".NET" not in t and (any(d.glob("*.csproj")) or any(d.glob("*.sln"))):
        t.append(".NET")
    # mobile markers are usually nested
    for sub in ("app/src/main/AndroidManifest.xml", "android/app/src/main/AndroidManifest.xml"):
        if (d / sub).exists() and "Mobile (Android)" not in t:
            t.append("Mobile (Android)")
    if any(d.glob("ios/*/Info.plist")) and "Mobile (iOS)" not in t:
        t.append("Mobile (iOS)")
    return t


def discover_projects(root: Path, max_depth: int = 3) -> list[tuple[str, Path, list[str]]]:
    """A folder is a project if it has a project marker. Nested projects inside a project are scanned with it."""
    root = root.resolve()
    if _types_for(root):
        return [(root.name or str(root), root, _types_for(root))]
    found = []

    def walk(d: Path, depth: int):
        if depth > max_depth:
            return
        try:
            subs = sorted(p for p in d.iterdir() if p.is_dir() and p.name not in base.SKIP_DIRS and not p.name.startswith("."))
        except OSError:
            return
        for s in subs:
            t = _types_for(s)
            if t:
                found.append((s.name, s, t))
            else:
                walk(s, depth + 1)

    walk(root, 1)
    if not found:  # loose files: treat the folder itself as one project
        found = [(root.name or str(root), root, ["Folder"])]
    return found


def scan_project(name: str, path: Path, types: list[str], checks: list[str]) -> ProjectResult:
    files = list(base.walk_files(path))
    pr = ProjectResult(name, str(path), types, files_scanned=len(files), langs=webtests.languages(f.name for f in files))
    for key in checks:
        if key in CHECKS:
            pr.findings += base.run_rules(CHECKS[key][1], path, name, files)
    if "third_party" in checks:
        manifest_files = [p for p in base.walk_all(path, sca.MAX_LOCK) if sca.is_manifest(p.name)]
        f, comps = sca.scan(path, name, manifest_files)
        pr.findings += f
        pr.components = comps
        pr.findings += lookalike.find(comps, name)
    # de-duplicate: same rule on same file+line
    seen, uniq = set(), []
    for f in pr.findings:
        k = (f.rule_id, f.file, f.line)
        if k not in seen:
            seen.add(k)
            uniq.append(f)
    uniq = merge_external(uniq, run_engines(path, name, checks, pr.engines))
    rate_test_code(uniq)
    # Attempts to switch checks off, always on. Added after the merge so they never replace the real finding on that line.
    uniq += hiding.find(path, name)
    order = {s: i for i, s in enumerate(base.SEVERITIES)}
    pr.findings = sorted(uniq, key=lambda f: (order[f.severity], f.area, f.file, f.line))
    return pr


TEST_CODE = re.compile(r"(^|/)(tests?|__tests__|specs?|fixtures|storybook)/|(^|/)(test_[^/]+|tests?|conftest)\.py$|_test\.(py|go)$|_spec\.rb$|\.(test|spec|stories)\.[jt]sx?$", re.I)
SAMPLE_FILE = re.compile(r"\.(example|sample|dist|template)(\.[\w]+)?$|(^|/)(docs?|documentation)/|(^|/)readme[^/]*$", re.I)
BUILD_FILE = re.compile(r"(^|/)\.(github|forgejo|gitea|circleci)/|(^|/)(\.gitlab-ci\.yml|tox\.ini|azure-pipelines\.yml)$", re.I)
MADE_UP = {"SEC-006", "SEC-007", "SEC-009", "GL-generic-api-key"}  # found by shape, so often a made-up value


def rate_test_code(found: list[Finding]):
    """Findings that can't reach production are kept but rated low: weaknesses in test code, and made-up passwords in tests,
    sample settings, guides and build files. Real key formats (cloud, payment, private keys) keep their rating: a live key is live wherever it is."""
    for f in found:
        made_up = f.rule_id in MADE_UP
        why = "test code" if (f.area == "SAST" or made_up) and TEST_CODE.search(f.file) else "a sample or guide" if made_up and SAMPLE_FILE.search(f.file) \
            else "a translation file" if made_up and base.TRANSLATIONS.search(f.file) \
            else "a build file, often a throwaway test password" if made_up and BUILD_FILE.search(f.file) else ""
        if why and f.severity != "low":
            f.extra["rated_was"] = f.severity
            f.severity = "low"
            f.meaning = (f.meaning + f" This is in {why}, so it is rated low. Check it is not a real value.").strip()


def run_engines(path: Path, project: str, checks: list[str], status: dict) -> list[Finding]:
    found, ran = [], set()
    for check in checks:
        for eng, fn in external.ENGINES.get(check, []):
            if eng in ran:
                continue
            ran.add(eng)
            try:
                fs, st = fn(path, project)
            except Exception as e:  # an engine problem never stops the scan; built-in rules still ran
                fs, st = [], f"failed: {type(e).__name__}: {e}"[:200]
            status[eng] = st
            found += fs
    keep_areas = set()
    if "third_party" in checks:
        keep_areas.add("Third-party")
    if "infra" in checks:
        keep_areas |= {"Cloud", "Container"}
    if "code" in checks:
        keep_areas.add("SAST")
    if "passwords" in checks:
        keep_areas.add("Passwords")
    worst = {v: i for i, v in enumerate(base.SEVERITIES)}
    return sorted((f for f in found if f.area in keep_areas), key=lambda f: worst[f.severity])  # if two rules hit one line, the more serious one is kept


def _key(f: Finding):
    if f.area == "Third-party":
        return ("sca", f.extra.get("package", "").lower(), f.extra.get("version", ""), f.extra.get("advisory", ""))
    return ("loc", f.file, f.line, f.area)


def merge_external(builtin: list[Finding], ext: list[Finding]) -> list[Finding]:
    """One finding per issue. Where an engine and a built-in rule flag the same thing, keep one and record
    that both found it. Data-flow (Semgrep) results replace pattern matches on the same line, because they
    prove the input reaches the dangerous call; elsewhere the payments-tuned built-in wording is kept."""
    by_key = {}
    for f in builtin:
        f.extra.setdefault("engine", "paysec")
        by_key.setdefault(_key(f), f)
    # a package finding lists several weaknesses; an engine that reports one of them confirms it
    listed = {("sca", f.extra["package"].lower(), f.extra["version"], i): f for f in builtin for i in f.extra.get("advisories", [])}
    out = list(builtin)
    for e in ext:
        k = _key(e)
        b = by_key.get(k) or (listed.get(k) if k[0] == "sca" else None)
        if b is None:
            by_key[k] = e
            out.append(e)
            continue
        if e.extra.get("dataflow") and b.extra.get("engine") == "paysec":
            e.extra["confirmed_by"] = sorted(set(b.extra.get("confirmed_by", [])) | {"paysec"})
            out[out.index(b)] = e
            by_key[k] = e
        else:
            b.extra["confirmed_by"] = sorted(set(b.extra.get("confirmed_by", [])) | {e.extra.get("engine", "engine")})
            if e.extra.get("fixed") and not b.extra.get("fixed"):
                b.extra["fixed"] = e.extra["fixed"]
    return out


def apply_suppressions(projects: list[ProjectResult], suppressions: dict[str, str]):
    """suppressions: fingerprint -> code_hash at approval time.
    A finding stays suppressed only while its code is unchanged; fingerprints include the
    normalised code line, so a code change produces a new fingerprint and the finding comes back."""
    suppressed = []
    for p in projects:
        keep = []
        for f in p.findings:
            if f.fingerprint in suppressions and suppressions[f.fingerprint] == f.code_hash:
                suppressed.append(f)
            else:
                keep.append(f)
        p.findings = keep
    return suppressed


def scan_path(path: str, checks: list[str] | None = None, suppressions: dict | None = None, progress=None) -> dict:
    checks = checks or ALL_CHECKS
    root = Path(os.path.expanduser(path))
    if not root.exists():
        raise FileNotFoundError(f"Path not found: {path}")
    t0 = time.time()
    projects = []
    found = discover_projects(root)
    for i, (name, p, types) in enumerate(found):
        if progress:
            progress(i, len(found), name)
        projects.append(scan_project(name, p, types, checks))
    suppressed = apply_suppressions(projects, suppressions or {})
    projects.sort(key=lambda p: -p.risk)
    return {"root": str(root), "checks": checks, "projects": projects, "suppressed": suppressed,
            "seconds": round(time.time() - t0, 2), "engines": summarise_engines(projects)}


def summarise_engines(projects) -> dict:
    out = {}
    for p in projects:
        for eng, st in p.engines.items():
            prev = out.get(eng)
            if prev is None or (not st.startswith("ok") and prev.startswith("ok")):
                out[eng] = st
            elif st.startswith("ok") and prev.startswith("ok"):
                n = lambda x: int(x.split("·")[1].split()[0]) if "·" in x and x.split("·")[1].split()[0].isdigit() else 0
                tail = "·".join(prev.split("·")[2:])
                out[eng] = f"ok · {n(prev) + n(st)} findings" + (f" ·{tail}" if tail else "")
    return out


def to_sarif(result: dict) -> dict:
    lvl = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
    rules_seen, results = {}, []
    for p in result["projects"]:
        for f in p.findings:
            rules_seen.setdefault(f.rule_id, {"id": f.rule_id, "name": f.title, "shortDescription": {"text": f.title},
                                              "help": {"text": f.fix}, "properties": {"security-severity": {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "2.0"}[f.severity], "tags": [f.area, f.cwe] if f.cwe else [f.area]}})
            uri = f.file if p.path == result["root"] else os.path.relpath(os.path.join(p.path, f.file), result["root"])
            results.append({"ruleId": f.rule_id, "level": lvl[f.severity], "message": {"text": f"{f.title}. {f.fix}"},
                            "partialFingerprints": {"paysec/v1": f.fingerprint},
                            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri.replace(os.sep, "/")}, "region": {"startLine": max(1, f.line)}}}]})
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "PaySec Review", "informationUri": "https://paymentconsultant.top/PaySec/", "rules": list(rules_seen.values())}}, "results": results}]}
