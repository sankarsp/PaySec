"""Open-source dependency check (SCA) and CycloneDX SBOM.

Works offline against the bundled list (advisories.json.gz, from the GitHub Advisory Database, CC-BY-4.0). If the server is
allowed online access and PAYSEC_OSV_ONLINE=1, it also asks OSV.dev for current advisories.
"""
from __future__ import annotations

import gzip
import json
import os
import re
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

from .base import Finding

NOTES = {a["id"]: a for a in json.loads((Path(__file__).parent / "advisories.json").read_text())}  # our own wording for the best-known ones
SEVS = {"c": "critical", "h": "high", "m": "medium", "l": "low"}
ORDER = "chml"
MAX_LOCK = 30_000_000  # lock files are often bigger than the limit for source code
MANIFESTS = {"package.json", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pom.xml", "build.gradle", "build.gradle.kts", "go.mod",
             "Gemfile.lock", "composer.lock", "composer.json", "poetry.lock", "Pipfile.lock", "packages.config"}


def is_manifest(name: str) -> bool:
    return name in MANIFESTS or name.endswith(".csproj") or bool(re.match(r"requirements.*\.txt$", name))


@lru_cache(maxsize=1)
def advisories() -> dict:
    """The offline list: {as_of, count, packages: {ecosystem: {name: [[CVE, GHSA, severity, ranges, summary]]}}}. Built by tools/build_advisories.py."""
    with gzip.open(Path(__file__).parent / "advisories.json.gz", "rt", encoding="utf-8") as fh:
        return json.load(fh)


def _ver(v: str) -> tuple:
    """A version as numbers that compare correctly: 1.10 is after 1.9, and 2.0.0-rc1 is before 2.0.0."""
    v = (v or "0").strip().lower().lstrip("v=").split("+")[0]
    day = re.search(r"(\d{14})-[0-9a-f]{12}$", v)  # Go: no release, only a date
    main = re.match(r"\d+(?:\.\d+)*", v)
    nums = [int(x) for x in main.group(0).split(".")][:6] if main else [0]
    rest = v[main.end():] if main else v
    early = bool(day) or bool(re.match(r"[-._]?(alpha|beta|a\d|b\d|rc|cr|dev|pre|preview|snapshot|canary|next|m\d)", rest))
    sub = re.search(r"\d+", rest) if early and not day else None
    return tuple(nums + [0] * (6 - len(nums))) + (-1 if early else 0, int(day.group(1)) if day else int(sub.group(0)) if sub else 0)


def _clean(v: str) -> str:
    return re.sub(r"^[\^~>=<v\s]+", "", (v or "").strip()).split(" ")[0]


def _newest_allowed(spec: str) -> tuple | None:
    """For ^1.2.3, ~1.2.3 and >=1.2.3: the first version that is NOT allowed. None if the version is exact."""
    m = re.match(r"^\s*(\^|~=?|>=)\s*v?(\d+)(?:\.(\d+))?(?:\.(\d+))?", spec or "")
    if not m:
        return None
    op, a, b, c = m.group(1), int(m.group(2)), int(m.group(3) or 0), int(m.group(4) or 0)
    if op == ">=":
        return (10 ** 9,)
    if op.startswith("~"):
        return (a, b + 1) if op == "~" or m.group(4) else (a + 1,)
    return (a + 1,) if a else (0, b + 1) if b else (0, 0, c + 1)


def parse_manifests(root: Path, files: list[Path]) -> list[dict]:
    """Return components: {name, version, ecosystem, file}. "range" is set when only an allowed range is known, not the installed version."""
    comps: dict[tuple, dict] = {}
    locked = {(p.parent, "npm") for p in files if p.name in ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock")}
    locked |= {(p.parent, "Packagist") for p in files if p.name == "composer.lock"}

    def add(name, version, eco, f, spec=""):
        version = _clean(str(version or ""))
        if not name or not re.match(r"\d", version):
            return
        c = {"name": name, "version": version, "ecosystem": eco, "file": f}
        if spec and _newest_allowed(spec):
            c["range"] = spec.strip()
        old = comps.get((eco, name.lower(), version))
        if old is None or ("range" in old and "range" not in c):
            comps[(eco, name.lower(), version)] = c

    def old_lock(deps, rel):  # package-lock version 1 nests packages inside packages
        for k, v in (deps or {}).items():
            if isinstance(v, dict):
                add(k, v.get("version"), "npm", rel)
                old_lock(v.get("dependencies"), rel)

    for p in files:
        rel = p.relative_to(root).as_posix()
        try:
            if p.name in ("package-lock.json", "npm-shrinkwrap.json"):
                data = json.loads(p.read_text())
                for k, v in (data.get("packages") or {}).items():
                    if "node_modules/" in k and isinstance(v, dict):
                        add(k.split("node_modules/")[-1], v.get("version"), "npm", rel)
                if not data.get("packages"):
                    old_lock(data.get("dependencies"), rel)
            elif p.name == "yarn.lock":
                for m in re.finditer(r'^"?(@?[^@\s"]+)@[^\n]*:\n\s+version:?\s+"?([^"\s]+)', p.read_text(), re.M):
                    add(m.group(1), m.group(2), "npm", rel)
            elif p.name == "package.json":
                if (p.parent, "npm") in locked:
                    continue
                data = json.loads(p.read_text())
                for sec in ("dependencies", "devDependencies"):
                    for k, v in (data.get(sec) or {}).items():
                        add(k, v, "npm", rel, str(v))
            elif p.name == "composer.lock":
                data = json.loads(p.read_text())
                for v in (data.get("packages") or []) + (data.get("packages-dev") or []):
                    add(v.get("name"), v.get("version"), "Packagist", rel)
            elif p.name == "composer.json":
                if (p.parent, "Packagist") in locked:
                    continue
                data = json.loads(p.read_text())
                for sec in ("require", "require-dev"):
                    for k, v in (data.get(sec) or {}).items():
                        if "/" in k:
                            add(k, v, "Packagist", rel, str(v))
            elif p.name == "Gemfile.lock":
                for m in re.finditer(r"^    ([\w.\-]+) \((\d[^)\s]*)\)", p.read_text(), re.M):
                    add(m.group(1), re.sub(r"-(x86|x64|arm|java|aarch).*", "", m.group(2)), "RubyGems", rel)
            elif p.name == "poetry.lock":
                for m in re.finditer(r'\[\[package\]\]\s+name = "([^"]+)"\s+version = "([^"]+)"', p.read_text()):
                    add(m.group(1), m.group(2), "PyPI", rel)
            elif p.name == "Pipfile.lock":
                data = json.loads(p.read_text())
                for sec in ("default", "develop"):
                    for k, v in (data.get(sec) or {}).items():
                        add(k, v.get("version"), "PyPI", rel)
            elif re.match(r"requirements.*\.txt$", p.name):
                for line in p.read_text().splitlines():
                    m = re.match(r"^\s*([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?\s*(==|>=|~=)\s*([0-9][^\s;#,]*)", line)
                    if m:
                        add(m.group(1), m.group(3), "PyPI", rel, "" if m.group(2) == "==" else m.group(2) + m.group(3))
            elif p.name == "pom.xml":
                txt = re.sub(r'\sxmlns="[^"]+"', "", p.read_text(), count=1)
                # A hostile file could define entities that grow until the scanner runs out of memory. A real pom.xml never needs them.
                txt = re.sub(r"<!DOCTYPE[^\[>]*(\[.*?\]\s*)?>", "", txt, flags=re.S | re.I)
                tree = ET.fromstring(txt)
                props = {e.tag: (e.text or "") for e in tree.findall("./properties/*")}
                for d in tree.iter("dependency"):
                    g, a, v = d.findtext("groupId"), d.findtext("artifactId"), d.findtext("version")
                    if v and v.startswith("${"):
                        v = props.get(v[2:-1], "")
                    if g and a:
                        add(f"{g}:{a}", v, "Maven", rel)
            elif p.name in ("build.gradle", "build.gradle.kts"):
                for m in re.finditer(r"['\"]([\w.\-]+):([\w.\-]+):([\d][\w.\-]*)['\"]", p.read_text()):
                    add(f"{m.group(1)}:{m.group(2)}", m.group(3), "Maven", rel)
            elif p.name == "go.mod":
                for m in re.finditer(r"^\s*(?:require\s+)?([\w./\-]+)\s+v([\d][\w.\-+]*)", p.read_text(), re.M):
                    add(m.group(1), m.group(2), "Go", rel)
            elif p.name == "packages.config" or p.name.endswith(".csproj"):
                for m in re.finditer(r'<(?:package|PackageReference)\s[^>]*?(?:id|Include)="([^"]+)"[^>]*?[vV]ersion="(\d[^"]*)"', p.read_text()):
                    add(m.group(1), m.group(2), "NuGet", rel)
        except Exception:
            continue
    return list(comps.values())


def _hit(ranges: list, version: tuple) -> tuple[bool, str]:
    """(is this version affected, the version that fixes it)"""
    for lo, fixed, last in ranges:
        if _ver(lo) <= version and (version < _ver(fixed) if fixed else version <= _ver(last) if last else True):
            return True, fixed
    return False, ""


def _names(comp: dict) -> list[str]:
    n = comp["name"].lower()
    return list(dict.fromkeys([n, re.sub(r"[-_.]+", "-", n), n.replace("-", "_")])) if comp["ecosystem"] == "PyPI" else [n]


def _osv_online(comps: list[dict]) -> list[tuple[dict, str]]:
    if os.environ.get("PAYSEC_OSV_ONLINE") != "1" or not comps:
        return []
    try:
        import httpx
        out = []
        for i in range(0, len(comps), 900):
            part = comps[i:i + 900]
            q = {"queries": [{"package": {"name": c["name"], "ecosystem": c["ecosystem"]}, "version": c["version"]} for c in part]}
            r = httpx.post("https://api.osv.dev/v1/querybatch", json=q, timeout=20)
            out += [(c, v["id"]) for c, res in zip(part, r.json().get("results", [])) for v in res.get("vulns", []) or []]
        return out
    except Exception:
        return []


def scan(root: Path, project: str, files: list[Path]) -> tuple[list[Finding], list[dict]]:
    """One finding for each weak package version, listing every published weakness in it. One upgrade fixes them together."""
    comps = parse_manifests(root, files)
    db, findings = advisories()["packages"], []
    known = set()
    for c in comps:
        v, hits = _ver(c["version"]), []
        for n in _names(c):
            for cve, ghsa, sev, ranges, summary in db.get(c["ecosystem"], {}).get(n, []):
                ok, fixed = _hit(ranges, v)
                if ok and cve not in [h[0] for h in hits]:
                    hits.append((cve, ghsa, sev, fixed, summary))
        if not hits:
            continue
        hits.sort(key=lambda h: (ORDER.index(h[2]), h[0] not in NOTES, h[0]))
        top, note = hits[0], NOTES.get(hits[0][0], {})
        known |= {(c["name"].lower(), c["version"], i) for h in hits for i in h[:2]}
        fixes = [h[3] for h in hits if h[3]]
        best = max(fixes, key=_ver) if fixes else ""
        sev, more = SEVS[top[2]], len(hits) - 1
        meaning = f"A library the app depends on has {len(hits)} published weakness{'es' if more else ''}: {', '.join(h[0] for h in hits[:8])}" + (f" and {len(hits) - 8} more." if len(hits) > 8 else ".")
        limit = _newest_allowed(c.get("range", ""))
        if limit:
            fresh = bool(best) and len(fixes) == len(hits) and _ver(best)[:len(limit)] < limit
            meaning += f" There is no lock file, so this is the lowest version that {c['range']} allows."
            if fresh:
                meaning += " A fresh install may already have the fix, so it is rated low. Add a lock file to be sure."
                sev = "low"
        fix = (f"Upgrade {c['name']} to {best} or later, then re-run the scan." if best else f"No fixed version of {c['name']} yet. Replace it, or reduce exposure and track {top[0]}.")
        if best and len(fixes) < len(hits):
            fix += " Some of these have no fix yet, so check whether the app uses the affected part."
        findings.append(Finding(
            f"SCA-{top[0]}", "Third-party", sev, f"{c['name']} {c['version']}: {note.get('summary') or top[4]}" + (f" (+{more} more)" if more else ""), c["file"], 1,
            f"{c['name']}@{c['version']} · " + ", ".join(h[0] for h in hits), fix, meaning, note.get("impact", "Attackers use public exploits for known library flaws."), project,
            note.get("cwe", ""), extra={"advisory": top[0], "advisories": [i for h in hits for i in dict.fromkeys(h[:2])], "package": c["name"], "version": c["version"], "fixed": best}).finalise())
    for c, vid in _osv_online(comps):
        if (c["name"].lower(), c["version"], vid) not in known:
            findings.append(Finding(f"SCA-{vid}", "Third-party", "high", f"{c['name']} {c['version']}: known weakness {vid}", c["file"], 1, f"{c['name']}@{c['version']}",
                                    "Upgrade to a fixed version listed in the advisory.", "Known vulnerable library.", "Public exploits may exist.", project,
                                    extra={"advisory": vid, "package": c["name"], "version": c["version"]}).finalise())
    return findings, comps


def sbom(project: str, comps: list[dict]) -> dict:
    purl_type = {"npm": "npm", "PyPI": "pypi", "Maven": "maven", "Go": "golang", "RubyGems": "gem", "Packagist": "composer", "NuGet": "nuget"}
    def purl(c):
        n = c["name"]
        if c["ecosystem"] == "Maven" and ":" in n:
            g, a = n.split(":", 1)
            return f"pkg:maven/{g}/{a}@{c['version']}"
        return f"pkg:{purl_type.get(c['ecosystem'], 'generic')}/{n}@{c['version']}"
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {"timestamp": datetime.now(timezone.utc).isoformat(), "tools": [{"vendor": "SP Sankar", "name": "PaySec Review"}],
                     "component": {"type": "application", "name": project}},
        "components": [{"type": "library", "name": c["name"], "version": c["version"], "purl": purl(c)} for c in comps],
    }
