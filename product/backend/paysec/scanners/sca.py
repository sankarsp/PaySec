"""Open-source dependency check (SCA) and CycloneDX SBOM.

Works offline against the bundled advisory file (advisories.json). If the server is
allowed online access and PAYSEC_OSV_ONLINE=1, it also asks OSV.dev for current advisories.
"""
from __future__ import annotations

import json
import os
import re
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

from .base import Finding

ADVISORIES = json.loads((Path(__file__).parent / "advisories.json").read_text())


def _ver(v: str) -> tuple:
    parts = re.findall(r"\d+", v or "0")
    return tuple(int(p) for p in parts[:4]) + (0,) * (4 - len(parts[:4]))


def _clean(v: str) -> str:
    return re.sub(r"^[\^~>=<v\s]+", "", (v or "").strip()).split(" ")[0]


def parse_manifests(root: Path, files: list[Path]) -> list[dict]:
    """Return components: {name, version, ecosystem, file}."""
    comps: dict[tuple, dict] = {}

    def add(name, version, eco, f):
        if not name or not version:
            return
        key = (eco, name.lower(), version)
        comps.setdefault(key, {"name": name, "version": version, "ecosystem": eco, "file": f})

    for p in files:
        rel = p.relative_to(root).as_posix()
        try:
            if p.name == "package-lock.json":
                data = json.loads(p.read_text())
                for k, v in (data.get("packages") or {}).items():
                    if k.startswith("node_modules/") and isinstance(v, dict):
                        add(k.split("node_modules/")[-1], v.get("version"), "npm", rel)
                for k, v in (data.get("dependencies") or {}).items():
                    if isinstance(v, dict):
                        add(k, v.get("version"), "npm", rel)
            elif p.name == "package.json":
                data = json.loads(p.read_text())
                for sec in ("dependencies", "devDependencies"):
                    for k, v in (data.get(sec) or {}).items():
                        add(k, _clean(v), "npm", rel)
            elif re.match(r"requirements.*\.txt$", p.name):
                for line in p.read_text().splitlines():
                    m = re.match(r"^\s*([A-Za-z0-9_.\-]+)\s*(==|>=|~=)\s*([0-9][^\s;#]*)", line)
                    if m:
                        add(m.group(1), m.group(3), "PyPI", rel)
            elif p.name == "pom.xml":
                txt = re.sub(r'\sxmlns="[^"]+"', "", p.read_text(), count=1)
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
                for m in re.finditer(r"^\s*([\w./\-]+)\s+v([\d][\w.\-+]*)", p.read_text(), re.M):
                    add(m.group(1), m.group(2), "Go", rel)
        except Exception:
            continue
    return list(comps.values())


def _matches(adv: dict, comp: dict) -> bool:
    if adv["ecosystem"] != comp["ecosystem"] or adv["package"].lower() != comp["name"].lower():
        return False
    v = _ver(comp["version"])
    lo = _ver(adv.get("introduced", "0"))
    return lo <= v < _ver(adv["fixed"])


def _osv_online(comps: list[dict]) -> list[tuple[dict, dict]]:
    if os.environ.get("PAYSEC_OSV_ONLINE") != "1" or not comps:
        return []
    try:
        import httpx
        q = {"queries": [{"package": {"name": c["name"], "ecosystem": c["ecosystem"]}, "version": c["version"]} for c in comps]}
        r = httpx.post("https://api.osv.dev/v1/querybatch", json=q, timeout=20)
        out = []
        for c, res in zip(comps, r.json().get("results", [])):
            for v in res.get("vulns", []) or []:
                out.append((c, {"id": v["id"], "severity": "high", "summary": f"Known vulnerability {v['id']}", "fixed": "see advisory"}))
        return out
    except Exception:
        return []


def scan(root: Path, project: str, files: list[Path]) -> tuple[list[Finding], list[dict]]:
    comps = parse_manifests(root, files)
    findings = []
    seen = set()
    for c in comps:
        for adv in ADVISORIES:
            if _matches(adv, c):
                key = (c["name"], c["version"], adv["id"])
                if key in seen:
                    continue
                seen.add(key)
                f = Finding(
                    f"SCA-{adv['id']}", "Third-party", adv["severity"],
                    f"{c['name']} {c['version']}: {adv['summary']}", c["file"], 1,
                    f"{c['name']}@{c['version']}",
                    f"Upgrade {c['name']} to {adv['fixed']} or later, then re-run the scan.",
                    f"A library the app depends on has a published vulnerability ({adv['id']}).",
                    adv.get("impact", "Attackers use public exploits for known library flaws."), project,
                    adv.get("cwe", ""), extra={"advisory": adv["id"], "package": c["name"], "version": c["version"], "fixed": adv["fixed"]},
                ).finalise()
                findings.append(f)
    for c, adv in _osv_online(comps):
        if any(x.extra.get("advisory") == adv["id"] and x.extra.get("package") == c["name"] for x in findings):
            continue
        findings.append(Finding(f"SCA-{adv['id']}", "Third-party", adv["severity"], f"{c['name']} {c['version']}: {adv['summary']}",
                                c["file"], 1, f"{c['name']}@{c['version']}", "Upgrade to a fixed version listed in the advisory.",
                                "Known vulnerable library.", "Public exploits may exist.", project,
                                extra={"advisory": adv["id"], "package": c["name"], "version": c["version"]}).finalise())
    return findings, comps


def sbom(project: str, comps: list[dict]) -> dict:
    purl_type = {"npm": "npm", "PyPI": "pypi", "Maven": "maven", "Go": "golang"}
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
