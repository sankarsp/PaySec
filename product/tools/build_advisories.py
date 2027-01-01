#!/usr/bin/env python3
"""Builds paysec/scanners/advisories.json.gz, the offline list of weak open-source packages.

Source: the GitHub Advisory Database (https://github.com/github/advisory-database), reviewed advisories, CC-BY-4.0.
    git clone --depth 1 --filter=blob:none --no-checkout https://github.com/github/advisory-database a
    cd a && git sparse-checkout set --no-cone '/advisories/github-reviewed/' && git checkout
    python3 tools/build_advisories.py a 2026-12-31
"""
import collections
import gzip
import json
import sys
from pathlib import Path

ECO = {"npm": "npm", "PyPI": "PyPI", "Maven": "Maven", "Go": "Go", "RubyGems": "RubyGems", "Packagist": "Packagist", "NuGet": "NuGet"}
SEV = {"CRITICAL": "c", "HIGH": "h", "MODERATE": "m", "LOW": "l"}


def main(src: str, as_of: str):
    out, used = {e: collections.defaultdict(list) for e in ECO.values()}, set()
    for p in sorted(Path(src, "advisories", "github-reviewed").rglob("*.json")):
        d = json.loads(p.read_text())
        if d.get("withdrawn"):
            continue
        cve = next((a for a in d.get("aliases", []) if a.startswith("CVE-")), d["id"])
        sev = SEV.get((d.get("database_specific") or {}).get("severity"), "m")
        ranges = collections.defaultdict(list)
        for a in d.get("affected", []):
            eco = ECO.get(a["package"]["ecosystem"])
            if not eco:
                continue
            for r in a.get("ranges", []):
                lo = None
                last = (a.get("database_specific") or {}).get("last_known_affected_version_range", "")
                for e in r["events"]:
                    if "introduced" in e:
                        lo = e["introduced"]
                    elif lo is not None and ("fixed" in e or "last_affected" in e):
                        ranges[(eco, a["package"]["name"])].append([lo, e.get("fixed", ""), e.get("last_affected", "")])
                        lo = None
                if lo is not None:  # no fix published
                    hi = last[2:].strip() if last.startswith("<=") else ""
                    ranges[(eco, a["package"]["name"])].append([lo, last[1:].strip() if last.startswith("<") and not hi else "", hi])
            if not a.get("ranges") and a.get("versions"):
                ranges[(eco, a["package"]["name"])] += [[v, "", v] for v in a["versions"]]
        for (eco, name), rs in ranges.items():
            out[eco][name.lower()].append([cve, d["id"], sev, rs, (d.get("summary") or "")[:110]])
            used.add(d["id"])
    data = {"as_of": as_of, "count": len(used), "source": "GitHub Advisory Database, CC-BY-4.0", "packages": out}
    dst = Path(__file__).parents[1] / "backend" / "paysec" / "scanners" / "advisories.json.gz"
    with open(dst, "wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", compresslevel=9, mtime=0) as z:
        z.write(json.dumps(data, separators=(",", ":"), ensure_ascii=False).encode())
    print(len(used), "advisories,", {k: len(v) for k, v in out.items()}, f"{dst.stat().st_size / 1e6:.1f} MB")


if __name__ == "__main__":
    main(*sys.argv[1:3])
