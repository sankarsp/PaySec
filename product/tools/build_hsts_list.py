#!/usr/bin/env python3
"""Builds paysec/scanners/hsts-preload.txt.gz: sites that browsers always open over HTTPS, whatever the site sends.

Source: Chromium's HSTS preload list, Copyright The Chromium Authors, BSD licence.
    curl -o list.json https://raw.githubusercontent.com/chromium/chromium/main/net/http/transport_security_state_static.json
    python3 tools/build_hsts_list.py list.json 2026-12-31
One name a line. A leading dot means its subdomains are covered too.
"""
import gzip
import json
import sys
from pathlib import Path

src, as_of = sys.argv[1:3]
data = json.loads("".join(x for x in Path(src).read_text().splitlines(True) if not x.lstrip().startswith("//")))
names = sorted(("." if e.get("include_subdomains") else "") + e["name"] for e in data["entries"] if e.get("mode") == "force-https")
dst = Path(__file__).parents[1] / "backend" / "paysec" / "scanners" / "hsts-preload.txt.gz"
head = f"# Chromium HSTS preload list, as of {as_of}. Copyright The Chromium Authors, BSD licence.\n"
dst.write_bytes(gzip.compress((head + "\n".join(names) + "\n").encode(), 9, mtime=0))
print(len(names), "sites,", dst.stat().st_size, "bytes")
