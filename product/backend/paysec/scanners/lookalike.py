"""Fake packages: known ones, and names one typing slip away from a popular package.

A look-alike name is a warning, not proof, so it is medium severity and the text says to check it by hand.
"""
from __future__ import annotations

import re

from .base import Finding

KNOWN_BAD = {
    ("npm", "crossenv"): "cross-env", ("npm", "flatmap-stream"): "", ("npm", "mongose"): "mongoose", ("npm", "babelcli"): "babel-cli",
    ("PyPI", "colourama"): "colorama", ("PyPI", "python3-dateutil"): "python-dateutil", ("PyPI", "jeilyfish"): "jellyfish",
}
POPULAR = {
    "npm": """express lodash react-dom react-native axios webpack typescript mongoose moment commander request colors electron eslint prettier jquery
        jsonwebtoken bcrypt bcryptjs passport dotenv cross-env nodemailer sequelize socket.io puppeteer stripe body-parser cookie-parser node-fetch
        mysql2 minimist validator winston morgan helmet redis ioredis babel-cli rimraf mkdirp async-lock graphql typeorm cheerio underscore crypto-js""".split(),
    "PyPI": """requests urllib3 numpy pandas django flask cryptography boto3 botocore pydantic sqlalchemy fastapi uvicorn pytest setuptools colorama
        python-dateutil jellyfish pyyaml jinja2 pillow scipy matplotlib tensorflow scikit-learn beautifulsoup4 selenium paramiko psycopg2 pymysql celery
        redis gunicorn werkzeug markupsafe certifi stripe pyjwt httpx""".split(),
}
# Real packages that happen to be one letter away from a popular one
REAL = {"npm": {"color", "tslint", "mysql", "mysql3", "async", "redux", "requests", "gaxios"},
        "PyPI": {"psycopg", "boto", "jinja", "mysql", "pymssql", "grequests"}}


def _same(eco: str, name: str) -> str:
    n = name.lower()
    return re.sub(r"[-_.]+", "-", n) if eco == "PyPI" else n  # PyPI treats - _ . as the same


def _one_slip(a: str, b: str) -> bool:
    """One letter added, missing, changed or swapped with its neighbour, or only the separators differ."""
    if a == b:
        return False
    if re.sub(r"[-_.]", "", a) == re.sub(r"[-_.]", "", b):
        return True
    if abs(len(a) - len(b)) > 1:
        return False
    i = 0
    while i < min(len(a), len(b)) and a[i] == b[i]:
        i += 1
    if len(a) == len(b):
        return a[i + 1:] == b[i + 1:] or (a[i:i + 2] == b[i:i + 2][::-1] and a[i + 2:] == b[i + 2:])
    long, short = (a, b) if len(a) > len(b) else (b, a)
    return long[i + 1:] == short[i:]


def find(comps: list[dict], project: str) -> list[Finding]:
    out, seen = [], set()
    for c in comps:
        eco, name = c["ecosystem"], _same(c["ecosystem"], c["name"])
        if eco not in POPULAR or (eco, name) in seen or name.startswith("@"):
            continue
        seen.add((eco, name))
        ref = {"package": c["name"], "version": c["version"], "advisory": "look-alike"}
        if (eco, name) in KNOWN_BAD:
            real = KNOWN_BAD[(eco, name)]
            out.append(Finding("MAL-001", "Malware", "critical", f"Known fake package: {c['name']}", c["file"], 1, f"{c['name']}@{c['version']}",
                               "Remove it now" + (f" and use {real}" if real else "") + ". Treat the machines that installed it as exposed: change their passwords and keys.",
                               "This package name has been used to spread malicious code.", "It can steal keys and passwords from every machine that installs it.",
                               project, "CWE-506", extra=ref).finalise())
            continue
        popular = {_same(eco, p) for p in POPULAR[eco]}
        if name in popular or name in REAL[eco]:
            continue
        real = next((p for p in sorted(popular) if len(p) >= 5 and _one_slip(name, p)), None)
        if real:
            out.append(Finding("MAL-002", "Malware", "medium", f"Package name looks like a copy of {real}: {c['name']}", c["file"], 1, f"{c['name']}@{c['version']}",
                               f"Check it is the package you meant. If you wanted {real}, replace it. If {c['name']} is right, propose this as a false positive.",
                               "Attackers publish packages whose names are one typing slip away from a popular one.",
                               "A fake package can steal keys and passwords from every machine that installs it.", project, "CWE-1357", extra=ref).finalise())
    return out
