"""Shared types for all PaySec Review scanners."""
from __future__ import annotations

import fnmatch
import hashlib
import io
import os
import re
import tokenize
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Iterable

SEVERITIES = ["critical", "high", "medium", "low"]
SEV_WEIGHT = {"critical": 10, "high": 5, "medium": 2, "low": 1}

# Folders that never hold reviewable source.
SKIP_DIRS = {
    ".git", "node_modules", "__pycache__", ".venv", "venv", "env", "dist", "build", "target",
    ".gradle", ".idea", ".vscode", "Pods", ".next", ".terraform", "coverage", ".pytest_cache",
    "vendor", "bower_components", ".tox", ".mypy_cache",
}
TEXT_EXT = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".java", ".kt", ".cs", ".go", ".rb", ".php",
    ".swift", ".m", ".scala", ".sql", ".sh", ".ps1", ".yml", ".yaml", ".json", ".xml", ".properties",
    ".env", ".ini", ".cfg", ".conf", ".toml", ".tf", ".tfvars", ".hcl", ".gradle", ".plist", ".html",
    ".txt", ".md", ".config", ".pem", ".key", ".ejs", ".hbs", ".handlebars", ".mustache",
}
TEXT_NAMES = {"Dockerfile", "Containerfile", ".env", "docker-compose.yml", "Jenkinsfile", "Makefile"}
MAX_FILE_BYTES = 1_500_000


@dataclass
class Rule:
    id: str
    area: str
    severity: str
    title: str
    pattern: str
    files: list[str]
    fix: str
    meaning: str = ""
    impact: str = ""
    flags: int = re.IGNORECASE
    exclude: str | None = None  # regex: if the matching line also matches this, skip it
    cwe: str = ""

    def __post_init__(self):
        self._re = re.compile(self.pattern, self.flags)
        self._ex = re.compile(self.exclude, re.IGNORECASE) if self.exclude else None

    def applies_to(self, rel: str) -> bool:
        name = os.path.basename(rel)
        return any(fnmatch.fnmatch(name, g) or fnmatch.fnmatch(rel, g) for g in self.files)


@dataclass
class Finding:
    rule_id: str
    area: str
    severity: str
    title: str
    file: str
    line: int
    snippet: str
    fix: str
    meaning: str = ""
    impact: str = ""
    project: str = ""
    cwe: str = ""
    fingerprint: str = ""
    code_hash: str = ""
    extra: dict = field(default_factory=dict)

    def finalise(self) -> "Finding":
        # Stable identity: same rule + file + normalised code line, regardless of line number shifts.
        norm = re.sub(r"\s+", " ", self.snippet.strip())
        self.code_hash = hashlib.sha256(norm.encode()).hexdigest()[:16]
        self.fingerprint = hashlib.sha256(
            f"{self.project}|{self.rule_id}|{self.file}|{norm}".encode()
        ).hexdigest()[:24]
        return self

    def to_dict(self) -> dict:
        return {**asdict(self), "snippet": hide(self.snippet)}  # after the fingerprint, so a finding keeps its identity


def is_text_file(p: Path) -> bool:
    return p.suffix.lower() in TEXT_EXT or p.name in TEXT_NAMES or p.name.startswith(".env")


def walk_all(root: Path, limit: int = MAX_FILE_BYTES) -> Iterable[Path]:
    """Every reviewable file, whatever its type. Symlinks and very large files are left out."""
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for f in filenames:
            p = Path(dirpath) / f
            try:
                if p.is_symlink() or p.stat().st_size > limit:
                    continue
            except OSError:
                continue
            yield p


def walk_files(root: Path) -> Iterable[Path]:
    return (p for p in walk_all(root) if is_text_file(p))


def read_text(p: Path) -> str | None:
    try:
        data = p.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:4096]:
        return None
    return data.decode("utf-8", errors="replace")


def mask(s: str, keep: int = 4) -> str:
    """Hide secret values in snippets so reports never leak them."""
    def _m(m):
        v = m.group(0)
        return v[:keep] + "•" * max(4, len(v) - keep * 2) + v[-keep:] if len(v) > keep * 2 + 2 else "•" * len(v)
    return re.sub(r"(?<![A-Za-z0-9])[A-Za-z0-9+/=_\-]{16,}(?![A-Za-z0-9])", _m, s)


DOTS = "••••••••"
CARD = re.compile(r"(?<![\w.])\d(?:[ -]?\d){12,18}(?![\w.])")
AWS_KEY = re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{12}([A-Z0-9]{4})\b")
URL_LOGIN = re.compile(r"(://[^\s:/@'\"]*:)([^\s/@'\"]+)(@)")
NAMED = re.compile(r"""((?:pass(?:word|wd|phrase|code)?|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential|encryption[_-]?key|key[_-]?hex|(?<![a-z])(?:cvv|pin))[\w.-]*["']?\s*(?:=>|:=|[:=])\s*)("[^"]*"|'[^']*'|[^\s"',;)}\]]+)""", re.I)
QUOTED_KEY = re.compile(r"""(["'])(?=[^"']*\d)(?=[^"']*[A-Za-z])([A-Za-z0-9+/=_-]{20,})\1""")
# A place a value is read from, not the value: os.environ["X"], ${{ secrets.X }}, get_secret(), true
POINTER = re.compile(r"^(?:\$\{|\$\(|\$[A-Za-z_]\w*$|\{\{|%\(|<[\w -]+>$|[A-Za-z_]\w*(?:::|\.)?\w*[\[(]|[A-Za-z_]+(?:\.[A-Za-z_]+)+(?:[\[(]|$)|=|&|(?:true|false|null|none|nil|undefined|str|string|int|env|request|config|settings)$)|•", re.I)


def _card(m):
    d = [int(c) for c in m.group() if c.isdigit()][::-1]
    real = len(set(d)) > 1 and (sum(d[0::2]) + sum(sum(divmod(2 * x, 10)) for x in d[1::2])) % 10 == 0
    return f"{DOTS}{''.join(map(str, d[3::-1]))}" if real else m.group()


def _named(m):
    v = m.group(2)
    quote = v[0] if v[0] in "\"'" else ""
    inner = v.strip(quote) if quote else v
    if not inner or (quote and re.fullmatch(r"\$?\{.*\}", inner)) or "•" in inner or (not quote and POINTER.search(inner)):
        return m.group()
    return m.group(1) + quote + DOTS + quote


def hide(s: str) -> str:
    """Hide passwords, keys and card numbers in any code we show or store, whatever the finding is about."""
    s = CARD.sub(_card, s or "")
    s = AWS_KEY.sub(lambda m: m.group(1) + DOTS + m.group(2), s)
    s = URL_LOGIN.sub(lambda m: m.group() if POINTER.search(m.group(2)) else m.group(1) + DOTS + m.group(3), s)
    s = NAMED.sub(_named, s)
    return QUOTED_KEY.sub(lambda m: m.group(1) + m.group(2)[:4] + DOTS + m.group(2)[-4:] + m.group(1), s)


TEXT_MATTERS = {"SAST-ANY-001"}  # a card number is a problem wherever it is written
# Words on a screen in many languages ("password: Passwort"), not settings.
TRANSLATIONS = re.compile(r"(^|/)(locales?|i18n|l10n|lang|langs|languages|translations?)/", re.I)
# Libraries copied in as one finished file. Their weaknesses belong to the package check.
COPIED_IN = re.compile(r"\.min\.js$|(^|/)js/(libs?|vendor)/", re.I)


def python_text(source: str) -> dict[int, list[tuple[int, int, str]]]:
    """Where the quoted text and comments are in a Python file: {line: [(start, end, "text" or "comment")]}. Empty if it can't be read."""
    where: dict[int, list] = {}
    kinds = {tokenize.STRING: "text", tokenize.COMMENT: "comment", getattr(tokenize, "FSTRING_MIDDLE", -1): "text"}
    try:
        for t in tokenize.generate_tokens(io.StringIO(source).readline):
            kind = kinds.get(t.type)
            if not kind:
                continue
            for n in range(t.start[0], t.end[0] + 1):
                a = t.start[1] if n == t.start[0] else 0
                b = t.end[1] if n == t.end[0] else 10 ** 6
                where.setdefault(n, []).append((a, b, kind))
    except (tokenize.TokenError, SyntaxError, IndentationError, ValueError):
        return {}
    return where


def _only_text(match: re.Match, spans: list) -> bool:
    """The whole match sits inside one piece of quoted text or one comment, so it is an example or a note, not running code."""
    return any(a <= match.start() and match.end() <= b for a, b, _ in spans)


def _harmless_firewall_rule(lines: list[str], i: int) -> bool:
    """Open to the internet, but outgoing only, or an ordinary public web port. i is the line number, from 1."""
    start = next((n for n in range(i - 1, max(-1, i - 16), -1) if re.search(r"\b(ingress|egress)\b\s*(=\s*)?[{\[]|^\s*resource\b", lines[n])), None)
    if start is None:
        return False
    end = next((n for n in range(i, min(len(lines), i + 12)) if re.match(r"\s*\}", lines[n])), i)
    block = "\n".join(lines[start:end + 1])
    if re.search(r"\begress\b", lines[start]) or re.search(r"type\s*=\s*\"egress\"", block):
        return True
    ports = re.findall(r"(?:from|to)_port\s*=\s*(\d+)", block)
    return bool(ports) and set(ports) <= {"80", "443"}


def run_rules(rules: list[Rule], root: Path, project: str, files: list[Path], secret_area=False) -> list[Finding]:
    out: list[Finding] = []
    for p in files:
        rel = p.relative_to(root).as_posix()
        applicable = [r for r in rules if r.applies_to(rel) and not (r.id == "SEC-006" and TRANSLATIONS.search(rel))
                      and not (r.area == "SAST" and COPIED_IN.search(rel))]
        if not applicable:
            continue
        text = read_text(p)
        if text is None:
            continue
        lines = text.splitlines()
        quoted = python_text(text) if p.suffix == ".py" else {}
        for r in applicable:
            for i, line in enumerate(lines, 1):
                if len(line) > 2000:
                    continue
                m = r._re.search(line)
                if m and not (r.area == "SAST" and r.id not in TEXT_MATTERS and _only_text(m, quoted.get(i, []))) and not (r._ex and r._ex.search(line)) and not (r.id == "IAC-003" and _harmless_firewall_rule(lines, i)):
                    snippet = line.strip()[:240]
                    if secret_area or r.area == "Passwords":
                        snippet = mask(snippet)
                    out.append(Finding(r.id, r.area, r.severity, r.title, rel, i, snippet, r.fix,
                                       r.meaning, r.impact, project, r.cwe).finalise())
    return out
