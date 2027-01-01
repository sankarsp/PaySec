"""Attempts to hide findings from the scanners.

The scanners don't obey these (see external.py). They are still reported, so a reviewer can see who tried to
switch a check off, and where. Many are honest: a team silenced a false alarm. That decision belongs in the
PaySec false-positive flow, where the TISO approves it and it stays on record.
"""
from __future__ import annotations

import re
from pathlib import Path

from .base import Finding, python_text, read_text, walk_all, mask

COMMENT = re.compile(r"\bnosem(?:grep)?\b|gitleaks\s*:\s*allow|(?:trivy|tfsec|cfsec)\s*:\s*ignore", re.I)
SETTINGS = {
    ".semgrepignore": "Semgrep", ".gitleaksignore": "Gitleaks", ".gitleaks.toml": "Gitleaks",
    ".trivyignore": "Trivy", ".trivyignore.yaml": "Trivy", ".trivyignore.yml": "Trivy", "trivy.yaml": "Trivy", "trivy-secret.yaml": "Trivy",
}
FIX = "Remove it. If the alert is a false alarm, propose it as a false positive in PaySec so the TISO can review it."


def find(root: Path, project: str) -> list[Finding]:
    out = []
    for p in walk_all(root):
        rel = p.relative_to(root).as_posix()
        if p.name in SETTINGS:
            out.append(Finding("HIDE-002", "SAST", "low", f"File that tells {SETTINGS[p.name]} what to skip", rel, 1, p.name, FIX,
                               "This file can switch checks off or skip parts of the code. PaySec did not obey it.",
                               "Other tools that obey it may miss real issues.", project).finalise())
            continue
        text = read_text(p)
        if text is None or not COMMENT.search(text):
            continue
        where = python_text(text) if p.suffix == ".py" else {}
        for i, line in enumerate(text.splitlines(), 1):
            m = COMMENT.search(line)
            if m and where and not any(k == "comment" and a <= m.start() < b for a, b, k in where.get(i, [])):
                continue  # the word is in quoted text or a setting, not a comment
            if m and p.suffix.lower() == ".md" and "`" in line[:m.start()]:
                continue  # a guide that explains the comment
            if m:
                out.append(Finding("HIDE-001", "SAST", "medium", "Comment that tells a scanner to skip this code", rel, i, mask(line.strip()[:240]), FIX,
                                   "Someone told a scanner to ignore this code. PaySec did not obey it and checked the code anyway.",
                                   "A real issue can be hidden this way without anyone approving it.", project).finalise())
    return out
