"""The risk map in the reports: open findings by likelihood and business impact.

Impact is the severity. Likelihood is an estimate from facts PaySec has, by a fixed rule that is printed under the map, so the
same findings always land in the same place and anyone can check why.
"""
from __future__ import annotations

import re
from collections import Counter, defaultdict

IMPACT = {"critical": 5, "high": 4, "medium": 3, "low": 2}
IMPACTS = {5: "Severe", 4: "Major", 3: "Moderate", 2: "Minor", 1: "Minimal"}
LIKELIHOODS = {1: "Rare", 2: "Unlikely", 3: "Possible", 4: "Likely", 5: "Almost certain"}
BANDS = [(20, "g5", "Very high"), (12, "g4", "High"), (6, "g3", "Medium"), (3, "g2", "Low"), (1, "g1", "Very low")]
EASY = {"Passwords", "Secrets", "Third-party"}
_TEST_FILE = re.compile(r"(^|[/\\_.-])(tests?|specs?|mocks?|fixtures?|examples?|samples?)([/\\_.-]|$)", re.I)
SHOWN = 4  # finding numbers in one box; the rest are counted

CSS = """
.rm{width:100%;table-layout:fixed;border-collapse:separate;border-spacing:4px;margin:10px 0 6px;font-size:12px;break-inside:avoid}
.rm th,.rm td{border:0;text-align:center;vertical-align:middle;background:none;padding:6px 4px}.rm th{color:#4a5672;font-size:11.5px}.rm tr>:first-child{width:92px}
.rm td{height:58px;border-radius:7px;color:#0f2a4a}.rm .g1{background:#2f9e5e}.rm .g2{background:#9bbf3b}.rm .g3{background:#d9a637}.rm .g4{background:#d1662e}.rm .g5{background:#b5222f}
.rm b,.rm span{display:inline-block;background:rgba(255,255,255,.9);border-radius:5px;padding:1px 6px;margin:1px}.rm b{font-size:16px;padding:2px 9px}.rm span{font-size:10.5px}
.rm-key{display:flex;flex-wrap:wrap;gap:6px 16px;font-size:12.5px;margin:0 0 8px;padding:0;list-style:none}.rm-key i{display:inline-block;width:12px;height:12px;border-radius:3px;margin-right:6px;vertical-align:-1px}
.rm-key .g1{background:#2f9e5e}.rm-key .g2{background:#9bbf3b}.rm-key .g3{background:#d9a637}.rm-key .g4{background:#d1662e}.rm-key .g5{background:#b5222f}
.rm td,.rm-key i,.heat div{-webkit-print-color-adjust:exact;print-color-adjust:exact}
@media(max-width:600px){.rm{border-spacing:2px;font-size:10px}.rm th{font-size:9px;padding:3px 1px;word-break:break-word}.rm tr>:first-child{width:52px}.rm td{height:46px;padding:2px}.rm span{display:none}}
"""

HTML = """{% if riskmap.total %}<p>{{ riskmap.total }} open finding{{ '' if riskmap.total == 1 else 's' }}, placed by likelihood and business impact. The colour shows the two combined.</p>
<table class="rm"><thead><tr><th scope="col">Impact ↓<br>Likelihood →</th>{% for l in riskmap.cols %}<th scope="col">{{ l }}</th>{% endfor %}</tr></thead><tbody>
{% for r in riskmap.rows %}<tr><th scope="row">{{ r.name }}</th>{% for x in r.cells %}<td class="{{ x.band }}">{% if x.n %}<b>{{ x.n }}</b>{% if riskmap.ids %}<br>{% for i in x.ids %}<span>#{{ i }}</span>{% endfor %}{% if x.more %}<span>+{{ x.more }}</span>{% endif %}{% endif %}{% endif %}</td>{% endfor %}</tr>
{% endfor %}</tbody></table>
<ul class="rm-key">{% for k in riskmap.key %}<li><i class="{{ k.band }}"></i>{{ k.name }}: <b>{{ k.n }}</b></li>{% endfor %}</ul>
<p class="muted"><b>How this is worked out.</b> Impact is the severity: critical is Severe, high is Major, medium is Moderate, low is Minor. Likelihood starts at Possible. It goes up one step if the application can be reached from the internet, or the problem was found on the live website. It goes up one step if little skill is needed: a password or key in the code, or a package with a published weakness. It goes down one step if the application is internal only, and one step if the problem is in a test or example file. {{ riskmap.note }} It is an estimate to help decide what comes first, not a measurement.</p>
{% else %}<p>Nothing is open, so there is nothing to place on the map.</p>{% endif %}"""


def likelihood(f, app) -> int:
    answers = app.triage or {}
    n = 3
    if answers.get("internet") or f.rule_id.startswith("WEB-"):
        n += 1
    elif answers:
        n -= 1
    if f.area in EASY:
        n += 1
    if _TEST_FILE.search(f.file or ""):
        n -= 1
    return min(5, max(1, n))


def band(score: int) -> tuple[str, str]:
    return next((css, name) for low, css, name in BANDS if score >= low)


def build(pairs: list[tuple], ids: bool = True) -> dict:
    """pairs: (finding, its application), open ones only."""
    boxes = defaultdict(list)
    for f, app in pairs:
        boxes[(IMPACT[f.severity], likelihood(f, app))].append(f.id)
    rows = [{"name": name, "cells": [{"band": band(i * l)[0], "n": len(x := sorted(boxes.get((i, l), []))), "ids": x[:SHOWN], "more": max(0, len(x) - SHOWN)} for l in LIKELIHOODS]}
            for i, name in IMPACTS.items()]
    n = Counter(band(i * l)[1] for (i, l), x in boxes.items() for _ in x)
    blank = {app.name for _, app in pairs if not app.triage}
    note = f"The questions about internet access are not answered yet for {', '.join(sorted(blank))}, so that step was left out." if blank else ""
    return {"total": len(pairs), "ids": ids, "cols": list(LIKELIHOODS.values()), "rows": rows, "note": note, "key": [{"band": css, "name": name, "n": n[name]} for _, css, name in BANDS]}
