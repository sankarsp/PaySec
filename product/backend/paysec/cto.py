"""The CTO report: where we stand, what to decide, what to fix first, who has it, and the detail behind it. HTML, saved as PDF from any browser."""
from __future__ import annotations

from collections import defaultdict
from datetime import date, datetime, timezone

from markupsafe import Markup

from . import areas, riskmap, sla, webtests
from .report import CSS, SEVS, W, _heatcol, env
from .workflow import CISO_SEVERITIES, OPEN_STATUSES, STATUS_LABEL

WAITS_ON = {"new": "Security tester", "reported": "TISO", "confirmed": "Developers", "fixed": "Security tester", "retest_passed": "TISO", "tiso_approved": "ITAO",
            "itao_signed": "CISO", "ra_raised": "ITAO", "ra_accepted": "ISO", "fp_proposed": "TISO", "fp_tiso_approved": "ISO"}
DOES = {"Security tester": "Review new findings and re-test fixes", "TISO": "Confirm findings are real and approve fixes", "Developers": "Fix confirmed findings",
        "ITAO": "Sign off for the business", "CISO": "Final audit of Critical and High", "ISO": "Second look at accepted risks and dismissed Criticals"}
SHOWN = 12  # places listed for one problem; the assessment report lists every one

MORE_CSS = """
@page{size:A4;margin:15mm 13mm 16mm;@bottom-right{content:"Page " counter(page) " of " counter(pages);font-size:9px;color:#4a5672}}
.pos{border-left:8px solid;border-radius:10px;background:#f3f6fa;padding:16px 20px;margin:16px 0}.pos b.big{font-size:22px}.pos p{margin:6px 0 0}
.stats.six{grid-template-columns:repeat(6,1fr)}.stats .ok b{color:#2e7d32}
ol.ask{margin:8px 0;padding-left:22px}ol.ask li{margin:9px 0;line-height:1.5}
.prob{border:1px solid #dce2eb;border-radius:10px;padding:14px 16px;margin:14px 0}.prob h3{margin:0 0 6px;break-after:avoid}.prob dl{display:grid;grid-template-columns:130px 1fr;gap:6px 12px;margin:8px 0 0;font-size:13.5px;line-height:1.5}
.prob dt{font-weight:700}.prob dd{margin:0}.prob table{margin-top:10px}.code{background:#f3f6fa;border:1px solid #dce2eb;border-radius:6px;padding:7px 9px;font-family:ui-monospace,Menlo,Consolas,monospace;font-size:11.5px;white-space:pre-wrap;word-break:break-all}
.toc{columns:2;font-size:13.5px;line-height:1.9;padding-left:20px}a{color:#2f5d94}.late{color:#b42318;font-weight:700}.good{color:#2e7d32;font-weight:700}
@media print{.prob dl,.code,.pos,.stats,.heat{break-inside:avoid}h2,h3{break-after:avoid}thead{display:table-header-group}}
@media(max-width:700px){.stats.six{grid-template-columns:repeat(2,1fr)}.prob dl{grid-template-columns:1fr}.toc{columns:1}main{overflow-x:auto}}
"""

PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>CTO report - {{ scope }} - {{ today }}</title><style>{{ css }}</style></head><body>
<div class="noprint"><button onclick="window.print()">Print / Save PDF</button></div><main>
<div class="brand"><div><div class="tag">PaySec Review · CTO report</div><b>{{ scope }}</b></div><div class="muted">{{ made }}</div></div>
{% if sample %}<p class="banner">Includes SamplePay, a deliberately vulnerable practice application. Its findings are not real.</p>{% endif %}
<h1>Security position</h1>
<div class="pos" style="border-color:{{ col }}"><b class="big" style="color:{{ col }}">{{ rag }}</b><p>{{ headline }}</p></div>
<div class="stats six"><div class="c"><b>{{ c.critical }}</b>critical, open</div><div class="h"><b>{{ c.high }}</b>high, open</div><div class="m"><b>{{ c.medium }}</b>medium, open</div><div class="l"><b>{{ c.low }}</b>low, open</div><div><b>{{ open }}</b>all open</div><div class="ok"><b>{{ closed|length }}</b>fixed and signed off</div></div>
<h2>What we need from you</h2>
{% if asks %}<ol class="ask">{% for a in asks %}<li><b>{{ a[0] }}</b> {{ a[1] }}</li>{% endfor %}</ol>{% else %}<p>Nothing right now.</p>{% endif %}
<h2>In this report</h2>
<ol class="toc"><li><a href="#s1">Applications</a></li><li><a href="#s2">What to fix first</a></li><li><a href="#s3">Progress and deadlines</a></li><li><a href="#s4">Who has the next step</a></li><li><a href="#s5">Where the risk is</a></li><li><a href="#s6">Critical and high problems in detail</a></li><li><a href="#s7">Medium and low problems</a></li><li><a href="#s8">What was tested, and what was not</a></li><li><a href="#s9">How findings are signed off</a></li></ol>

<h2 id="s1" class="page">1. Applications</h2>
<table><thead><tr><th>Application</th><th>Position</th><th>Crit</th><th>High</th><th>Med</th><th>Low</th><th>Late</th><th>Fixed</th><th>Security Test needed?</th><th>Last scan</th></tr></thead><tbody>
{% for a in apps %}<tr><td><b>{{ a.name }}</b>{% if a.owner %}<br><span class="muted">{{ a.owner }}</span>{% endif %}</td><td><b style="color:{{ a.col }}">{{ a.rag }}</b></td>{% for s in sevs %}<td>{{ a.c[s] }}</td>{% endfor %}<td>{% if a.late %}<span class="late">{{ a.late }}</span>{% else %}0{% endif %}</td><td>{{ a.closed }}</td><td>{% if a.risk %}{{ a.risk.level|capitalize }} risk, {{ a.risk.score }} of {{ a.risk.max }}{% else %}Not answered yet{% endif %}</td><td>{{ a.scanned }}</td></tr>{% endfor %}</tbody></table>
<p class="muted">Red: a critical finding is open. Amber: a high finding is open. Green: neither is open. It does not mean nothing can be wrong: see section 8.</p>

<h2 id="s2">2. What to fix first</h2>
<p>{{ open }} open findings come from <b>{{ groups|length }} separate problem{{ '' if groups|length == 1 else 's' }}</b>. Fixing these {{ first|length }} first clears <b>{{ first_clears }}</b> of them.</p>
<table><thead><tr><th>#</th><th>Problem</th><th>Findings</th><th>What could happen</th><th>The fix</th><th>Earliest deadline</th></tr></thead><tbody>
{% for g in first %}<tr><td>{{ loop.index }}</td><td><span class="sev {{ g.sev }}">{{ g.sev }}</span><br><b>{{ g.title }}</b><br><span class="muted">{{ g.where }}</span></td><td>{{ g.fs|length }}</td><td>{{ g.impact }}</td><td>{{ g.fix }}</td><td>{{ g.due or 'Starts when the TISO confirms it' }}{% if g.late %}<br><span class="late">{{ g.late }} late</span>{% endif %}</td></tr>{% else %}<tr><td colspan="6">Nothing is open.</td></tr>{% endfor %}</tbody></table>

<h2 id="s3">3. Progress and deadlines</h2>
<table><tbody><tr><td>Found in total</td><td><b>{{ raised }}</b></td><td>By the scans and by hand, in the newest scan of each application</td></tr>
<tr><td>Fixed, re-tested and signed off</td><td><b>{{ closed|length }}</b></td><td>{% if judged %}{{ judged }} fix{{ "" if judged == 1 else "es" }} passed a re-test so far, {{ on_time }} on time{% if judged > closed|length %}. {{ judged - closed|length }} still need{{ 's' if judged - closed|length == 1 else '' }} the final sign-offs{% endif %}{% else %}No fix has been re-tested yet{% endif %}</td></tr>
<tr><td>Dismissed as false alarms</td><td><b>{{ dismissed }}</b></td><td>Proposed by a Security tester and approved by the TISO. Criticals also by the ISO</td></tr>
<tr><td>Still open</td><td><b>{{ open }}</b></td><td>{{ unreviewed }} not yet reviewed by a person{% if gone %}. {{ gone }} no longer seen by the newest scan, waiting for a re-test{% endif %}</td></tr>
<tr><td>Past the deadline</td><td><b class="{{ 'late' if late else '' }}">{{ late|length }}</b></td><td>Working days allowed to fix: Critical {{ fix.critical }}, High {{ fix.high }}, Medium {{ fix.medium }}, Low {{ fix.low }}, from the day the TISO confirms</td></tr></tbody></table>
{% if late %}<h3>Late now</h3><table><thead><tr><th>Finding</th><th>Application</th><th>Was due</th><th>Waiting on</th><th>Escalate to</th></tr></thead><tbody>{% for f, k in late %}<tr><td><span class="sev {{ f.severity }}">{{ f.severity }}</span> #{{ f.id }} {{ f.title }}</td><td>{{ names[f.application_id] }}</td><td>{{ nice(k.due) }}</td><td>{{ waits.get(f.status, 'TISO') }}</td><td>{{ k.escalate_to }}</td></tr>{% endfor %}</tbody></table>{% endif %}
{% if accepted %}<h3>Risks we have accepted for a limited time</h3><table><thead><tr><th>Finding</th><th>Application</th><th>Why</th><th>Until</th><th>Agreed by</th></tr></thead><tbody>{% for f in accepted %}<tr><td><span class="sev {{ f.severity }}">{{ f.severity }}</span> #{{ f.id }} {{ f.title }}</td><td>{{ names[f.application_id] }}</td><td>{{ f.extra.ra_reason }}</td><td>{{ nice(f.extra.ra_until) }}</td><td>{{ signers(f) }}</td></tr>{% endfor %}</tbody></table>{% endif %}

<h2 id="s4">4. Who has the next step</h2>
<table><thead><tr><th>Team</th><th>Findings waiting</th><th>Critical and high</th><th>Late</th><th>What they do</th></tr></thead><tbody>{% for t in teams %}<tr><td><b>{{ t.name }}</b></td><td>{{ t.n }}</td><td>{{ t.top }}</td><td>{% if t.late %}<span class="late">{{ t.late }}</span>{% else %}0{% endif %}</td><td>{{ t.does }}</td></tr>{% else %}<tr><td colspan="5">Nobody. Nothing is waiting.</td></tr>{% endfor %}</tbody></table>{% if accepted %}<p class="muted">{{ accepted|length }} accepted risk{{ "" if accepted|length == 1 else "s" }} {{ "waits" if accepted|length == 1 else "wait" }} on nobody until the end date, so the table leaves {{ "it" if accepted|length == 1 else "them" }} out.</p>{% endif %}

<h2 id="s5">5. Where the risk is</h2>
""" + riskmap.HTML + """
{% if heat %}<h3>By area and severity</h3>{% endif %}
{% if heat %}<div class="heat"><div class="hd"></div>{% for s in sevs %}<div class="hd">{{ s|capitalize }}</div>{% endfor %}{% for a, row in heat %}<div class="hd" style="text-align:left">{{ a }}</div>{% for s in sevs %}{% set n = row[s] %}<div style="background:{{ heatcol(s, n) }};color:{{ '#fff' if n and s == 'critical' else '#1b2a47' }};font-weight:700">{{ n or '' }}</div>{% endfor %}{% endfor %}</div>{% endif %}

<h2 id="s6" class="page">6. Critical and high problems in detail</h2>
{% for g in serious %}<div class="prob"><h3><span class="sev {{ g.sev }}">{{ g.sev }}</span> {{ g.title }} <span class="muted">· {{ g.fs|length }} finding{{ '' if g.fs|length == 1 else 's' }}{% if g.cwe %} · {{ g.cwe }}{% endif %}</span></h3>
<dl>{% if g.means %}<dt>What it means</dt><dd>{{ g.means }}</dd>{% endif %}<dt>What could happen</dt><dd>{{ g.impact }}</dd><dt>How to fix it</dt><dd>{{ g.fix }}</dd>{% if g.code %}<dt>Example</dt><dd><div class="code">{{ g.code }}</div></dd>{% endif %}</dl>
<table><thead><tr><th style="width:36px">#</th><th>Where</th><th style="width:76px"></th><th style="width:21%">Status</th><th style="width:17%">Deadline</th></tr></thead><tbody>{% for f in g.fs[:shown] %}<tr><td>{{ f.id }}</td><td>{% if many %}<b>{{ names[f.application_id] }}</b> · {% endif %}<span class="mono">{{ f.project }}/{{ f.file }}{{ ':%s' % f.line if f.line else '' }}</span>{% if g.packages %}<br>{{ f.title }}<br><span class="muted">{{ f.fix }}</span>{% endif %}</td><td><span class="sev {{ f.severity }}">{{ f.severity }}</span></td><td>{{ status(f.status) }}{% if f.extra and f.extra.not_seen %}<br><span class="muted">Not seen in the newest scan</span>{% endif %}</td><td>{{ deadline(f) }}</td></tr>{% endfor %}</tbody></table>
{% if g.fs|length > shown %}<p class="muted">And {{ g.fs|length - shown }} more. The assessment report lists every one.</p>{% endif %}</div>{% else %}<p>No critical or high finding is open.</p>{% endfor %}

<h2 id="s7">7. Medium and low problems</h2>
<table><thead><tr><th>Severity</th><th>Problem</th><th>Findings</th><th>Where</th><th>The fix</th></tr></thead><tbody>{% for g in lesser %}<tr><td><span class="sev {{ g.sev }}">{{ g.sev }}</span></td><td>{{ g.title }}</td><td>{{ g.fs|length }}</td><td>{{ g.where }}</td><td>{{ g.fix }}</td></tr>{% else %}<tr><td colspan="5">None open.</td></tr>{% endfor %}</tbody></table>

<h2 id="s8">8. What was tested, and what was not</h2>
<p>A scan finds known patterns in code and settings. It cannot show that nobody can skip a login or open another customer's payment. That needs a person.</p>
<table><thead><tr><th>Area</th><th>How</th><th>Result</th><th>What is looked at</th></tr></thead><tbody>{% for t in tested %}<tr><td><b>{{ t.name }}</b></td><td>{{ t.how }}</td><td>{% if t.none %}<span class="late">{{ t.result }}</span>{% else %}{{ t.result }}{% endif %}</td><td class="muted">{{ t.covers }}</td></tr>{% endfor %}</tbody></table>
<h3>Web and API attack types</h3><table><thead><tr><th>Application</th><th>Tested or ruled out by a person</th><th>Looked at by a scan only</th><th>No result yet</th></tr></thead><tbody>{% for a in apps %}<tr><td>{{ a.name }}</td><td><b>{{ a.web.hand }} of {{ a.web.total }}</b></td><td>{{ a.web.scan }}</td><td>{{ a.web.left }}</td></tr>{% endfor %}</tbody></table>

<h2 id="s9">9. How findings are signed off</h2>
<p>A Security tester reports a finding. The TISO confirms it is real, and the fix deadline starts. Developers fix it. The Security tester re-tests it. The TISO approves and the ITAO signs for the business. Critical and High findings also need a final audit by the CISO. One person cannot act in two roles on the same finding, and every step is recorded with a name and time.</p>
<p class="muted"><b>TISO</b>: Technology Information Security Officer. <b>ITAO</b>: IT Application Owner. <b>CISO</b>: Chief Information Security Officer. <b>ISO</b>: Information Security Officer, the second line. <b>CWE</b>: the common reference number for a type of weakness.</p>
<footer>PaySec Review · SP Sankar · {{ made }}. Based on the newest scan of each application and the sign-offs recorded up to then. Passwords and keys are masked. It does not replace an independent penetration test. Confidential: it describes weaknesses that are still open.</footer>
</main></body></html>"""


def _nice(d) -> str:
    return date.fromisoformat(str(d)[:10]).strftime("%d %b %Y") if d else ""


def _position(c: dict, partial: bool) -> tuple[str, str]:
    if c["critical"]:
        return "Red", "#b42318"
    if c["high"]:
        return "Amber", "#c4520f"
    return ("Not fully tested", "#4a5672") if partial else ("Green", "#2e7d32")


def _groups(live, names, many) -> list:
    """One entry for each thing to fix. Outdated packages are one job, whatever the package."""
    by = defaultdict(list)
    for f in live:
        by["packages" if f.area == "Third-party" else (f.title, f.area)].append(f)
    out = []
    for key, fs in by.items():
        fs.sort(key=lambda f: (SEVS.index(f.severity), f.id))
        a, packs = fs[0], key == "packages"
        dues = [(k["due"], k["state"]) for f in fs if (k := sla.clock(f)) and k["state"] in ("on_track", "due_soon", "overdue")]
        where = list(dict.fromkeys(names[f.application_id] if many else f.project for f in fs))
        out.append({"key": key, "sev": a.severity, "fs": fs, "packages": packs, "cwe": "" if packs else a.cwe,
                    "title": "Open-source packages with known weaknesses" if packs else a.title,
                    "means": "These versions have published weaknesses, so attackers already know how to use them." if packs else a.meaning,
                    "impact": a.impact or a.meaning or "See the finding", "code": "" if packs else (a.snippet or "")[:400],
                    "fix": "Update each package to the version listed in the detail, then scan again." if packs else a.fix,
                    "where": ", ".join(where[:4]) + (f" and {len(where) - 4} more" if len(where) > 4 else ""),
                    "due": _nice(min(dues)[0]) if dues else "", "late": sum(s == "overdue" for _, s in dues), "weight": sum(W[f.severity] for f in fs)})
    out.sort(key=lambda g: (SEVS.index(g["sev"]), -g["weight"]))
    return out


def _n(n: int, one: str, many: str | None = None) -> str:
    return f"{n} {one if n == 1 else many or one + 's'}"


def render(rows: list[dict], scope: str) -> str:
    """rows: one per application, with app, kinds (of its current scans), checks, findings, web, risk, scanned and sample."""
    now = datetime.now(timezone.utc)
    names = {r["app"].id: r["app"].name for r in rows}
    every = [f for r in rows for f in r["findings"]]
    live = [f for f in every if f.status in OPEN_STATUSES]
    count = lambda fs: {s: sum(f.severity == s for f in fs) for s in SEVS}
    clocks = {f.id: k for f in every if (k := sla.clock(f))}
    late = sorted(((f, clocks[f.id]) for f in live if clocks.get(f.id, {}).get("state") == "overdue"), key=lambda x: (SEVS.index(x[0].severity), x[1]["due"]))
    late_ids = {f.id for f, _ in late}
    apps = []
    for r in rows:
        mine = [f for f in r["findings"] if f.status in OPEN_STATUSES]
        c = count(mine)
        rag, col = _position(c, not r["checks"])
        apps.append({"name": r["app"].name, "owner": r["app"].business_owner, "c": c, "rag": rag, "col": col, "late": sum(f.id in late_ids for f in mine),
                     "closed": sum(f.status == "closed" for f in r["findings"]), "risk": r["risk"], "scanned": r["scanned"].strftime("%d %b %Y") if r["scanned"] else "",
                     "web": {"total": len(r["web"]), **webtests.tally(r["web"])}})
    apps.sort(key=lambda a: [-a["c"][s] for s in SEVS])
    c = count(live)
    groups = _groups(live, names, len(rows) > 1)
    serious, lesser = [g for g in groups if g["sev"] in CISO_SEVERITIES], [g for g in groups if g["sev"] not in CISO_SEVERITIES]
    first = groups[:8]
    new = [f for f in live if f.status == "new"]
    accepted = sorted((f for f in live if f.status == "risk_accepted"), key=lambda f: f.extra.get("ra_until", ""))
    heat = defaultdict(lambda: {s: 0 for s in SEVS})
    for f in live:
        heat[f.area][f.severity] += 1
    teams = []
    for name, does in DOES.items():
        fs = [f for f in live if WAITS_ON.get(f.status) == name]
        if fs:
            teams.append({"name": name, "does": does, "n": len(fs), "top": sum(f.severity in CISO_SEVERITIES for f in fs), "late": sum(f.id in late_ids for f in fs)})
    tested = []
    for area, how, check, covers in areas.AREAS:
        if how == areas.AUTO:
            n = sum(("url" in r["kinds"]) if check == "url" else (check in r["checks"]) for r in rows)
        else:
            web = area in ("DAST & API", "2FA")
            n = sum(any(f.area == area for f in r["findings"]) or (web and any(t["status"] != "todo" and (area != "2FA" or t["key"] == "authentication") for t in r["web"])) for r in rows)
        found = sum(f.area == area for f in live)
        done = ("Checked" if how == areas.AUTO else "Some testing recorded") + (f" in {n} of {len(rows)} applications" if len(rows) > 1 else "")
        tested.append({"name": area, "how": how.capitalize(), "covers": covers, "none": not n, "result": f"{done}. {found} open" if n else "Not tested"})
    rag, col = _position(c, any(not r["checks"] for r in rows))
    head = f"{_n(c['critical'], 'critical finding')} and {c['high']} high {'is' if c['critical'] + c['high'] == 1 else 'are'} open across {_n(len(rows), 'application')}. " if c["critical"] + c["high"] \
        else f"No critical or high finding is open across {_n(len(rows), 'application')}. "
    head += f"{_n(sum(f.status == 'closed' for f in every), 'finding')} fixed and signed off so far. "
    if new:
        head += f"{_n(len(new), 'open finding has', 'open findings have')} not been reviewed by a person yet, so some may turn out to be false alarms."
    asks = []
    crit = [g for g in groups if g["sev"] == "critical"]
    if crit:
        asks.append((f"Make time to fix {_n(len(crit), 'critical problem')}.", f"{'It covers' if len(crit) == 1 else 'They cover'} {_n(c['critical'], 'critical finding')}. The rule is {sla.FIX['critical']} working days from confirmation."))
    if late:
        asks.append((f"Unblock {_n(len(late), 'late item')}.", "Section 3 shows who each one is waiting on."))
    keys = [f for f in live if f.area in ("Passwords", "Secrets")]
    if keys:
        asks.append((f"Have {_n(len(keys), 'exposed password or key', 'exposed passwords and keys')} changed now.", "Removing one from the code is not enough, because the old copy stays in its history."))
    top_new = [f for f in new if f.severity in CISO_SEVERITIES]
    if top_new:
        asks.append((f"Have {_n(len(top_new), 'critical or high finding')} reviewed.", "No fix deadline runs until a Security tester has reported a finding and the TISO has confirmed it."))
    hands = [a["name"] for a in apps if a["risk"] and a["risk"]["level"] in CISO_SEVERITIES and a["web"]["hand"] < a["web"]["total"]]
    if hands:
        asks.append((f"Approve hands-on testing for {', '.join(hands[:4])}{' and others' if len(hands) > 4 else ''}.", "By the risk questions, a full Security Test with an independent penetration test is needed, and the hands-on tests are not finished."))
    unasked = [a["name"] for a in apps if not a["risk"]]
    if unasked:
        asks.append((f"Have the owners answer the risk questions for {', '.join(unasked[:4])}{' and others' if len(unasked) > 4 else ''}.", "Until then we cannot say how much testing is needed."))
    judged = [k["fix"]["met"] for k in clocks.values() if k["fix"] and k["fix"]["met"] is not None]

    def deadline(f):
        k = clocks.get(f.id)
        if not k:
            return "Starts when confirmed" if f.status == "new" else ""
        return Markup('<span class="late">Late, was due {}</span>').format(_nice(k["due"])) if k["state"] == "overdue" else f"{k['stage']}: {_nice(k['due'])}"
    return env.from_string(PAGE).render(
        css=Markup(CSS + MORE_CSS), scope=scope, today=now.strftime("%Y-%m-%d"), made=now.strftime("%d %b %Y, %H:%M UTC"), sample=any(r["sample"] for r in rows), rag=rag, col=col,
        headline=head, c=c, open=len(live), closed=[f for f in every if f.status == "closed"], asks=asks, apps=apps, sevs=SEVS, groups=groups, first=first,
        first_clears=sum(len(g["fs"]) for g in first), raised=len(every), judged=len(judged), on_time=sum(judged), dismissed=sum(f.status == "dismissed" for f in every),
        unreviewed=len(new), gone=sum(bool((f.extra or {}).get("not_seen")) for f in live), late=late, fix=sla.FIX, names=names, nice=_nice, waits=WAITS_ON, accepted=accepted,
        signers=lambda f: ", ".join(dict.fromkeys(e.user_name for e in f.events if e.action in ("ra_raise", "ra_accept", "ra_endorse"))), teams=teams,
        heat=sorted(heat.items(), key=lambda x: -sum(W[s] * n for s, n in x[1].items())), heatcol=_heatcol, riskmap=riskmap.build([(f, r["app"]) for r in rows for f in r["findings"] if f.status in OPEN_STATUSES], ids=False), serious=serious, lesser=lesser, shown=SHOWN, many=len(rows) > 1,
        status=lambda s: "Not reviewed yet" if s == "new" else STATUS_LABEL.get(s, s), deadline=deadline, tested=tested)
