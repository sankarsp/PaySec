"""Assessment report and one-page board summary (HTML, print to PDF from any browser)."""
from __future__ import annotations

from collections import Counter, defaultdict

from jinja2 import Environment
from markupsafe import Markup

from . import riskmap, sla, webtests
from .workflow import ACTION_LABEL, OPEN_STATUSES, ROLES, STATUS_LABEL

SEVS = ["critical", "high", "medium", "low"]
W = {"critical": 10, "high": 5, "medium": 2, "low": 1}

CSS = """
*{box-sizing:border-box}body{font-family:Inter,system-ui,-apple-system,'Segoe UI',sans-serif;color:#1b2a47;margin:0;background:#fff}
main{max-width:1060px;margin:0 auto;padding:32px 24px 60px;background:#fff}
h1{font-size:30px;margin:0 0 4px}h2{font-size:20px;margin:34px 0 10px;padding-bottom:6px;border-bottom:2px solid #2f5d94}
h3{font-size:16px;margin:22px 0 6px}.muted{color:#6b7a90;font-size:13px}p{line-height:1.55}
.brand{display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #e3e8ef;padding-bottom:14px;margin-bottom:18px}
.brand b{font-size:15px}.tag{font-size:12px;color:#2f5d94;text-transform:uppercase;letter-spacing:.08em;font-weight:600}
.stats{display:grid;grid-template-columns:repeat(5,1fr);gap:10px;margin:14px 0}
.stats div{border:1px solid #e3e8ef;border-radius:10px;padding:12px;font-size:12px;color:#6b7a90}
.stats b{display:block;font-size:26px;color:#1b2a47}
.stats .c b{color:#b42318}.stats .h b{color:#c4520f}.stats .m b{color:#a17800}.stats .l b{color:#3b6ea5}
table{width:100%;border-collapse:collapse;font-size:12.5px;margin:6px 0}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #edf0f4;vertical-align:top}
th{background:#f3f5f9;font-weight:600}.mono{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:11.5px;word-break:break-all}
.sev{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700;text-transform:uppercase;color:#fff}
.sev.critical{background:#b42318}.sev.high{background:#c4520f}.sev.medium{background:#a17800}.sev.low{background:#3b6ea5}
.heat{display:grid;grid-template-columns:120px repeat(4,1fr);gap:4px;font-size:12px}.heat div{padding:8px;border-radius:6px;text-align:center}
.heat .hd{background:none;font-weight:600;color:#1b2a47}.bar{height:10px;background:#2f5d94;border-radius:5px}
.box{border:1px solid #e3e8ef;border-radius:10px;padding:14px 16px;margin:10px 0;background:#fbfcfe}
.banner{background:#fff4d6;border:1px solid #f0d58a;padding:8px 12px;border-radius:8px;font-size:13px}
.noprint{position:sticky;top:0;background:#1f3d6b;padding:10px;text-align:center}.noprint button{background:#fff;color:#1f3d6b;border:0;padding:8px 16px;border-radius:6px;font-weight:700;cursor:pointer}
footer{margin-top:40px;font-size:11px;color:#6b7a90;border-top:1px solid #e3e8ef;padding-top:10px}
@media print{body{background:#fff}main{padding:0}.noprint{display:none}h2{break-after:avoid}tr{break-inside:avoid}.page{break-before:page}}
@media(max-width:700px){.stats{grid-template-columns:repeat(2,1fr)}.heat{grid-template-columns:90px repeat(4,1fr)}table{font-size:11.5px}table:not(.rm){display:block;overflow-x:auto}}
""" + riskmap.CSS

REPORT = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{ app.name }} — security assessment — PaySec Review</title><style>{{ css }}</style></head><body>
<div class="noprint"><button onclick="window.print()">Print / Save PDF</button></div>
<main>
<div class="brand"><div><div class="tag">PaySec Review · security assessment</div><b>{{ app.name }}</b></div><div class="muted">Scan #{{ scan.id }} · {{ scan.created_at.strftime('%d %b %Y %H:%M UTC') }}</div></div>
{% if sample %}<p class="banner">SAMPLE — produced by scanning SamplePay, a deliberately vulnerable demo estate. No real client, system or data.</p>{% endif %}
<h1>Security assessment report</h1>
<p class="muted">Target: <span class="mono">{{ scan.target }}</span> · authorised by “{{ scan.authorised_by }}, {{ scan.authorisation_ref }}” · checks: {{ scan.checks|join(', ') }}{% if app.tier %} · {{ app.tier }}{% endif %}</p>
{% if engines %}<p class="muted">Engines: PaySec rules{% for k, v in engines.items() %} · {{ {'semgrep':'Semgrep (data-flow)','trivy':'Trivy','gitleaks':'Gitleaks'}.get(k,k) }} {{ '✓' if v.startswith('ok') else '— ' ~ v }}{% endfor %}</p>{% endif %}

<h2>1. Summary</h2>
{% if scan.summary.coverage %}<div class="box"><b>One page was checked. This is not a full test of the site.</b><br>Checked: {{ scan.summary.coverage.checked|join(', ') }}.<br>Not checked: {{ scan.summary.coverage.not_checked|join(', ') }}.</div>{% endif %}
<div class="stats"><div><b>{{ projects|length }}</b>projects</div><div class="c"><b>{{ c.critical }}</b>critical</div><div class="h"><b>{{ c.high }}</b>high</div><div class="m"><b>{{ c.medium }}</b>medium</div><div class="l"><b>{{ c.low }}</b>low</div></div>
<p><b>{{ raised }} raised, {{ closed }} fixed and signed off, {{ dismissed|length }} dismissed as false positives after manual review, {{ confirmed }} open.</b>
The counts above are the open ones.{% if suppressed %} {{ suppressed|length }} known false positives were suppressed on this scan because their code has not changed since they were approved (section 6).{% endif %}</p>
{% if areas %}<p>Findings by area: {% for a, n in areas %}{{ a }} {{ n }}{% if not loop.last %}, {% endif %}{% endfor %}.</p>{% endif %}
<p>Sign-off progress: <b>{{ closed }}</b> closed, <b>{{ in_progress }}</b> in progress, <b>{{ new }}</b> awaiting first review.{% if overdue %} <b>{{ overdue }}</b> past the deadline.{% endif %}</p>
<p class="muted">Fix deadlines in working days, from TISO confirmation to a passed re-test: Critical {{ sla_fix.critical }}, High {{ sla_fix.high }}, Medium {{ sla_fix.medium }}, Low {{ sla_fix.low }}. Critical and High findings close only after the CISO's final audit; Medium and Low close with the ITAO.</p>

<h3>Risk overview</h3>
""" + riskmap.HTML + """
<h3>Open findings by area and severity</h3>
<div class="heat"><div class="hd"></div>{% for s in sevs %}<div class="hd">{{ s|capitalize }}</div>{% endfor %}
{% for a, row in heat %}<div class="hd" style="text-align:left">{{ a }}</div>{% for s in sevs %}{% set n = row[s] %}<div style="background:{{ heatcol(s, n) }};color:{{ '#fff' if n and s in ('critical','high') else '#1b2a47' }}">{{ n or '' }}</div>{% endfor %}{% endfor %}</div>

<h2>2. Projects ranked by risk</h2>
<p class="muted">Risk score = 10 × critical + 5 × high + 2 × medium + 1 × low.</p>
<table><thead><tr><th>#</th><th>Project</th><th>Risk</th><th></th><th>Crit</th><th>High</th><th>Med</th><th>Low</th></tr></thead><tbody>
{% for p in projects %}<tr><td>{{ loop.index }}</td><td><b>{{ p.name }}</b></td><td>{{ p.risk }}</td><td style="width:30%"><div class="bar" style="width:{{ (100*p.risk/maxrisk)|round }}%"></div></td><td>{{ p.c.critical }}</td><td>{{ p.c.high }}</td><td>{{ p.c.medium }}</td><td>{{ p.c.low }}</td></tr>{% endfor %}
</tbody></table>

<h2>3. Critical and high findings</h2>
{% if not c.critical and not c.high %}<p>None open.</p>{% endif %}
{% for p in projects %}{% set top = p.findings|selectattr('severity','in',['critical','high'])|list %}{% if top %}
<h3>{{ p.name }} <span class="muted">— risk {{ p.risk }}</span></h3>
<table><thead><tr><th>Severity</th><th>Area</th><th>Finding</th><th>Location</th><th>How to fix</th><th>Status</th><th>Deadline</th></tr></thead><tbody>
{% for f in top %}<tr><td><span class="sev {{ f.severity }}">{{ f.severity }}</span></td><td>{{ f.area }}</td><td><b>{{ f.title }}</b> <span class="muted">#{{ f.id }}</span>{% if f.impact %}<br><span class="muted">Real impact: {{ f.impact }}</span>{% endif %}</td><td class="mono">{{ f.file }}{{ ':%s' % f.line if f.line else '' }}</td><td>{{ f.fix }}</td><td>{{ status_label(f.status) }}</td><td>{{ deadline(f) }}</td></tr>{% endfor %}
</tbody></table>{% endif %}{% endfor %}

<h2 class="page">4. Medium and low findings</h2>
<table><thead><tr><th>Severity</th><th>Project</th><th>Area</th><th>Finding</th><th>Location</th><th>Status</th><th>Deadline</th></tr></thead><tbody>
{% for f in rest %}<tr><td><span class="sev {{ f.severity }}">{{ f.severity }}</span></td><td>{{ f.project }}</td><td>{{ f.area }}</td><td>{{ f.title }} <span class="muted">#{{ f.id }}</span></td><td class="mono">{{ f.file }}{{ ':%s' % f.line if f.line else '' }}</td><td>{{ status_label(f.status) }}</td><td>{{ deadline(f) }}</td></tr>{% else %}<tr><td colspan="7">None.</td></tr>{% endfor %}
</tbody></table>
{% if closed_list %}<h3>Fixed and signed off</h3><table><thead><tr><th>Severity</th><th>Project</th><th>Finding</th><th>Location</th><th>Deadline</th></tr></thead><tbody>
{% for f in closed_list %}<tr><td><span class="sev {{ f.severity }}">{{ f.severity }}</span></td><td>{{ f.project }}</td><td>{{ f.title }}</td><td class="mono">{{ f.file }}{{ ':%s' % f.line if f.line else '' }}</td><td>{{ deadline(f) }}</td></tr>{% endfor %}</tbody></table>{% endif %}

<h2>5. Dismissed as false positives</h2>
<p class="muted">Dismissed findings stay on the record. Each was proposed by a Security tester with evidence and approved by the TISO; Criticals were also endorsed by the ISO.</p>
<table><thead><tr><th>Finding</th><th>Location</th><th>Reason and evidence</th><th>Security tester</th><th>TISO</th><th>ISO</th></tr></thead><tbody>
{% for f in dismissed %}<tr><td><span class="sev {{ f.severity }}">{{ f.severity }}</span> {{ f.title }}</td><td class="mono">{{ f.project }}/{{ f.file }}:{{ f.line }}</td><td><b>{{ f.fp_reason }}</b><br>{{ f.fp_evidence }}</td><td>{{ who(f,'fp_propose') }}</td><td>{{ who(f,'fp_approve') }}</td><td>{{ who(f,'iso_endorse') or ('n/a' if f.severity != 'critical' else '') }}</td></tr>{% else %}<tr><td colspan="6">None.</td></tr>{% endfor %}
</tbody></table>

<h2>6. Suppressed on this scan</h2>
<table><thead><tr><th>Finding</th><th>Location</th><th>Approved reason</th></tr></thead><tbody>
{% for s in suppressed %}<tr><td>{{ s.title }}</td><td class="mono">{{ s.project }}/{{ s.file }}:{{ s.line }}</td><td>{{ s.reason }}</td></tr>{% else %}<tr><td colspan="3">None.</td></tr>{% endfor %}
</tbody></table>

<h2>7. Sign-off record and segregation of duties</h2>
<table><thead><tr><th>When (UTC)</th><th>Finding</th><th>Step</th><th>Role</th><th>Person</th><th>Note</th></tr></thead><tbody>
{% for e in events %}<tr><td>{{ e.at.strftime('%d %b %H:%M UTC') }}</td><td>#{{ e.finding_id }} {{ e.title[:60] }}</td><td>{{ action_label(e.action) }}</td><td>{{ roles.get(e.role, e.role) }}</td><td>{{ e.user_name }}</td><td>{{ e.comment }}</td></tr>{% else %}<tr><td colspan="6">No sign-off steps yet.</td></tr>{% endfor %}
</tbody></table>
<p class="muted">The platform blocks one person from signing in two different roles on the same finding. {{ sod_ok }}</p>

{% if sbom_count %}<h2>8. Software bill of materials</h2><p>{{ sbom_count }} open-source components recorded (CycloneDX 1.5, available as JSON from the dashboard).</p>{% endif %}
{% if web_total %}<h2>9. Web and API tests</h2>
<p>Of {{ web_total }} attack types, a person has tested or ruled out <b>{{ web_n.hand }}</b>, and a scan alone has looked at <b>{{ web_n.scan }}</b>. <b>{{ web_n.left }}</b> have no result yet. A scan reads the code and one page of the website. It does not attack the running application, so "nothing found" is not proof.</p>
<table><thead><tr><th>Attack type</th><th>Result</th><th>Details</th><th>Checked by</th><th>Date (UTC)</th></tr></thead><tbody>
{% for t in web_tests %}{% set hand = t.status != 'todo' %}<tr><td>{{ t.name }}</td><td><b>{{ t.status_label }}</b></td><td>{{ t.note if hand else t.scan.why }}{% if hand and t.found %} The scan also has {{ t.found }} open here.{% endif %}</td><td>{{ t.tester if hand else 'Scan' if t.scan.state in ('found', 'clear') else '' }}</td><td>{{ t.at.strftime('%d %b %Y') if hand else '' }}</td></tr>{% endfor %}
</tbody></table>{% endif %}
<footer>Generated by PaySec Review · SP Sankar · This report reflects automated checks plus the manual sign-off recorded above; it does not replace a full penetration test. Written authorisation for scanning was recorded by the platform as stated.</footer>
</main></body></html>"""

BOARD = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Board summary — {{ app.name }}</title><style>{{ css }} main{max-width:820px} .big{font-size:20px;line-height:1.5}</style></head><body>
<div class="noprint"><button onclick="window.print()">Print / Save PDF</button></div><main>
<div class="brand"><div><div class="tag">Board summary · one page</div><b>{{ app.name }}</b></div><div class="muted">{{ scan.created_at.strftime('%d %b %Y') }}</div></div>
{% if sample %}<p class="banner">SAMPLE data from SamplePay.</p>{% endif %}
<p class="big">Overall position: <b style="color:{{ rag_col }}">{{ rag }}</b>. {{ headline }}</p>
<div class="stats"><div><b>{{ projects|length }}</b>systems reviewed</div><div class="c"><b>{{ c.critical }}</b>critical</div><div class="h"><b>{{ c.high }}</b>high</div><div><b>{{ closed }}</b>closed &amp; signed off</div><div><b>{{ dismissed }}</b>false positives dismissed</div></div>
{% if scan.summary.coverage %}<div class="box"><b>One page was checked. This is not a full test of the site.</b><br>Checked: {{ scan.summary.coverage.checked|join(', ') }}.<br>Not checked: {{ scan.summary.coverage.not_checked|join(', ') }}.</div>{% endif %}
<h2>Top risks in plain English</h2>
<table><thead><tr><th>Risk</th><th>What could happen</th><th>Where</th></tr></thead><tbody>
{% for f in top %}<tr><td><span class="sev {{ f.severity }}">{{ f.severity }}</span> {{ f.title }}</td><td>{{ f.impact or f.meaning }}</td><td>{{ f.project }}</td></tr>{% else %}<tr><td colspan="3">Nothing is open.</td></tr>{% endfor %}
</tbody></table>
<h2>What we are asking for</h2>
<div class="box"><ol style="margin:0;padding-left:18px;line-height:1.7">
<li>{% if c.critical %}Fix all {{ c.critical }} critical findings within {{ sla_fix.critical }} working days{% if c.high %}; high within {{ sla_fix.high }} working days{% endif %}.{% elif c.high %}Fix all {{ c.high }} high findings within {{ sla_fix.high }} working days.{% else %}Keep medium and low fixes on their deadlines.{% endif %}{% if overdue %} {{ overdue }} are already past their deadline.{% endif %}</li>
{% if has_passwords %}<li>Rotate every exposed password, key and token listed under “Passwords” immediately.</li>{% endif %}
<li>Re-scan after fixes; the TISO approves, the ITAO signs off, and the CISO audits every critical and high before it closes.</li></ol></div>
<p class="muted">Areas covered: {{ areas }}. Full detail in the assessment report for scan #{{ scan.id }}.</p>
<footer>PaySec Review · SP Sankar</footer></main></body></html>"""

env = Environment(autoescape=True)


def _heatcol(s, n):
    if not n:
        return "#f3f5f9"
    base = {"critical": (180, 35, 24), "high": (196, 82, 15), "medium": (240, 200, 90), "low": (180, 205, 235)}[s]
    a = min(1, .35 + n / 12)
    return f"rgba({base[0]},{base[1]},{base[2]},{a:.2f})"


def _deadline(f):
    c = sla.clock(f)
    if not c:
        return "—"
    if c["state"] in ("met", "missed"):
        return "Fixed on time" if c["state"] == "met" else f"Fixed late (was due {c['due']})"
    return f"{c['stage']}: {c['due']}" + (f" · OVERDUE, escalate to {c['escalate_to']}" if c["state"] == "overdue" else "")


def _context(app, scan, findings, suppressed, events):
    live = [f for f in findings if f.status in OPEN_STATUSES]  # fixed and dismissed ones are listed on their own
    closed = [f for f in findings if f.status == "closed"]
    dismissed = [f for f in findings if f.status == "dismissed"]
    c = Counter(f.severity for f in live)
    c = {s: c.get(s, 0) for s in SEVS}
    by_proj = defaultdict(list)
    for f in live:
        by_proj[f.project].append(f)
    projects = []
    for name in dict.fromkeys([*scan.summary.get("project_order", []), *by_proj]):
        fs = by_proj.get(name, [])
        pc = Counter(f.severity for f in fs)
        projects.append(type("P", (), {"name": name, "findings": fs, "risk": sum(W[f.severity] for f in fs),
                                       "c": {s: pc.get(s, 0) for s in SEVS}}))
    projects.sort(key=lambda p: -p.risk)
    heat = defaultdict(lambda: {s: 0 for s in SEVS})
    for f in live:
        heat[f.area][f.severity] += 1
    by_id = {f.id: f for f in findings}
    evs = []
    for e in events:
        e.title = by_id[e.finding_id].title if e.finding_id in by_id else ""
        evs.append(e)
    return dict(app=app, scan=scan, css=Markup(CSS), sevs=SEVS, c=c, projects=projects, raised=len(findings),
                confirmed=len(live), dismissed=dismissed, suppressed=suppressed,
                areas=Counter(f.area for f in live).most_common(), heat=sorted(heat.items(), key=lambda x: -sum(W[s] * n for s, n in x[1].items())),
                maxrisk=max([p.risk for p in projects] + [1]), rest=[f for f in live if f.severity in ("medium", "low")],
                closed=len(closed), closed_list=closed, new=sum(f.status == "new" for f in live),
                in_progress=sum(f.status not in ("new", "closed") for f in live), events=evs, sla_fix=sla.FIX, deadline=_deadline,
                overdue=sum((sla.clock(f) or {}).get("state") == "overdue" for f in live),
                sample=scan.kind == "sample", engines=(scan.summary or {}).get("engines", {}), sbom_count=len(scan.sbom.get("components", [])) if scan.sbom else 0)


def render_report(app, scan, findings, suppressed, events, web_tests=None) -> str:
    ctx = _context(app, scan, findings, suppressed, events)

    def who(f, action):
        return ", ".join(e.user_name for e in f.events if e.action == action)
    people = defaultdict(set)
    for e in events:
        if e.action != "comment":
            people[(e.finding_id, e.user_id)].add(e.role)
    breaches = sum(1 for v in people.values() if len(v) > 1)
    ctx["sod_ok"] = "No breaches recorded." if not breaches else f"{breaches} breaches recorded — investigate."
    return env.from_string(REPORT).render(**ctx, web_tests=web_tests or [], web_total=len(web_tests or []), web_n=webtests.tally(web_tests or []), heatcol=_heatcol, riskmap=riskmap.build([(f, app) for f in findings if f.status in OPEN_STATUSES]), who=who, roles=ROLES,
                                          status_label=lambda s: STATUS_LABEL.get(s, s), action_label=lambda a: ACTION_LABEL.get(a, a))


def render_board(app, scan, findings) -> str:
    ctx = _context(app, scan, findings, [], [])
    c = ctx["c"]
    rag, col = (("Red", "#b42318") if c["critical"] else ("Amber", "#c4520f") if c["high"] else ("Green", "#2e7d32"))
    if rag == "Green" and (scan.summary or {}).get("coverage"):  # one page is not enough to call a site green
        rag, col = "Not fully tested", "#6b7a90"
    head = (f"{c['critical']} critical and {c['high']} high-risk issues are open across {len(ctx['projects'])} systems. "
            f"{ctx['closed']} have been fixed, re-tested and signed off.")
    top = sorted([f for f in findings if f.status in OPEN_STATUSES], key=lambda f: (SEVS.index(f.severity), -len(f.impact or "")))
    seen, uniq = set(), []
    for f in top:
        if f.title not in seen:
            seen.add(f.title)
            uniq.append(f)
    ctx = {**ctx, "dismissed": len(ctx["dismissed"]), "areas": ", ".join(a for a, _ in ctx["areas"])}
    return env.from_string(BOARD).render(**ctx, rag=rag, rag_col=col, headline=head, has_passwords=any(f.area == "Passwords" for f in uniq), top=uniq[:6])
