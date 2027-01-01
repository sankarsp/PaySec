import React, { useEffect, useMemo, useRef, useState } from "react";
import { PieChart, Pie, Cell, ResponsiveContainer, BarChart, Bar, XAxis, YAxis, Tooltip, Legend, LineChart, Line, CartesianGrid } from "recharts";
import { api, SEVS, SEV_COL, ROLE_LABEL, CHECK_LABEL, ACTION_UI, fmt, day } from "./api.js";

const Sev = ({ s }) => <span className={"sev " + s}>{s}</span>;
const ENGINE_NAME = { manual: "Hands-on testing", paysec: "PaySec rules", semgrep: "Semgrep", trivy: "Trivy", gitleaks: "Gitleaks", nessus: "Nessus", nmap: "Nmap" };
const EngineTag = ({ e, dataflow }) => <span className="pill" title={dataflow ? "Traced from where input enters to where it is dangerous" : ""}>{ENGINE_NAME[e] || e}{dataflow ? " · data-flow" : ""}</span>;
const EngineLine = ({ engines }) => !engines || !Object.keys(engines).length ? null : (
  <div className="small muted" style={{ margin: "6px 0" }}>Engines: PaySec rules · {Object.entries(engines).map(([k, v]) => `${ENGINE_NAME[k] || k} ${v.startsWith("ok") ? "✓" : "— " + v}`).join(" · ")}</div>);
const Status = ({ f }) => <span className={"pill " + f.status}>{f.status_label}</span>;
const Due = ({ c }) => {
  if (!c) return <span className="muted">—</span>;
  if (c.state === "met") return <span className="ok small">✓ Fixed on time</span>;
  if (c.state === "missed") return <span className="err small">Fixed late</span>;
  const n = Math.abs(c.days_left), d = n === 1 ? "working day" : "working days";
  return <div className={"due " + c.state}><b>{day(c.due)}</b><div className="small">{c.stage} · {c.state === "overdue" ? (n ? `${n} ${d} late` : "late") : c.days_left === 0 ? "due today" : `${n} ${d} left`}</div></div>;
};
const Loading = () => <div className="card muted">Loading…</div>;
// One press, one action: a second click is ignored until the first has finished.
const useOnce = () => { const busy = useRef(false); return (fn) => async (...a) => { if (busy.current) return; busy.current = true; try { return await fn(...a); } finally { busy.current = false; } }; };
const useEsc = (fn) => { useEffect(() => { const k = (e) => e.key === "Escape" && fn(); window.addEventListener("keydown", k); return () => window.removeEventListener("keydown", k); }, []); }; // eslint-disable-line
const useLoad = (fn, deps = []) => {
  const [d, setD] = useState(null);
  const [err, setErr] = useState("");
  const reload = () => fn().then((x) => { setErr(""); setD(x); }).catch((e) => setErr(e.message));
  useEffect(() => { reload(); }, deps); // eslint-disable-line
  const missed = useRef(false);  // the server was away: load again once it is back, without touching what was typed
  useEffect(() => { const f = (e) => { if (!e.detail) missed.current = true; else if (missed.current) { missed.current = false; reload(); } }; window.addEventListener("paysec-online", f); return () => window.removeEventListener("paysec-online", f); }, []); // eslint-disable-line
  return [d, reload, err];
};

/* ------------------------------ Dashboard ------------------------------ */
export function Dashboard({ go, param, me }) {
  const appId = /^app=\d+$/.test(param || "") ? param.slice(4) : "";
  const [d, setD] = useState(null);
  useEffect(() => {  // fresh when opened, when you come back to the page, and every half minute
    let on = true;
    const load = () => { if (!document.hidden) api("/dashboard" + (appId ? "?application_id=" + appId : "")).then((x) => on && setD(x)).catch((e) => { if (on && appId && /access|Not found/i.test(e.message)) go("dashboard"); }); };
    load();
    const t = setInterval(load, 30000);
    window.addEventListener("focus", load);
    return () => { on = false; clearInterval(t); window.removeEventListener("focus", load); };
  }, [appId]);
  if (!d) return <Loading />;
  const list = (q) => go("findings", `scan_id=${appId ? "app" + appId : "all"}&${q}`);  // the same findings that are counted here
  const lic = d.licence;
  const sevData = SEVS.map((s) => ({ name: s, value: d.severity[s] })).filter((x) => x.value);
  const total = sevData.reduce((a, b) => a + b.value, 0);
  const st = d.status;
  const funnel = [
    { step: "Awaiting review", n: st.new }, { step: "TISO confirms", n: st.reported }, { step: "With Dev", n: st.confirmed }, { step: "Re-test", n: st.fixed },
    { step: "TISO approves", n: st.retest_passed }, { step: "ITAO", n: st.tiso_approved }, { step: "CISO audit", n: st.itao_signed }, { step: "Closed", n: st.closed },
    { step: "Risk accepted", n: st.ra_raised + st.ra_accepted + st.risk_accepted }, { step: "FP review", n: st.fp_proposed + st.fp_tiso_approved }, { step: "Dismissed", n: st.dismissed },
  ];
  const pick = <div className="row" style={{ marginBottom: 14 }}><label htmlFor="dash-app" style={{ margin: 0 }}>Show</label>
    <select id="dash-app" style={{ width: 260 }} value={appId} onChange={(e) => go("dashboard", e.target.value ? "app=" + e.target.value : "")}><option value="">All applications, added together</option>{d.choices.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}</select>
    {d.running.length > 0 && <span className="pill">Scanning now: {d.running.map((x) => x.application).join(", ")}</span>}
    <span className="muted small">Newest scan of {appId ? "this application" : "each application"}. Updated {new Date(d.at).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" })}.</span></div>;
  if (!d.latest_scans.length && appId)
    return <>{pick}<div className="card">This application has not been scanned yet. {me.roles.includes("pentester") && <button className="btn sm gold" onClick={() => go("scan", appId)}>Scan it</button>}</div></>;
  if (!d.latest_scans.length && !me.roles.includes("pentester"))
    return <div className="card">No scan results to show you yet. {d.choices.length ? "A Security tester starts the scans." : "You have not been given an application. Ask your TISO, ITAO or administrator for access."}</div>;
  if (!d.latest_scans.length)
    return (<div className="card" style={{ textAlign: "center", padding: 40 }}>
      <h2>No scans yet</h2><p className="muted">Start with the built-in SamplePay app to see the whole flow in about a minute.</p>
      <button className="btn gold" onClick={() => go("scan")}>Run your first scan</button></div>);
  return (<>
    {lic.state !== "active" && <div className={"banner" + (lic.state === "expired" ? " red" : "")}>{lic.message}</div>}
    {pick}
    <div className="grid g6" style={{ marginBottom: 14 }} data-tour="kpis">
      <button className="card kpi crit" onClick={() => list("status=open&severity=critical")}><b>{d.severity.critical}</b><span>Critical, open</span></button>
      <button className="card kpi high" onClick={() => list("status=open&severity=high")}><b>{d.severity.high}</b><span>High, open</span></button>
      <button className="card kpi medium" onClick={() => list("status=open&severity=medium")}><b>{d.severity.medium}</b><span>Medium, open</span></button>
      <button className="card kpi low" onClick={() => list("status=open&severity=low")}><b>{d.severity.low}</b><span>Low, open</span></button>
      <button className="card kpi" onClick={() => list("status=open")}><b>{d.open}</b><span>All open, the four added up</span></button>
      <button className="card kpi ok" onClick={() => list("status=closed")}><b>{d.closed}</b><span>Fixed, re-tested and signed off</span></button>
    </div>
    {d.not_seen > 0 && <p className="muted small" style={{ margin: "-4px 0 14px" }}><b>{d.not_seen} of the {d.open} open {d.not_seen === 1 ? "was" : "were"} not seen in the newest scan.</b> Probably fixed. {d.not_seen === 1 ? "It stays" : "They stay"} open until re-tested and signed off.</p>}
    <div className="card slabar" style={{ marginBottom: 14 }} data-tour="sla">
      <div><h3>Deadlines</h3><div className="sub">Working days, from TISO confirmation to a passed re-test</div></div>
      <button className={"slabox" + (d.sla.overdue ? " bad" : "")} onClick={() => list("status=overdue")}><b>{d.sla.overdue}</b> overdue</button>
      <div className="slabox"><b>{d.sla.due_soon}</b> due within 2 days</div>
      <div className="slabox"><b>{d.sla.fixed_total ? Math.round((100 * d.sla.fixed_on_time) / d.sla.fixed_total) + "%" : "—"}</b> fixed on time</div>
      <div className="slabox"><b>{d.sla.risk_accepted}</b> risk accepted</div>
    </div>
    <div className="grid g3" style={{ marginBottom: 14 }}>
      <div className="card"><h3>Open findings by severity</h3><div className="sub">{d.raised} raised · {d.closed} fixed and signed off · {d.dismissed} dismissed as false positives</div>
        <ResponsiveContainer width="100%" height={210}><PieChart>
          <Pie data={sevData} dataKey="value" nameKey="name" innerRadius={55} outerRadius={85} paddingAngle={2}
            onClick={(x) => list("status=open&severity=" + x.name)} cursor="pointer">
            {sevData.map((x) => <Cell key={x.name} fill={SEV_COL[x.name]} />)}
          </Pie><Tooltip /><Legend />
          <text x="50%" y="45%" textAnchor="middle" dominantBaseline="middle" style={{ fontSize: 26, fontWeight: 800, fill: "#1b2a47" }}>{total}</text>
        </PieChart></ResponsiveContainer></div>
      <div className="card" style={{ gridColumn: "span 2" }} data-tour="areas"><h3>Where the risk is</h3><div className="sub">Open findings by area, stacked by severity</div>
        <ResponsiveContainer width="100%" height={210}><BarChart data={d.areas} layout="vertical" margin={{ left: 20 }}>
          <XAxis type="number" allowDecimals={false} /><YAxis type="category" dataKey="area" width={110} interval={0} tick={{ fontSize: 11 }} /><Tooltip /><Legend />
          {SEVS.map((s) => <Bar key={s} dataKey={s} stackId="a" fill={SEV_COL[s]} onClick={(x) => list("status=open&area=" + encodeURIComponent(x.area))} cursor="pointer" />)}
        </BarChart></ResponsiveContainer></div>
    </div>
    <div className="grid g2" style={{ marginBottom: 14 }}>
      <div className="card" data-tour="projects"><h3>Projects ranked by risk</h3><div className="sub">Open findings only. Risk = 10 × critical + 5 × high + 2 × medium + 1 × low</div>
        <table><thead><tr><th>Project</th><th>Risk</th><th>Crit</th><th>High</th><th>Med</th><th>Low</th></tr></thead><tbody>
          {d.projects.map((p) => (<tr key={p.project}><td><b>{p.project}</b></td><td>{p.risk}</td><td>{p.critical}</td><td>{p.high}</td><td>{p.medium}</td><td>{p.low}</td></tr>))}
        </tbody></table></div>
      <div className="card"><h3>Sign-off pipeline</h3><div className="sub">Security tester → TISO → Dev → Re-test → TISO → ITAO → CISO (Critical and High)</div>
        <ResponsiveContainer width="100%" height={250}><BarChart data={funnel}>
          <XAxis dataKey="step" tick={{ fontSize: 11 }} interval={0} angle={-30} textAnchor="end" height={78} /><YAxis allowDecimals={false} /><Tooltip />
          <Bar dataKey="n" name="Findings" fill="#2f5d94" radius={[4, 4, 0, 0]} />
        </BarChart></ResponsiveContainer></div>
    </div>
    {d.trend.length > 1 && <div className="card" style={{ marginBottom: 14 }}><h3>Trend across scans</h3>
      <ResponsiveContainer width="100%" height={220}><LineChart data={d.trend.map((t) => ({ ...t, name: `#${t.scan}` }))}>
        <CartesianGrid stroke="#eef2f8" /><XAxis dataKey="name" /><YAxis allowDecimals={false} /><Tooltip /><Legend />
        {SEVS.map((s) => <Line key={s} type="monotone" dataKey={s} stroke={SEV_COL[s]} strokeWidth={2} />)}
      </LineChart></ResponsiveContainer></div>}
    <div className="card"><h3>Latest scans</h3><table><thead><tr><th>Scan</th><th>Application</th><th>Open</th><th>Target</th><th>Authorised by</th><th>Finished</th><th></th></tr></thead><tbody>
      {d.latest_scans.map((s) => (<tr key={s.id}><td>#{s.id}</td><td><a href={"#dashboard/app=" + s.application_id}>{s.application}</a></td><td style={{ whiteSpace: "nowrap" }}>{SEVS.reduce((a, v) => a + s.open[v], 0) ? SEVS.filter((v) => s.open[v]).map((v) => `${s.open[v]} ${v}`).join(", ") : <span className="ok">None</span>}</td><td className="mono">{s.target}</td><td>{s.authorised_by} · {s.authorisation_ref}</td><td>{fmt(s.finished_at)}</td>
        <td><button className="btn sm ghost" onClick={() => go("findings", "scan_id=" + s.id)}>Findings</button></td></tr>))}
    </tbody></table></div>
  </>);
}

/* ------------------------------ Applications + triage ------------------------------ */
const LEVEL = { critical: "Critical risk", high: "High risk", medium: "Medium risk", low: "Low risk" };
function riskOf(T, answers) {
  const score = T.questions.reduce((n, q) => n + (answers[q.id] ? q.weight : 0), 0);
  const [, level, needs] = T.levels.find((x) => score >= x[0]);
  return ["medium", "low"].includes(level) && answers.internet && answers.payments ? { score, level: "high", needs: T.must } : { score, level, needs };
}
function Triage({ T, answers, onChange }) {
  const r = riskOf(T, answers);
  const secs = [...new Set(T.questions.map((q) => q.section))];
  return (<><p className="muted">Not every application needs a full Security Test. It is mainly for <b>customer-facing applications that work outside the bank network</b>. Internal ones usually get automated scanning. Tick everything that is true. The total sets the risk level and the testing it needs.</p>
    <div className="triage"><div>{secs.map((sec) => { const qs = T.questions.filter((q) => q.section === sec); return (<div key={sec} className="trsec"><h4>{sec}<span className="muted small">{qs.filter((q) => answers[q.id]).length} of {qs.length} ticked</span></h4>
      {qs.map((q) => (<div key={q.id} className="trq"><label><input type="checkbox" checked={!!answers[q.id]} onChange={(e) => onChange({ ...answers, [q.id]: e.target.checked })} /><span>{q.text}</span><b>+{q.weight}</b></label>
        <details><summary>What this means</summary><p>{q.means}</p><p><b>If it goes wrong:</b> {q.impact}</p></details></div>))}</div>); })}</div>
      <div className="trres" style={{ borderTopColor: SEV_COL[r.level] }} data-testid="risk" aria-live="polite"><div className="trscore"><b>{r.score}</b> of {T.max}</div><div className="trbar"><i style={{ width: `${(100 * r.score) / T.max}%`, background: SEV_COL[r.level] }} /></div>
        <h3 style={{ color: SEV_COL[r.level] }}>{LEVEL[r.level]}</h3><p>{r.needs}</p><p className="muted small">Low 0 to 3 · Medium 4 to 8 · High 9 to 15 · Critical 16 and over. Internet-facing and moves money is always at least High. These weights are a starting point, so agree them with your risk team.</p></div></div></>);
}
export function Applications({ me, go, say }) {
  const [apps, reload] = useLoad(() => api("/applications"));
  const [T] = useLoad(() => api("/triage/questions"));
  const [form, setForm] = useState(null);
  const [err, setErr] = useState("");
  const once = useOnce();
  const open = (f) => { setErr(""); setForm(f); window.scrollTo(0, 0); };
  const save = once(async () => {
    setErr("");
    try {
      if (form.id) await api(`/applications/${form.id}/triage`, { method: "PUT", body: { answers: form.triage } });
      else await api("/applications", { method: "POST", body: form });
      setForm(null); reload(); say(form.id ? "Answers saved" : "Application added");
    } catch (e) { setErr(e.message); }
  });
  const canAdd = me.roles.some((r) => ["pentester", "tiso", "itao"].includes(r));
  const canGive = me.roles.some((r) => ["admin", "tiso", "itao"].includes(r));
  if (!apps) return <Loading />;
  const todo = apps.filter((a) => !a.risk).length;
  return (<>
    {!form && <div className="row" style={{ marginBottom: 12 }}><div><h3 style={{ margin: 0 }}>Does each application need a Security Test?</h3><div className="muted">Answer a few questions about it. The score sets how deep its review goes.{todo > 0 && <b> {todo} not answered yet.</b>}</div></div><div style={{ flex: 1 }} />
      {canAdd && <button className="btn" onClick={() => open({ name: "", description: "", business_owner: "", triage: {} })}>Add application</button>}</div>}
    {form && T && (<div className="card" style={{ marginBottom: 14 }}>
      <h3>{form.id ? `Does ${form.name} need a Security Test?` : "New application: does it need a Security Test?"}</h3>
      {!form.id && <div className="grid g3"><div><label htmlFor="app-name">Name</label><input id="app-name" maxLength={200} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} /></div>
        <div><label htmlFor="app-owner">Business owner</label><input id="app-owner" value={form.business_owner} onChange={(e) => setForm({ ...form, business_owner: e.target.value })} /></div>
        <div><label htmlFor="app-what">What it does</label><input id="app-what" value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} /></div></div>}
      <Triage T={T} answers={form.triage} onChange={(triage) => setForm({ ...form, triage })} />
      {err && <div className="err">{err}</div>}
      <div className="row" style={{ marginTop: 14 }}><button className="btn gold" disabled={!form.name.trim()} onClick={save}>{form.id ? "Save answers" : "Add application"}</button><button className="btn ghost" onClick={() => setForm(null)}>Cancel</button></div>
    </div>)}
    <div className="card"><table><thead><tr><th>Application</th><th>Security Test needed?</th><th>Owner</th><th>Open now</th><th>Last scan</th><th></th></tr></thead><tbody>
      {apps.map((a, ai) => (<tr key={a.id}><td><b>{a.name}</b><div className="muted small">{a.description}</div></td><td data-tour={ai === 0 ? "tier" : undefined} style={{ maxWidth: 340 }}>{a.risk ? <><b style={{ color: SEV_COL[a.risk.level] }}>{LEVEL[a.risk.level]}</b> <span className="muted small">{a.risk.score} of {a.risk.max}</span><div className="small">{a.risk.needs}</div></> : <b>Not answered yet</b>}
          {canAdd && <div><button className={"btn sm" + (a.risk ? " ghost" : " gold")} style={{ marginTop: 6 }} onClick={() => open({ id: a.id, name: a.name, triage: a.triage || {} })}>{a.risk ? "Change answers" : "Answer the questions"}</button></div>}</td><td>{a.business_owner}</td>
        <td>{SEVS.map((s) => a.open[s] ? <span key={s} style={{ marginRight: 6 }}><Sev s={s} /> {a.open[s]}</span> : null)}{a.last_scan && !SEVS.some((s) => a.open[s]) && <span className="ok">None</span>}</td>
        <td>{a.last_scan_at ? fmt(a.last_scan_at) : <span className="muted">never</span>}</td>
        <td className="row">{me.roles.includes("pentester") && <button className="btn sm" onClick={() => go("scan", a.id)}>Scan</button>}{a.last_scan && <button className="btn sm ghost" onClick={() => go("findings", "scan_id=" + a.last_scan)}>Findings</button>}</td></tr>))}
      {!apps.length && <tr><td colSpan="6" className="muted">{canGive ? "Nothing to show for your role." : "You have not been given an application yet. Ask your TISO, ITAO or administrator for access."}</td></tr>}
    </tbody></table></div>
    {canGive && <AccessPanel key={apps.length} say={say} />}
  </>);
}

/* Who can see each application. TISO, ITAO, CISO and ISO see all of them; everyone else needs to be ticked here. */
function AccessPanel({ say }) {
  const [d, reload] = useLoad(() => api("/access"));
  const [edit, setEdit] = useState(null); // { id, ids }
  const [err, setErr] = useState("");
  if (!d) return null;
  const name = Object.fromEntries(d.people.map((p) => [p.id, p.name]));
  const save = async () => {
    setErr("");
    try { await api(`/applications/${edit.id}/access`, { method: "PUT", body: { user_ids: edit.ids } }); setEdit(null); reload(); say("Access saved"); } catch (e) { setErr(e.message); }
  };
  const flip = (id) => setEdit({ ...edit, ids: edit.ids.includes(id) ? edit.ids.filter((x) => x !== id) : [...edit.ids, id] });
  return (<div className="card" style={{ marginTop: 14 }}><h3>Who can see each application</h3>
    <p className="muted small">Security testers, developers and viewers see only the applications they are ticked for. The TISO, ITAO, CISO and ISO see all of them. Every change is recorded in the audit log.</p>
    <table><thead><tr><th>Application</th><th>People with access</th><th></th></tr></thead><tbody>
      {d.applications.map((a) => edit && edit.id === a.id ? (<tr key={a.id}><td><b>{a.name}</b></td><td>
        {d.people.map((p) => <label key={p.id} className="q" style={{ fontWeight: 400 }}><input type="checkbox" checked={edit.ids.includes(p.id)} onChange={() => flip(p.id)} />{p.name} <span className="muted small">{p.roles.map((r) => ROLE_LABEL[r]).join(", ")}</span></label>)}
        {err && <div className="err">{err}</div>}</td>
        <td className="row"><button className="btn sm" onClick={save}>Save</button><button className="btn sm ghost" onClick={() => setEdit(null)}>Cancel</button></td></tr>)
        : (<tr key={a.id}><td><b>{a.name}</b></td><td>{a.user_ids.filter((i) => name[i]).map((i) => name[i]).join(", ") || <span className="muted">Oversight roles only</span>}</td>
          <td><button className="btn sm ghost" onClick={() => { setErr(""); setEdit({ id: a.id, ids: a.user_ids }); }}>Change access</button></td></tr>))}
    </tbody></table></div>);
}

/* What a live check looked at, and what it did not. */
function Coverage({ c }) {
  return (<div data-testid="coverage"><p className="ok"><b>Finished.</b> One page checked.</p>
    <div className="grid g2"><div><b>Checked</b><ul>{c.checked.map((x) => <li key={x}>{x}</li>)}</ul></div>
      <div><b>Not checked</b><ul>{c.not_checked.map((x) => <li key={x}>{x}</li>)}</ul></div></div>
    <p className="muted">Few or no findings here does not mean the site is secure. Scan its code, and test the rest by hand.</p></div>);
}

/* What came in from a Nessus or Nmap file. */
function ImportResult({ r }) {
  const line = (n, one, many) => n > 0 && <li key={one}><b>{n}</b> {n === 1 ? one : many}</li>;
  return (<div data-testid="import-result"><p className="ok"><b>Imported.</b> {ENGINE_NAME[r.tool]} results for {r.hosts} {r.hosts === 1 ? "machine" : "machines"}, from {r.file}.</p>
    <ul>{line(r.added, "new finding", "new findings")}{line(r.known, "finding was already here. Its progress is kept", "findings were already here. Their progress is kept")}
      {line(r.back, "problem was closed but is back", "problems were closed but are back")}
      {line(r.not_seen, "earlier finding was not seen this time. Re-test it", "earlier findings were not seen this time. Re-test them")}
      {line(r.info, r.tool === "nmap" ? "other open port, not a problem by itself" : "note for information only, left out", r.tool === "nmap" ? "other open ports, not a problem by themselves" : "notes for information only, left out")}</ul>
    <p className="muted">These results cover only what {ENGINE_NAME[r.tool]} was told to check, from the place it ran. The file itself is not kept.</p></div>);
}

/* The name a scan gets by itself. The server decides; this only shows it beforehand. */
const nameFrom = (kind, target, file) => ({
  sample: "SamplePay",
  git: target.trim().replace(/\/+$/, "").replace(/\.git$/i, "").split("/").slice(3).pop(),
  url: (target.match(/^https?:\/\/([^/:?#]+)/i) || ["", ""])[1].replace(/^www\./i, ""),
  upload: file?.name.replace(/\.zip$/i, ""),
  path: target.trim().replace(/[\\/]+$/, "").split(/[\\/]/).pop(),
}[kind] || "");

/* ------------------------------ New scan ------------------------------ */
export function NewScan({ me, go, param, say }) {
  const [apps, reloadApps] = useLoad(() => api("/applications"));
  const [settings] = useLoad(() => api("/settings"));
  const [running] = useLoad(() => api("/scans").then((l) => l.filter((s) => !["done", "failed"].includes(s.status))));
  const once = useOnce();
  const [kind, setKind] = useState("sample");
  const [appId, setAppId] = useState(param || "");
  const [target, setTarget] = useState("");
  const [file, setFile] = useState(null);
  const [checks, setChecks] = useState(Object.keys(CHECK_LABEL));
  const [auth, setAuth] = useState({ authorised_by: "", authorisation_ref: "", authorisation_scope: "", confirm_authorised: false });
  const [scan, setScan] = useState(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  useEffect(() => {
    if (!scan || ["done", "failed"].includes(scan.status)) return;
    const t = setTimeout(() => api("/scans/" + scan.id).then(setScan).catch(() => setScan((s) => ({ ...s }))), 900);
    return () => clearTimeout(t);
  }, [scan]);
  if (!me.roles.includes("pentester")) return <div className="card">Only a Security tester can start scans. Switch to a Security tester to continue.</div>;
  if (!apps) return <Loading />;
  if (appId && !apps.some((a) => String(a.id) === String(appId))) setAppId("");
  const start = once(async () => {
    setErr(""); setBusy(true);
    try {
      let s;
      if (kind === "network") {
        const fd = new FormData();
        fd.append("application_id", appId); fd.append("authorised_by", auth.authorised_by); fd.append("authorisation_ref", auth.authorisation_ref);
        fd.append("confirm_authorised", auth.confirm_authorised); fd.append("file", file);
        s = await api("/network-import", { method: "POST", body: fd });
      } else if (kind === "upload") {
        const fd = new FormData();
        fd.append("application_id", appId || 0); fd.append("authorised_by", auth.authorised_by); fd.append("authorisation_ref", auth.authorisation_ref);
        fd.append("confirm_authorised", auth.confirm_authorised); fd.append("checks", checks.join(",")); fd.append("file", file);
        s = await api("/scans/upload", { method: "POST", body: fd });
      } else s = await api("/scans", { method: "POST", body: { application_id: Number(appId) || null, kind, target, checks, ...auth } });
      setScan(s);
    } catch (e) { setErr(e.message); }
    setBusy(false);
  });
  if (scan) {
    const c = scan.summary?.counts;
    return (<div className="card" style={{ maxWidth: 720 }}>
      <h3>{scan.kind === "network" ? "Network results" : `Scan #${scan.id}`} · {scan.application}</h3><p className="muted mono">{scan.target}</p>
      {scan.status === "failed" ? <><div className="err">Scan failed: {scan.error}</div>
        <button className="btn gold" style={{ marginTop: 14 }} onClick={() => { setScan(null); reloadApps(); }}>Change it and try again</button></> : scan.status !== "done" ? (<>
        <div className="progress"><div /></div><p className="muted">{scan.progress || "Starting…"}</p></>) : (<>
        {scan.summary.last_import ? <ImportResult r={scan.summary.last_import} /> : scan.summary.coverage ? <Coverage c={scan.summary.coverage} /> : <p className="ok"><b>Finished.</b> {scan.summary.projects.length} projects, {scan.summary.projects.reduce((a, p) => a + p.files, 0)} files in {scan.summary.seconds}s.
          {scan.summary.suppressed?.length > 0 && ` ${scan.summary.suppressed.length} known false positives suppressed (code unchanged).`}</p>}
        {scan.summary.carried && (scan.summary.carried.kept + scan.summary.carried.not_seen + scan.summary.carried.back) > 0 && <p className="small" data-testid="carried">{[
          scan.summary.carried.kept && `${scan.summary.carried.kept} kept their progress from before`, scan.summary.carried.not_seen && `${scan.summary.carried.not_seen} were not seen this time, so re-test them`,
          scan.summary.carried.back && `${scan.summary.carried.back} were closed but are back`].filter(Boolean).join(" · ")}.</p>}
        <EngineLine engines={scan.summary.engines} />
        <div className="grid g4" style={{ margin: "12px 0" }}>{SEVS.map((s) => <div key={s} className="card kpi" style={{ borderTop: `3px solid ${SEV_COL[s]}` }}><b>{c[s]}</b><span>{s}</span></div>)}</div>
        <div className="row"><button className="btn gold" onClick={() => go("findings", "scan_id=" + scan.id)}>Review findings</button>
          <button className="btn ghost" onClick={() => go("dashboard", "app=" + scan.application_id)}>Dashboard</button><button className="btn ghost" onClick={() => { setScan(null); reloadApps(); }}>New scan</button></div></>)}
    </div>);
  }
  const ok = (appId || kind !== "network") && auth.authorised_by.length > 2 && auth.authorisation_ref.length > 1 && auth.confirm_authorised && checks.length &&
    (kind === "sample" || (["upload", "network"].includes(kind) ? file : target));
  return (<>{running?.length > 0 && <div className="banner" style={{ background: "#eaf0f7", borderColor: "#c9d2df" }}>{running.map((s) => <span key={s.id} style={{ marginRight: 14 }}>Still scanning <b>{s.application}</b>. <button className="btn sm ghost" onClick={() => setScan(s)}>Watch it</button></span>)}</div>}
  <div className="grid g2" style={{ alignItems: "start" }}>
    <div className="card">
      <h3>1. What to scan</h3>
      <label htmlFor="scan-app">Application (the title of the report)</label><select id="scan-app" value={appId} onChange={(e) => setAppId(e.target.value)}>
        <option value="">{kind === "network" ? "Choose an application…" : `Named after what you scan${nameFrom(kind, target, file) ? ": " + nameFrom(kind, target, file) : ""}`}</option>{apps.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}</select>
      <div className="tabs" style={{ marginTop: 14 }}>{[["sample", "Sample app"], ["path", "Drive or folder"], ["git", "Git repository"], ["upload", "Upload code (.zip)"], ["url", "Live URL / API"], ["network", "Network results"]].map(([k, l]) =>
        <button key={k} className={"tab" + (kind === k ? " on" : "")} onClick={() => { setKind(k); setFile(null); setErr(""); }}>{l}</button>)}</div>
      {kind === "sample" && <p className="muted">SamplePay is a deliberately vulnerable estate (payments API, mobile wallet, website) built into the product. Safe to scan anywhere.</p>}
      {kind === "path" && <><label>Folder on the PaySec server (e.g. a mounted share)</label><input className="mono" placeholder="/scan/projects or D:\Projects" value={target} onChange={(e) => setTarget(e.target.value)} />
        <p className="muted small">Every project inside is found automatically: Git repos, Node, Python, Java, Go, containers, Terraform, Android and iOS.</p></>}
      {kind === "git" && <><label>Repository URL (https)</label><input className="mono" placeholder="https://github.com/your-org/payments-api" value={target} onChange={(e) => setTarget(e.target.value)} />
        <p className="muted small">Cloned once, read-only, then scanned in the sandbox. Private repos use the access token your admin set on the server.</p></>}
      {kind === "upload" && <><label>Code archive</label><input type="file" accept=".zip" onChange={(e) => setFile(e.target.files[0])} /><p className="muted small">Stays on this server. Nothing is sent anywhere.</p></>}
      {kind === "url" && <><label>URL you are authorised to test</label><input className="mono" placeholder="https://api.staging.bank.internal" value={target} onChange={(e) => setTarget(e.target.value)} />
        <p className="muted small"><b>Checks this one page only:</b> encryption, certificate, security headers, cookies and CORS. It does not follow links, fill in forms or look for SQL injection. For those, scan the code and test by hand.</p></>}
      {kind === "network" && <><label htmlFor="net-file">Results file from Nessus or Nmap</label><input id="net-file" type="file" accept=".nessus,.xml" onChange={(e) => setFile(e.target.files[0])} />
        <p className="muted small"><b>PaySec does not scan the network itself.</b> It brings in results from the tool you already use, so each problem gets a deadline, an owner and sign-off.</p>
        <ul className="muted small"><li><b>Nessus:</b> open the scan, then Export, then Nessus (.nessus).</li><li><b>Nmap:</b> add <span className="mono">-sV -oX results.xml</span> to your command.</li></ul>
        <p className="muted small">Import again after fixes. Work in progress is kept.</p></>}
      {!["url", "network"].includes(kind) && <><h3 style={{ marginTop: 18 }}>2. Checks</h3><div className="checks">{Object.entries(CHECK_LABEL).map(([k, l]) => (
        <label key={k}><input type="checkbox" checked={checks.includes(k)} onChange={(e) => setChecks(e.target.checked ? [...checks, k] : checks.filter((x) => x !== k))} /><span><b>{l}</b><span className="muted small covers">{(settings?.areas || []).filter((a) => a.check === k).map((a) => a.name).join(", ")}</span></span></label>))}</div></>}
      {settings && <details className="areas"><summary>All {settings.areas.length} review areas, and how each is covered</summary>
        <table><tbody>{settings.areas.map((a) => <tr key={a.name}><td><b>{a.name}</b></td><td>{a.how === "automated" ? (a.check === "url" ? "Automated · Live URL" : "Automated") : "By hand"}</td><td className="muted small">{a.covers}</td></tr>)}</tbody></table>
        <p className="muted small">Areas tested by hand: open <b>Findings</b> and choose <b>Add a finding by hand</b>. It gets the same deadlines and sign-off.</p></details>}
    </div>
    <div className="card" data-tour="scan-auth">
      <h3>{["url", "network"].includes(kind) ? "2" : "3"}. Written authorisation</h3>
      <p className="muted small">PaySec Review records the system owner's authorisation with every scan. It does not replace it.</p>
      <label>Authorised by (system owner)</label><input value={auth.authorised_by} onChange={(e) => setAuth({ ...auth, authorised_by: e.target.value })} placeholder="Name, title" />
      <label>Authorisation reference</label><input value={auth.authorisation_ref} onChange={(e) => setAuth({ ...auth, authorisation_ref: e.target.value })} placeholder="Change, ticket or email reference" />
      <label>Scope notes (optional)</label><textarea value={auth.authorisation_scope} onChange={(e) => setAuth({ ...auth, authorisation_scope: e.target.value })} />
      <label className="q" style={{ fontWeight: 400 }}><input type="checkbox" checked={auth.confirm_authorised} onChange={(e) => setAuth({ ...auth, confirm_authorised: e.target.checked })} />
        I confirm I hold written authorisation from the system owner for this scan and scope.</label>
      {err && <div className="err">{err}</div>}
      <button className="btn gold" style={{ marginTop: 14 }} disabled={!ok || busy} onClick={start}>{busy ? "Checking…" : kind === "network" ? "Import results" : "Run security scan"}</button>
    </div>
  </div></>);
}

/* ------------------------------ Findings ------------------------------ */
function parseParam(p) { const o = {}; (p || "").split("&").forEach((kv) => { const [k, v] = kv.split("="); if (k) o[k] = decodeURIComponent(v || ""); }); return o; }

export function Findings({ me, param, say, refreshQueue }) {
  const init = parseParam(param);
  const [scans, reloadScans] = useLoad(() => api("/scans"));
  const [f, setF] = useState({ scan_id: init.scan_id || "all", severity: init.severity || "", area: init.area || "", status: init.status || "", q: init.q || "" });
  const [rows, setRows] = useState(null);
  const [bad, setBad] = useState("");
  const [open, setOpen] = useState(init.id || null);
  const [adding, setAdding] = useState(false);
  const scope = /^\d+$/.test(f.scan_id) ? { scan_id: f.scan_id } : { current: "true", application_id: f.scan_id.replace(/\D/g, "") };
  const load = () => { const qs = new URLSearchParams(Object.entries({ ...f, scan_id: "", ...scope }).filter(([, v]) => v)).toString(); api("/findings?" + qs).then((x) => { setBad(""); setRows(x); }).catch((e) => { setRows(null); setBad(e.message); }); };
  // Keep the choices in the address, so refresh and back bring the same list.
  useEffect(() => { const q = Object.entries({ ...f, scan_id: f.scan_id === "all" ? "" : f.scan_id, id: open || "" }).filter(([, v]) => v).map(([k, v]) => `${k}=${encodeURIComponent(v)}`).join("&"); window.history.replaceState(null, "", "#findings" + (q ? "/" + q.replace(/\//g, "%2F") : "")); }, [f, open]);
  useEffect(load, [f.scan_id, f.severity, f.area, f.status]); // eslint-disable-line
  const shown = useMemo(() => (rows || []).filter((r) => !f.q || `${r.title} ${r.file} ${r.project}`.toLowerCase().includes(f.q.toLowerCase())), [rows, f.q]);
  const areas = useMemo(() => [...new Set((rows || []).map((r) => r.area))].sort(), [rows]);
  if (!scans) return <Loading />;
  const appsIn = [...new Map(scans.map((s) => [s.application_id, s.application]))].sort((a, b) => a[1].localeCompare(b[1]));
  const appName = Object.fromEntries(appsIn);
  const listed = scans.filter((s) => s.status !== "failed");
  if (f.scan_id !== "all" && !(f.scan_id.startsWith("app") ? appName[f.scan_id.slice(3)] : listed.some((s) => String(s.id) === f.scan_id))) setF({ ...f, scan_id: "all" });
  const added = (nf) => { setAdding(false); reloadScans(); load(); setOpen(nf.id); refreshQueue(); say("Added and sent to the TISO"); };
  const add = me.roles.includes("pentester") && <button className="btn" onClick={() => setAdding(true)}>Add a finding by hand</button>;
  const form = adding && <AddFinding onClose={() => setAdding(false)} onAdded={added} />;
  if (!scans.length) return <><div className="card">No scans yet. {add}</div>{form}{open && <FindingDrawer id={open} me={me} onClose={() => setOpen(null)} onChange={refreshQueue} say={say} />}</>;
  return (<>
    {form}
    {add && <div className="row" style={{ marginBottom: 12 }}><span className="muted">Found something a scanner can't, such as a 2FA or mainframe issue?</span><div style={{ flex: 1 }} />{add}</div>}
    <div className="filters">
      <select aria-label="Which findings" value={f.scan_id} onChange={(e) => setF({ ...f, scan_id: e.target.value })}>
        <optgroup label="Newest scans, as on the Dashboard"><option value="all">All applications</option>{appsIn.map(([id, n]) => <option key={id} value={"app" + id}>{n}</option>)}</optgroup>
        <optgroup label="One scan">{listed.map((s) => <option key={s.id} value={s.id}>{s.kind === "manual" ? `Added by hand · ${s.application}` : s.kind === "network" ? `Network results · ${s.application}` : `Scan #${s.id} · ${s.application} · ${s.status}`}</option>)}</optgroup></select>
      <select value={f.severity} onChange={(e) => setF({ ...f, severity: e.target.value })}><option value="">All severities</option>{SEVS.map((s) => <option key={s}>{s}</option>)}</select>
      <select value={f.area} onChange={(e) => setF({ ...f, area: e.target.value })}><option value="">All areas</option>{["SAST", "Passwords", "Third-party", "Cloud", "Container", "GitHub", "Mobile", "HTTPS", ...areas].filter((v, i, a) => a.indexOf(v) === i).map((a) => <option key={a}>{a}</option>)}</select>
      <select value={f.status} onChange={(e) => setF({ ...f, status: e.target.value })}><option value="">All statuses</option><option value="open">Open in workflow</option><option value="overdue">Overdue</option><option value="itao_signed">Awaiting CISO final audit</option><option value="risk_accepted">Risk accepted</option><option value="new">Awaiting review</option><option value="closed">Closed</option><option value="dismissed">Dismissed</option></select>
      <input placeholder="Search title, file, project" value={f.q} onChange={(e) => setF({ ...f, q: e.target.value })} style={{ flex: 1 }} />
    </div>
    <div className="card" style={{ padding: 0 }}><table><thead><tr><th>Severity</th><th>Finding</th><th>Project · location</th><th>Area</th><th>Status</th><th>Deadline</th></tr></thead><tbody>
      {bad ? <tr><td colSpan="6" className="err">{bad}</td></tr> : !rows ? <tr><td colSpan="6" className="muted">Loading…</td></tr> : shown.map((r) => (
        <tr key={r.id} className="click" onClick={() => setOpen(r.id)}><td><Sev s={r.severity} /></td><td><b>{r.title}</b>{r.extra?.not_seen && <div className="muted small">Not seen on {r.extra.not_seen}. Re-test it</div>}{r.extra?.came_back_from && <div className="muted small">Back again. Closed before as #{r.extra.came_back_from}</div>}</td>
          <td><div>{f.scan_id === "all" && appName[r.application_id] !== r.project && <b>{appName[r.application_id]} · </b>}{r.project}</div><div className="mono muted">{r.file}{r.line ? ":" + r.line : ""}</div></td><td>{r.area}</td><td><Status f={r} /></td><td><Due c={r.clock} /></td></tr>))}
      {rows && !shown.length && <tr><td colSpan="6" className="muted">No findings match.</td></tr>}
    </tbody></table></div>
    {rows && <p className="muted small">{shown.length} finding{shown.length === 1 ? "" : "s"} shown.</p>}
    {open && <FindingDrawer id={open} me={me} onClose={() => setOpen(null)} onChange={() => { load(); refreshQueue(); }} say={say} />}
  </>);
}

/* The 31 web and API attack types, grouped by the answer: a problem, checked and fine, or not tested. */
const WT = [
  ["problem", "With a problem", "bad", "Open a line to see each problem and where it is."],
  ["ok", "Checked, no problem found", "ok", "Each line says what was checked. A scan reads the code and one page of the website. It does not attack the running application, so this is not proof."],
  ["none", "Not tested yet", "hand", "Nobody has looked at these. Most need a person, because PaySec has no automatic check for them."],
  ["na", "Does not apply", "", "A Security tester ruled these out for this application."],
];
const wtGroup = (r) => (r.found > 0 || r.status === "issue" ? "problem" : r.status === "na" ? "na" : r.status === "pass" || r.scan.state === "clear" ? "ok" : "none");
export function WebTests({ me, say, refreshQueue, param }) {
  const [apps] = useLoad(() => api("/applications"));
  const [appId, setApp] = useState(parseParam(param).app || "");
  const setAppId = (a) => { setApp(a); window.history.replaceState(null, "", "#webtests/app=" + a); };
  const [rows, setRows] = useState(null);
  const [auth, setAuth] = useState({ authorised_by: "", authorisation_ref: "" });
  const [edit, setEdit] = useState(null); // { key, status, note }
  const [issue, setIssue] = useState(null);
  const [err, setErr] = useState("");
  const id = (apps || []).some((a) => String(a.id) === appId) ? appId : (apps && apps[0] ? String(apps[0].id) : "");
  const load = () => { if (id) api(`/applications/${id}/web-tests`).catch((e) => { say(e.message); return []; }).then((r) => { setRows(r); const last = r.filter((x) => x.authorised_by).sort((a, b) => (a.at < b.at ? 1 : -1))[0]; setAuth({ authorised_by: last?.authorised_by || "", authorisation_ref: last?.authorisation_ref || "" }); }); };
  useEffect(() => { setRows(null); setEdit(null); load(); }, [id]); // eslint-disable-line
  if (!apps) return <Loading />;
  if (!apps.length) return <div className="card">You have not been given an application yet.</div>;
  if (!rows) return <Loading />;
  const can = me.roles.includes("pentester");
  const inGroup = (g) => rows.filter((r) => wtGroup(r) === g);
  const open = (r) => { setErr(""); setEdit({ key: r.key, status: r.status === "na" ? "na" : "pass", note: r.status === "pass" || r.status === "na" ? r.note : "" }); };
  const save = async () => { setErr(""); try { setRows(await api(`/applications/${id}/web-tests/${edit.key}`, { method: "PUT", body: { status: edit.status, note: edit.note, ...auth } })); setEdit(null); say("Result saved"); } catch (e) { setErr(e.message); } };
  const checkedBy = (r) => (<>
    {r.status !== "todo" && <div className="small"><b>Checked by {r.tester}</b>, {fmt(r.at)}. {r.note}</div>}
    {r.found > 0 && <details className="small wt-found"><summary><b>{r.found === 1 ? "1 problem" : `${r.found} problems`} in the last scan</b></summary><ul>{r.found_first.map((f) => <li key={f.id}><a href={`#findings/scan_id=${f.scan_id}&id=${f.id}`}>{f.title}</a> <span className="mono muted">{f.file}{f.line ? ":" + f.line : ""}</span></li>)}{r.found > 5 && <li className="muted">and {r.found - 5} more on the Findings page</li>}</ul></details>}
    {r.found === 0 && r.scan.state === "clear" && <div className="small"><b>Checked by the scan.</b> {r.scan.why}</div>}
    {r.status === "todo" && !r.found && r.scan.state !== "clear" && <div className="small"><b>{r.scan.label}.</b> {r.scan.why}</div>}
  </>);
  const form = (r) => (<div className="wt-form">
    <div className="row" role="group" aria-label="Your result">{[["pass", "No problem"], ["issue", "Problem found"], ["na", "Does not apply"]].map(([k, l]) => <button key={k} className={"btn sm " + (edit.status === k ? "" : "ghost")} aria-pressed={edit.status === k} onClick={() => { if (k === "issue") { setEdit(null); setIssue(r); } else setEdit({ ...edit, status: k }); }}>{l}</button>)}</div>
    <label htmlFor="wt-note">{edit.status === "na" ? "Why it does not apply" : "What you tried, and what happened"}</label><textarea id="wt-note" rows="2" value={edit.note} onChange={(e) => setEdit({ ...edit, note: e.target.value })} />
    {edit.status === "pass" && <div className="grid g2"><div><label htmlFor="wt-by">Testing authorised by</label><input id="wt-by" value={auth.authorised_by} onChange={(e) => setAuth({ ...auth, authorised_by: e.target.value })} placeholder="Name, title" /></div>
      <div><label htmlFor="wt-ref">Authorisation reference</label><input id="wt-ref" value={auth.authorisation_ref} onChange={(e) => setAuth({ ...auth, authorisation_ref: e.target.value })} placeholder="Change, ticket or email" /></div></div>}
    {err && <div className="err">{err}</div>}
    <div className="row" style={{ marginTop: 10 }}><button className="btn sm" onClick={save}>Save result</button><button className="btn sm ghost" onClick={() => setEdit(null)}>Cancel</button></div></div>);
  return (<>
    {issue && <AddFinding preset={{ application_id: id, area: issue.key === "authentication" ? "2FA" : "DAST & API", title: issue.name + ": ", topic: issue.key, ...auth }} onClose={() => setIssue(null)} onAdded={(f) => { setIssue(null); load(); refreshQueue(); say(`Finding #${f.id} sent to the TISO`); }} />}
    <div className="card" style={{ marginBottom: 14 }}>
      <div style={{ maxWidth: 360 }}><label htmlFor="wt-app">Application</label><select id="wt-app" value={id} onChange={(e) => setAppId(e.target.value)}>{apps.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}</select></div>
      <p style={{ margin: "14px 0 10px" }}>PaySec follows {rows.length} ways to attack a web application and its APIs. Each one is in one of these groups. The page updates after every scan.</p>
      <div className="grid g3">{WT.slice(0, 3).map(([g, title, tone]) => <button key={g} className={"wt-tile " + tone} disabled={!inGroup(g).length} onClick={() => document.getElementById("wt-" + g)?.scrollIntoView({ behavior: "smooth" })}><b>{inGroup(g).length}</b><span>{title}</span></button>)}</div></div>
    {WT.map(([g, title, tone, text]) => { const list = inGroup(g); return list.length ? (<section className="card" key={g} id={"wt-" + g} style={{ marginBottom: 14 }}><h3 className={"wt-h " + tone}>{title} · {list.length}</h3><p className="muted small" style={{ margin: "0 0 6px" }}>{text}{g === "none" && can ? " Try the attack on a test system, with permission, then press Add a result." : ""}</p>
      {list.map((r) => (<div className="wt-row" key={r.key}><div><b>{r.name}</b><div className="muted small">{r.try}</div>{checkedBy(r)}{edit?.key === r.key && form(r)}</div>
        {can && edit?.key !== r.key && <button className="btn sm ghost" aria-label={`Add a result for ${r.name}`} onClick={() => open(r)}>{r.status === "todo" ? "Add a result" : "Change"}</button>}</div>))}</section>) : null; })}
  </>);
}

/* A problem found by hand. Goes straight to the TISO. */
function AddFinding({ onClose, onAdded, preset }) {
  const once = useOnce();
  useEsc(onClose);
  const [apps] = useLoad(() => api("/applications"));
  const [settings] = useLoad(() => api("/settings"));
  const [v, setV] = useState({ application_id: "", area: "", severity: "", title: "", location: "", evidence: "", impact: "", fix: "", authorised_by: "", authorisation_ref: "", confirm_authorised: false, ...preset });
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  if (!apps || !settings) return null;
  const appId = v.application_id || (apps.length === 1 ? String(apps[0].id) : "");
  const set = (k) => (e) => setV({ ...v, [k]: e.target.type === "checkbox" ? e.target.checked : e.target.value });
  const ok = appId && v.area && v.severity && v.title.length > 4 && v.location.length > 1 && v.evidence.length > 9 && v.impact.length > 4 && v.fix.length > 4 && v.authorised_by.length > 2 && v.authorisation_ref.length > 1 && v.confirm_authorised;
  const save = once(async () => { setErr(""); setBusy(true); try { onAdded(await api("/findings/manual", { method: "POST", body: { ...v, application_id: Number(appId) } })); } catch (e) { setErr(e.message); setBusy(false); } });
  const hand = settings.areas.filter((a) => a.how !== "automated"), auto = settings.areas.filter((a) => a.how === "automated");
  const covers = settings.areas.find((a) => a.name === v.area)?.covers;
  return (<><div className="shade" onClick={onClose} /><div className="drawer" role="dialog" aria-label="Add a finding by hand">
    <div className="row"><h2 style={{ margin: 0 }}>Add a finding by hand</h2><div style={{ flex: 1 }} /><button className="btn ghost sm" onClick={onClose}>Close</button></div>
    <p className="muted small">For problems found by hands-on testing. It goes to the TISO, with the same deadlines and sign-off as any other finding.</p>
    <div className="grid g3"><div><label htmlFor="mf-app">Application</label><select id="mf-app" value={appId} onChange={set("application_id")}><option value="">Choose…</option>{apps.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}</select></div>
      <div><label htmlFor="mf-area">Area</label><select id="mf-area" value={v.area} onChange={set("area")}><option value="">Choose…</option><optgroup label="Tested by hand">{hand.map((a) => <option key={a.name}>{a.name}</option>)}</optgroup><optgroup label="Also scanned automatically">{auto.map((a) => <option key={a.name}>{a.name}</option>)}</optgroup></select></div>
      <div><label htmlFor="mf-sev">Severity</label><select id="mf-sev" value={v.severity} onChange={set("severity")}><option value="">Choose…</option>{SEVS.map((s) => <option key={s}>{s}</option>)}</select></div></div>
    {covers && <p className="muted small" style={{ margin: "6px 0 0" }}>{covers}</p>}
    <label htmlFor="mf-title">What is wrong</label><input id="mf-title" value={v.title} onChange={set("title")} placeholder="e.g. Payment approval API skips the 2FA step" />
    <label htmlFor="mf-loc">Where</label><input id="mf-loc" value={v.location} onChange={set("location")} placeholder="e.g. POST /v1/payments/{id}/approve, or a server, job or screen name" />
    <label htmlFor="mf-ev">Evidence: what you did and what happened</label><textarea id="mf-ev" rows="4" value={v.evidence} onChange={set("evidence")} />
    <p className="muted small" style={{ margin: "4px 0 0" }}>Blank out real passwords, keys, card numbers and customer data.</p>
    <label htmlFor="mf-im">Real impact if it goes wrong</label><textarea id="mf-im" rows="2" value={v.impact} onChange={set("impact")} />
    <label htmlFor="mf-fix">How to fix it</label><textarea id="mf-fix" rows="2" value={v.fix} onChange={set("fix")} />
    <div className="grid g2"><div><label htmlFor="mf-by">Testing authorised by</label><input id="mf-by" value={v.authorised_by} onChange={set("authorised_by")} placeholder="Name, title" /></div>
      <div><label htmlFor="mf-ref">Authorisation reference</label><input id="mf-ref" value={v.authorisation_ref} onChange={set("authorisation_ref")} placeholder="Change, ticket or email" /></div></div>
    <label className="q" style={{ fontWeight: 400 }}><input type="checkbox" checked={v.confirm_authorised} onChange={set("confirm_authorised")} />I confirm the system owner gave written authorisation for this testing.</label>
    {err && <div className="err">{err}</div>}
    <button className="btn gold" style={{ marginTop: 14 }} disabled={!ok || busy} onClick={save}>Save and send to the TISO</button>
  </div></>);
}

const REAL = ["new", "reported", "confirmed", "fixed", "retest_passed", "tiso_approved", "itao_signed", "closed"];
const realSteps = (sev) => ["Security tester identifies", "TISO confirms", "Dev fixes", "Security tester re-tests", "TISO approves", "ITAO signs off", ...(["critical", "high"].includes(sev) ? ["CISO final audit"] : [])];
const RISK = ["ra_raised", "ra_accepted", "risk_accepted"];

function FindingDrawer({ id, me, onClose, onChange, say }) {
  const [f, setF] = useState(null);
  const [settings] = useLoad(() => api("/settings"));
  const [pending, setPending] = useState(null);
  const [comment, setComment] = useState("");
  const [reason, setReason] = useState("");
  const [until, setUntil] = useState("");
  const [note, setNote] = useState("");
  const [err, setErr] = useState("");
  useEffect(() => { api("/findings/" + id).then(setF).catch((e) => { say(/access|Not found/i.test(e.message) ? `Finding #${id} was not found, or you do not have access to it` : e.message); onClose(); }); }, [id]); // eslint-disable-line
  useEsc(onClose);
  const once = useOnce();
  if (!f) return <><div className="shade" onClick={onClose} /><div className="drawer muted">Loading…</div></>;
  const act = once(async (action) => {
    setErr("");
    const ui = ACTION_UI[action];
    if ((ui.comment || ui.reason) && pending !== action) { setPending(action); setComment(""); setReason(""); setUntil(""); return; }
    try {
      const nf = await api(`/findings/${f.id}/action`, { method: "POST", body: { action, comment, reason, until } });
      setF(nf); setPending(null); onChange(); say(ACTION_UI[action].label + " ✓");
    } catch (e) {
      const now = await api("/findings/" + f.id).catch(() => null);
      if (now && now.status !== f.status) { setF(now); setPending(null); onChange(); setErr("Someone else has just acted on this finding. This is how it stands now."); } else setErr(e.message);
    }
  });
  const addNote = once(async () => { if (!note.trim()) return; try { setF(await api(`/findings/${f.id}/comment`, { method: "POST", body: { comment: note } })); setNote(""); say("Comment added"); } catch (e) { say(e.message); } });
  const ticket = once(async (system) => { try { const r = await api(`/findings/${f.id}/ticket`, { method: "POST", body: { system } }); setF({ ...f, ticket_ref: r.ticket }); say("Ticket " + r.ticket); } catch (e) { say(e.message); } });
  const isFp = f.status.startsWith("fp_") || f.status === "dismissed";
  const isRisk = RISK.includes(f.status);
  const idx = REAL.indexOf(f.status);
  const roleFor = { report: "pentester", mark_fixed: "dev", retest_pass: "pentester", retest_fail: "pentester", tiso_approve: "tiso", itao_close: "itao", tiso_confirm: "tiso", ciso_close: "ciso", ciso_return: "ciso",
    ra_raise: "tiso", ra_accept: "itao", ra_decline: "itao", ra_endorse: "iso", ra_refuse: "iso", ra_end: "tiso",
    fp_propose: "pentester", fp_approve: "tiso", fp_reject: "tiso", iso_endorse: "iso", iso_challenge: "iso" };
  const waitingOn = { new: "pentester", reported: "tiso", confirmed: "dev", itao_signed: "ciso", ra_raised: "itao", ra_accepted: "iso", fixed: "pentester", retest_passed: "tiso", tiso_approved: "itao", fp_proposed: "tiso", fp_tiso_approved: "iso" }[f.status];
  const integ = settings?.integrations || {};
  return (<>
    <div className="shade" onClick={onClose} />
    <div className="drawer">
      <div className="row"><Sev s={f.severity} /><span className="pill">{f.area}</span>{f.cwe && <span className="pill">{f.cwe}</span>}<span className="muted small">#{f.id} · {f.rule_id}</span><div style={{ flex: 1 }} /><button className="btn ghost sm" onClick={onClose}>Close</button></div>
      <h2>{f.title}</h2>
      <div className="mono muted">{f.project} / {f.file}{f.line ? ":" + f.line : ""}</div>
      <div className="row small" style={{ marginTop: 6 }} data-tour="drawer-found"><span className="muted">Found by</span><EngineTag e={f.extra?.engine || "paysec"} dataflow={f.extra?.dataflow} />{f.extra?.continued_as && <span className="pill">Kept as it was in scan #{f.scan_id}. Work continues on <a href={`#findings/id=${f.extra.continued_as}`}>#{f.extra.continued_as}</a></span>}{f.extra?.not_seen && <span className="pill">Not seen on {f.extra.not_seen}. Re-test it</span>}{f.extra?.came_back_from && <span className="pill">Back again. Closed before as #{f.extra.came_back_from}</span>}
        {(f.extra?.confirmed_by || []).map((e) => <span key={e} className="row small"><span className="muted">· confirmed by</span><EngineTag e={e} /></span>)}</div>
      <div className="code" style={{ marginTop: 10 }}>{f.snippet}</div>
      <div className="explain" data-tour="drawer-explain">{f.meaning && <div><b>What it means</b>{f.meaning}</div>}<div><b>Real impact if it goes wrong</b>{f.impact || "—"}</div></div>
      <div className="card" style={{ background: "#f7fbf7", borderColor: "#cfe6d2" }}><b>How to fix</b><p style={{ margin: "6px 0 0" }}>{f.fix}</p></div>

      <div data-tour="drawer-flow"><h3 style={{ marginTop: 18 }}>Sign-off</h3>
      {isRisk ? <div className="flow">{["TISO raises", "ITAO accepts", "ISO endorses", "Risk accepted · time-limited"].map((l, i) => { const at = f.status === "risk_accepted" ? 9 : RISK.indexOf(f.status) + 1; return <span key={l} className={i < at ? "done" : i === at ? "now" : ""}>{l}</span>; })}</div>
        : !isFp ? <div className="flow">{realSteps(f.severity).map((l, i) => <span key={l} className={f.status === "closed" || i < idx ? "done" : i === idx ? "now" : ""}>{l}</span>)}</div>
        : <div className="flow">{["Security tester proposes", "TISO approves", ...(f.severity === "critical" ? ["ISO endorses"] : []), "Dismissed · on record"].map((l, i) => {
          const at = { fp_proposed: 1, fp_tiso_approved: 2, dismissed: 9 }[f.status];
          return <span key={l} className={i < at ? "done" : i === at ? "now" : ""}>{l}</span>; })}</div>}
      <div><Status f={f} />{waitingOn && <span className="muted small"> · waiting on the {ROLE_LABEL[waitingOn]}</span>}</div>
      {f.clock && <div className="duebox"><Due c={f.clock} />{f.clock.escalate_to && <div className="err small">Late: escalate to the {f.clock.escalate_to}</div>}{f.clock.fix?.fixed && f.clock.stage === "Sign-offs" && <div className={"small " + (f.clock.fix.met ? "ok" : "err")}>Fix {f.clock.fix.met ? "made its deadline" : "missed its deadline"} ({day(f.clock.fix.due)})</div>}</div>}
      {isRisk && <p className="small"><b>Why the risk is accepted:</b> {f.extra.ra_reason} (until {day(f.extra.ra_until)})</p>}
      {f.fp_reason && isFp && <p className="small"><b>False-positive reason:</b> {f.fp_reason} — {f.fp_evidence}</p>}</div>

      {f.actions.length > 0 ? (<div className="actionbox">
        <div className="small muted" style={{ marginBottom: 8 }}>You can act as <b>{ROLE_LABEL[roleFor[f.actions[0]]]}</b>:</div>
        <div className="row">{f.actions.map((a) => <button key={a} className={"btn sm " + (ACTION_UI[a].tone || "")} onClick={() => act(a)}>{ACTION_UI[a].label}</button>)}</div>
        {pending && (<div style={{ marginTop: 10 }}>
          {ACTION_UI[pending].reason && <><label>Reason</label><select value={reason} onChange={(e) => setReason(e.target.value)}><option value="">Choose…</option>{(settings?.fp_reasons || []).map((r) => <option key={r}>{r}</option>)}</select></>}
          {ACTION_UI[pending].until && <><label>Accept the risk until (max {settings?.max_risk_days || 90} days)</label><input type="date" min={new Date(Date.now() + 864e5).toISOString().slice(0, 10)} max={new Date(Date.now() + 864e5 * (settings?.max_risk_days || 90)).toISOString().slice(0, 10)} value={until} onChange={(e) => setUntil(e.target.value)} style={{ width: 200 }} /></>}
          <label>{ACTION_UI[pending].comment}</label><textarea value={comment} onChange={(e) => setComment(e.target.value)} />
          <div className="row" style={{ marginTop: 8 }}><button className="btn sm" onClick={() => act(pending)}>Submit: {ACTION_UI[pending].label}</button><button className="btn ghost sm" onClick={() => setPending(null)}>Cancel</button></div>
        </div>)}
        {err && <div className="err">{err}</div>}
      </div>) : (waitingOn || err) && <p className="muted small">Nothing for you to sign on this finding right now.{err && <span className="err"> {err}</span>}</p>}

      <div data-tour="drawer-record"><h3 style={{ marginTop: 18 }}>Record</h3>
      <div className="timeline">
        <div><b>{f.extra?.engine === "manual" ? "Found by hands-on testing" : "Raised by scanner"}</b><div className="muted small">fingerprint {f.fingerprint}</div></div>
        {f.events.map((e, i) => (<div key={i}><b>{e.label}</b> · {e.user} <span className="muted">({e.role})</span><div className="muted small">{fmt(e.at)}</div>{e.comment && <div>“{e.comment}”</div>}</div>))}
      </div></div>
      <div className="row"><input placeholder={"Add a comment as " + me.name} value={note} onChange={(e) => setNote(e.target.value)} style={{ flex: 1 }} /><button className="btn sm ghost" onClick={addNote}>Comment</button></div>
      <h3 style={{ marginTop: 18 }}>Tickets</h3>
      {f.ticket_ref ? <p>Linked: <b>{f.ticket_ref}</b></p> : (<div className="row">
        <button className="btn sm ghost" disabled={!integ.jira} onClick={() => ticket("jira")}>Create Jira issue</button>
        <button className="btn sm ghost" disabled={!integ.servicenow} onClick={() => ticket("servicenow")}>Create ServiceNow ticket</button>
        {!integ.jira && !integ.servicenow && <span className="muted small">Connect Jira or ServiceNow in the server settings to enable.</span>}</div>)}
    </div>
  </>);
}

/* ------------------------------ My queue ------------------------------ */
export function Queue({ me, say, refreshQueue }) {
  const [rows, reload] = useLoad(() => api("/queue"));
  const [open, setOpen] = useState(null);
  if (!rows) return <Loading />;
  const acting = rows.filter((r) => r.status !== "new");
  const fresh = rows.filter((r) => r.status === "new");
  const T = ({ list }) => (<table><thead><tr><th>Severity</th><th>Finding</th><th>Project</th><th>Status</th><th>Deadline</th></tr></thead><tbody>
    {list.map((r) => <tr key={r.id} className="click" onClick={() => setOpen(r.id)}><td><Sev s={r.severity} /></td><td><b>{r.title}</b><div className="mono muted">{r.file}{r.line ? ":" + r.line : ""}</div></td><td>{r.project}</td><td><Status f={r} /></td><td><Due c={r.clock} /></td></tr>)}
    {!list.length && <tr><td colSpan="5" className="muted">Nothing waiting on you.</td></tr>}</tbody></table>);
  return (<>
    <p className="muted">Items waiting on you as {me.roles.map((r) => ROLE_LABEL[r]).join(", ")}.</p>
    <div className="card" style={{ padding: 0, marginBottom: 14 }}><h3 style={{ padding: "14px 16px 0" }}>Needs your sign-off ({acting.length})</h3><T list={acting} /></div>
    {me.roles.includes("pentester") && <div className="card" style={{ padding: 0 }}><h3 style={{ padding: "14px 16px 0" }}>New from the scanner, awaiting review ({fresh.length})</h3><T list={fresh.slice(0, 100)} />{fresh.length > 100 && <p className="muted small" style={{ padding: "0 16px" }}>The first 100, most serious first. See all of them on the Findings page.</p>}</div>}
    {open && <FindingDrawer id={open} me={me} onClose={() => setOpen(null)} onChange={() => { reload(); refreshQueue(); }} say={say} />}
  </>);
}

/* ------------------------------ Reports ------------------------------ */
export function Reports() {
  const [scans] = useLoad(() => api("/scans"));
  const [app, setApp] = useState("");
  if (!scans) return <Loading />;
  const done = scans.filter((s) => s.status === "done");
  const apps = [...new Map(done.map((s) => [s.application_id, s.application]))].sort((a, b) => a[1].localeCompare(b[1]));
  return (<>{done.length > 0 && <div className="card" style={{ marginBottom: 14 }} data-tour="reports-cto"><h3>CTO report</h3>
    <p className="muted" style={{ marginTop: -4 }}>The position, what to decide, what to fix first, who has the next step, every critical and high problem explained, and what was not tested. As it stands now.</p>
    <div className="row"><select aria-label="Application for the CTO report" style={{ width: 260 }} value={app} onChange={(e) => setApp(e.target.value)}><option value="">All applications</option>{apps.map(([id, n]) => <option key={id} value={id}>{n}</option>)}</select>
      <a className="btn gold" href={"/api/reports/cto" + (app ? "?application_id=" + app : "")} target="_blank" rel="noreferrer">Open the CTO report</a><span className="muted small">Then choose Print / Save PDF.</span></div></div>}
  <h3>Reports for one scan</h3>
  <div className="card" style={{ padding: 0 }}><table><thead><tr><th>Scan</th><th>Application</th><th>Found at the time</th><th>Finished</th><th>Reports and exports</th></tr></thead><tbody>
    {done.map((s, si) => (<tr key={s.id}><td>#{s.id}</td><td><b>{s.application}</b><div className="mono muted">{s.target}</div></td>
      <td>{SEVS.map((v) => <span key={v} style={{ marginRight: 8 }}><Sev s={v} /> {s.summary.counts?.[v] ?? 0}</span>)}</td><td>{fmt(s.finished_at)}</td>
      <td className="row">
        <a className="btn sm" href={`/api/scans/${s.id}/report`} target="_blank" rel="noreferrer">Assessment report (PDF)</a>
        <a className="btn sm gold" href={`/api/scans/${s.id}/board`} target="_blank" rel="noreferrer" data-tour={si === 0 ? "reports-board" : undefined}>Board summary</a>
        {s.components > 0 && <a className="btn sm ghost" href={`/api/scans/${s.id}/sbom`}>SBOM</a>}
        <a className="btn sm ghost" href={`/api/scans/${s.id}/sarif`}>SARIF</a>
        <a className="btn sm ghost" href={`/api/scans/${s.id}/export.csv`}>CSV</a>
      </td></tr>))}
    {!done.length && <tr><td colSpan="5" className="muted">No finished scans yet.</td></tr>}
  </tbody></table></div></>);
}

/* ------------------------------ Settings ------------------------------ */
export function Settings({ me, say }) {
  const [s] = useLoad(() => api("/settings"));
  const [users, reloadUsers] = useLoad(() => (me.roles.includes("admin") ? api("/users") : Promise.resolve(null)));
  const [nu, setNu] = useState({ username: "", name: "", email: "", roles: ["dev"], password: "" });
  const [err, setErr] = useState("");
  const once = useOnce();
  if (!s) return <Loading />;
  const L = s.licence;
  const addUser = once(async () => { setErr(""); try { await api("/users", { method: "POST", body: nu }); setNu({ username: "", name: "", email: "", roles: ["dev"], password: "" }); reloadUsers(); window.dispatchEvent(new Event("paysec-people")); say("User added"); } catch (e) { setErr(e.message); } });
  const Yes = ({ v }) => <span className={v ? "ok" : "muted"}>{v ? "● Connected" : "○ Not configured"}</span>;
  return (<div className="grid g2" style={{ alignItems: "start" }}>
    <div className="card"><h3>Licence</h3><p>{L.message}</p>{L.customer && <p className="small muted">Edition {L.edition} · {L.seats} seats · expires {L.expires}</p>}
      <p className="small muted">Offline licence. No call-home. When it ends, everything keeps running with a reminder.</p>
      <h3 style={{ marginTop: 16 }}>Platform</h3>
      <table><tbody><tr><td>Version</td><td>{s.version}</td></tr><tr><td>Database</td><td>{s.database}</td></tr>
        {s.weakness_list && <tr><td>List of weak packages</td><td>{s.weakness_list.count.toLocaleString()} weaknesses, as of {s.weakness_list.as_of}<div className="muted small">Source: {s.weakness_list.source}. Works offline.</div></td></tr>}
        <tr><td>Scan sandbox</td><td>{s.sandbox ? "Sealed (no network)" : "In-process (laptop mode)"}</td></tr>
        <tr><td>Scan roots</td><td className="mono">{s.scan_roots.length ? s.scan_roots.join(", ") : "Any folder"}</td></tr>
        <tr><td>Single sign-on</td><td>{s.sso.length ? s.sso.map((x) => <div key={x.name}><span className="ok">● {x.name}</span> <span className="muted small">{x.note}</span></div>) : <Yes v={false} />}</td></tr></tbody></table>
      <h3 style={{ marginTop: 16 }}>Scan engines</h3>
      <table><tbody><tr><td>PaySec rules</td><td><span className="ok">● Built in</span> · payments-specific checks, always on</td></tr>
        {Object.entries(s.engines || {}).map(([k, v]) => <tr key={k}><td>{ENGINE_NAME[k]}</td><td>{v.installed ? <span className="ok">● {v.version}</span> : <span className="muted">○ Not installed</span>}
          {k === "trivy" && v.installed && <span className="muted small"> · vulnerability DB {v.db ? "loaded" : "not loaded yet"}</span>}
          {k === "semgrep" && <span className="muted small"> · data-flow code analysis</span>}{k === "gitleaks" && <span className="muted small"> · secrets</span>}</td></tr>)}</tbody></table>
      <p className="small muted">Engines run offline in the scan sandbox with telemetry off. If one is missing, PaySec's built-in rules still cover that area.</p></div>
    <div className="card"><h3>Integrations</h3><table><tbody>
      <tr><td>Jira</td><td><Yes v={s.integrations.jira} /></td></tr><tr><td>ServiceNow</td><td><Yes v={s.integrations.servicenow} /></td></tr>
      <tr><td>Splunk (HEC)</td><td><Yes v={s.integrations.splunk} /></td></tr><tr><td>Microsoft Sentinel</td><td><Yes v={s.integrations.sentinel} /></td></tr></tbody></table>
      <p className="small muted">Credentials are set by your administrator as server environment variables, never typed into the browser. See the operations guide.</p></div>
    <div className="card" style={{ gridColumn: "span 2" }}><h3>Deadlines (SLA)</h3><table><thead><tr><th>Severity</th><th>TISO confirms within</th><th>Fixed and re-tested within</th><th>If late, goes to</th></tr></thead><tbody>
      {SEVS.map((v) => <tr key={v}><td><Sev s={v} /></td><td>{s.sla.confirm[v]} working day{s.sla.confirm[v] > 1 ? "s" : ""}</td><td><b>{s.sla.fix[v]} working days</b></td><td>{s.sla.escalate[v]}</td></tr>)}</tbody></table>
      <p className="small muted">Sign-offs after the re-test: {s.sla.signoff} working days in total. A failed re-test does not reset the clock. Weekends{s.sla.holidays.length ? ` and ${s.sla.holidays.length} listed holidays` : ""} don't count. Your administrator can change these on the server.</p></div>
    {!s.demo && <ChangePassword say={say} />}
    {users && <div className="card" style={{ gridColumn: "span 2" }}><h3>People and roles</h3>
      <table><thead><tr><th>Username</th><th>Name</th><th>Roles</th><th>Signs in with</th><th>Access</th><th></th></tr></thead><tbody>
        {users.map((u) => <PersonRow key={u.id} u={u} me={me} sso={s.sso.length > 0} roles={s.roles} onChange={reloadUsers} say={say} />)}</tbody></table>
      <p className="muted small"><b>Someone left?</b> Remove their access. They are signed out straight away, and their past sign-offs stay for the auditors. An account that was never used can be deleted.</p>
      <h3 style={{ marginTop: 16 }}>Add a person</h3>
      <div className="grid g4" style={{ marginTop: 12 }}>
        <input placeholder="username" value={nu.username} onChange={(e) => setNu({ ...nu, username: e.target.value })} />
        <input placeholder="Full name" value={nu.name} onChange={(e) => setNu({ ...nu, name: e.target.value })} />
        <input placeholder="Email" type="email" value={nu.email} onChange={(e) => setNu({ ...nu, email: e.target.value })} />
        <select value={nu.roles[0]} onChange={(e) => setNu({ ...nu, roles: [e.target.value] })}>{Object.entries(s.roles).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select>
        <input type="password" placeholder="Password" value={nu.password} onChange={(e) => setNu({ ...nu, password: e.target.value })} />
      </div>{err && <div className="err">{err}</div>}<button className="btn sm" style={{ marginTop: 10 }} disabled={!nu.username || !nu.name} onClick={addUser}>Add person</button><p className="muted small">A password needs at least 12 characters. Leave it empty if the person uses single sign-on. For Google, fill in the email of their Google account.</p></div>}
  </div>);
}

/* One person: change roles, reset the password, remove or give back access, or delete an account that was never used. */
function PersonRow({ u, me, sso, roles, onChange, say }) {
  const [mode, setMode] = useState("");
  const [picked, setPicked] = useState(u.roles);
  const [pw, setPw] = useState("");
  const [err, setErr] = useState("");
  const self = u.id === me.id;
  const close = () => { setMode(""); setErr(""); setPw(""); setPicked(u.roles); };
  const send = async (method, body, msg) => { setErr(""); try { await api("/users/" + u.id, { method, body }); close(); onChange(); window.dispatchEvent(new Event("paysec-people")); say(msg); } catch (e) { setErr(e.message); } };
  return (<><tr><td>{u.username}</td><td>{u.name}{self && <span className="muted"> (you)</span>}</td><td>{u.roles.map((r) => ROLE_LABEL[r]).join(", ")}</td><td>{u.signs_in}{u.email && u.email !== u.username && <div className="muted small">{u.email}</div>}</td><td>{u.active ? <span className="ok">Yes</span> : <span className="muted">Removed</span>}</td>
    <td className="row">{!mode && <><button className="btn sm ghost" onClick={() => setMode("roles")}>Change roles</button><button className="btn sm ghost" onClick={() => setMode("password")}>Reset password</button>
      {!self && (u.active ? <button className="btn sm ghost" onClick={() => setMode("remove")}>Remove access</button> : <button className="btn sm ghost" onClick={() => send("PATCH", { active: true }, `${u.name} can sign in again`)}>Give back access</button>)}
      {!self && <button className="btn sm ghost" onClick={() => setMode("delete")}>Delete</button>}</>}</td></tr>
    {(mode || err) && <tr><td colSpan="6">
      {mode === "roles" && <><div className="row">{Object.entries(roles).map(([k, v]) => <label key={k} style={{ fontWeight: 400, margin: 0, display: "inline-flex", alignItems: "center", gap: 6 }}><input type="checkbox" style={{ width: "auto" }} checked={picked.includes(k)} onChange={(e) => setPicked(e.target.checked ? [...picked, k] : picked.filter((x) => x !== k))} /> {v}</label>)}</div>
        <div className="row" style={{ marginTop: 8 }}><button className="btn sm" disabled={!picked.length} onClick={() => send("PATCH", { roles: picked }, "Roles changed")}>Save roles</button><button className="btn sm ghost" onClick={close}>Cancel</button></div></>}
      {mode === "password" && <><label htmlFor={"pw" + u.id}>New password for {u.name}, at least 12 characters. They are signed out everywhere.</label><input id={"pw" + u.id} type="password" autoComplete="new-password" value={pw} onChange={(e) => setPw(e.target.value)} style={{ maxWidth: 320 }} />
        <div className="row" style={{ marginTop: 8 }}><button className="btn sm" disabled={pw.length < 12} onClick={() => send("PATCH", { password: pw }, "Password reset")}>Reset password</button>{sso && !self && <button className="btn sm ghost" onClick={() => send("PATCH", { sso_only: true }, `${u.name} now uses single sign-on`)}>No password: single sign-on only</button>}<button className="btn sm ghost" onClick={close}>Cancel</button></div></>}
      {mode === "remove" && <><p style={{ margin: "0 0 8px" }}>Remove access for <b>{u.name}</b>? They are signed out now and can't sign in. Their history stays, and you can give access back.</p>
        <div className="row"><button className="btn sm" onClick={() => send("PATCH", { active: false }, `${u.name} can no longer sign in`)}>Yes, remove access</button><button className="btn sm ghost" onClick={close}>Cancel</button></div></>}
      {mode === "delete" && <><p style={{ margin: "0 0 8px" }}>Delete the account of <b>{u.name}</b>? This can't be undone. It works only if the account was never used for a scan or sign-off.</p>
        <div className="row"><button className="btn sm" onClick={() => send("DELETE", undefined, `${u.name} was deleted`)}>Yes, delete</button><button className="btn sm ghost" onClick={close}>Cancel</button></div></>}
      {err && <div className="err">{err}</div>}</td></tr>}</>);
}

function ChangePassword({ say }) {
  const [v, setV] = useState({ current: "", new: "", again: "" });
  const [err, setErr] = useState("");
  const set = (k) => (e) => setV({ ...v, [k]: e.target.value });
  const save = async () => { setErr(""); if (v.new !== v.again) { setErr("The two new passwords are different."); return; } try { await api("/me/password", { method: "POST", body: { current: v.current, new: v.new } }); setV({ current: "", new: "", again: "" }); say("Password changed"); } catch (e) { setErr(e.message); } };
  return (<div className="card"><h3>Your password</h3>
    <label htmlFor="pw-c">Current password</label><input id="pw-c" type="password" autoComplete="current-password" value={v.current} onChange={set("current")} />
    <label htmlFor="pw-n">New password, at least 12 characters</label><input id="pw-n" type="password" autoComplete="new-password" value={v.new} onChange={set("new")} />
    <label htmlFor="pw-a">New password again</label><input id="pw-a" type="password" autoComplete="new-password" value={v.again} onChange={set("again")} />
    {err && <div className="err">{err}</div>}<button className="btn sm" style={{ marginTop: 10 }} disabled={!v.current || v.new.length < 12 || !v.again} onClick={save}>Change password</button></div>);
}

/* ------------------------------ Audit ------------------------------ */
export function Audit({ me }) {
  const [rows, , err] = useLoad(() => api("/audit"));
  const [set] = useLoad(() => api("/settings"));
  const ipDays = set?.ip_days ?? 90;
  if (err) return <div className="card">The audit log is available to the TISO, ISO, ITAO, CISO and Admin.</div>;
  if (!rows) return <Loading />;
  return (<><p className="muted small">"From" is the address of the computer used. It is kept only for sign-ins and actions in PaySec, and removed {ipDays > 0 ? `after ${ipDays} days` : "straight away"}.</p><div className="card" style={{ padding: 0 }}><table><thead><tr><th>When</th><th>Who</th><th>From</th><th>Action</th><th>Detail</th></tr></thead><tbody>
    {rows.map((r, i) => <tr key={i}><td>{fmt(r.at)}</td><td>{r.user}</td><td className="mono" style={{ whiteSpace: "nowrap", wordBreak: "normal" }}>{r.ip || "—"}</td><td>{r.action}</td><td className="mono">{r.detail}</td></tr>)}</tbody></table></div></>);
}
