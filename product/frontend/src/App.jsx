import React, { useEffect, useState, useCallback } from "react";
import { api, ROLE_LABEL } from "./api.js";
import { Dashboard, Applications, NewScan, Findings, Queue, Reports, Settings, Audit, WebTests } from "./pages.jsx";
import Tour from "./Tour.jsx";

const Shield = () => (
  <svg width="30" height="30" viewBox="0 0 32 32"><rect width="32" height="32" rx="7" fill="#2f5d94" /><path d="M16 6l8 3v6c0 5-3.5 9-8 11-4.5-2-8-6-8-11V9z" fill="#fff" /><path d="M12.5 16l2.5 2.5 4.5-5" stroke="#1f3d6b" strokeWidth="2.2" fill="none" strokeLinecap="round" /></svg>
);

// Who can use a page. No entry means everyone.
const CAN = { queue: ["pentester", "dev", "tiso", "itao", "ciso", "iso"], scan: ["pentester"], audit: ["tiso", "iso", "itao", "ciso", "admin"],
  ...Object.fromEntries(["dashboard", "findings", "webtests", "reports"].map((p) => [p, ["pentester", "dev", "tiso", "itao", "ciso", "iso", "viewer"]])) };  // an administrator manages people, not findings
const canSee = (me, p) => !CAN[p] || CAN[p].some((r) => me.roles.includes(r));
const NAV = [
  ["dashboard", "Dashboard"], ["queue", "My queue"], ["findings", "Findings"], ["scan", "New scan"], ["webtests", "Web & API tests"],
  ["apps", "Applications"], ["reports", "Reports"], ["audit", "Audit log"], ["settings", "Settings"],
];

function Login({ onIn, onTour }) {
  const [cfg, setCfg] = useState(null);
  const [u, setU] = useState("");
  const [p, setP] = useState("");
  const [err, setErr] = useState("");
  useEffect(() => { api("/auth/config").then((c) => {
    setCfg(c);
    const why = new URLSearchParams(window.location.search).get("signin");  // a short code. The words come from the server's own list.
    if (why) { if (Object.hasOwn(c.sso_problems, why)) setErr(c.sso_problems[why]); window.history.replaceState(null, "", "/"); }
  }).catch(() => setCfg({})); }, []);
  const submit = async (e) => {
    e.preventDefault();
    setErr("");
    try { onIn(await api("/auth/login", { method: "POST", body: { username: u, password: p } })); } catch (x) { setErr(x.message); }
  };
  const quick = async (username) => onIn(await api("/auth/demo-switch", { method: "POST", body: { username } }));
  return (
    <div className="login"><div className="box">
      <div className="row" style={{ marginBottom: 8 }}><Shield /><div><b style={{ fontSize: 18 }}>PaySec Review</b><div className="muted small">Payments security review platform</div></div></div>
      {err && <div className="err" role="alert">{err}</div>}
      {(cfg?.sso || []).map((s) => <a key={s.key} className="btn gold" style={{ width: "100%", justifyContent: "center", marginTop: 12 }} href={`/api/auth/${s.key}/login`}>Sign in with {s.name}</a>)}
      {cfg?.sso?.length > 0 && <p className="muted small" style={{ margin: "14px 0 0" }}>Or use a PaySec password:</p>}
      <form onSubmit={submit}>
        <label>Username</label><input value={u} onChange={(e) => setU(e.target.value)} autoFocus autoComplete="username" />
        <label>Password</label><input type="password" value={p} onChange={(e) => setP(e.target.value)} autoComplete="current-password" />
        <button className="btn" style={{ marginTop: 14, width: "100%", justifyContent: "center" }}>Sign in</button>
      </form>
      {cfg?.demo && (<>
        <button className="btn gold" style={{ width: "100%", justifyContent: "center", marginTop: 18 }} onClick={async () => { onIn(await api("/auth/demo-switch", { method: "POST", body: { username: "sree" } })); onTour(); }}>▶ Watch the guided tour</button>
        <p className="muted small" style={{ marginTop: 18 }}>Demo mode · sign in as one of the people in the sign-off chain:</p>
        <div className="people">{cfg.demo_users.map((d) => (
          <button key={d.username} onClick={() => quick(d.username)}><b>{d.name}</b><small>{ROLE_LABEL[d.role]}</small></button>
        ))}</div>
      </>)}
    </div></div>
  );
}

export default function App() {
  const [me, setMe] = useState(undefined);
  const [cfg, setCfg] = useState({});
  const [page, setPage] = useState(() => location.hash.slice(1).split("/")[0] || "dashboard");
  const [param, setParam] = useState(() => location.hash.slice(1).split("/")[1] || "");
  const [queueCount, setQueueCount] = useState(0);
  const [toast, setToast] = useState("");
  const [touring, setTouring] = useState(false);
  const [online, setOnline] = useState(true);
  useEffect(() => { const f = (e) => setOnline(e.detail); window.addEventListener("paysec-online", f); return () => window.removeEventListener("paysec-online", f); }, []);
  useEffect(() => { if (online) return; const t = setInterval(() => api("/health").catch(() => {}), 3000); return () => clearInterval(t); }, [online]);

  const [visit, setVisit] = useState(0);  // choosing a page in the menu always opens it fresh, even the one you are on
  const go = useCallback((p, prm = "") => { setPage(p); setParam(String(prm)); location.hash = prm ? `${p}/${prm}` : p; window.scrollTo(0, 0); }, []);
  const say = useCallback((t) => { setToast(t); setTimeout(() => setToast(""), 2800); }, []);

  useEffect(() => {
    api("/me").then(setMe).catch(() => setMe(null));
    api("/auth/config").then(setCfg).catch(() => {});
    const out = () => setMe(null);
    const people = () => api("/auth/config").then(setCfg).catch(() => {});
    window.addEventListener("paysec-people", people);
    window.addEventListener("paysec-signed-out", out);
    const hc = () => { const [p, prm] = location.hash.slice(1).split("/"); setPage(p || "dashboard"); setParam(prm || ""); };
    window.addEventListener("hashchange", hc);
    return () => { window.removeEventListener("paysec-people", people); window.removeEventListener("paysec-signed-out", out); window.removeEventListener("hashchange", hc); };
  }, []);
  const refreshQueue = useCallback(() => { if (me) api("/queue").then((q) => setQueueCount(q.filter((f) => f.status !== "new").length)).catch(() => {}); }, [me]);
  useEffect(() => { refreshQueue(); }, [me, page, refreshQueue]);

  if (me === undefined) return null;
  if (!me) return <Login onIn={setMe} onTour={() => setTouring(true)} />;

  const switchTo = async (username, quiet) => { const u = await api("/auth/demo-switch", { method: "POST", body: { username } }); setMe(u); if (!quiet) say("Switched person"); return u; };
  const logout = async () => { await api("/auth/logout", { method: "POST" }); setMe(null); };
  const known = NAV.some(([k]) => k === page);
  const shownPage = known && canSee(me, page) ? page : canSee(me, "dashboard") ? "dashboard" : "apps";  // a page this person cannot use opens their first one
  const props = { me, go, param, say, refreshQueue };
  const P = { dashboard: Dashboard, apps: Applications, scan: NewScan, webtests: WebTests, findings: Findings, queue: Queue, reports: Reports, settings: Settings, audit: Audit }[shownPage];

  return (
    <div className="shell">
      <aside className="side">
        <div className="logo"><Shield /><div><b>PaySec Review</b><small>by SP Sankar</small></div></div>
        {NAV.filter(([k]) => canSee(me, k)).map(([k, label]) => (
          <button key={k} className={"nav" + (shownPage === k ? " on" : "")} onClick={() => { go(k); setVisit((v) => v + 1); }}>
            {label}{k === "queue" && queueCount > 0 && <span className="count">{queueCount}</span>}
          </button>
        ))}
        <div className="foot">Runs on your own servers. Code and findings never leave your network.</div>
      </aside>
      <div className="main">
        <div className="top">
          <h1>{NAV.find(([k]) => k === shownPage)[1]}</h1>
          <div className="sp" />
          {cfg.demo && <button className="btn gold sm" onClick={() => setTouring(true)} disabled={touring}>▶ Guided tour</button>}
          {cfg.demo && (
            <div className="row small"><span className="muted">Acting as</span>
              <select style={{ width: 210 }} value={me.username} onChange={(e) => switchTo(e.target.value)}>
                {cfg.demo_users.map((d) => <option key={d.username} value={d.username}>{d.name} · {ROLE_LABEL[d.role]}</option>)}
              </select>
            </div>
          )}
          <div className="who" data-tour="who"><div className="avatar">{me.name[0]}</div><div><b>{me.name}</b><div className="muted small">{me.roles.map((r) => ROLE_LABEL[r]).join(", ")}</div></div></div>
          <button className="btn ghost sm" onClick={logout}>Sign out</button>
        </div>
        <div className="page">{!online && <div className="banner red" role="alert"><b>PaySec is not answering.</b> What you see may be old. Check that it is still running. This page comes back by itself.</div>}<P key={shownPage + param + me.id + "-" + visit} {...props} param={shownPage === page ? param : ""} /></div>
      </div>
      {toast && !touring && <div className="toast">{toast}</div>}
      {touring && <Tour go={go} switchTo={(u) => switchTo(u, true)} onClose={() => setTouring(false)} />}
    </div>
  );
}
