import React, { useCallback, useEffect, useRef, useState } from "react";
import { api } from "./api.js";

/* Guided tour: drives the real app with the demo people and SamplePay.
   Each caption stays up long enough to read: 2 s plus about 2.3 words per second, never under 7 s. */
const readTime = (text, slow) => Math.max(7000, 2000 + (text.split(/\s+/).length / 2.3) * 1000) * (slow ? 1.5 : 1);

const AUTH = { authorised_by: "Head of Payments Technology", authorisation_ref: "CHG-TOUR", confirm_authorised: true };

async function waitScan(id) {
  for (let i = 0; i < 120; i++) {
    const s = await api("/scans/" + id);
    if (s.status === "done" || s.status === "failed") return s;
    await new Promise((r) => setTimeout(r, 700));
  }
  throw new Error("Scan took too long");
}

export function buildSteps(ctx) {
  const { go, switchTo, state } = ctx;
  const act = (fid, action, body = {}) => api(`/findings/${fid}/action`, { method: "POST", body: { action, ...body } });
  const show = (fid) => go("findings", `scan_id=${state.scan}&id=${fid}&t=${Date.now()}`);
  return [
    { title: "Welcome to PaySec Review", text: "This is the real product running on its own server, with a deliberately vulnerable sample estate called SamplePay. Over the next few minutes we'll scan it, look at what it finds, and take two findings through the bank's sign-off chain.", run: async () => { await switchTo("sree"); go("dashboard"); } },
    { title: "Signed in as the Security tester", text: "Sree is the Security tester. In a bank, people sign in with the bank's single sign-on, and their role comes from a directory group.", target: "who" },
    { title: "Risk-based triage", text: "Every application gets a short triage: is it internet-facing, does it move money, does it handle card data, are keys kept outside an HSM. The answers set how deep the review goes. SamplePay comes out as Critical risk, the full review.", run: async () => go("apps"), target: "tier" },
    { title: "No scan without authorisation", text: "Before anything is scanned, the system owner's written authorisation is recorded: who approved it and the change or ticket reference. It goes on the report.", run: async () => go("scan"), target: "scan-auth" },
    { title: "Scanning SamplePay", text: "The scan runs now: PaySec's payments rules, plus Semgrep for data-flow code analysis, Trivy for open-source libraries and infrastructure, and Gitleaks for secrets, all inside a sealed sandbox with no network.", run: async () => {
      const apps = await api("/applications");
      const s = await api("/scans", { method: "POST", body: { application_id: apps.find((a) => a.name === "SamplePay")?.id || apps[0].id, kind: "sample", checks: ["code", "passwords", "third_party", "infra", "github", "mobile"], ...AUTH } });
      const done = await waitScan(s.id);
      state.scan = done.id;
      const fs = await api(`/findings?scan_id=${done.id}`);
      state.real = (fs.find((f) => f.title === "S3 bucket open to the public") || fs.find((f) => f.severity === "high")).id;
      state.sg = (fs.find((f) => f.rule_id === "SG-py.sqli") || fs.find((f) => f.rule_id.startsWith("SG-")) || fs[0]).id;
      state.fp = (fs.find((f) => f.title === "Private key committed") || fs.find((f) => f.severity === "critical" && f.id !== state.real)).id;
      go("dashboard");
    } },
    { title: "The headline", text: "Critical and high issues across three projects: a payments API, a mobile wallet and a website. Below them, how many are moving through sign-off, and how many have been fixed, re-tested and signed off.", target: "kpis" },
    { title: "Where the risk is", text: "Third-party libraries with published exploits like Log4Shell, hardcoded passwords and encryption keys, injection flaws in code, and a storage bucket open to the internet. Clicking any bar jumps to those findings.", target: "areas" },
    { title: "What to fix first", text: "Projects are ranked by a simple risk score, so the team knows where to start. Here it's clearly the payments API.", target: "projects" },
    { title: "One finding, in plain English", text: "Each finding says what it means, the real impact if it goes wrong, and exactly how to fix it, next to the line of code. Secrets are always masked.", run: async () => show(state.real), target: "drawer-explain" },
    { title: "Proven, not just pattern-matched", text: "This SQL injection was found by Semgrep's data-flow analysis: it traced the payment ID from the web request all the way into the database query. PaySec's own rules flagged the same line, so it shows once, marked as confirmed.", run: async () => show(state.sg), target: "drawer-found" },
    { title: "Back to the open storage bucket", text: "Now let's take the public storage bucket through the bank's full sign-off chain, one person at a time.", run: async () => show(state.real), target: "drawer-explain" },
    { title: "Step 1: Security tester reports it", text: "Sree reports it to Tara, the TISO. Nothing goes to the developer until the TISO has agreed it is a real issue.", run: async () => { await act(state.real, "report"); show(state.real); }, target: "drawer-flow" },
    { title: "Step 2: TISO confirms, and the clock starts", text: "Tara confirms it is real. That starts the fix deadline, counted in working days: 5 for a critical, 15 for a high, 30 for a medium, 40 for a low. If it runs late, it is flagged for escalation.", run: async () => { await switchTo("tiso"); await act(state.real, "tiso_confirm"); show(state.real); }, target: "drawer-flow" },
    { title: "Step 3: Dev fixes it", text: "Now we're Diego, the developer. He marks it fixed and has to say what changed, here a pull-request reference.", run: async () => { await switchTo("dev"); await act(state.real, "mark_fixed", { comment: "Bucket set to private and Block Public Access enabled, PR 1234" }); show(state.real); }, target: "drawer-record" },
    { title: "Step 4: Independent re-test", text: "Back to Sree, who re-tests the fix. It passes, so the fix clock stops. A failed re-test would send it back to the developer with the clock still running.", run: async () => { await switchTo("sree"); await act(state.real, "retest_pass"); show(state.real); }, target: "drawer-flow" },
    { title: "Steps 5 and 6: TISO approves, ITAO signs off", text: "Tara approves the fix. Then Ian, the application owner, gives the final sign-off. A medium or low finding would close here. This one is more serious, so it goes to the CISO.", run: async () => { await switchTo("tiso"); await act(state.real, "tiso_approve"); await switchTo("itao"); await act(state.real, "itao_close"); show(state.real); }, target: "drawer-flow" },
    { title: "Step 7: The CISO's final audit", text: "Karin, the CISO, checks the evidence, the re-test and every sign-off, then closes it. If anything were missing, she would send it back to the TISO. Every step is on the record with the person, role and time.", run: async () => { await switchTo("ciso"); await act(state.real, "ciso_close"); show(state.real); }, target: "drawer-record" },
    { title: "Segregation of duties", text: "One person can never sign two different roles on the same finding. The server blocks it, not just the screen, and the report proves no breaches happened.", target: "drawer-flow" },
    { title: "A false positive, with oversight", text: "Now a critical: a private key in the code that turns out to be a demo file. Sree proposes dismissing it, with a reason and evidence.", run: async () => { await switchTo("sree"); await act(state.fp, "fp_propose", { reason: "Test or sample data, not used in production", comment: "Demo key file in the sample repo, never deployed" }); show(state.fp); }, target: "drawer-flow" },
    { title: "TISO approves, ISO endorses", text: "Because it's critical, the TISO's approval isn't enough. Grace, the ISO in the second line, has to endorse the dismissal, and she can challenge it later.", run: async () => { await switchTo("tiso"); await act(state.fp, "fp_approve"); await switchTo("iso"); await act(state.fp, "iso_endorse"); show(state.fp); }, target: "drawer-record" },
    { title: "It stays on the record", text: "Dismissed findings are never deleted. On the next scan this one is suppressed automatically, but only while that code stays the same. If the code changes, it comes back.", target: "drawer-flow" },
    { title: "Reports for every audience", text: "A detailed CTO report: the position, what to decide, what to fix first and who has the next step. A one-page board summary. A full assessment report with the heat map, every finding, the false-positive table and the sign-off record, ready to save as PDF. Plus SBOM and SARIF exports.", run: async () => { await switchTo("sree"); go("reports"); }, target: "reports-board" },
    { title: "On the bank's own systems", text: "It runs on a laptop, on a server with Docker, or in the bank's own AWS account. Code and findings never leave the network, and the licence works offline. That's the tour.", run: async () => go("dashboard") },
  ];
}

export default function Tour({ go, switchTo, onClose }) {
  const state = useRef({}).current;
  const steps = useRef(null);
  if (!steps.current) steps.current = buildSteps({ go, switchTo, state });
  const [i, setI] = useState(0);
  const [busy, setBusy] = useState(false);
  const [paused, setPaused] = useState(false);
  const [slow, setSlow] = useState(false);
  const [rect, setRect] = useState(null);
  const [err, setErr] = useState("");
  const [left, setLeft] = useState(0);
  const step = steps.current[i];
  const last = i === steps.current.length - 1;

  // run the step's action, then find its target
  useEffect(() => {
    let alive = true;
    setRect(null); setErr("");
    (async () => {
      if (step.run) {
        setBusy(true);
        try { await step.run(); } catch (e) { if (alive) setErr(e.message); }
        if (alive) setBusy(false);
      }
      if (!step.target) return;
      await new Promise((r) => setTimeout(r, 250)); // let the new screen render first
      for (let t = 0; t < 40 && alive; t++) {
        const el = document.querySelector(`[data-tour="${step.target}"]`);
        if (el && el.isConnected && el.getBoundingClientRect().width > 0) {
          el.scrollIntoView({ block: "center", behavior: "smooth" });
          await new Promise((r) => setTimeout(r, 450));
          if (alive) setRect(el.getBoundingClientRect());
          return;
        }
        await new Promise((r) => setTimeout(r, 150));
      }
    })();
    return () => { alive = false; };
  }, [i]); // eslint-disable-line

  // keep the highlight on its target while the page re-renders, scrolls or resizes
  useEffect(() => {
    if (!step.target) return;
    const upd = () => {
      const el = document.querySelector(`[data-tour="${step.target}"]`);
      if (!el) return;
      const r = el.getBoundingClientRect();
      if (r.width > 0 && r.height > 0)
        setRect((old) => (old && Math.abs(old.top - r.top) < 1 && Math.abs(old.left - r.left) < 1 && Math.abs(old.width - r.width) < 1 && Math.abs(old.height - r.height) < 1 ? old : r));
    };
    const iv = setInterval(upd, 300);
    window.addEventListener("resize", upd); window.addEventListener("scroll", upd, true);
    return () => { clearInterval(iv); window.removeEventListener("resize", upd); window.removeEventListener("scroll", upd, true); };
  }, [i, busy]); // eslint-disable-line

  // auto-advance once the caption has had its reading time
  useEffect(() => {
    if (busy || paused || err) return;
    const total = readTime(step.text, slow);
    const start = Date.now();
    setLeft(total);
    const tick = setInterval(() => setLeft(Math.max(0, total - (Date.now() - start))), 200);
    const t = setTimeout(() => { if (!last) setI((x) => x + 1); else setPaused(true); }, total);
    return () => { clearTimeout(t); clearInterval(tick); };
  }, [i, busy, paused, slow, err]); // eslint-disable-line

  const next = useCallback(() => !busy && setI((x) => Math.min(x + 1, steps.current.length - 1)), [busy]);
  const back = useCallback(() => !busy && setI((x) => Math.max(x - 1, 0)), [busy]);
  useEffect(() => {
    const k = (e) => {
      if (e.key === "Escape") onClose();
      else if (e.key === " ") { e.preventDefault(); setPaused((p) => !p); }
      else if (e.key === "ArrowRight") next();
      else if (e.key === "ArrowLeft") back();
    };
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, [next, back, onClose]);

  const pad = 8;
  const hole = rect && { top: rect.top - pad, left: rect.left - pad, width: rect.width + pad * 2, height: rect.height + pad * 2 };
  // caption goes below the highlight if there's room, otherwise above; centred when there's no target
  let cap = { left: "50%", top: "50%", transform: "translate(-50%,-50%)" };
  if (hole) {
    const w = Math.min(460, window.innerWidth - 24);
    const x = Math.min(Math.max(12, hole.left + hole.width / 2 - w / 2), window.innerWidth - w - 12);
    const below = hole.top + hole.height + 16;
    cap = below + 230 < window.innerHeight ? { left: x, top: below, width: w } : { left: x, top: Math.max(12, hole.top - 246), width: w };
    if (hole.height > window.innerHeight * 0.6) cap = { left: Math.max(12, hole.left - w - 16) < 12 ? 12 : Math.max(12, hole.left - w - 16), top: 90, width: w };
  }
  const pct = busy || paused || err ? null : 100 - (left / readTime(step.text, slow)) * 100;

  return (<>
    <div className="tour-block" />
    {hole ? <div className="tour-hole" style={hole} /> : <div className="tour-dim" />}
    <div className="tour-cap" style={cap} role="dialog" aria-live="polite">
      <div className="tour-head"><span className="tour-n">{i + 1} / {steps.current.length}</span><b>{step.title}</b></div>
      <p>{step.text}</p>
      {busy && <p className="small muted">Working… {i === 4 ? "the scan takes a few seconds." : ""}</p>}
      {err && <p className="err">Couldn't finish this step: {err}</p>}
      <div className="tour-bar"><div style={{ width: pct == null ? "0%" : pct + "%" }} /></div>
      <div className="row" style={{ justifyContent: "space-between" }}>
        <div className="row">
          <button className="btn ghost sm" onClick={back} disabled={i === 0 || busy}>Back</button>
          <button className="btn sm" onClick={() => setPaused((p) => !p)} disabled={busy}>{paused ? "Play" : "Pause"}</button>
          <button className="btn ghost sm" onClick={next} disabled={last || busy}>Next</button>
        </div>
        <div className="row">
          <label className="small" style={{ display: "flex", gap: 6, alignItems: "center", margin: 0, fontWeight: 400 }}><input type="checkbox" style={{ width: "auto" }} checked={slow} onChange={(e) => setSlow(e.target.checked)} />Slower</label>
          <button className="btn ghost sm" onClick={onClose}>{last ? "Finish" : "Exit tour"}</button>
        </div>
      </div>
      <div className="small muted" style={{ marginTop: 6 }}>Space pauses · ← → to step · Esc to exit</div>
    </div>
  </>);
}
