// A form mistake comes back as a list of technical entries. Say it in words.
const plain = (d) => (Array.isArray(d) ? d.map((x) => `${String(x.loc?.at(-1) ?? "").replace(/_/g, " ").replace(/^./, (c) => c.toUpperCase())}: ${(x.msg || "not valid").replace(/^String should have/, "needs").replace(/^Input should be/, "should be")}`).join(". ") : "Something went wrong. Try again.");

export async function api(path, opts = {}) {
  const init = { credentials: "same-origin", ...opts, headers: { ...(opts.headers || {}) } };
  if (opts.body && !(opts.body instanceof FormData)) {
    init.headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(opts.body);
  }
  let r;
  try { r = await fetch("/api" + path, init); } catch {
    window.dispatchEvent(new CustomEvent("paysec-online", { detail: false }));
    throw new Error("PaySec is not answering. Check that it is still running, then try again.");
  }
  window.dispatchEvent(new CustomEvent("paysec-online", { detail: true }));
  if (r.status === 401 && !path.startsWith("/auth")) {
    window.dispatchEvent(new Event("paysec-signed-out"));
  }
  const ct = r.headers.get("content-type") || "";
  const data = ct.includes("json") ? await r.json() : await r.text();
  if (!r.ok) {
    const msg = r.status >= 500 ? "PaySec hit a problem on the server. Try again, and check the server log if it happens again." : data && typeof data === "object" ? (typeof data.detail === "string" ? data.detail : plain(data.detail)) : data;
    throw new Error(msg || r.statusText);
  }
  return data;
}

export const SEVS = ["critical", "high", "medium", "low"];
export const SEV_COL = { critical: "#b42318", high: "#c4520f", medium: "#d9a400", low: "#3b6ea5" };
export const ROLE_LABEL = { pentester: "Security tester", dev: "Dev", tiso: "TISO", itao: "ITAO", ciso: "CISO", iso: "ISO", admin: "Admin", viewer: "Viewer" };
export const CHECK_LABEL = {
  code: "Code (SAST)", passwords: "Passwords & secrets", third_party: "Open source & SBOM",
  infra: "Containers, infra & cloud", github: "GitHub workflows", mobile: "Mobile apps",
};
export const ACTION_UI = {
  report: { label: "Report to TISO", tone: "" },
  tiso_confirm: { label: "Confirm it is real · start the fix clock", tone: "" },
  mark_fixed: { label: "Mark as fixed", tone: "green", comment: "What did you change? (PR, commit or change number)" },
  retest_pass: { label: "Re-test passed", tone: "green" },
  retest_fail: { label: "Re-test failed · send back to Dev", tone: "red", comment: "What still fails?" },
  tiso_approve: { label: "Approve the fix", tone: "green" },
  itao_close: { label: "Final sign-off", tone: "green" },
  ciso_close: { label: "Pass final audit · close", tone: "green" },
  ciso_return: { label: "Send back to TISO", tone: "red", comment: "What is missing?" },
  ra_raise: { label: "Raise a risk acceptance", tone: "ghost", comment: "Why can't it be fixed in time, and what protects us until then?", until: true },
  ra_accept: { label: "Accept the risk", tone: "green", comment: "Why is this acceptable for now?" },
  ra_decline: { label: "Decline · fix it", tone: "red", comment: "Why not?" },
  ra_endorse: { label: "Endorse risk acceptance (second line)", tone: "green" },
  ra_refuse: { label: "Refuse · fix it", tone: "red", comment: "Why not?" },
  ra_end: { label: "End risk acceptance · back to Dev", tone: "red", comment: "Why is it ending?" },
  fp_propose: { label: "Propose as a false positive", tone: "ghost", comment: "Add a short sentence of evidence", reason: true },
  fp_approve: { label: "Approve dismissal", tone: "green" },
  fp_reject: { label: "Reject · it's a real issue", tone: "red", comment: "Why is this a real issue?" },
  iso_endorse: { label: "Endorse dismissal (second line)", tone: "green" },
  iso_challenge: { label: "Challenge dismissal", tone: "red", comment: "Why are you challenging it?" },
};
export const day = (d) => (d ? new Date(d + "T12:00:00").toLocaleDateString(undefined, { dateStyle: "medium" }) : "");
export const fmt = (d) => (d ? new Date(d).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }) : "");
