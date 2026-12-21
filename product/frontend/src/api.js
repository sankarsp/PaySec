export async function api(path, opts = {}) {
  const init = { credentials: "same-origin", ...opts, headers: { ...(opts.headers || {}) } };
  if (opts.body && !(opts.body instanceof FormData)) {
    init.headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(opts.body);
  }
  const r = await fetch("/api" + path, init);
  if (r.status === 401 && !path.startsWith("/auth")) {
    window.dispatchEvent(new Event("paysec-signed-out"));
  }
  const ct = r.headers.get("content-type") || "";
  const data = ct.includes("json") ? await r.json() : await r.text();
  if (!r.ok) {
    const msg = typeof data === "object" ? (typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail)) : data;
    throw new Error(msg || r.statusText);
  }
  return data;
}

export const SEVS = ["critical", "high", "medium", "low"];
export const SEV_COL = { critical: "#b42318", high: "#c4520f", medium: "#d9a400", low: "#3b6ea5" };
export const ROLE_LABEL = { pentester: "Pen tester", dev: "Dev", tiso: "TISO", itao: "ITAO", iso: "ISO", admin: "Admin", viewer: "Viewer" };
export const CHECK_LABEL = {
  code: "Code (SAST)", passwords: "Passwords & secrets", third_party: "Open source & SBOM",
  infra: "Containers, infra & cloud", github: "GitHub workflows", mobile: "Mobile apps",
};
export const ACTION_UI = {
  report: { label: "Confirm and report to TISO", tone: "" },
  mark_fixed: { label: "Mark as fixed", tone: "green", comment: "What did you change? (PR, commit or change number)" },
  retest_pass: { label: "Re-test passed", tone: "green" },
  retest_fail: { label: "Re-test failed · send back to Dev", tone: "red", comment: "What still fails?" },
  tiso_approve: { label: "Approve the fix", tone: "green" },
  itao_close: { label: "Final sign-off · close", tone: "green" },
  fp_propose: { label: "Propose as a false positive", tone: "ghost", comment: "Add a short sentence of evidence", reason: true },
  fp_approve: { label: "Approve dismissal", tone: "green" },
  fp_reject: { label: "Reject · it's a real issue", tone: "red", comment: "Why is this a real issue?" },
  iso_endorse: { label: "Endorse dismissal (second line)", tone: "green" },
  iso_challenge: { label: "Challenge dismissal", tone: "red", comment: "Why are you challenging it?" },
};
export const fmt = (d) => (d ? new Date(d).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }) : "");
