"""Connectors: Jira, ServiceNow, Splunk (HEC) and Microsoft Sentinel (Log Analytics).

Credentials come only from environment variables set by the bank's admin, never from the UI.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from datetime import datetime, timezone

E = os.environ.get


def configured() -> dict:
    return {
        "jira": bool(E("PAYSEC_JIRA_URL") and E("PAYSEC_JIRA_USER") and E("PAYSEC_JIRA_TOKEN") and E("PAYSEC_JIRA_PROJECT")),
        "servicenow": bool(E("PAYSEC_SNOW_URL") and E("PAYSEC_SNOW_USER") and E("PAYSEC_SNOW_PASSWORD")),
        "splunk": bool(E("PAYSEC_SPLUNK_HEC_URL") and E("PAYSEC_SPLUNK_HEC_TOKEN")),
        "sentinel": bool(E("PAYSEC_SENTINEL_WORKSPACE_ID") and E("PAYSEC_SENTINEL_SHARED_KEY")),
    }


def _desc(f) -> str:
    return (f"*PaySec Review finding* ({f.severity.upper()}, {f.area})\n\nLocation: {f.project}/{f.file}:{f.line}\n\n"
            f"What it means: {f.meaning}\nReal impact: {f.impact}\n\nHow to fix: {f.fix}\n\nFingerprint: {f.fingerprint}")


def jira_create(f) -> str:
    import httpx
    prio = {"critical": "Highest", "high": "High", "medium": "Medium", "low": "Low"}[f.severity]
    body = {"fields": {"project": {"key": E("PAYSEC_JIRA_PROJECT")}, "summary": f"[PaySec] {f.title}",
                       "description": _desc(f), "issuetype": {"name": E("PAYSEC_JIRA_ISSUE_TYPE", "Bug")},
                       "priority": {"name": prio}, "labels": ["paysec", f.area.lower()]}}
    r = httpx.post(E("PAYSEC_JIRA_URL").rstrip("/") + "/rest/api/2/issue", json=body,
                   auth=(E("PAYSEC_JIRA_USER"), E("PAYSEC_JIRA_TOKEN")), timeout=20)
    r.raise_for_status()
    return r.json()["key"]


def servicenow_create(f) -> str:
    import httpx
    table = E("PAYSEC_SNOW_TABLE", "incident")
    urg = {"critical": "1", "high": "1", "medium": "2", "low": "3"}[f.severity]
    r = httpx.post(E("PAYSEC_SNOW_URL").rstrip("/") + f"/api/now/table/{table}",
                   json={"short_description": f"[PaySec] {f.title}", "description": _desc(f), "urgency": urg, "impact": urg,
                         "assignment_group": E("PAYSEC_SNOW_GROUP", "")},
                   auth=(E("PAYSEC_SNOW_USER"), E("PAYSEC_SNOW_PASSWORD")), headers={"Accept": "application/json"}, timeout=20)
    r.raise_for_status()
    return r.json()["result"]["number"]


def _event(kind: str, data: dict) -> dict:
    return {"time": datetime.now(timezone.utc).isoformat(), "source": "paysec-review", "kind": kind, **data}


def splunk_send(events: list[dict]):
    import httpx
    payload = "\n".join(json.dumps({"event": e, "sourcetype": "paysec:review", "source": "paysec"}) for e in events)
    r = httpx.post(E("PAYSEC_SPLUNK_HEC_URL"), content=payload, headers={"Authorization": f"Splunk {E('PAYSEC_SPLUNK_HEC_TOKEN')}"},
                   timeout=20, verify=E("PAYSEC_SPLUNK_VERIFY", "1") == "1")
    r.raise_for_status()


def sentinel_send(events: list[dict]):
    """Azure Monitor HTTP Data Collector API (custom table PaySecReview_CL)."""
    import httpx
    ws, key = E("PAYSEC_SENTINEL_WORKSPACE_ID"), E("PAYSEC_SENTINEL_SHARED_KEY")
    body = json.dumps(events).encode()
    date = datetime.now(timezone.utc).strftime("%a, %d %b %Y %H:%M:%S GMT")
    to_sign = f"POST\n{len(body)}\napplication/json\nx-ms-date:{date}\n/api/logs"
    sig = base64.b64encode(hmac.new(base64.b64decode(key), to_sign.encode(), hashlib.sha256).digest()).decode()
    r = httpx.post(f"https://{ws}.ods.opinsights.azure.com/api/logs?api-version=2016-04-01", content=body, timeout=20,
                   headers={"Content-Type": "application/json", "Authorization": f"SharedKey {ws}:{sig}",
                            "Log-Type": "PaySecReview", "x-ms-date": date})
    r.raise_for_status()


def emit(kind: str, data: dict):
    """Fire-and-forget SIEM event (scan finished, finding signed off, dismissal...)."""
    c = configured()
    ev = [_event(kind, data)]
    for name, fn in (("splunk", splunk_send), ("sentinel", sentinel_send)):
        if c[name]:
            try:
                fn(ev)
            except Exception:
                pass
