"""Live HTTPS and API checks against a URL the client is authorised to test.

Non-intrusive only: one TLS handshake per protocol version, and a GET / OPTIONS request.
No payloads, fuzzing or login attempts.
"""
from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse

from .base import Finding

HEADERS = {
    "strict-transport-security": ("high", "HSTS header missing", "Add Strict-Transport-Security: max-age=31536000; includeSubDomains."),
    "content-security-policy": ("medium", "Content-Security-Policy header missing", "Add a Content-Security-Policy that limits script sources."),
    "x-content-type-options": ("low", "X-Content-Type-Options header missing", "Add X-Content-Type-Options: nosniff."),
    "x-frame-options": ("medium", "Clickjacking protection missing", "Add X-Frame-Options: DENY or CSP frame-ancestors 'none'."),
}


def _f(rule, sev, title, url, detail, fix, meaning="", impact=""):
    return Finding(rule, "HTTPS", sev, title, url, 0, detail, fix, meaning, impact, urlparse(url).hostname or url).finalise()


def _tls_version_accepted(host, port, version) -> bool:
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = version
        ctx.maximum_version = version
        with socket.create_connection((host, port), timeout=6) as s, ctx.wrap_socket(s, server_hostname=host):
            return True
    except Exception:
        return False


def scan_url(url: str) -> list[Finding]:
    import httpx
    out: list[Finding] = []
    u = urlparse(url if "://" in url else "https://" + url)
    host, port = u.hostname, u.port or (443 if u.scheme == "https" else 80)

    if u.scheme != "https":
        out.append(_f("WEB-001", "high", "Service offered over plain HTTP", url, "scheme=http",
                      "Serve only over HTTPS and redirect HTTP to HTTPS.", "Traffic is not encrypted.", "Credentials and payment data readable in transit."))
    else:
        # Certificate
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=8) as s, ctx.wrap_socket(s, server_hostname=host) as ss:
                cert = ss.getpeercert()
                proto = ss.version()
            exp = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days = (exp - datetime.now(timezone.utc)).days
            if days < 30:
                out.append(_f("WEB-002", "high" if days < 7 else "medium", f"TLS certificate expires in {days} days", url,
                              f"notAfter={cert['notAfter']}", "Renew the certificate and automate renewal."))
        except ssl.SSLCertVerificationError as e:
            out.append(_f("WEB-003", "high", "TLS certificate not trusted", url, str(e)[:200],
                          "Install a certificate from a trusted CA with the full chain.", "Clients can't verify the server.", "Users trained to click through warnings; interception."))
        except Exception as e:
            out.append(_f("WEB-009", "low", "Could not complete TLS handshake", url, str(e)[:200], "Check the host and port are reachable from the scanner."))
            return out
        for ver, name in ((ssl.TLSVersion.TLSv1, "TLS 1.0"), (ssl.TLSVersion.TLSv1_1, "TLS 1.1")):
            try:
                if _tls_version_accepted(host, port, ver):
                    out.append(_f("WEB-004", "high", f"Server accepts {name}", url, f"{name} handshake succeeded",
                                  "Disable TLS 1.0 and 1.1; allow TLS 1.2 and 1.3 only (PCI DSS 4.0, req. 4.2.1).",
                                  "Old TLS versions are accepted.", "Downgrade attacks on payment traffic."))
            except Exception:
                pass

    try:
        r = httpx.get(url, timeout=10, follow_redirects=True, verify=True)
        h = {k.lower(): v for k, v in r.headers.items()}
        for name, (sev, title, fix) in HEADERS.items():
            if name not in h and not (name == "x-frame-options" and "frame-ancestors" in h.get("content-security-policy", "")):
                if name == "strict-transport-security" and u.scheme != "https":
                    continue
                out.append(_f(f"WEB-H-{name[:8].upper()}", sev, title, url, f"{name}: (missing)", fix))
        if "server" in h and any(c.isdigit() for c in h["server"]):
            out.append(_f("WEB-005", "low", "Server version disclosed", url, f"Server: {h['server']}", "Hide version numbers in the Server header."))
        if "x-powered-by" in h:
            out.append(_f("WEB-006", "low", "Technology disclosed in X-Powered-By", url, f"X-Powered-By: {h['x-powered-by']}", "Remove the X-Powered-By header."))
        for c in r.headers.get_list("set-cookie"):
            lc = c.lower()
            if "secure" not in lc or "httponly" not in lc:
                out.append(_f("WEB-007", "medium", "Cookie without Secure/HttpOnly", url, c.split(";")[0][:60] + "; ...",
                              "Set Secure, HttpOnly and SameSite on session cookies."))
        o = httpx.options(url, timeout=10, headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "POST"})
        acao = o.headers.get("access-control-allow-origin", "")
        if acao in ("*", "https://evil.example"):
            out.append(_f("WEB-008", "high" if o.headers.get("access-control-allow-credentials") == "true" else "medium",
                          "API allows cross-origin calls from any site", url, f"Access-Control-Allow-Origin: {acao}",
                          "Allow only the bank's own front-end origins.", "Any website can call this API.", "Customer data read cross-site."))
    except Exception as e:
        out.append(_f("WEB-010", "low", "Could not fetch the URL", url, str(e)[:200], "Check reachability from the scanner host."))
    return out
