"""Live HTTPS and API checks against a URL the client is authorised to test.

Non-intrusive only: one TLS handshake per protocol version, and a GET / OPTIONS request.
No payloads, fuzzing or login attempts.
"""
from __future__ import annotations

import gzip
import re
import socket
import ssl
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from urllib.parse import urljoin, urlparse

from .. import netguard
from .base import Finding

HEADERS = {
    "strict-transport-security": ("medium", "HSTS header missing", "Add Strict-Transport-Security: max-age=31536000; includeSubDomains.", "A visitor on a shared network can be moved to an unencrypted copy of the site."),
    "content-security-policy": ("medium", "Content-Security-Policy header missing", "Add a Content-Security-Policy that limits script sources.", "If a harmful script gets into a page, nothing stops it reading what the customer types."),
    "x-content-type-options": ("low", "X-Content-Type-Options header missing", "Add X-Content-Type-Options: nosniff.", "A browser may run an uploaded file as a script."),
    "x-frame-options": ("medium", "Clickjacking protection missing", "Add X-Frame-Options: DENY or CSP frame-ancestors 'none'.", "Another site can hide this page inside its own and trick a customer into pressing a button."),
}


def _f(rule, sev, title, url, detail, fix, meaning="", impact=""):
    return Finding(rule, "HTTPS", sev, title, url, 0, detail, fix, meaning, impact, urlparse(url).hostname or url).finalise()


def _tls_version_accepted(host, port, version, address) -> bool:
    try:
        ctx = trusted()
        ctx.minimum_version = version
        ctx.maximum_version = version
        with socket.create_connection((address, port), timeout=6) as s, ctx.wrap_socket(s, server_hostname=host):
            return True
    except ssl.SSLCertVerificationError:
        return True  # it got as far as sending a certificate, so the server did accept this version
    except Exception:
        return False


def _request(method: str, url: str, headers: dict | None = None):
    """One request, to the exact address that was checked. The certificate is still verified against the site's name."""
    import httpx
    host, port, address = netguard.resolve(url)
    u = httpx.URL(url)
    with httpx.Client(timeout=10, verify=trusted(), trust_env=False, follow_redirects=False) as c:
        r = c.request(method, u.copy_with(host=address), headers={**(headers or {}), "Host": u.netloc.decode()},
                      extensions={"sni_hostname": host})
    r.extensions["paysec_url"] = url
    return r


def trusted() -> ssl.SSLContext:
    """The computer's own trusted issuers plus the public list that ships with PaySec.
    Python on a Mac often has no list at all, and then every site looks untrusted."""
    import certifi
    ctx = ssl.create_default_context()
    ctx.load_verify_locations(certifi.where())
    return ctx


@lru_cache(maxsize=1)
def _always_https() -> frozenset:
    """Sites browsers open only over HTTPS even if the site doesn't ask. Built by tools/build_hsts_list.py."""
    with gzip.open(Path(__file__).parent / "hsts-preload.txt.gz", "rt", encoding="utf-8") as fh:
        return frozenset(x.strip() for x in fh if not x.startswith("#"))


def on_browser_list(host: str) -> bool:
    host, names = host.lower().rstrip("."), _always_https()
    parts = host.split(".")
    return host in names or any("." + ".".join(parts[i:]) in names for i in range(len(parts)))


SIGN_IN_COOKIE = re.compile(r"sess|auth|token|jwt|login|remember|(^|[_.-])sid$", re.I)
READ_BY_PAGE = re.compile(r"csrf|xsrf", re.I)  # the page's own script has to read these, so HttpOnly would break them


def _cookies(headers: list[str], url: str) -> list[Finding]:
    """One finding for sign-in cookies and one for the rest, naming each cookie and what it lacks."""
    weak = {True: [], False: []}
    for c in headers:
        first, *flags = [x.strip() for x in c.split(";")]
        name, flags = first.split("=")[0].strip()[:60], {x.split("=")[0].lower() for x in flags}
        missing = [n for n in ("Secure", "HttpOnly") if n.lower() not in flags and not (n == "HttpOnly" and READ_BY_PAGE.search(name))]
        if missing:
            weak[bool(SIGN_IN_COOKIE.search(name)) and not READ_BY_PAGE.search(name)].append(f"{name}: no {' or '.join(missing)}")
    fix = "Add Secure, HttpOnly and SameSite to these cookies."
    out = []
    if weak[True]:
        out.append(_f("WEB-007", "medium", "Cookie that looks like a sign-in cookie lacks protection", url, "\n".join(dict.fromkeys(weak[True])), fix,
                      "Judged by the cookie's name. Check what it is used for.", "If it is a sign-in cookie, a customer's session could be stolen and used."))
    if weak[False]:
        out.append(_f("WEB-012", "low", "Cookies without Secure or HttpOnly", url, "\n".join(dict.fromkeys(weak[False])), fix,
                      "Nothing in the names suggests they are used for sign-in. Check, because names can mislead.", "Usually small, for example language or visitor tracking. Larger if one is used for sign-in."))
    return out


class NotReached(Exception):
    pass


NOT_REACHED = {"WEB-009", "WEB-010"}
# What the live check covers, in plain words. Shown with every result, so "0 findings" is never read as "the site is safe".
CHECKED = ["Encryption and certificate", "Security headers", "Cookies", "Access from other websites (CORS)", "Software versions shown to visitors"]
NOT_CHECKED = ["Other pages and links", "Forms and search boxes", "Sign-in and anything behind it", "SQL injection and cross-site scripting", "One customer opening another's data"]


def coverage(url: str, findings=()) -> dict:
    done = CHECKED[:1] if any(f.rule_id == "WEB-003" for f in findings) else CHECKED  # stops at a bad certificate
    return {"page": url, "checked": done, "not_checked": [c for c in CHECKED if c not in done] + NOT_CHECKED}


def scan_url(url: str) -> list[Finding]:
    out: list[Finding] = []
    u = urlparse(url if "://" in url else "https://" + url)
    host, port, address = netguard.resolve(u.geturl())  # raises Blocked for internal addresses

    if u.scheme != "https":
        out.append(_f("WEB-001", "high", "Service offered over plain HTTP", url, "scheme=http",
                      "Serve only over HTTPS and redirect HTTP to HTTPS.", "Traffic is not encrypted.", "Credentials and payment data readable in transit."))
    else:
        # Certificate
        try:
            ctx = trusted()
            with socket.create_connection((address, port), timeout=8) as s, ctx.wrap_socket(s, server_hostname=host) as ss:
                cert = ss.getpeercert()
                proto = ss.version()
            exp = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days = (exp - datetime.now(timezone.utc)).days
            if days < 30:
                out.append(_f("WEB-002", "high" if days < 7 else "medium", f"TLS certificate expires in {days} days", url,
                              f"notAfter={cert['notAfter']}", "Renew the certificate and automate renewal.", impact="When it expires, customers see a warning and payments stop."))
        except ssl.SSLCertVerificationError as e:
            out.append(_f("WEB-003", "high", "TLS certificate not trusted", url, str(e)[:200],
                          "Install a certificate from a trusted CA with the full chain.", "Clients can't verify the server.", "Users trained to click through warnings; interception."))
            return out
        except Exception as e:
            out.append(_f("WEB-009", "low", "Could not complete TLS handshake", url, str(e)[:200], "Check the host and port are reachable from the scanner."))
            return out
        for ver, name in ((ssl.TLSVersion.TLSv1, "TLS 1.0"), (ssl.TLSVersion.TLSv1_1, "TLS 1.1")):
            try:
                if _tls_version_accepted(host, port, ver, address):
                    out.append(_f("WEB-004", "high", f"Server accepts {name}", url, f"{name} handshake succeeded",
                                  "Disable TLS 1.0 and 1.1; allow TLS 1.2 and 1.3 only (PCI DSS 4.0, req. 4.2.1).",
                                  "Old TLS versions are accepted.", "Downgrade attacks on payment traffic."))
            except Exception:
                pass

    try:
        r = _request("GET", url)
        for _ in range(5):  # follow redirects one at a time, checking where each one goes
            if not r.is_redirect or not r.headers.get("location"):
                break
            r = _request("GET", urljoin(str(r.extensions["paysec_url"]), r.headers["location"]))
        h = {k.lower(): v for k, v in r.headers.items()}
        for name, (sev, title, fix, impact) in HEADERS.items():
            if name not in h and not (name == "x-frame-options" and "frame-ancestors" in h.get("content-security-policy", "")):
                if name == "strict-transport-security" and u.scheme != "https":
                    continue
                evidence, meaning = f"{name}: (missing)", ""
                if name == "strict-transport-security" and on_browser_list(urlparse(str(r.extensions["paysec_url"])).hostname or ""):
                    sev, meaning = "low", "This site is on the list built into Chrome and other browsers, so they open it over HTTPS anyway. Other programs don't use the list."
                if name == "content-security-policy" and (watch := h.get("content-security-policy-report-only")):
                    sev, title, evidence = "low", "Content-Security-Policy only reports, it does not block", f"content-security-policy-report-only: {watch[:160]}"
                    meaning, fix = "A policy is being tried out. Browsers report what breaks it, but still allow it.", "When the reports are clean, send the same policy as Content-Security-Policy so that it blocks."
                out.append(_f(f"WEB-H-{name[:8].upper()}", sev, title, url, evidence, fix, meaning, impact))
        if "server" in h and any(c.isdigit() for c in h["server"]):
            out.append(_f("WEB-005", "low", "Server version disclosed", url, f"Server: {h['server']}", "Hide version numbers in the Server header.", impact="Attackers can look up known weaknesses for that exact version."))
        if "x-powered-by" in h:
            out.append(_f("WEB-006", "low", "Technology disclosed in X-Powered-By", url, f"X-Powered-By: {h['x-powered-by']}", "Remove the X-Powered-By header.", impact="Attackers learn which technology to aim at."))
        out += _cookies(r.headers.get_list("set-cookie"), url)
        o = _request("OPTIONS", url, headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "POST"})
        acao = o.headers.get("access-control-allow-origin", "")
        if acao in ("*", "https://evil.example"):
            out.append(_f("WEB-008", "high" if o.headers.get("access-control-allow-credentials") == "true" else "medium",
                          "API allows cross-origin calls from any site", url, f"Access-Control-Allow-Origin: {acao}",
                          "Allow only the bank's own front-end origins.", "Any website can call this API.", "Customer data read cross-site."))
    except netguard.Blocked as e:
        out.append(_f("WEB-011", "low", "Redirect to an internal or restricted address, not followed", url, str(e)[:200],
                      "Check why this site sends visitors there. The checks after the redirect were not run."))
    except Exception as e:
        out.append(_f("WEB-010", "low", "Could not fetch the URL", url, str(e)[:200], "Check reachability from the scanner host."))
    return out
