"""Network scan results from tools the bank already owns: Nessus (.nessus) and Nmap (-oX, .xml).

PaySec does not scan networks itself. It reads the results file, turns each problem into a finding and puts it through the
same deadlines and sign-off as everything else. The file is read and then dropped: a Nessus file can hold scan log-in details.
"""
from __future__ import annotations

import hashlib
import io
import re
import xml.etree.ElementTree as ET

from .scanners.base import Finding

MAX_MB = 100
MAX_FINDINGS = 5000
NESSUS_SEV = {"1": "low", "2": "medium", "3": "high", "4": "critical"}  # 0 is information only

# Open ports that are a problem on their own in a payments network. Nmap lists ports; it does not judge them.
CLEAR, EASY, DATA, REMOTE = ("traffic is not encrypted", "anyone who can reach it can use it", "a database answers directly", "remote control or file sharing is open")
PORTS = {
    21: ("FTP", "medium", CLEAR), 23: ("Telnet", "high", CLEAR), 69: ("TFTP", "high", EASY), 111: ("RPC port mapper", "low", REMOTE), 139: ("Windows file sharing", "medium", REMOTE),
    161: ("SNMP", "medium", CLEAR), 389: ("LDAP without encryption", "medium", CLEAR), 445: ("Windows file sharing (SMB)", "medium", REMOTE), 512: ("rexec", "high", CLEAR),
    513: ("rlogin", "high", CLEAR), 514: ("rsh", "high", CLEAR), 1433: ("SQL Server", "medium", DATA), 1521: ("Oracle database", "medium", DATA), 2049: ("NFS file sharing", "medium", REMOTE),
    2375: ("Docker control without sign-in", "critical", EASY), 2379: ("etcd", "high", DATA), 3306: ("MySQL", "medium", DATA), 3389: ("Remote Desktop", "medium", REMOTE),
    5432: ("PostgreSQL", "medium", DATA), 5900: ("VNC remote control", "medium", REMOTE), 6000: ("X11", "high", EASY), 6379: ("Redis", "high", DATA), 9200: ("Elasticsearch", "high", DATA),
    11211: ("Memcached", "high", EASY), 27017: ("MongoDB", "high", DATA),
}
UDP_ONLY = {69, 161}
PORT_FIX = {
    CLEAR: "Turn it off and use the encrypted version (SSH, SFTP, LDAPS, SNMP v3). If it must stay, limit it to named addresses on a firewall.",
    EASY: "Turn it off, or require sign-in and limit it to named addresses on a firewall.",
    DATA: "Allow only the application servers to reach it. Check that sign-in and encryption are on.",
    REMOTE: "Allow it only from the admin network or a jump host, with two-factor sign-in.",
}


class BadFile(ValueError):
    pass


def _finding(tool, rule, sev, title, host, name, ports, evidence, fix, meaning, impact, cwe="", **extra) -> Finding:
    where = host + (f" ({name})" if name and name != host else "") + (f" · {', '.join(ports[:12])}" + (" …" if len(ports) > 12 else "") if ports else "")
    f = Finding(f"NET-{tool}-{rule}"[:80], "On-prem", sev, title[:390], where[:990], 0, evidence[:1500], fix, meaning, impact, "Network", cwe[:40],
                extra={"engine": tool, "host": host, "ports": ports[:200], **extra}).finalise()
    f.fingerprint = hashlib.sha256(f"network|{tool}|{rule}|{host}".encode()).hexdigest()[:24]  # the same problem on the same machine, whatever the output says
    f.code_hash = f.fingerprint[:16]
    return f


def _text(el, tag, limit=1200) -> str:
    return re.sub(r"[ \t]*\n[ \t]*", "\n", (el.findtext(tag) or "").strip())[:limit]


def _nessus_host(h) -> tuple[str, list[Finding], int]:
    tags = {t.get("name"): (t.text or "") for t in h.iter("tag")}
    host, name, info, by_plugin = tags.get("host-ip") or h.get("name") or "unknown", tags.get("host-fqdn") or tags.get("netbios-name") or h.get("name") or "", 0, {}
    for it in h.iter("ReportItem"):
        sev = NESSUS_SEV.get(it.get("severity", "0"))
        if not sev:
            info += 1
            continue
        by_plugin.setdefault((it.get("pluginID", "0"), sev), []).append(it)
    out = []
    for (pid, sev), items in by_plugin.items():
        it = items[0]
        ports = list(dict.fromkeys(f"{x.get('port')}/{x.get('protocol')}" for x in items if x.get("port") not in (None, "0")))
        cves = list(dict.fromkeys(c.text for x in items for c in x.findall("cve") if c.text))
        cwe = it.findtext("cwe") or ""
        score = it.findtext("cvss3_base_score") or it.findtext("cvss_base_score") or ""
        evidence = "\n".join(x for x in (", ".join(cves[:12]), _text(it, "plugin_output", 900)) if x) or _text(it, "synopsis")
        out.append(_finding("nessus", pid, sev, it.get("pluginName") or f"Nessus check {pid}", host, name, ports, evidence, _text(it, "solution") or "See the vendor's guidance.",
                            _text(it, "synopsis") or _text(it, "description"), _text(it, "description", 600), f"CWE-{cwe}" if cwe.isdigit() else "", cves=cves[:50], cvss=score))
    return host, out, info


def _nmap_host(h) -> tuple[str, list[Finding], int]:
    st = h.find("status")
    addr = next((a.get("addr") for a in h.findall("address") if a.get("addrtype") in ("ipv4", "ipv6")), None)
    if addr is None or (st is not None and st.get("state") != "up"):
        return "", [], 0
    hn = h.find("hostnames/hostname")
    name, out, other = hn.get("name") if hn is not None else "", [], 0
    for p in h.findall("ports/port"):
        if p.find("state") is None or p.find("state").get("state") != "open":  # "open|filtered" means Nmap could not tell
            continue
        port, proto, svc = int(p.get("portid")), p.get("protocol"), p.find("service")
        seen = " ".join(x for x in ((svc.get(k) or "") for k in ("name", "product", "version")) if x) if svc is not None else ""
        known = PORTS.get(port) if (proto == "udp") == (port in UDP_ONLY) else None
        if not known and svc is not None and svc.get("name") == "telnet":
            known = PORTS[23]
        if known:
            what, sev, why = known
            out.append(_finding("nmap", f"{proto}-{port}", sev, f"{what} is reachable on the network", addr, name, [f"{port}/{proto}"], f"{port}/{proto} open. {seen}".strip(), PORT_FIX[why],
                                f"Port {port} ({what}) answered from the place the scan was run: {why}.", "An attacker who gets onto the network has an easier way to the payment systems."))
        else:
            other += 1
        out += _nmap_scripts(p, addr, name, [f"{port}/{proto}"])
    out += _nmap_scripts(h.find("hostscript"), addr, name, [])
    return addr, out, other


def _nmap_scripts(el, addr, name, ports) -> list[Finding]:
    """Nmap scripts that say in their own output that the machine is vulnerable."""
    out = []
    for s in el.findall("script") if el is not None else []:
        text = s.get("output") or ""
        if re.search(r"State:\s*(LIKELY\s+)?VULNERABLE", text):
            cves = list(dict.fromkeys(re.findall(r"CVE-\d{4}-\d{4,}", text)))
            title = next((x.strip() for x in text.splitlines() if x.strip() and "VULNERABLE" not in x), s.get("id"))
            out.append(_finding("nmap", s.get("id", "script"), "high", title, addr, name, ports, "\n".join([", ".join(cves)] * bool(cves) + [text.strip()[:900]]),
                                "Install the vendor's update, then scan again." + (f" Look up {cves[0]}." if cves else ""), "An Nmap script reported this machine as vulnerable.",
                                "Published weaknesses often have ready-made attacks.", cves=cves))
    return out


def read(data: bytes) -> dict:
    """{tool, hosts, findings, info}. Raises BadFile with a message a person can act on."""
    head = data[:4000]
    if b"\x00" in head or not data.lstrip(b"\xef\xbb\xbf \r\n\t").startswith(b"<"):
        raise BadFile("This isn't a Nessus or Nmap XML file. Export from Nessus as .nessus, or run Nmap with -oX results.xml.")
    if b"<!ENTITY" in data.upper():  # real results never have these; they can be used to overload a reader
        raise BadFile("This file has XML entities, which real Nessus and Nmap results never have. It was not read.")
    tool = "nessus" if b"<NessusClientData_v2" in head else "nmap" if b"<nmaprun" in head else None
    if not tool:
        raise BadFile("This isn't a Nessus or Nmap results file. Export from Nessus as .nessus (version 2), or run Nmap with -oX results.xml.")
    tag, fn = ("ReportHost", _nessus_host) if tool == "nessus" else ("host", _nmap_host)
    hosts, found, info, seen = [], [], 0, {}
    try:
        for _, el in ET.iterparse(io.BytesIO(data), events=("end",)):
            if el.tag != tag:
                continue
            host, fs, n = fn(el)
            el.clear()
            if host:
                hosts.append(host)
            info += n
            for f in fs:
                if f.fingerprint not in seen:
                    seen[f.fingerprint] = f
                    found.append(f)
            if len(found) > MAX_FINDINGS:
                raise BadFile(f"This file has more than {MAX_FINDINGS:,} problems. Split it by network or application and import each part.")
    except (ET.ParseError, ValueError, AttributeError, TypeError) as e:
        if isinstance(e, BadFile):
            raise
        raise BadFile("The file is damaged or incomplete, so nothing was imported. Export it again.")
    if not hosts:
        raise BadFile("No machines that answered were found in this file, so there is nothing to import.")
    return {"tool": tool, "hosts": list(dict.fromkeys(hosts)), "findings": found, "info": info}
