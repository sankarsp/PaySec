"""Where live checks may connect.

Public internet addresses are allowed. Private, loopback, link-local (cloud metadata) and other special addresses
are refused, unless the administrator lists them in PAYSEC_LIVE_ALLOW, e.g. "10.20.0.0/16,192.168.5.10".
The name is resolved once and the connection goes to that exact address, so a name that changes its answer between
the check and the connection can't get through. Redirects are checked the same way.
"""
from __future__ import annotations

import ipaddress
import os
import socket
from urllib.parse import urlsplit

NAT64 = ipaddress.ip_network("64:ff9b::/96")


class Blocked(ValueError):
    pass


def allowed_networks():
    return [ipaddress.ip_network(x.strip(), strict=False) for x in os.environ.get("PAYSEC_LIVE_ALLOW", "").split(",") if x.strip()]


def _plain(ip):
    """The IPv4 address hidden inside an IPv6 one, if there is one."""
    if ip.version == 6:
        if ip.ipv4_mapped:
            return ip.ipv4_mapped
        if ip.sixtofour:
            return ip.sixtofour
        if ip.teredo:
            return ip.teredo[1]
        if ip in NAT64:
            return ipaddress.ip_address(int(ip) & 0xFFFFFFFF)
    return ip


def is_allowed(address: str) -> bool:
    ip = _plain(ipaddress.ip_address(address.split("%")[0]))
    if any(ip.version == n.version and ip in n for n in allowed_networks()):
        return True
    return ip.is_global and not ip.is_multicast and not ip.is_reserved


def resolve(url: str) -> tuple[str, int, str]:
    """(host, port, address to connect to), or Blocked. Every address the name has must be allowed."""
    u = urlsplit(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise Blocked("Enter a full URL starting with https://")
    if u.username or u.password:
        raise Blocked("Remove the user name and password from the URL.")
    try:
        port = u.port or (443 if u.scheme == "https" else 80)
    except ValueError:
        raise Blocked("The port in the URL isn't valid.")
    try:
        found = list(dict.fromkeys(a[4][0] for a in socket.getaddrinfo(u.hostname, port, type=socket.SOCK_STREAM)))
    except (OSError, UnicodeError):
        raise Blocked(f"Could not find the address of {u.hostname}.")
    if not found or not all(is_allowed(a) for a in found):
        raise Blocked(f"{u.hostname} is an internal or restricted address. An administrator can allow internal networks "
                      "for live checks with PAYSEC_LIVE_ALLOW on the server.")
    return u.hostname, port, sorted(found, key=lambda a: ":" in a)[0]  # IPv4 first
