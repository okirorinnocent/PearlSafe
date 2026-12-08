"""Turn whatever the user typed into a safe, validated scan target."""
from __future__ import annotations

import ipaddress
import re
import socket

HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")

# Common two-part public suffixes in East Africa and a few others. Good enough for the MVP;
# swap for the `tldextract` package later if you need full accuracy.
TWO_PART_SUFFIXES = {
    "co.ug", "ac.ug", "or.ug", "go.ug", "ne.ug", "sc.ug", "org.ug", "com.ug",
    "co.ke", "or.ke", "ac.ke", "go.ke", "co.tz", "ac.tz", "or.tz", "go.tz",
    "co.rw", "ac.rw", "org.rw", "gov.rw", "co.za", "org.za", "ac.za",
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.ng", "org.ng", "edu.ng",
}


def split_target(raw: str):
    """'https://WWW.School.ac.ug:8443/path' -> ('www.school.ac.ug', 8443)"""
    s = (raw or "").strip().lower()
    s = re.sub(r"^[a-z][a-z0-9+.-]*://", "", s)
    s = re.split(r"[/?#]", s, maxsplit=1)[0]
    s = s.rsplit("@", 1)[-1]
    port = None
    if s.count(":") == 1:
        s, p = s.split(":")
        if not p.isdigit() or not (0 < int(p) < 65536):
            raise ValueError("Invalid port number.")
        port = int(p)
    s = s.strip(".")
    return s, port


def apex_domain(host: str) -> str:
    """www.school.ac.ug -> school.ac.ug ; mail.example.com -> example.com"""
    parts = host.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in TWO_PART_SUFFIXES:
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return host


def is_public_ip(ip: str) -> bool:
    a = ipaddress.ip_address(ip)
    return not (a.is_private or a.is_loopback or a.is_link_local or a.is_reserved
                or a.is_multicast or a.is_unspecified)


def resolve(host: str) -> list:
    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    seen, out = set(), []
    for info in infos:
        ip = info[4][0]
        if ip not in seen:
            seen.add(ip)
            out.append(ip)
    return out


def validate_target(raw: str, lab: bool = False):
    """Return (host, port, ips). Refuses private/internal targets unless lab=True."""
    host, port = split_target(raw)
    if not host:
        raise ValueError("Please enter a domain such as example.co.ug")
    is_ip = False
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        pass
    if not is_ip and host != "localhost" and not HOST_RE.match(host):
        raise ValueError(f"'{host}' does not look like a valid domain name.")
    try:
        ips = resolve(host)
    except socket.gaierror:
        raise ValueError(f"The domain '{host}' does not resolve. Check the spelling.")
    if not lab:
        if is_ip:
            raise ValueError("Scan domains, not raw IP addresses (use --lab only for your own lab machines).")
        bad = [ip for ip in ips if not is_public_ip(ip)]
        if bad:
            raise ValueError(f"{host} resolves to a private/internal address ({bad[0]}). "
                             "Refusing to scan. Use --lab only for machines you own.")
    return host, port, ips
