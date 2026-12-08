"""Check 5 (ACTIVE): which risky services are reachable from the internet.

Plain TCP connect on a short, fixed list. No banner exploitation, no brute force.
Only runs with written authorization. Skipped behind a CDN, because the result would
describe the CDN's servers, not the client's.
"""
from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor

from .. import kb

# port: (service, severity, why, impact, fix_extra)
RISKY = {
    21: ("FTP file transfer", "High",
         "The old FTP file-transfer service is open to the internet. FTP sends usernames and passwords without encryption.",
         "Criminals can read FTP passwords on the network or guess them, then upload malware to your website or download your files.",
         "Switch to SFTP (secure) and disable plain FTP."),
    22: ("SSH remote login", "Low",
         "Remote administration (SSH) is reachable from the internet. This is common and fine if protected, but attackers constantly try to guess passwords on it.",
         "If a weak password is used, an attacker gets full control of the server.",
         "Use SSH keys instead of passwords, disable root login, and consider restricting access to your own IP."),
    23: ("Telnet remote login", "Critical",
         "Telnet, a very old remote-login service with no encryption, is open to the internet.",
         "Anyone can try to log in and everything typed (including the password) can be read in transit.",
         "Disable Telnet completely and use SSH."),
    139: ("Windows file sharing (NetBIOS)", "High",
          "Windows file-sharing ports are open to the internet.",
          "These services are heavily attacked, including by ransomware spreading automatically.",
          "Block Windows file sharing at the firewall; never expose it to the internet."),
    445: ("Windows file sharing (SMB)", "Critical",
          "Windows file sharing (SMB) is open to the internet.",
          "This is the main route used by ransomware worms. A single unpatched machine can lead to all files being encrypted.",
          "Block SMB at the firewall immediately and make sure Windows updates are installed."),
    1433: ("Microsoft SQL Server database", "Critical",
           "A database server is directly reachable from the internet.",
           "Attackers can try passwords on your database and, if successful, copy or delete all customer records.",
           "Databases should only be reachable from your own web server, never from the public internet."),
    3306: ("MySQL database", "Critical",
           "A MySQL database server is directly reachable from the internet.",
           "Attackers can try passwords on your database and, if successful, copy or delete all customer records.",
           "Bind MySQL to localhost or a private network and use a firewall rule so only your web server can connect."),
    3389: ("Remote Desktop (RDP)", "Critical",
           "Windows Remote Desktop is reachable from the internet.",
           "RDP is the number one way ransomware criminals get into small organisations, usually by guessing or buying a password.",
           "Put RDP behind a VPN, enable multi-factor authentication, and block port 3389 publicly."),
    5432: ("PostgreSQL database", "Critical",
           "A PostgreSQL database is directly reachable from the internet.",
           "Attackers can try passwords on your database and, if successful, copy or delete all customer records.",
           "Allow connections only from your application server (pg_hba.conf plus firewall)."),
    5900: ("VNC remote screen", "Critical",
           "VNC remote screen sharing is open to the internet.",
           "It often has weak or no passwords and gives full control of the computer.",
           "Disable VNC or put it behind a VPN."),
    6379: ("Redis data store", "Critical",
           "A Redis database is open to the internet. Redis often has no password by default.",
           "Attackers can read, wipe or even take over the server through an exposed Redis.",
           "Bind Redis to localhost, set a password, and block the port."),
    9200: ("Elasticsearch", "Critical",
           "An Elasticsearch search database is open to the internet.",
           "Many data leaks come from exposed Elasticsearch servers that anyone could read.",
           "Block the port publicly and require authentication."),
    10000: ("Webmin admin panel", "High",
            "The Webmin server administration panel is reachable from the internet.",
            "A single weak password or software flaw gives full control of the server.",
            "Restrict it to your IP address or a VPN."),
    11211: ("Memcached", "High",
            "Memcached, an internal speed-up service, is open to the internet.",
            "Attackers can read cached data and abuse the server in attacks on others.",
            "Bind it to localhost and block the port."),
    27017: ("MongoDB database", "Critical",
            "A MongoDB database is directly reachable from the internet.",
            "Many public data leaks come from MongoDB databases that were left open.",
            "Bind MongoDB to a private interface and enable authentication."),
    2082: ("cPanel (unencrypted)", "Medium",
           "The cPanel hosting control panel is reachable over an unencrypted connection.",
           "Passwords typed into this page can be read by others on the network.",
           "Use only the https cPanel address (port 2083) and enforce HTTPS."),
    2083: ("cPanel login", "Low",
           "The cPanel hosting control panel login is reachable from the internet. This is normal on shared hosting.",
           "A weak or reused password lets an attacker control your entire website and email.",
           "Use a long unique password and turn on two-factor authentication in cPanel."),
    2087: ("WHM server panel", "Medium",
           "The WHM server-administration panel is reachable from the internet.",
           "A weak password gives control over every website on the server.",
           "Restrict WHM to trusted IP addresses and enable two-factor authentication."),
}
CDN_HEADERS = {"cf-ray", "x-sucuri-id", "x-akamai-transformed", "x-cdn", "x-amz-cf-id"}


def _probe(ip, port, timeout):
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return port
    except OSError:
        return None


def run(ctx, ports=None):
    ports = ports or RISKY
    ip = ctx.ip_override or (ctx.ips[0] if ctx.ips else None)
    if not ip:
        raise RuntimeError("No IP address to check.")
    hdr_keys = {k.lower() for k in (ctx.homepage or {}).get("headers", {})}
    server = ((ctx.homepage or {}).get("headers", {}).get("Server", "") or "").lower()
    if not ctx.ip_override and (hdr_keys & CDN_HEADERS or "cloudflare" in server):
        raise RuntimeError("Site is behind a CDN/firewall (e.g. Cloudflare): port results would describe the CDN, "
                           "not the client's server. Re-run with the origin server IP (--ip) if the client provides it.")
    with ThreadPoolExecutor(max_workers=10) as ex:
        results = list(ex.map(lambda p: _probe(ip, p, min(ctx.timeout, 3.0)), sorted(ports)))
    open_ports = [p for p in results if p]
    ctx.tech["Risky ports open"] = ", ".join(str(p) for p in open_ports) if open_ports else "None found"
    findings = []
    for p in open_ports:
        service, sev, why, impact, extra = ports[p]
        findings.append(kb.make("PORT-EXPOSED", evidence=f"TCP connect to {ip}:{p} succeeded.", subject=str(p),
                                severity=sev, service=service, port=p, why=why, impact=impact, fix_extra=extra,
                                confidence="Confirmed"))
    if not open_ports:
        ctx.passed.append("No risky services (databases, remote desktop, file sharing, Telnet) are reachable from the internet.")
    return findings
