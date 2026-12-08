"""Fictional scan result used for demos, tests and your sample report. No network needed."""
from __future__ import annotations

from datetime import datetime, timezone

from . import kb, scoring
from .models import ScanResult


def demo_result(previous: bool = False) -> ScanResult:
    r = ScanResult(domain="sunrise-primary.example.ug", client="Sunrise Primary School (DEMO DATA)",
                   authorized=True, started_at=datetime.now(timezone.utc).isoformat())
    f = [
        kb.make("DNS-DMARC-MISSING", evidence="No v=DMARC1 TXT record at _dmarc.sunrise-primary.example.ug.", subject="dmarc", apex="sunrise-primary.example.ug"),
        kb.make("DNS-SPF-MISSING", evidence="No v=spf1 TXT record.", subject="spf", apex="sunrise-primary.example.ug"),
        kb.make("EXP-FILE", evidence="GET /backup.zip returned readable content (contents not stored).", subject="/backup.zip",
                severity="High", title="A website backup archive is publicly downloadable",
                what="A backup.zip file can be downloaded by anyone. Website backups usually include configuration files with passwords.",
                impact="Attackers get your source code and likely your database password in one download.",
                fix_extra="Store backups outside the public web folder and change the passwords that were in them."),
        kb.make("SSL-EXPIRING", evidence="Certificate expires in 12 days.", subject="cert", severity="High", days=12, expiry="19 Dec 2026"),
        kb.make("VULN-LIB-OLD", evidence="jquery 1.12.4 < 3.5.0", subject="jquery", name="jquery", version="1.12.4",
                detail="cross-site scripting flaws, e.g. CVE-2020-11022", fixed="3.7.1 or newer"),
        kb.make("COOKIE-FLAGS", evidence="PHPSESSID lacks Secure, HttpOnly", subject="cookies", severity="Medium",
                names="PHPSESSID", problems="Secure, HttpOnly, SameSite"),
        kb.make("HDR-HSTS", evidence="Strict-Transport-Security header not sent.", subject="hsts", severity="Medium"),
        kb.make("HDR-CSP", evidence="Content-Security-Policy header not sent.", subject="csp"),
        kb.make("HDR-MINOR", evidence="Missing: Referrer-Policy, Permissions-Policy", subject="minor", names="Referrer-Policy, Permissions-Policy"),
        kb.make("HDR-VERSION-LEAK", evidence="Apache/2.4.29 (Ubuntu); PHP/7.2.34", subject="versions", names="Apache/2.4.29, PHP/7.2.34"),
        kb.make("TECH-EOL", evidence="PHP 7.2.34; support ended 2020-11-30.", subject="php", name="PHP", version="7.2.34", eol="30 Nov 2020"),
    ]
    if previous:
        f = [x for x in f if x.id not in ("DNS-SPF-MISSING",)] + [
            kb.make("PORT-EXPOSED", evidence="TCP connect succeeded.", subject="3306", severity="Critical", service="MySQL database", port=3306,
                    why="A MySQL database server is directly reachable from the internet.",
                    impact="Attackers can try passwords on your database.", fix_extra="Bind MySQL to localhost.")]
    r.findings = scoring.sort_findings(f)
    r.passed = ["Website security certificate is installed and trusted.", "Visitors using http:// are redirected to the secure https:// version.",
                "Domain uses 2 name servers (no single point of failure)."]
    r.checks = [{"name": "Website encryption (SSL/TLS certificate)", "status": "done", "note": ""},
                {"name": "Website security headers and cookies", "status": "done", "note": ""},
                {"name": "Email protection and DNS settings", "status": "done", "note": ""},
                {"name": "Exposed services (port check)", "status": "done", "note": ""},
                {"name": "Exposed sensitive files and admin pages", "status": "done", "note": ""}]
    r.tech = {"Web server": "Apache/2.4.29 (Ubuntu)", "CMS": "WordPress 5.8", "Email provider": "Google Workspace"}
    r.score, r.rating, _ = scoring.compute(r.findings)
    r.finished_at = datetime.now(timezone.utc).isoformat()
    return r
