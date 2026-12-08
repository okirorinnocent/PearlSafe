"""Check 6 (ACTIVE): well-known sensitive files that should never be public.

Safety rules baked in:
  * ~20 GET requests total, 0.3s apart, first 2 KB only, nothing is saved or logged.
  * A finding needs a CONTENT match (e.g. '.git/HEAD' must start with 'ref:'), never just HTTP 200,
    so custom 404 pages cannot create false alarms.
  * Evidence never contains the secret itself.
"""
from __future__ import annotations

import re
import time

from .. import kb

ENV_LINE = re.compile(r"^[A-Z][A-Z0-9_]{2,}\s*=", re.M)


def _is_env(b: bytes, ctype: str):
    t = b.decode("utf-8", "replace")
    return "html" not in ctype and not t.lstrip().startswith("<") and len(ENV_LINE.findall(t)) >= 2


def _starts(prefix: bytes):
    return lambda b, c: b.startswith(prefix)


def _contains(*needles):
    return lambda b, c: any(n.lower() in b.decode("utf-8", "replace").lower() for n in needles)


def _sqlish(b, c):
    t = b.decode("utf-8", "replace").lower()
    return "html" not in c and any(k in t for k in ("create table", "insert into", "mysqldump", "pg_dump"))


# path, validator, severity, title, what, impact, fix_extra
CHECKS = [
    ("/.env", _is_env, "Critical", "A secrets file (.env) is publicly readable",
     "Your website's .env file can be downloaded by anyone. These files normally hold database passwords, email passwords and payment/API keys.",
     "A criminal can log into your database or email and take over the system without hacking anything.",
     "Rotate every key and password that was in the file (database, email, payment gateway, API keys)."),
    ("/.git/HEAD", _starts(b"ref:"), "Critical", "Your website's source code repository (.git) is publicly readable",
     "The hidden .git folder is exposed, which usually lets anyone download your full source code and its history.",
     "Source code often contains passwords and reveals weaknesses that make hacking much easier.",
     "Delete the .git folder from the live server and deploy from a build instead of a git checkout."),
    ("/wp-config.php.bak", _contains("DB_PASSWORD", "<?php"), "Critical", "A copy of your WordPress configuration is publicly readable",
     "A backup copy of wp-config.php can be downloaded as plain text, including the database password.",
     "Anyone can read your database credentials and take over the website database.",
     "Change the database password and WordPress security keys after deleting the file."),
    ("/wp-config.php~", _contains("DB_PASSWORD", "<?php"), "Critical", "A copy of your WordPress configuration is publicly readable",
     "A backup copy of wp-config.php can be downloaded as plain text, including the database password.",
     "Anyone can read your database credentials and take over the website database.",
     "Change the database password and WordPress security keys after deleting the file."),
    ("/wp-config.php.old", _contains("DB_PASSWORD", "<?php"), "Critical", "A copy of your WordPress configuration is publicly readable",
     "A backup copy of wp-config.php can be downloaded as plain text, including the database password.",
     "Anyone can read your database credentials and take over the website database.",
     "Change the database password and WordPress security keys after deleting the file."),
    ("/backup.sql", _sqlish, "Critical", "A database backup is publicly downloadable",
     "A database dump (backup.sql) can be downloaded by anyone.",
     "It typically contains customer, student or patient records and password hashes, which can mean a data-protection breach.",
     "Assess whether personal data was exposed; under the Data Protection and Privacy Act 2019 you may need to notify affected people and the regulator."),
    ("/db.sql", _sqlish, "Critical", "A database backup is publicly downloadable",
     "A database dump (db.sql) can be downloaded by anyone.",
     "It typically contains customer, student or patient records and password hashes.",
     "Assess whether personal data was exposed and follow breach-notification duties."),
    ("/database.sql", _sqlish, "Critical", "A database backup is publicly downloadable",
     "A database dump (database.sql) can be downloaded by anyone.",
     "It typically contains customer, student or patient records and password hashes.",
     "Assess whether personal data was exposed and follow breach-notification duties."),
    ("/backup.zip", _starts(b"PK\x03\x04"), "High", "A website backup archive is publicly downloadable",
     "A backup.zip file can be downloaded by anyone. Website backups usually include configuration files with passwords.",
     "Attackers get your source code and likely your database password in one download.",
     "Store backups outside the public web folder and change the passwords that were in them."),
    ("/site.zip", _starts(b"PK\x03\x04"), "High", "A website backup archive is publicly downloadable",
     "A site.zip file can be downloaded by anyone.",
     "Attackers get your source code and likely your database password in one download.",
     "Store backups outside the public web folder and change the passwords that were in them."),
    ("/www.zip", _starts(b"PK\x03\x04"), "High", "A website backup archive is publicly downloadable",
     "A www.zip file can be downloaded by anyone.",
     "Attackers get your source code and likely your database password in one download.",
     "Store backups outside the public web folder and change the passwords that were in them."),
    ("/phpinfo.php", _contains("PHP Version", "phpinfo()"), "Medium", "A server information page (phpinfo) is publicly visible",
     "A phpinfo page reveals your exact server setup, software versions and file paths.",
     "It helps attackers choose the right attack and sometimes exposes secret settings.",
     "Delete phpinfo.php (and any 'test.php' or 'info.php' files)."),
    ("/phpmyadmin/", _contains("phpMyAdmin"), "High", "The phpMyAdmin database panel is reachable from the internet",
     "The phpMyAdmin login page for managing your database is public.",
     "Attackers can try passwords against your database panel all day; one success exposes all data.",
     "Restrict phpMyAdmin by IP address, add an extra password layer, or remove it from the live server."),
    ("/server-status", _contains("Apache Server Status"), "Medium", "Apache server status page is publicly visible",
     "The server-status page shows live visitors, URLs requested and server internals.",
     "It leaks information that helps attackers and can expose private URLs.",
     "Restrict /server-status to localhost in the Apache configuration."),
    ("/.DS_Store", _starts(b"\x00\x00\x00\x01Bud1"), "Low", "A Mac folder-listing file (.DS_Store) is public",
     "A hidden Mac file listing your folder contents was uploaded with the website.",
     "It reveals file and folder names that were meant to stay private.",
     "Delete .DS_Store files from the server."),
]


def run(ctx):
    findings, errors, seen_titles = [], 0, set()
    for path, validator, sev, title, what, impact, extra in CHECKS:
        time.sleep(0.3)
        try:
            r = ctx.session.get(ctx.base_https + path if ctx.homepage and ctx.homepage.get("https_ok") else ctx.base_http + path,
                                timeout=ctx.timeout, allow_redirects=False, stream=True,
                                verify=bool(ctx.homepage and ctx.homepage.get("tls_verified")))
            body = r.raw.read(2048, decode_content=True)
            ctype = (r.headers.get("Content-Type") or "").lower()
            r.close()
        except Exception:
            errors += 1
            continue
        if r.status_code == 200 and body and validator(body, ctype):
            if title in seen_titles:
                continue
            seen_titles.add(title)
            findings.append(kb.make("EXP-FILE", evidence=f"GET {path} returned readable content that matches a '{path}' file "
                                    "(contents not stored).", subject=path, severity=sev, title=title,
                                    what=what, impact=impact, fix_extra=extra))
    if errors == len(CHECKS):
        raise RuntimeError("Could not reach the site for the exposed-file checks.")
    if not findings:
        ctx.passed.append("None of the commonly leaked files (.env, .git, backups, database dumps) were publicly readable.")
    return findings
