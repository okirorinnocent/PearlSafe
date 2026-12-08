"""Check 2: HTTP security headers, cookie flags, HTTP->HTTPS redirect."""
from __future__ import annotations

import re

from .. import kb

SESSION_HINT = re.compile(r"(sess|token|auth|login|sid|jwt|csrf|wordpress_logged)", re.I)


def _h(headers, name):
    for k, v in headers.items():
        if k.lower() == name.lower():
            return v
    return None


def run(ctx):
    hp = ctx.homepage
    if not hp or hp.get("status") is None:
        raise RuntimeError("Could not load the website homepage, so headers could not be checked.")
    findings, headers = [], hp["headers"]
    https = hp["https_ok"]

    # ---- HSTS
    if https:
        hsts = _h(headers, "Strict-Transport-Security")
        if not hsts:
            sev = "Medium" if ctx.has_login else "Low"
            findings.append(kb.make("HDR-HSTS", evidence="Strict-Transport-Security header not sent.",
                                    subject="hsts", severity=sev))
        else:
            ctx.passed.append("Browsers are told to always use the secure version of the site (HSTS).")

    # ---- Clickjacking / CSP
    csp = _h(headers, "Content-Security-Policy") or ""
    if not _h(headers, "X-Frame-Options") and "frame-ancestors" not in csp.lower():
        findings.append(kb.make("HDR-XFO", evidence="No X-Frame-Options and no CSP frame-ancestors.", subject="xfo"))
    else:
        ctx.passed.append("Pages are protected against being embedded in other sites (clickjacking).")
    if not csp:
        findings.append(kb.make("HDR-CSP", evidence="Content-Security-Policy header not sent.", subject="csp"))

    # ---- Minor headers merged into one finding (avoids drowning the owner in noise)
    missing = []
    if (_h(headers, "X-Content-Type-Options") or "").lower() != "nosniff":
        missing.append("X-Content-Type-Options")
    if not _h(headers, "Referrer-Policy"):
        missing.append("Referrer-Policy")
    if not _h(headers, "Permissions-Policy"):
        missing.append("Permissions-Policy")
    if missing:
        findings.append(kb.make("HDR-MINOR", evidence="Missing: " + ", ".join(missing), subject="minor",
                                names=", ".join(missing)))

    # ---- Cookies
    bad_cookies, problems_seen, session_like = [], set(), False
    for raw in hp.get("cookies", []):
        parts = [p.strip() for p in raw.split(";")]
        name = parts[0].split("=")[0]
        flags = {p.split("=")[0].lower() for p in parts[1:]}
        problems = []
        if https and "secure" not in flags:
            problems.append("Secure")
        if "httponly" not in flags:
            problems.append("HttpOnly")
        if "samesite" not in flags:
            problems.append("SameSite")
        if problems:
            bad_cookies.append(name)
            problems_seen.update(problems)
            session_like = session_like or bool(SESSION_HINT.search(name))
    if bad_cookies:
        sev = "Medium" if session_like else "Low"
        findings.append(kb.make("COOKIE-FLAGS", evidence=f"Cookies lacking flags: {', '.join(bad_cookies)} ({', '.join(sorted(problems_seen))}).",
                                subject="cookies", severity=sev, names=", ".join(bad_cookies[:4]),
                                problems=", ".join(sorted(problems_seen))))
    elif hp.get("cookies"):
        ctx.passed.append("Cookies carry the recommended safety flags.")

    # ---- Version disclosure
    leaks = []
    server = _h(headers, "Server") or ""
    powered = _h(headers, "X-Powered-By") or ""
    if re.search(r"\d+\.\d+", server):
        leaks.append(server)
    if powered:
        leaks.append(powered)
    if leaks:
        findings.append(kb.make("HDR-VERSION-LEAK", evidence="; ".join(leaks), subject="versions",
                                names=", ".join(leaks)))

    # ---- http:// -> https:// redirect
    if https:
        try:
            r = ctx.session.get(ctx.base_http + "/", timeout=ctx.timeout, allow_redirects=False, stream=True)
            loc = r.headers.get("Location", "")
            r.close()
            if r.status_code in (301, 302, 303, 307, 308) and loc.lower().startswith("https://"):
                ctx.passed.append("Visitors using http:// are redirected to the secure https:// version.")
            elif r.status_code < 400:
                findings.append(kb.make("HTTP-NO-REDIRECT", evidence=f"GET {ctx.base_http}/ returned {r.status_code} without redirecting to https.",
                                        subject="redirect", host=ctx.host))
        except Exception:
            pass  # port 80 closed is acceptable
    return findings
