"""Check 4: email-authentication and DNS hygiene (SPF, DKIM hint, DMARC, CAA, name servers).

Uses public DNS lookups only. A timeout is never reported as 'missing' - it is reported
as an error, because a false alarm costs you credibility.
"""
from __future__ import annotations

import re

from .. import kb
from ..target import apex_domain

DKIM_SELECTORS = ["default", "google", "selector1", "selector2", "k1", "k2", "mail", "dkim", "s1", "s2", "zoho", "mandrill"]

MAIL_PROVIDERS = [
    ("google.com", "Google Workspace"), ("googlemail.com", "Google Workspace"),
    ("outlook.com", "Microsoft 365"), ("protection.outlook.com", "Microsoft 365"),
    ("zoho.", "Zoho Mail"), ("mimecast", "Mimecast"), ("secureserver.net", "GoDaddy email"),
]


def _resolver():
    import dns.resolver
    r = dns.resolver.Resolver()
    r.lifetime = 6.0
    r.timeout = 3.0
    return r


def _query(resolver, name, rtype):
    """Return (records_as_text_list, status) where status is ok / none / error.

    'none' = the record genuinely does not exist. 'error' = timeout / server failure, so we
    must NOT claim the record is missing.
    """
    try:
        ans = resolver.resolve(name, rtype)
    except Exception as e:
        return [], ("none" if e.__class__.__name__ in ("NoAnswer", "NXDOMAIN") else "error")
    out = []
    for rr in ans:
        if rtype == "TXT":
            out.append(b"".join(rr.strings).decode("utf-8", "replace"))
        else:
            out.append(rr.to_text())
    return out, "ok"


def run(ctx, resolver=None):
    if resolver is None:
        try:
            resolver = _resolver()
        except ImportError:
            raise RuntimeError("dnspython is not installed (pip install dnspython).")
    apex = apex_domain(ctx.host)
    findings = []

    # ---- name servers
    ns, st = _query(resolver, apex, "NS")
    if st == "ok" and len(ns) < 2:
        findings.append(kb.make("DNS-SINGLE-NS", evidence=f"NS records: {', '.join(ns)}", subject="ns"))
    elif st == "ok":
        ctx.passed.append(f"Domain uses {len(ns)} name servers (no single point of failure).")

    # ---- mail?
    mx, mx_status = _query(resolver, apex, "MX")
    real_mx = [m for m in mx if not m.strip().endswith(" .")]
    has_mail = bool(real_mx)
    if real_mx:
        low = " ".join(real_mx).lower()
        for needle, label in MAIL_PROVIDERS:
            if needle in low:
                ctx.tech["Email provider"] = label
                break
        else:
            ctx.tech["Email provider"] = "Own server / hosting provider"
    ctx.tech["Domain used for email"] = "Yes" if has_mail else ("No MX records" if mx_status != "error" else "Unknown")

    # ---- SPF
    txt, st = _query(resolver, apex, "TXT")
    if st == "error":
        ctx.passed.append("(SPF could not be checked: DNS lookup failed. Re-run the scan.)")
    else:
        spf = [t for t in txt if t.lower().startswith("v=spf1")]
        if not spf:
            fid = "DNS-SPF-MISSING" if has_mail else "DNS-SPF-MISSING-NOMAIL"
            findings.append(kb.make(fid, evidence=f"No v=spf1 TXT record on {apex}.", subject="spf", apex=apex))
        else:
            rec = spf[0]
            reason = None
            if len(spf) > 1:
                reason = "more than one SPF record exists (only one is allowed)"
            elif re.search(r"(^|\s)\+all\b", rec):
                reason = "it allows ANY server in the world to send as you (+all)"
            elif re.search(r"(^|\s)\?all\b", rec):
                reason = "it gives no instruction on what to do with unknown senders (?all)"
            if reason:
                findings.append(kb.make("DNS-SPF-WEAK", evidence=rec, subject="spf", apex=apex, reason=reason, record=rec))
            else:
                ctx.passed.append("SPF record is present (lists which servers may send your email).")

    # ---- DMARC
    dm, st = _query(resolver, f"_dmarc.{apex}", "TXT")
    if st == "error":
        ctx.passed.append("(DMARC could not be checked: DNS lookup failed. Re-run the scan.)")
    else:
        rec = next((t for t in dm if t.lower().startswith("v=dmarc1")), None)
        if not rec:
            fid = "DNS-DMARC-MISSING" if has_mail else "DNS-DMARC-MISSING-NOMAIL"
            findings.append(kb.make(fid, evidence=f"No v=DMARC1 TXT record at _dmarc.{apex}.", subject="dmarc", apex=apex))
        else:
            tags = dict(p.strip().split("=", 1) for p in rec.split(";") if "=" in p)
            policy = tags.get("p", "none").strip().lower()
            if policy == "none":
                findings.append(kb.make("DNS-DMARC-WEAK", evidence=rec, subject="dmarc", record=rec))
            else:
                ctx.passed.append(f"DMARC policy is set to '{policy}' (fake emails in your name are being handled).")

    # ---- DKIM (hint only - selectors are arbitrary, so never claim 'missing')
    if has_mail:
        found = None
        for sel in DKIM_SELECTORS:
            name = f"{sel}._domainkey.{apex}"
            t, s1 = _query(resolver, name, "TXT")
            if any("p=" in x or "v=dkim1" in x.lower() for x in t):
                found = sel
                break
            c, s2 = _query(resolver, name, "CNAME")
            if c:
                found = sel
                break
        if found:
            ctx.passed.append(f"Email signing (DKIM) found (selector '{found}').")
        else:
            findings.append(kb.make("DNS-DKIM-UNCONFIRMED", evidence="Tried selectors: " + ", ".join(DKIM_SELECTORS),
                                    subject="dkim", apex=apex))

    # ---- CAA
    caa, st = _query(resolver, apex, "CAA")
    if st == "none":
        findings.append(kb.make("DNS-CAA-MISSING", evidence=f"No CAA records on {apex}.", subject="caa"))
    elif st == "ok":
        ctx.passed.append("Certificate issuance is restricted with a CAA record.")
    return findings
