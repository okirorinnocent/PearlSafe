"""Check 3: technology fingerprint (passive: reads the homepage we already fetched)."""
from __future__ import annotations

import re

from bs4 import BeautifulSoup

LIB_PATTERNS = [
    ("jquery", re.compile(r"jquery[-.@/]v?(\d+\.\d+\.\d+)", re.I)),
    ("bootstrap", re.compile(r"bootstrap[-.@/]v?(\d+\.\d+\.\d+)", re.I)),
    ("angular", re.compile(r"angular(?:js)?[-.@/]v?(1\.\d+\.\d+)", re.I)),
    ("lodash", re.compile(r"lodash[-.@/]v?(\d+\.\d+\.\d+)", re.I)),
    ("moment", re.compile(r"moment[-.@/]v?(\d+\.\d+\.\d+)", re.I)),
]


def _hv(headers, name):
    for k, v in headers.items():
        if k.lower() == name.lower():
            return v
    return ""


PRODUCT = re.compile(r"([A-Za-z][A-Za-z0-9_.-]*)/(\d+(?:\.\d+)+)")


def _products(s):
    """'Apache/2.4.29 (Ubuntu) PHP/7.2.1' -> [('apache','2.4.29'), ('php','7.2.1')]"""
    return [(n.lower(), v) for n, v in PRODUCT.findall(s or "")]


def _add(ctx, name, version, kind):
    item = {"name": name, "version": version, "kind": kind}
    if not any(c["name"] == name and c["version"] == version for c in ctx.components):
        ctx.components.append(item)


def run(ctx):
    hp = ctx.homepage
    if not hp or hp.get("status") is None:
        raise RuntimeError("No homepage content available for fingerprinting.")
    headers, html = hp["headers"], hp["text"]
    soup = BeautifulSoup(html, "html.parser")

    server = _hv(headers, "Server")
    if server:
        ctx.tech["Web server"] = server
        for n, v in _products(server):
            _add(ctx, n, v, "runtime" if n == "php" else "server")
    powered = _hv(headers, "X-Powered-By")
    if powered:
        ctx.tech["Powered by"] = powered
        for n, v in _products(powered):
            _add(ctx, n, v, "runtime")

    low = html.lower()
    if "cf-ray" in {k.lower() for k in headers} or "cloudflare" in server.lower():
        ctx.tech["CDN / firewall"] = "Cloudflare"
    elif "x-sucuri-id" in {k.lower() for k in headers}:
        ctx.tech["CDN / firewall"] = "Sucuri"

    gen = soup.find("meta", attrs={"name": re.compile("^generator$", re.I)})
    gen_val = gen.get("content", "") if gen else ""
    cms, cms_ver = None, None
    if gen_val:
        m = re.match(r"(WordPress|Joomla!?|Drupal)[ /]*(\d+(?:\.\d+)*)?", gen_val, re.I)
        if m:
            cms, cms_ver = m.group(1).rstrip("!").title(), m.group(2)
    if not cms and ("/wp-content/" in low or "/wp-includes/" in low):
        cms = "WordPress"
        m = re.search(r"wp-emoji-release\.min\.js\?ver=(\d+\.\d+(?:\.\d+)?)", html)
        cms_ver = m.group(1) if m else None
    if not cms and "/sites/default/files" in low:
        cms = "Drupal"
    if cms:
        ctx.tech["CMS"] = f"{cms} {cms_ver}" if cms_ver else cms
        if cms_ver:
            ctx.components.append({"name": cms.lower(), "version": cms_ver, "kind": "cms"})
        if cms == "WordPress":
            plugins = sorted(set(re.findall(r"/wp-content/plugins/([a-z0-9_-]+)/", low)))
            if plugins:
                ctx.tech["WordPress plugins seen"] = ", ".join(plugins[:12])

    libs = {}
    for tag in soup.find_all("script", src=True):
        src = tag["src"]
        for name, pat in LIB_PATTERNS:
            m = pat.search(src)
            if m and name not in libs:
                libs[name] = m.group(1)
    for name, ver in libs.items():
        ctx.components.append({"name": name, "version": ver, "kind": "npm"})
    if libs:
        ctx.tech["JavaScript libraries"] = ", ".join(f"{n} {v}" for n, v in libs.items())

    cookie_names = " ".join(c.split("=")[0] for c in hp.get("cookies", []))
    if "PHPSESSID" in cookie_names and "Powered by" not in ctx.tech:
        ctx.tech["Language"] = "PHP (from session cookie)"
    ctx.has_login = 'type="password"' in low or "type='password'" in low
    return []   # fingerprinting itself raises no findings; vuln_check uses what we learned
