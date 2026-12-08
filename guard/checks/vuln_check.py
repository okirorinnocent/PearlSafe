"""Check 7: known-vulnerable / end-of-life software, based on versions we could SEE.

Be honest in reports: version evidence is circumstantial. Hosts often back-port fixes without
changing version numbers, so version-based findings are marked 'Probable' / 'Needs manual check'
and severity is capped at High.
"""
from __future__ import annotations

import os
import time
from datetime import date

import requests
from packaging.version import InvalidVersion, Version

from .. import kb

# ---- end-of-life dates (security support end). VERIFY at php.net/supported-versions before relying on this.
PHP_EOL = {
    (5, 6): date(2018, 12, 31), (7, 0): date(2018, 12, 3), (7, 1): date(2019, 12, 1),
    (7, 2): date(2020, 11, 30), (7, 3): date(2021, 12, 6), (7, 4): date(2022, 11, 28),
    (8, 0): date(2023, 11, 26), (8, 1): date(2025, 12, 31), (8, 2): date(2026, 12, 31),
    (8, 3): date(2027, 12, 31), (8, 4): date(2028, 12, 31),
}

# ---- offline rules used when OSV/NVD are unreachable
# name: [(version_below, detail, fixed_hint, severity)]
OFFLINE_LIB_RULES = {
    "jquery": [("3.5.0", "cross-site scripting flaws, e.g. CVE-2020-11022 / CVE-2020-11023", "3.7.1 or newer", "Medium")],
    "bootstrap": [("3.4.1", "cross-site scripting flaw CVE-2019-8331", "3.4.1 / 5.x", "Low"),
                  ("4.3.1", "cross-site scripting flaw CVE-2019-8331", "4.6.x / 5.x", "Low")],
    "angular": [("2.0.0", "AngularJS 1.x is end-of-life and no longer receives security fixes", "migrate to a supported framework", "Medium")],
    "lodash": [("4.17.21", "prototype pollution and command-injection flaws", "4.17.21 or newer", "Medium")],
    "moment": [("2.29.4", "regular-expression denial-of-service flaw", "2.29.4 or newer", "Low")],
}

NVD_CPE = {
    "wordpress": "cpe:2.3:a:wordpress:wordpress:{v}:*:*:*:*:*:*:*",
    "apache": "cpe:2.3:a:apache:http_server:{v}:*:*:*:*:*:*:*",
    "nginx": "cpe:2.3:a:f5:nginx:{v}:*:*:*:*:*:*:*",
    "php": "cpe:2.3:a:php:php:{v}:*:*:*:*:*:*:*",
    "drupal": "cpe:2.3:a:drupal:drupal:{v}:*:*:*:*:*:*:*",
    "microsoft-iis": "cpe:2.3:a:microsoft:internet_information_services:{v}:*:*:*:*:*:*:*",
}
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
OSV_URL = "https://api.osv.dev/v1/query"
OSV_SEV = {"CRITICAL": 4, "HIGH": 3, "MODERATE": 2, "MEDIUM": 2, "LOW": 1}


def _http_json(method, url, **kw):
    r = requests.request(method, url, timeout=20, headers={"User-Agent": "GuardUG-SecurityCheck/1.0"}, **kw)
    r.raise_for_status()
    return r.json()


def _ver(v):
    try:
        return Version(v)
    except InvalidVersion:
        return None


def _cvss(cve):
    m = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if m.get(key):
            return float(m[key][0]["cvssData"]["baseScore"])
    return 0.0


def _nvd_lookup(name, version):
    cpe = NVD_CPE[name].format(v=version)
    headers = {}
    if os.environ.get("NVD_API_KEY"):
        headers["apiKey"] = os.environ["NVD_API_KEY"]
    data = _http_json("GET", NVD_URL, params={"cpeName": cpe, "resultsPerPage": 2000}, headers=headers)
    scored = sorted(((_cvss(v["cve"]), v["cve"]["id"]) for v in data.get("vulnerabilities", [])), reverse=True)
    return scored


def _osv_lookup(name, version):
    data = _http_json("POST", OSV_URL, json={"package": {"name": name, "ecosystem": "npm"}, "version": version})
    out = []
    for v in data.get("vulns", []):
        sev = (v.get("database_specific", {}).get("severity") or "MODERATE").upper()
        out.append((OSV_SEV.get(sev, 2), v.get("id", "?"), v.get("summary", "")))
    return sorted(out, reverse=True)


def _eol_php(version):
    v = _ver(version)
    if not v:
        return None
    eol = PHP_EOL.get((v.major, v.minor))
    if eol is None and (v.major, v.minor) < (5, 6):
        eol = date(2016, 1, 1)
    return eol if eol and eol < date.today() else None


def run(ctx, nvd_sleep=6.5):
    findings, notes = [], []
    if not ctx.components:
        ctx.passed.append("No software versions are visible from outside (good for privacy), so version-based checks could not run.")
        return findings

    # 1. End-of-life PHP (offline, reliable)
    for c in ctx.components:
        if c["name"] == "php":
            eol = _eol_php(c["version"])
            if eol:
                findings.append(kb.make("TECH-EOL", evidence=f"X-Powered-By/Server shows PHP {c['version']}; support ended {eol}.",
                                        subject="php", name="PHP", version=c["version"], eol=eol.strftime("%d %b %Y")))
    # 2. JavaScript libraries: OSV online, offline rules as fallback
    online_ok = ctx.online
    for c in [c for c in ctx.components if c["kind"] == "npm"]:
        done = False
        if online_ok:
            try:
                vulns = _osv_lookup(c["name"], c["version"])
                done = True
                if vulns:
                    top = vulns[0][0]
                    sev = "Medium" if top >= 3 else "Low"
                    ids = ", ".join(v[1] for v in vulns[:3])
                    findings.append(kb.make("VULN-LIB-OLD", evidence=f"OSV lists {len(vulns)} advisories for {c['name']} {c['version']}: {ids}",
                                            subject=c["name"], severity=sev, name=c["name"], version=c["version"],
                                            detail=f"{len(vulns)} published advisories, e.g. {ids}", fixed="latest stable release"))
            except Exception:
                online_ok = False
        if not done:
            pv = _ver(c["version"])
            for below, detail, fixed, sev in OFFLINE_LIB_RULES.get(c["name"], []):
                if pv and pv < Version(below):
                    findings.append(kb.make("VULN-LIB-OLD", evidence=f"{c['name']} {c['version']} < {below} (offline rule)",
                                            subject=c["name"], severity=sev, name=c["name"], version=c["version"],
                                            detail=detail, fixed=fixed))
                    break
    # 3. Server software / CMS: NVD (needs internet)
    if ctx.online:
        queried = 0
        for c in ctx.components:
            if c["kind"] in ("server", "runtime", "cms") and c["name"] in NVD_CPE and queried < 3:
                if queried:
                    time.sleep(nvd_sleep)
                queried += 1
                try:
                    scored = _nvd_lookup(c["name"], c["version"])
                except Exception as e:
                    notes.append(f"NVD lookup for {c['name']} failed ({e.__class__.__name__})")
                    continue
                if not scored:
                    continue
                worst = scored[0][0]
                crit = sum(1 for s, _ in scored if s >= 9)
                high = sum(1 for s, _ in scored if 7 <= s < 9)
                sev = "High" if worst >= 9 else "Medium" if worst >= 7 else "Low"
                if worst < 4:
                    continue
                ids = ", ".join(f"{i} ({s})" for s, i in scored[:3])
                findings.append(kb.make("VULN-CVE", evidence=f"NVD: {len(scored)} CVEs match {c['name']} {c['version']}; worst: {ids}",
                                        subject=c["name"], severity=sev, name=c["name"].title(), version=c["version"],
                                        total=len(scored), detail=f"{crit} critical-rated, {high} high-rated; worst score {worst}"))
    if notes:
        ctx.tech["Lookup notes"] = "; ".join(notes)
    if not findings:
        ctx.passed.append("No known-vulnerable or end-of-life software versions were detected from outside.")
    return findings
