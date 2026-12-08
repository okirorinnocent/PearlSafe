"""Orchestrator: validate target -> run checks (in parallel) -> score -> return ScanResult.

Serverless-friendly: independent checks run concurrently and the whole scan has a hard
deadline, so one slow site can never exceed the function time limit.
"""
from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor, wait
from datetime import datetime, timezone

from . import consent, scoring
from .checks import dns_check, exposure_check, headers_check, ports_check, ssl_check, tech_check, vuln_check
from .context import ScanContext
from .http import fetch_homepage, make_session
from .models import ScanResult
from .target import validate_target

# (display name, module, needs written authorization?, stage)
# Stage 1 checks are independent and run together; stage 2 needs stage-1 output (tech fingerprint).
CHECKS = [
    ("Website encryption (SSL/TLS certificate)", ssl_check, False, 1),
    ("Website security headers and cookies", headers_check, False, 1),
    ("Technology fingerprint", tech_check, False, 1),
    ("Email protection and DNS settings", dns_check, False, 1),
    ("Exposed services (port check)", ports_check, True, 1),
    ("Exposed sensitive files and admin pages", exposure_check, True, 1),
    ("Known vulnerabilities in detected software", vuln_check, False, 2),
]


def scan(target: str, client: str = "", auth=None, lab: bool = False, ip_override: str | None = None,
         online: bool = True, https_port: int | None = None, http_port: int | None = None,
         progress=None, deadline: float = 100.0) -> ScanResult:
    t0 = time.monotonic()
    host, port, ips = validate_target(target, lab=lab)
    ctx = ScanContext(host=host, https_port=https_port or port or 443,
                      http_port=http_port or (port if (lab and port) else 80),
                      ips=ips, lab=lab, online=online, ip_override=ip_override)
    ok, reason = consent.is_valid(auth, host)
    ctx.authorized = ok or lab        # lab = your own machine, no third party involved
    ctx.session = make_session()

    result = ScanResult(domain=host, client=client or (auth.client_name if auth else ""),
                        started_at=datetime.now(timezone.utc).isoformat(), authorized=ctx.authorized)
    say = progress or (lambda *_: None)

    say("Loading homepage", "running")
    ctx.homepage = fetch_homepage(ctx)
    ctx.has_login = 'type="password"' in (ctx.homepage.get("text") or "").lower()

    status, found = {}, {}
    ex = ThreadPoolExecutor(max_workers=8)
    try:
        for stage in (1, 2):
            futures = {}
            for name, module, active, st in CHECKS:
                if st != stage:
                    continue
                if active and not ctx.authorized:
                    status[name] = {"name": name, "status": "skipped",
                                    "note": f"Needs written client authorization. {reason}"}
                    say(name, "skipped")
                    continue
                say(name, "running")
                futures[ex.submit(module.run, ctx)] = name
            remaining = max(0.5, deadline - (time.monotonic() - t0))
            done, pending = wait(futures, timeout=remaining)
            for fut in done:
                name = futures[fut]
                try:
                    found[name] = fut.result()
                    status[name] = {"name": name, "status": "done", "note": ""}
                except Exception as e:   # one broken check must never kill the whole scan
                    status[name] = {"name": name, "status": "error", "note": str(e)[:200]}
            for fut in pending:
                status[futures[fut]] = {"name": futures[fut], "status": "error",
                                        "note": "Timed out before finishing. Re-run the scan."}
    finally:
        ex.shutdown(wait=False, cancel_futures=True)

    findings, seen = [], set()
    for name, *_ in CHECKS:
        result.checks.append(status.get(name, {"name": name, "status": "error", "note": "Did not run."}))
        for f in found.get(name, []):
            if f.key not in seen:
                seen.add(f.key)
                findings.append(f)
    result.findings = scoring.sort_findings(findings)
    result.passed = list(ctx.passed)
    result.tech = dict(ctx.tech)
    result.score, result.rating, _ = scoring.compute(result.findings)
    result.finished_at = datetime.now(timezone.utc).isoformat()
    say("Done", "done")
    return result
