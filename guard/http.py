"""One shared, polite HTTP client. A single homepage fetch feeds several checks."""
from __future__ import annotations

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

UA = "GuardUG-SecurityCheck/1.0 (authorized security assessment)"
MAX_BYTES = 400_000


def make_session():
    s = requests.Session()
    s.headers.update({"User-Agent": UA, "Accept": "text/html,*/*;q=0.8"})
    return s


def _set_cookies(resp):
    """All Set-Cookie header lines, including those on redirects."""
    out = []
    for r in list(resp.history) + [resp]:
        try:
            out.extend(r.raw.headers.getlist("Set-Cookie"))
        except Exception:
            v = r.headers.get("Set-Cookie")
            if v:
                out.append(v)
    return out


def fetch_homepage(ctx) -> dict:
    """Try https (verified), https (unverified), then http. Never raises."""
    info = {"url": None, "status": None, "headers": {}, "cookies": [], "text": "",
            "https_ok": False, "tls_verified": None, "error": None}
    attempts = [(ctx.base_https + "/", True), (ctx.base_https + "/", False), (ctx.base_http + "/", True)]
    for url, verify in attempts:
        try:
            r = ctx.session.get(url, timeout=ctx.timeout, verify=verify, allow_redirects=True, stream=True)
            text = r.raw.read(MAX_BYTES, decode_content=True).decode(r.encoding or "utf-8", errors="replace")
            r.close()
            info.update(url=r.url, status=r.status_code, headers=dict(r.headers), text=text,
                        cookies=_set_cookies(r))
            info["https_ok"] = r.url.startswith("https://")
            info["tls_verified"] = verify if info["https_ok"] else None
            return info
        except requests.exceptions.SSLError as e:
            info["error"] = f"TLS problem: {e.__class__.__name__}"
            continue
        except requests.exceptions.RequestException as e:
            info["error"] = f"{e.__class__.__name__}"
            if url.startswith("https") and verify:
                continue
            continue
    return info
