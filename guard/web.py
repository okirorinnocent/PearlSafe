"""Framework-free request handling. app.py (Flask) is a thin adapter around these functions.

Security model:
  * The browser logs in with Supabase Auth and sends its access token.
  * Every API call re-verifies that token with Supabase AND checks the email is in ADMIN_EMAILS.
    (If ADMIN_EMAILS is empty, nobody is allowed - fail closed.)
  * The database is only ever touched from here with the SERVICE key; the browser never sees it.
  * Web scans are never 'lab' scans: private/internal addresses are always refused.
"""
from __future__ import annotations

import hmac
import io
import json
import os
import traceback
from dataclasses import asdict
from datetime import datetime, timezone

import requests

from . import consent, scanner, storage, store
from .consent import Authorization
from .report.pdf_report import build_report
from .target import split_target

scan_fn = scanner.scan      # tests replace this
_STORE = None
MAX_BODY = 20_000


class HttpError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status, self.message = status, message


def db():
    global _STORE
    if _STORE is None:
        _STORE = store.get_store(require_remote=True)
    return _STORE


# ------------------------------------------------------------------ request / response
class Req:
    """Minimal request object so the logic does not depend on any web framework."""

    def __init__(self, headers=None, args=None, body: bytes = b""):
        self.headers = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
        self.args = args or {}
        self.body = body or b""

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)

    def arg(self, name: str, default: str = "") -> str:
        return str(self.args.get(name, default)).strip()

    def json(self) -> dict:
        if len(self.body) > MAX_BODY:
            raise HttpError(413, "Request too large.")
        try:
            data = json.loads(self.body or b"{}")
        except ValueError:
            raise HttpError(400, "Body must be JSON.")
        if not isinstance(data, dict):
            raise HttpError(400, "Body must be a JSON object.")
        return data


class Resp:
    def __init__(self, status: int, body: bytes, ctype: str = "application/json", filename: str | None = None):
        self.status, self.body, self.ctype, self.filename = status, body, ctype, filename


def json_resp(status: int, obj) -> Resp:
    return Resp(status, json.dumps(obj).encode("utf-8"))


# ------------------------------------------------------------------ auth
def verify_token(token: str):
    """Ask Supabase who this token belongs to. Returns lowercase email, or None if the token is not valid.
    Setup problems raise a clear error instead of a misleading 'please sign in'."""
    url, anon = os.environ.get("SUPABASE_URL", ""), os.environ.get("SUPABASE_ANON_KEY", "")
    if not url or not anon:
        raise HttpError(500, "Server setup incomplete: SUPABASE_URL or SUPABASE_ANON_KEY is missing in Vercel. "
                             "Add it under Settings > Environment Variables, then redeploy.")
    try:
        r = requests.get(url.rstrip("/") + "/auth/v1/user", timeout=8,
                         headers={"apikey": anon, "Authorization": f"Bearer {token}"})
    except requests.RequestException:
        raise HttpError(502, "The server could not reach Supabase. Check SUPABASE_URL in Vercel.")
    if r.status_code == 200:
        return (r.json().get("email") or "").strip().lower() or None
    if "api key" in r.text.lower() or "apikey" in r.text.lower():
        raise HttpError(500, "Supabase rejected SUPABASE_ANON_KEY. Use the publishable (or anon) key of the SAME project "
                             "as SUPABASE_URL, then redeploy.")
    return None


def current_admin(req) -> str:
    header = req.header("Authorization")
    if not header.startswith("Bearer "):
        raise HttpError(401, "Please sign in.")
    email = verify_token(header[7:].strip())
    if not email:
        raise HttpError(401, "Session expired. Please sign in again.")
    allowed = {e.strip().lower() for e in os.environ.get("ADMIN_EMAILS", "").split(",") if e.strip()}
    if email not in allowed:
        raise HttpError(403, "This account is not allowed to use GuardUG.")
    return email


def run(req, fn, admin: bool = True) -> Resp:
    """Run a route function with auth + uniform error handling."""
    try:
        if admin:
            current_admin(req)
        return fn(req)
    except HttpError as e:
        return json_resp(e.status, {"error": e.message})
    except ValueError as e:                       # bad input such as an invalid domain
        return json_resp(400, {"error": str(e)})
    except Exception:
        traceback.print_exc()
        return json_resp(500, {"error": "Something went wrong on the server. Check the Vercel function logs."})


# ------------------------------------------------------------------ helpers
def delta_json(d):
    if not d:
        return None
    return {"new": [asdict(f) for f in d["new"]], "resolved": [asdict(f) for f in d["resolved"]],
            "persisting": [asdict(f) for f in d["persisting"]],
            "previous_score": d["previous_score"], "previous_date": d["previous_date"]}


def find_authorization(host: str):
    for a in db().list_authorizations():
        if consent.is_valid(a, host)[0]:
            return a
    return None


def _load(scan_id: int):
    res = db().get_scan(scan_id)
    if res is None:
        raise HttpError(404, "Scan not found.")
    return res, storage.diff(db().previous_scan(res.domain, scan_id), res)


def _int(s, what="id"):
    try:
        return int(s)
    except ValueError:
        raise HttpError(400, f"Invalid {what}.")


# ------------------------------------------------------------------ routes
def post_scan(req):
    body = req.json()
    target = str(body.get("target", "")).strip()[:255]
    if not target:
        raise HttpError(400, "Enter a domain such as example.co.ug")
    if body.get("permission_confirmed") is not True:
        raise HttpError(400, "Please confirm that you have the website owner's permission.")
    host, port = split_target(target)
    if port not in (None, 80, 443):
        raise HttpError(400, "Custom ports are not supported.")
    auth = find_authorization(host)
    result = scan_fn(host, client=str(body.get("client", ""))[:120], auth=auth, lab=False, online=True,
                     deadline=float(os.environ.get("SCAN_DEADLINE", "100")))
    prev = db().previous_scan(result.domain)
    sid = db().save_scan(result)
    return json_resp(200, {"id": sid, "result": result.to_dict(), "delta": delta_json(storage.diff(prev, result)),
                           "active_checks": result.authorized})


def get_scans(req):
    sid = req.arg("id")
    if sid:
        res, delta = _load(_int(sid))
        return json_resp(200, {"id": int(sid), "result": res.to_dict(), "delta": delta_json(delta)})
    domain = req.arg("domain").lower()[:255] or None
    return json_resp(200, {"scans": db().list_scans(domain, 100)})


def get_report(req):
    sid = _int(req.arg("id"))
    res, delta = _load(sid)
    buf = io.BytesIO()
    build_report(res, buf, delta=delta, consultant=os.environ.get("GUARDUG_COMPANY", "Your Security Company"),
                 contact=os.environ.get("GUARDUG_CONTACT", "your@email.com"))
    safe = "".join(c for c in res.domain if c.isalnum() or c in ".-") or "report"
    return Resp(200, buf.getvalue(), "application/pdf", f"{safe}-security-report.pdf")


def get_authorizations(req):
    return json_resp(200, {"authorizations": [a.to_dict() for a in db().list_authorizations()]})


def post_authorization(req):
    b = req.json()
    raw = b.get("domains", [])
    if isinstance(raw, str):
        raw = raw.split(",")
    domains = []
    for d in raw:
        if str(d).strip():
            domains.append(split_target(str(d))[0])
    a = Authorization(str(b.get("client_name", "")).strip()[:120], str(b.get("authorized_by", "")).strip()[:120],
                      str(b.get("role", "")).strip()[:80], str(b.get("reference", "")).strip()[:120],
                      str(b.get("date", "")).strip()[:10], domains)
    if not domains:
        raise HttpError(400, "List at least one authorized domain.")
    ok, why = consent.is_valid(a, domains[0])
    if not ok:
        raise HttpError(400, why)
    return json_resp(200, {"id": db().save_authorization(a)})


def _age_days(iso: str, now) -> float:
    return (now - datetime.fromisoformat(iso.replace("Z", "+00:00"))).total_seconds() / 86400


def cron_job(req):
    """Daily Vercel Cron: re-scan a few domains whose last scan is older than ~a month."""
    secret = os.environ.get("CRON_SECRET", "")
    if not secret or not hmac.compare_digest(req.header("Authorization"), f"Bearer {secret}"):
        raise HttpError(401, "Unauthorized")
    max_runs = int(os.environ.get("CRON_MAX_SCANS", "2"))
    interval = float(os.environ.get("CRON_INTERVAL_DAYS", "28"))
    now = datetime.now(timezone.utc)
    due, seen = [], set()
    for a in db().list_authorizations():
        for d in a.domains:
            if d in seen or not consent.is_valid(a, d)[0]:      # expired permission = no monitoring
                continue
            seen.add(d)
            last = db().list_scans(d, 1)
            if not last or _age_days(last[0]["scanned_at"], now) >= interval:
                due.append((d, a))
    ran = []
    for d, a in due[:max_runs]:
        res = scan_fn(d, client=a.client_name, auth=a, lab=False, online=True, deadline=100.0)
        sid = db().save_scan(res)
        ran.append({"id": sid, "domain": d, "score": res.score, "rating": res.rating})
    return json_resp(200, {"scanned": ran, "still_due": max(0, len(due) - len(ran))})


def health(req):
    return json_resp(200, {"ok": True,
                       "supabase_url": bool(os.environ.get("SUPABASE_URL")),
                       "service_key": bool(os.environ.get("SUPABASE_SERVICE_KEY")),
                       "anon_key": bool(os.environ.get("SUPABASE_ANON_KEY")),
                       "admin_emails": bool(os.environ.get("ADMIN_EMAILS")),
                       "cron_secret": bool(os.environ.get("CRON_SECRET"))})
