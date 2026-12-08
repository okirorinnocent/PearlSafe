"""Supabase (PostgREST) storage. Same interface as storage.py. Server-side only:
uses the SERVICE ROLE key, which must never reach the browser."""
from __future__ import annotations

import os

import requests

from .consent import Authorization
from .models import ScanResult

TIMEOUT = 12


def _base():
    return os.environ["SUPABASE_URL"].rstrip("/") + "/rest/v1/"


def _headers(extra=None):
    key = os.environ["SUPABASE_SERVICE_KEY"]
    h = {"apikey": key, "Authorization": f"Bearer {key}", "Content-Type": "application/json"}
    h.update(extra or {})
    return h


def _call(method, table, params=None, json=None, prefer=None):
    r = requests.request(method, _base() + table, params=params, json=json, timeout=TIMEOUT,
                         headers=_headers({"Prefer": prefer} if prefer else None))
    if r.status_code >= 400:
        raise RuntimeError(f"Database error {r.status_code}: {r.text[:200]}")
    return r.json() if r.text else []


def save_authorization(a: Authorization) -> int:
    rows = _call("POST", "authorizations", prefer="return=representation", json={
        "client_name": a.client_name, "authorized_by": a.authorized_by, "role": a.role,
        "reference": a.reference, "signed_date": a.date, "domains": a.domains})
    return rows[0]["id"]


def list_authorizations():
    rows = _call("GET", "authorizations", params={"order": "id.desc", "limit": "500"})
    return [Authorization(r["client_name"], r["authorized_by"], r.get("role") or "", r["reference"],
                          str(r["signed_date"]), r.get("domains") or []) for r in rows]


def save_scan(result: ScanResult) -> int:
    rows = _call("POST", "scans", prefer="return=representation", json={
        "domain": result.domain, "client": result.client, "scanned_at": result.finished_at,
        "score": result.score, "rating": result.rating, "result": result.to_dict()})
    return rows[0]["id"]


def list_scans(domain: str | None = None, limit: int = 100):
    params = {"select": "id,domain,client,scanned_at,score,rating", "order": "id.desc", "limit": str(int(limit))}
    if domain:
        params["domain"] = f"eq.{domain}"
    return _call("GET", "scans", params=params)


def get_scan(scan_id: int) -> ScanResult | None:
    rows = _call("GET", "scans", params={"id": f"eq.{int(scan_id)}", "select": "result"})
    return ScanResult.from_dict(rows[0]["result"]) if rows else None


def previous_scan(domain: str, before_id: int | None = None) -> ScanResult | None:
    params = {"domain": f"eq.{domain}", "select": "result", "order": "id.desc", "limit": "1"}
    if before_id is not None:
        params["id"] = f"lt.{int(before_id)}"
    rows = _call("GET", "scans", params=params)
    return ScanResult.from_dict(rows[0]["result"]) if rows else None
