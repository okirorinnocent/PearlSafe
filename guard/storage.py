"""SQLite history so every scan can be compared with last month's."""
from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timezone

from .consent import Authorization
from .models import ScanResult

DB_PATH = os.environ.get("GUARDUG_DB", os.path.join(os.path.dirname(__file__), "..", "data", "guardug.db"))


def _conn():
    os.makedirs(os.path.dirname(os.path.abspath(DB_PATH)), exist_ok=True)
    c = sqlite3.connect(DB_PATH)
    c.row_factory = sqlite3.Row
    c.executescript("""
    CREATE TABLE IF NOT EXISTS authorizations(
        id INTEGER PRIMARY KEY AUTOINCREMENT, client_name TEXT, authorized_by TEXT, role TEXT,
        reference TEXT, date TEXT, domains TEXT, saved_at TEXT);
    CREATE TABLE IF NOT EXISTS scans(
        id INTEGER PRIMARY KEY AUTOINCREMENT, domain TEXT, client TEXT, scanned_at TEXT,
        score INTEGER, rating TEXT, result TEXT);
    """)
    return c


def save_authorization(a: Authorization) -> int:
    with _conn() as c:
        cur = c.execute(
            "INSERT INTO authorizations(client_name,authorized_by,role,reference,date,domains,saved_at) VALUES(?,?,?,?,?,?,?)",
            (a.client_name, a.authorized_by, a.role, a.reference, a.date, json.dumps(a.domains),
             datetime.now(timezone.utc).isoformat()))
        return cur.lastrowid


def list_authorizations():
    with _conn() as c:
        rows = c.execute("SELECT * FROM authorizations ORDER BY id DESC").fetchall()
    out = []
    for r in rows:
        out.append(Authorization(r["client_name"], r["authorized_by"], r["role"], r["reference"],
                                 r["date"], json.loads(r["domains"] or "[]")))
    return out


def save_scan(result: ScanResult) -> int:
    with _conn() as c:
        cur = c.execute(
            "INSERT INTO scans(domain,client,scanned_at,score,rating,result) VALUES(?,?,?,?,?,?)",
            (result.domain, result.client, result.finished_at, result.score, result.rating,
             json.dumps(result.to_dict())))
        return cur.lastrowid


def list_scans(domain: str | None = None, limit: int = 200):
    q = "SELECT id,domain,client,scanned_at,score,rating FROM scans"
    args = []
    if domain:
        q += " WHERE domain=?"
        args.append(domain)
    with _conn() as c:
        return [dict(r) for r in c.execute(q + " ORDER BY id DESC LIMIT ?", args + [int(limit)]).fetchall()]


def get_scan(scan_id: int) -> ScanResult | None:
    with _conn() as c:
        r = c.execute("SELECT result FROM scans WHERE id=?", (scan_id,)).fetchone()
    return ScanResult.from_dict(json.loads(r["result"])) if r else None


def previous_scan(domain: str, before_id: int | None = None) -> ScanResult | None:
    q, args = "SELECT result FROM scans WHERE domain=?", [domain]
    if before_id is not None:
        q += " AND id<?"
        args.append(before_id)
    with _conn() as c:
        r = c.execute(q + " ORDER BY id DESC LIMIT 1", args).fetchone()
    return ScanResult.from_dict(json.loads(r["result"])) if r else None


def diff(prev: ScanResult | None, cur: ScanResult):
    """What changed since the last scan (ignores informational items)."""
    if prev is None:
        return None
    p = {f.key: f for f in prev.findings if f.severity != "Info"}
    c = {f.key: f for f in cur.findings if f.severity != "Info"}
    return {
        "new": [c[k] for k in c if k not in p],
        "resolved": [p[k] for k in p if k not in c],
        "persisting": [c[k] for k in c if k in p],
        "previous_date": prev.finished_at,
        "previous_score": prev.score,
    }
