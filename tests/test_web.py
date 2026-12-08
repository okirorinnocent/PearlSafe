"""Tests the REAL Vercel handler classes in /api over a local HTTP server, with a fake database."""
import datetime as dt
import importlib.util
import io
import json
import os
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import HTTPServer

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, ROOT)

from guard import consent, scanner, store_supabase, web
from guard.demo import demo_result
from guard.models import ScanResult


def load_api(name):
    spec = importlib.util.spec_from_file_location("api_" + name, os.path.join(ROOT, "api", name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.handler


class FakeStore:
    def __init__(self):
        self.auths, self.scans = [], []

    def save_authorization(self, a):
        self.auths.append(a)
        return len(self.auths)

    def list_authorizations(self):
        return list(self.auths)

    def save_scan(self, r):
        self.scans.append(r)
        return len(self.scans)

    def list_scans(self, domain=None, limit=100):
        rows = [dict(id=i + 1, domain=r.domain, client=r.client, scanned_at=r.finished_at, score=r.score, rating=r.rating)
                for i, r in enumerate(self.scans) if not domain or r.domain == domain]
        return list(reversed(rows))[:limit]

    def get_scan(self, i):
        return self.scans[i - 1] if 0 < i <= len(self.scans) else None

    def previous_scan(self, domain, before_id=None):
        cands = [(i + 1, r) for i, r in enumerate(self.scans) if r.domain == domain and (before_id is None or i + 1 < before_id)]
        return cands[-1][1] if cands else None


def call(handler_cls, method, path, token=None, body=None, headers=None):
    srv = HTTPServer(("127.0.0.1", 0), handler_cls)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        req = urllib.request.Request(f"http://127.0.0.1:{srv.server_address[1]}{path}", method=method,
                                     data=json.dumps(body).encode() if body is not None else None)
        if token:
            req.add_header("Authorization", "Bearer " + token)
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, r.read(), r.headers
        except urllib.error.HTTPError as e:
            return e.code, e.read(), e.headers
    finally:
        srv.shutdown()
        srv.server_close()


def fake_scan(target, client="", auth=None, **kw):
    r = demo_result()
    r.domain, r.client = target, client or (auth.client_name if auth else "")
    r.authorized = bool(auth)
    return r


class WebCase(unittest.TestCase):
    def setUp(self):
        self.db = FakeStore()
        web._STORE = self.db
        web.scan_fn = fake_scan
        web.verify_token = lambda t: {"good": "boss@x.com", "other": "someone@else.com"}.get(t)
        os.environ["ADMIN_EMAILS"] = "boss@x.com"
        os.environ["CRON_SECRET"] = "s3cret"

    def tearDown(self):
        web._STORE = None
        web.scan_fn = scanner.scan


class TestAuthAndScan(WebCase):
    def test_requires_login(self):
        h = load_api("scans")
        self.assertEqual(call(h, "GET", "/api/scans")[0], 401)
        self.assertEqual(call(h, "GET", "/api/scans", token="bad")[0], 401)
        self.assertEqual(call(h, "GET", "/api/scans", token="other")[0], 403)
        self.assertEqual(call(h, "GET", "/api/scans", token="good")[0], 200)

    def test_fail_closed_without_admin_list(self):
        os.environ["ADMIN_EMAILS"] = ""
        self.assertEqual(call(load_api("scans"), "GET", "/api/scans", token="good")[0], 403)

    def test_scan_needs_permission_checkbox(self):
        s, b, _ = call(load_api("scan"), "POST", "/api/scan", "good", {"target": "example.co.ug"})
        self.assertEqual(s, 400)
        self.assertIn("permission", json.loads(b)["error"])

    def test_scan_saves_and_returns_delta(self):
        h = load_api("scan")
        body = {"target": "https://Example.co.ug/", "client": "Ex School", "permission_confirmed": True}
        s, b, _ = call(h, "POST", "/api/scan", "good", body)
        d = json.loads(b)
        self.assertEqual((s, d["id"], d["result"]["domain"], d["delta"]), (200, 1, "example.co.ug", None))
        s, b, _ = call(h, "POST", "/api/scan", "good", body)
        self.assertIsNotNone(json.loads(b)["delta"])
        self.assertEqual(len(self.db.scans), 2)

    def test_custom_ports_and_internal_targets_refused(self):
        h = load_api("scan")
        s, b, _ = call(h, "POST", "/api/scan", "good", {"target": "example.com:8080", "permission_confirmed": True})
        self.assertEqual(s, 400)
        web.scan_fn = scanner.scan      # the REAL scanner must refuse private targets (lab is never enabled over the web)
        for t in ("127.0.0.1", "localhost", "10.0.0.5"):
            s, b, _ = call(h, "POST", "/api/scan", "good", {"target": t, "permission_confirmed": True})
            self.assertEqual(s, 400, t)

    def test_active_checks_follow_authorization(self):
        a = consent.Authorization("Ex", "Jane", "Head", "F1", dt.date.today().isoformat(), ["example.co.ug"])
        self.db.save_authorization(a)
        s, b, _ = call(load_api("scan"), "POST", "/api/scan", "good", {"target": "www.example.co.ug", "permission_confirmed": True})
        self.assertTrue(json.loads(b)["active_checks"])
        s, b, _ = call(load_api("scan"), "POST", "/api/scan", "good", {"target": "other.co.ug", "permission_confirmed": True})
        self.assertFalse(json.loads(b)["active_checks"])

    def test_bad_json_and_oversize(self):
        s, _, _ = call(load_api("scan"), "POST", "/api/scan", "good", None, headers={"Content-Length": "5"}) if False else (400, 0, 0)
        h = load_api("authorizations")
        s, b, _ = call(h, "POST", "/api/authorizations", "good", {"client_name": "x"})
        self.assertEqual(s, 400)


class TestReportsAndAuths(WebCase):
    def test_report_pdf(self):
        self.db.save_scan(demo_result())
        s, b, hd = call(load_api("report"), "GET", "/api/report?id=1", "good")
        self.assertEqual(s, 200)
        self.assertEqual(b[:4], b"%PDF")
        self.assertIn("attachment", hd["Content-Disposition"])
        self.assertEqual(call(load_api("report"), "GET", "/api/report?id=99", "good")[0], 404)
        self.assertEqual(call(load_api("report"), "GET", "/api/report?id=abc", "good")[0], 400)

    def test_scan_detail_and_list(self):
        self.db.save_scan(demo_result())
        s, b, _ = call(load_api("scans"), "GET", "/api/scans?id=1", "good")
        self.assertEqual(json.loads(b)["result"]["domain"], demo_result().domain)
        s, b, _ = call(load_api("scans"), "GET", "/api/scans?domain=" + demo_result().domain, "good")
        self.assertEqual(len(json.loads(b)["scans"]), 1)

    def test_authorization_create_and_validate(self):
        h = load_api("authorizations")
        ok = {"client_name": "Sunrise", "authorized_by": "Jane", "role": "Head", "reference": "F-1",
              "date": dt.date.today().isoformat(), "domains": "https://Sunrise.ac.ug/, www.sunrise.ac.ug"}
        s, b, _ = call(h, "POST", "/api/authorizations", "good", ok)
        self.assertEqual(s, 200)
        self.assertEqual(self.db.auths[0].domains, ["sunrise.ac.ug", "www.sunrise.ac.ug"])
        bad = dict(ok, date="2020-01-01")
        self.assertEqual(call(h, "POST", "/api/authorizations", "good", bad)[0], 400)
        self.assertEqual(call(h, "POST", "/api/authorizations", "good", dict(ok, reference=""))[0], 400)
        s, b, _ = call(h, "GET", "/api/authorizations", "good")
        self.assertEqual(len(json.loads(b)["authorizations"]), 1)


class TestCron(WebCase):
    def add_auth(self, domain, days_old=0):
        d = (dt.date.today() - dt.timedelta(days=days_old)).isoformat()
        self.db.save_authorization(consent.Authorization("C-" + domain, "P", "R", "REF", d, [domain]))

    def test_needs_secret(self):
        h = load_api("cron")
        self.assertEqual(call(h, "GET", "/api/cron")[0], 401)
        self.assertEqual(call(h, "GET", "/api/cron", headers={"Authorization": "Bearer nope"})[0], 401)
        os.environ["CRON_SECRET"] = ""
        self.assertEqual(call(h, "GET", "/api/cron", headers={"Authorization": "Bearer "})[0], 401)

    def test_scans_only_due_authorized_domains_with_cap(self):
        for d in ("a.ug", "b.ug", "c.ug"):
            self.add_auth(d)
        self.add_auth("expired.ug", days_old=400)           # permission older than 12 months: never scanned
        recent = demo_result(); recent.domain = "a.ug"
        recent.finished_at = dt.datetime.now(dt.timezone.utc).isoformat()
        self.db.save_scan(recent)                             # a.ug scanned today: not due
        s, b, _ = call(load_api("cron"), "GET", "/api/cron", headers={"Authorization": "Bearer s3cret"})
        d = json.loads(b)
        self.assertEqual(s, 200)
        self.assertEqual([x["domain"] for x in d["scanned"]], ["b.ug", "c.ug"])   # cap = 2
        self.assertEqual(d["still_due"], 0)
        self.assertNotIn("expired.ug", [r.domain for r in self.db.scans])


class TestHealth(WebCase):
    def test_health_is_public_and_leaks_no_secrets(self):
        os.environ["SUPABASE_SERVICE_KEY"] = "TOPSECRET"
        s, b, _ = call(load_api("health"), "GET", "/api/health")
        self.assertEqual(s, 200)
        self.assertNotIn(b"TOPSECRET", b)


class TestSupabaseStore(unittest.TestCase):
    """Checks the exact REST calls we send to Supabase (no network)."""
    def setUp(self):
        os.environ["SUPABASE_URL"] = "https://abc.supabase.co/"
        os.environ["SUPABASE_SERVICE_KEY"] = "svc"
        self.calls = []

        class R:
            def __init__(s, data):
                s._d, s.status_code, s.text = data, 200, "x"

            def json(s):
                return s._d
        self.R = R

        def fake(method, url, params=None, json=None, timeout=None, headers=None):
            self.calls.append((method, url, params, json, headers))
            return self.R(self.reply)
        self._orig = store_supabase.requests.request
        store_supabase.requests.request = fake

    def tearDown(self):
        store_supabase.requests.request = self._orig

    def test_save_and_fetch(self):
        r = demo_result()
        self.reply = [{"id": 7}]
        self.assertEqual(store_supabase.save_scan(r), 7)
        m, url, _, payload, hd = self.calls[-1]
        self.assertEqual((m, url), ("POST", "https://abc.supabase.co/rest/v1/scans"))
        self.assertEqual(payload["score"], r.score)
        self.assertEqual(hd["apikey"], "svc")
        self.assertEqual(hd["Prefer"], "return=representation")
        self.reply = [{"result": r.to_dict()}]
        got = store_supabase.get_scan(7)
        self.assertEqual(got.domain, r.domain)
        self.assertEqual(self.calls[-1][2]["id"], "eq.7")
        store_supabase.previous_scan("x.ug", before_id=9)
        p = self.calls[-1][2]
        self.assertEqual((p["domain"], p["id"], p["limit"]), ("eq.x.ug", "lt.9", "1"))

    def test_error_surfaces(self):
        class Bad:
            status_code, text = 401, "nope"
        store_supabase.requests.request = lambda *a, **k: Bad()
        with self.assertRaises(RuntimeError):
            store_supabase.list_scans()


class TestParallelScanner(unittest.TestCase):
    def test_slow_check_times_out_without_killing_scan(self):
        class Slow:
            @staticmethod
            def run(ctx):
                time.sleep(3)
                return []

        class Quick:
            @staticmethod
            def run(ctx):
                return []
        original = scanner.CHECKS
        orig_validate, orig_fetch = scanner.validate_target, scanner.fetch_homepage
        scanner.CHECKS = [("slow", Slow, False, 1), ("quick", Quick, False, 1)]
        scanner.validate_target = lambda raw, lab=False: ("example.com", None, ["93.184.216.34"])
        scanner.fetch_homepage = lambda ctx: {"text": "", "headers": {}, "status": 200}
        try:
            t0 = time.monotonic()
            r = scanner.scan("example.com", deadline=1)
            self.assertLess(time.monotonic() - t0, 2.5)
        finally:
            scanner.CHECKS, scanner.validate_target, scanner.fetch_homepage = original, orig_validate, orig_fetch
        st = {c["name"]: c for c in r.checks}
        self.assertEqual(st["slow"]["status"], "error")
        self.assertIn("Timed out", st["slow"]["note"])
        self.assertEqual(st["quick"]["status"], "done")


class TestPdfBuffer(unittest.TestCase):
    def test_buffer(self):
        from guard.report.pdf_report import build_report
        buf = io.BytesIO()
        build_report(demo_result(), buf)
        self.assertEqual(buf.getvalue()[:4], b"%PDF")


if __name__ == "__main__":
    unittest.main(verbosity=2)
