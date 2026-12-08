"""Tests the real Flask app (app.py, the Vercel entrypoint) with a fake database."""
import datetime as dt
import io
import json
import os
import sys
import time
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, ROOT)

import app as vercel_app
from guard import consent, scanner, store_supabase, web
from guard.demo import demo_result
from guard.models import ScanResult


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


def call(method, path, token=None, body=None, headers=None):
    hdrs = dict(headers or {})
    if token:
        hdrs["Authorization"] = "Bearer " + token
    kw = {"data": json.dumps(body), "content_type": "application/json"} if body is not None else {}
    r = vercel_app.app.test_client().open(path, method=method, headers=hdrs, **kw)
    return r.status_code, r.data, r.headers


REAL_VERIFY_TOKEN = web.verify_token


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
        web.verify_token = REAL_VERIFY_TOKEN


class TestAuthAndScan(WebCase):
    def test_requires_login(self):
        self.assertEqual(call("GET", "/api/scans")[0], 401)
        self.assertEqual(call("GET", "/api/scans", token="bad")[0], 401)
        self.assertEqual(call("GET", "/api/scans", token="other")[0], 403)
        self.assertEqual(call("GET", "/api/scans", token="good")[0], 200)

    def test_fail_closed_without_admin_list(self):
        os.environ["ADMIN_EMAILS"] = ""
        self.assertEqual(call("GET", "/api/scans", token="good")[0], 403)

    def test_scan_needs_permission_checkbox(self):
        s, b, _ = call("POST", "/api/scan", "good", {"target": "example.co.ug"})
        self.assertEqual(s, 400)
        self.assertIn("permission", json.loads(b)["error"])

    def test_scan_saves_and_returns_delta(self):
        body = {"target": "https://Example.co.ug/", "client": "Ex School", "permission_confirmed": True}
        s, b, _ = call("POST", "/api/scan", "good", body)
        d = json.loads(b)
        self.assertEqual((s, d["id"], d["result"]["domain"], d["delta"]), (200, 1, "example.co.ug", None))
        s, b, _ = call("POST", "/api/scan", "good", body)
        self.assertIsNotNone(json.loads(b)["delta"])
        self.assertEqual(len(self.db.scans), 2)

    def test_custom_ports_and_internal_targets_refused(self):
        s, b, _ = call("POST", "/api/scan", "good", {"target": "example.com:8080", "permission_confirmed": True})
        self.assertEqual(s, 400)
        web.scan_fn = scanner.scan      # the REAL scanner must refuse private targets (lab is never enabled over the web)
        for t in ("127.0.0.1", "localhost", "10.0.0.5"):
            s, b, _ = call("POST", "/api/scan", "good", {"target": t, "permission_confirmed": True})
            self.assertEqual(s, 400, t)

    def test_active_checks_follow_authorization(self):
        a = consent.Authorization("Ex", "Jane", "Head", "F1", dt.date.today().isoformat(), ["example.co.ug"])
        self.db.save_authorization(a)
        s, b, _ = call("POST", "/api/scan", "good", {"target": "www.example.co.ug", "permission_confirmed": True})
        self.assertTrue(json.loads(b)["active_checks"])
        s, b, _ = call("POST", "/api/scan", "good", {"target": "other.co.ug", "permission_confirmed": True})
        self.assertFalse(json.loads(b)["active_checks"])

    def test_bad_json_and_oversize(self):
        s, b, _ = call("POST", "/api/authorizations", "good", {"client_name": "x"})
        self.assertEqual(s, 400)
        r = vercel_app.app.test_client().post("/api/authorizations", data=b"x" * 30000,
                                              headers={"Authorization": "Bearer good"}, content_type="application/json")
        self.assertEqual(r.status_code, 413)
        r = vercel_app.app.test_client().post("/api/scan", data=b"not json",
                                              headers={"Authorization": "Bearer good"}, content_type="application/json")
        self.assertEqual(r.status_code, 400)

    def test_wrong_method_and_local_static(self):
        self.assertEqual(vercel_app.app.test_client().get("/api/scan").status_code, 404)   # POST only
        r = vercel_app.app.test_client().get("/")
        self.assertEqual(r.status_code, 200)
        self.assertIn(b"GuardUG", r.data)
        self.assertEqual(vercel_app.app.test_client().get("/app.js").status_code, 200)


class TestReportsAndAuths(WebCase):
    def test_report_pdf(self):
        self.db.save_scan(demo_result())
        s, b, hd = call("GET", "/api/report?id=1", "good")
        self.assertEqual(s, 200)
        self.assertEqual(b[:4], b"%PDF")
        self.assertIn("attachment", hd["Content-Disposition"])
        self.assertEqual(call("GET", "/api/report?id=99", "good")[0], 404)
        self.assertEqual(call("GET", "/api/report?id=abc", "good")[0], 400)

    def test_scan_detail_and_list(self):
        self.db.save_scan(demo_result())
        s, b, _ = call("GET", "/api/scans?id=1", "good")
        self.assertEqual(json.loads(b)["result"]["domain"], demo_result().domain)
        s, b, _ = call("GET", "/api/scans?domain=" + demo_result().domain, "good")
        self.assertEqual(len(json.loads(b)["scans"]), 1)

    def test_authorization_create_and_validate(self):
        ok = {"client_name": "Sunrise", "authorized_by": "Jane", "role": "Head", "reference": "F-1",
              "date": dt.date.today().isoformat(), "domains": "https://Sunrise.ac.ug/, www.sunrise.ac.ug"}
        s, b, _ = call("POST", "/api/authorizations", "good", ok)
        self.assertEqual(s, 200)
        self.assertEqual(self.db.auths[0].domains, ["sunrise.ac.ug", "www.sunrise.ac.ug"])
        bad = dict(ok, date="2020-01-01")
        self.assertEqual(call("POST", "/api/authorizations", "good", bad)[0], 400)
        self.assertEqual(call("POST", "/api/authorizations", "good", dict(ok, reference=""))[0], 400)
        s, b, _ = call("GET", "/api/authorizations", "good")
        self.assertEqual(len(json.loads(b)["authorizations"]), 1)


class TestCron(WebCase):
    def add_auth(self, domain, days_old=0):
        d = (dt.date.today() - dt.timedelta(days=days_old)).isoformat()
        self.db.save_authorization(consent.Authorization("C-" + domain, "P", "R", "REF", d, [domain]))

    def test_needs_secret(self):
        self.assertEqual(call("GET", "/api/cron")[0], 401)
        self.assertEqual(call("GET", "/api/cron", headers={"Authorization": "Bearer nope"})[0], 401)
        os.environ["CRON_SECRET"] = ""
        self.assertEqual(call("GET", "/api/cron", headers={"Authorization": "Bearer "})[0], 401)

    def test_scans_only_due_authorized_domains_with_cap(self):
        for d in ("a.ug", "b.ug", "c.ug"):
            self.add_auth(d)
        self.add_auth("expired.ug", days_old=400)           # permission older than 12 months: never scanned
        recent = demo_result(); recent.domain = "a.ug"
        recent.finished_at = dt.datetime.now(dt.timezone.utc).isoformat()
        self.db.save_scan(recent)                             # a.ug scanned today: not due
        s, b, _ = call("GET", "/api/cron", headers={"Authorization": "Bearer s3cret"})
        d = json.loads(b)
        self.assertEqual(s, 200)
        self.assertEqual([x["domain"] for x in d["scanned"]], ["b.ug", "c.ug"])   # cap = 2
        self.assertEqual(d["still_due"], 0)
        self.assertNotIn("expired.ug", [r.domain for r in self.db.scans])


class TestSetupErrors(unittest.TestCase):
    """The real verify_token (not the test double): setup mistakes must give clear, non-401 errors."""
    def setUp(self):
        self.saved = dict(os.environ)
        self.get = web.requests.get
        web.verify_token = REAL_VERIFY_TOKEN
        os.environ["ADMIN_EMAILS"] = "boss@x.com"
        web._STORE = FakeStore()

    def tearDown(self):
        web.requests.get = self.get
        os.environ.clear()
        os.environ.update(self.saved)
        web._STORE = None

    class R:
        def __init__(self, code, text="", data=None):
            self.status_code, self.text, self._d = code, text, data or {}

        def json(self):
            return self._d

    def scans(self):
        return call("GET", "/api/scans", "sometoken")

    def test_missing_env_is_500_with_message(self):
        os.environ.pop("SUPABASE_URL", None)
        os.environ.pop("SUPABASE_ANON_KEY", None)
        s, b, _ = self.scans()
        self.assertEqual(s, 500)
        self.assertIn("SUPABASE_ANON_KEY", json.loads(b)["error"])

    def test_bad_anon_key_is_500_not_401(self):
        os.environ.update(SUPABASE_URL="https://x.supabase.co", SUPABASE_ANON_KEY="wrong")
        web.requests.get = lambda *a, **k: self.R(401, '{"message":"Invalid API key"}')
        s, b, _ = self.scans()
        self.assertEqual(s, 500)
        self.assertIn("rejected SUPABASE_ANON_KEY", json.loads(b)["error"])

    def test_expired_token_is_401(self):
        os.environ.update(SUPABASE_URL="https://x.supabase.co", SUPABASE_ANON_KEY="k")
        web.requests.get = lambda *a, **k: self.R(401, '{"msg":"invalid JWT"}')
        self.assertEqual(self.scans()[0], 401)

    def test_unreachable_supabase_is_502(self):
        os.environ.update(SUPABASE_URL="https://x.supabase.co", SUPABASE_ANON_KEY="k")

        def boom(*a, **k):
            raise web.requests.ConnectionError()
        web.requests.get = boom
        self.assertEqual(self.scans()[0], 502)

    def test_valid_token_and_admin_check(self):
        os.environ.update(SUPABASE_URL="https://x.supabase.co", SUPABASE_ANON_KEY="k")
        web.requests.get = lambda *a, **k: self.R(200, "", {"email": "Boss@X.com"})
        self.assertEqual(self.scans()[0], 200)
        web.requests.get = lambda *a, **k: self.R(200, "", {"email": "intruder@x.com"})
        self.assertEqual(self.scans()[0], 403)


class TestHealth(WebCase):
    def test_health_is_public_and_leaks_no_secrets(self):
        os.environ["SUPABASE_SERVICE_KEY"] = "TOPSECRET"
        s, b, _ = call("GET", "/api/health")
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
