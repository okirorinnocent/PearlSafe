"""Offline tests: every check is exercised against local servers or fakes. Run:  python -m unittest -v"""
import datetime as dt
import os
import socket
import ssl
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from guard import consent, kb, scoring, storage
from guard.checks import dns_check, exposure_check, headers_check, ports_check, ssl_check, tech_check, vuln_check
from guard.context import ScanContext
from guard.demo import demo_result
from guard.http import fetch_homepage, make_session
from guard.models import Finding
from guard.report.pdf_report import build_report
from guard.scanner import scan
from guard.target import apex_domain, split_target, validate_target

HOME = b"""<html><head><meta name="generator" content="WordPress 6.1.1">
<script src="/js/jquery-1.12.4.min.js"></script></head>
<body><form><input type="password" name="pw"></form></body></html>"""


class Vulnerable(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        routes = {"/.env": (b"DB_PASSWORD=secret\nAPP_KEY=abc123\n", "text/plain"),
                  "/.git/HEAD": (b"ref: refs/heads/main\n", "text/plain"),
                  "/phpinfo.php": (b"<html><h1>PHP Version 7.2.1</h1></html>", "text/html")}
        if self.path == "/":
            body, ctype = HOME, "text/html"
        elif self.path in routes:
            body, ctype = routes[self.path]
        else:  # 'soft 404': HTTP 200 with a normal page - must NOT create findings
            body, ctype = b"<html>Page not found, but status is 200</html>", "text/html"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Server", "Apache/2.4.29 (Ubuntu)")
        self.send_header("X-Powered-By", "PHP/7.2.1")
        self.send_header("Set-Cookie", "PHPSESSID=abc; path=/")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def serve(handler=Vulnerable):
    srv = HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


def ctx_for(port, **kw):
    c = ScanContext(host="127.0.0.1", https_port=port, http_port=port, ips=["127.0.0.1"], lab=True,
                    authorized=kw.pop("authorized", True), timeout=3, **kw)
    c.session = make_session()
    c.homepage = fetch_homepage(c)
    return c


def self_signed(days_valid):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = dt.datetime.now(dt.timezone.utc)
    nb = now - dt.timedelta(days=60)
    na = now + dt.timedelta(days=days_valid)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(nb).not_valid_after(na)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False)
            .sign(key, hashes.SHA256()))
    d = tempfile.mkdtemp()
    cf, kf = os.path.join(d, "c.pem"), os.path.join(d, "k.pem")
    with open(cf, "wb") as fh: fh.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(kf, "wb") as fh:
        fh.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                   serialization.NoEncryption()))
    return cf, kf


def https_server(days_valid):
    cf, kf = self_signed(days_valid)
    srv = HTTPServer(("127.0.0.1", 0), Vulnerable)
    sc = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sc.load_cert_chain(cf, kf)
    srv.socket = sc.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


class TestTarget(unittest.TestCase):
    def test_split(self):
        self.assertEqual(split_target("https://WWW.School.ac.ug:8443/path?x=1"), ("www.school.ac.ug", 8443))
        self.assertEqual(split_target("school.ac.ug/"), ("school.ac.ug", None))

    def test_apex(self):
        self.assertEqual(apex_domain("www.school.ac.ug"), "school.ac.ug")
        self.assertEqual(apex_domain("mail.example.com"), "example.com")
        self.assertEqual(apex_domain("shop.co.ke"), "shop.co.ke")

    def test_refuses_private(self):
        with self.assertRaises(ValueError):
            validate_target("localhost")          # resolves to loopback
        with self.assertRaises(ValueError):
            validate_target("127.0.0.1")
        with self.assertRaises(ValueError):
            validate_target("not a domain!!")
        self.assertEqual(validate_target("127.0.0.1", lab=True)[0], "127.0.0.1")


class TestConsent(unittest.TestCase):
    def auth(self, **kw):
        d = dict(client_name="Sunrise", authorized_by="Jane", reference="F-1",
                 date=dt.date.today().isoformat(), domains=["sunrise.ac.ug"])
        d.update(kw)
        return consent.Authorization(**d)

    def test_ok_and_subdomain(self):
        self.assertTrue(consent.is_valid(self.auth(), "sunrise.ac.ug")[0])
        self.assertTrue(consent.is_valid(self.auth(), "www.sunrise.ac.ug")[0])

    def test_rejections(self):
        self.assertFalse(consent.is_valid(None, "x.com")[0])
        self.assertFalse(consent.is_valid(self.auth(), "other.ac.ug")[0])
        self.assertFalse(consent.is_valid(self.auth(reference=""), "sunrise.ac.ug")[0])
        self.assertFalse(consent.is_valid(self.auth(date="2020-01-01"), "sunrise.ac.ug")[0])
        future = (dt.date.today() + dt.timedelta(days=3)).isoformat()
        self.assertFalse(consent.is_valid(self.auth(date=future), "sunrise.ac.ug")[0])
        self.assertFalse(consent.is_valid(self.auth(date="12/01/2026"), "sunrise.ac.ug")[0])


class TestScoring(unittest.TestCase):
    def f(self, sev):
        return Finding("X", "c", "t", sev, "e", "i", [], subject=sev)

    def test_clean(self):
        self.assertEqual(scoring.compute([])[:2], (100, "Low"))

    def test_worst_wins_and_caps(self):
        score, rating, counts = scoring.compute([self.f("Critical")] + [self.f("Low")] * 20)
        self.assertEqual(rating, "Critical")
        self.assertEqual(score, 100 - 25 - 6)       # low penalty capped at 6
        self.assertEqual(scoring.compute([self.f("Medium")])[1], "Medium")
        self.assertEqual(scoring.compute([self.f("Info")])[:2], (100, "Low"))

    def test_floor(self):
        self.assertGreaterEqual(scoring.compute([self.f("Critical")] * 10 + [self.f("High")] * 10 + [self.f("Medium")] * 10)[0], 0)


class TestKnowledgeBase(unittest.TestCase):
    def test_all_templates_render(self):
        for fid in kb.T:
            f = kb.make(fid)
            self.assertTrue(f.title and f.explanation and f.fix_steps, fid)
            self.assertIn(f.severity, ("Critical", "High", "Medium", "Low", "Info"))


class TestWebChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv, cls.port = serve()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def test_headers_and_cookies(self):
        c = ctx_for(self.port)
        ids = {f.id for f in headers_check.run(c)}
        self.assertIn("HDR-CSP", ids)
        self.assertIn("HDR-XFO", ids)
        self.assertIn("HDR-MINOR", ids)
        self.assertIn("COOKIE-FLAGS", ids)
        self.assertIn("HDR-VERSION-LEAK", ids)
        self.assertNotIn("HDR-HSTS", ids)       # not applicable over plain http

    def test_tech_fingerprint(self):
        c = ctx_for(self.port)
        tech_check.run(c)
        names = {(x["name"], x["version"]) for x in c.components}
        self.assertIn(("jquery", "1.12.4"), names)
        self.assertIn(("php", "7.2.1"), names)
        self.assertIn(("apache", "2.4.29"), names)
        self.assertIn(("wordpress", "6.1.1"), names)
        self.assertTrue(c.has_login)

    def test_vuln_offline(self):
        c = ctx_for(self.port, online=False)
        tech_check.run(c)
        ids = {(f.id, f.subject) for f in vuln_check.run(c)}
        self.assertIn(("TECH-EOL", "php"), ids)
        self.assertIn(("VULN-LIB-OLD", "jquery"), ids)

    def test_vuln_online_mocked(self):
        c = ctx_for(self.port)
        c.components = [{"name": "apache", "version": "2.4.29", "kind": "server"},
                        {"name": "jquery", "version": "1.12.4", "kind": "npm"}]
        vuln_check._nvd_lookup = lambda n, v: [(9.8, "CVE-2021-41773"), (7.5, "CVE-2020-1"), (3.0, "CVE-X")]
        vuln_check._osv_lookup = lambda n, v: [(3, "GHSA-1", "xss")]
        found = {f.id: f for f in vuln_check.run(c, nvd_sleep=0)}
        self.assertEqual(found["VULN-CVE"].severity, "High")
        self.assertEqual(found["VULN-CVE"].confidence, "Needs manual check")
        self.assertEqual(found["VULN-LIB-OLD"].severity, "Medium")

    def test_exposure_needs_content_match(self):
        c = ctx_for(self.port)
        subjects = {f.subject for f in exposure_check.run(c)}
        self.assertEqual(subjects, {"/.env", "/.git/HEAD", "/phpinfo.php"})   # soft-404 pages ignored

    def test_exposure_never_stores_secret(self):
        c = ctx_for(self.port)
        for f in exposure_check.run(c):
            self.assertNotIn("secret", f.evidence + f.explanation)

    def test_ports(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        s.listen(5)
        port = s.getsockname()[1]
        c = ctx_for(self.port)
        table = {port: ("Test DB", "Critical", "why", "impact", "extra"),
                 port + 1 if port < 65000 else port - 1: ("Closed", "High", "w", "i", "e")}
        found = ports_check.run(c, ports=table)
        s.close()
        self.assertEqual([f.subject for f in found], [str(port)])
        self.assertEqual(found[0].severity, "Critical")

    def test_ports_skipped_behind_cdn(self):
        c = ctx_for(self.port)
        c.homepage["headers"]["cf-ray"] = "abc"
        with self.assertRaises(RuntimeError):
            ports_check.run(c, ports={1: ("x", "High", "", "", "")})


class TestTLS(unittest.TestCase):
    def run_ssl(self, days):
        srv, port = https_server(days)
        try:
            c = ScanContext(host="localhost", https_port=port, ips=["127.0.0.1"], timeout=3, authorized=False)
            return ssl_check.run(c)
        finally:
            srv.shutdown()

    def test_expired(self):
        ids = [f.id for f in self.run_ssl(-5)]
        self.assertIn("SSL-EXPIRED", ids)
        self.assertNotIn("SSL-INVALID", ids)         # no double counting

    def test_expiring_and_untrusted(self):
        found = {f.id: f for f in self.run_ssl(10)}
        self.assertEqual(found["SSL-EXPIRING"].severity, "High")
        self.assertIn("self-signed", found["SSL-INVALID"].title)

    def test_no_https(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        c = ScanContext(host="127.0.0.1", https_port=port, timeout=1)
        self.assertEqual([f.id for f in ssl_check.run(c)], ["SSL-NO-HTTPS"])


class FakeRR:
    def __init__(self, text, strings=None):
        self.text, self.strings = text, strings or [text.encode()]

    def to_text(self):
        return self.text


class NoAnswer(Exception):
    pass


class FakeResolver:
    def __init__(self, data):
        self.data = data

    def resolve(self, name, rtype):
        v = self.data.get((name, rtype))
        if v is None:
            raise NoAnswer()
        if v == "TIMEOUT":
            raise TimeoutError()
        return [FakeRR(x) for x in v]


class TestDNS(unittest.TestCase):
    def run_dns(self, data, host="www.school.ac.ug"):
        c = ScanContext(host=host)
        return {f.id: f for f in dns_check.run(c, resolver=FakeResolver(data))}, c

    def test_nothing_configured_with_mail(self):
        found, c = self.run_dns({("school.ac.ug", "MX"): ["10 aspmx.l.google.com."],
                                 ("school.ac.ug", "NS"): ["ns1.x.", "ns2.x."]})
        self.assertEqual(found["DNS-SPF-MISSING"].severity, "High")
        self.assertEqual(found["DNS-DMARC-MISSING"].severity, "High")
        self.assertIn("DNS-DKIM-UNCONFIRMED", found)
        self.assertEqual(c.tech["Email provider"], "Google Workspace")

    def test_no_mail_domain_is_low(self):
        found, _ = self.run_dns({("school.ac.ug", "NS"): ["a.", "b."]})
        self.assertEqual(found["DNS-SPF-MISSING-NOMAIL"].severity, "Low")
        self.assertNotIn("DNS-SPF-MISSING", found)

    def test_good_setup(self):
        found, c = self.run_dns({("school.ac.ug", "MX"): ["10 aspmx.l.google.com."],
                                 ("school.ac.ug", "NS"): ["a.", "b."],
                                 ("school.ac.ug", "TXT"): ["v=spf1 include:_spf.google.com ~all"],
                                 ("_dmarc.school.ac.ug", "TXT"): ["v=DMARC1; p=reject; rua=mailto:d@school.ac.ug"],
                                 ("google._domainkey.school.ac.ug", "TXT"): ["v=DKIM1; k=rsa; p=ABC"],
                                 ("school.ac.ug", "CAA"): ['0 issue "letsencrypt.org"']})
        self.assertEqual(found, {})
        self.assertTrue(any("DMARC policy" in p for p in c.passed))

    def test_weak_spf_and_dmarc_none(self):
        found, _ = self.run_dns({("school.ac.ug", "MX"): ["10 mail.school.ac.ug."], ("school.ac.ug", "NS"): ["a.", "b."],
                                 ("school.ac.ug", "TXT"): ["v=spf1 +all"],
                                 ("_dmarc.school.ac.ug", "TXT"): ["v=DMARC1; p=none"]})
        self.assertIn("DNS-SPF-WEAK", found)
        self.assertIn("DNS-DMARC-WEAK", found)

    def test_timeout_is_never_reported_as_missing(self):
        found, _ = self.run_dns({("school.ac.ug", "TXT"): "TIMEOUT", ("_dmarc.school.ac.ug", "TXT"): "TIMEOUT",
                                 ("school.ac.ug", "MX"): ["10 mail.x."], ("school.ac.ug", "NS"): ["a.", "b."]})
        self.assertNotIn("DNS-SPF-MISSING", found)
        self.assertNotIn("DNS-DMARC-MISSING", found)


class TestScannerEndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv, cls.port = serve()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def test_passive_only_without_authorization(self):
        r = scan(f"127.0.0.1:{self.port}", lab=True, http_port=self.port, online=False)
        # lab=True counts as self-owned, so active checks run:
        self.assertTrue(r.authorized)
        self.assertIn("/.env", {f.subject for f in r.findings})
        self.assertEqual(r.rating, "Critical")

    def test_skips_active_checks_when_not_authorized(self):
        import guard.scanner as sc
        ok_before = sc.consent.is_valid
        r = None
        try:
            # emulate a client scan: lab hosts bypass consent, so call internals with lab False via monkeypatched validator
            sc.validate_target = lambda raw, lab=False: ("127.0.0.1", self.port, ["127.0.0.1"])
            r = sc.scan("anything", lab=False, http_port=self.port, online=False)
        finally:
            from guard.target import validate_target
            sc.validate_target = validate_target
        self.assertFalse(r.authorized)
        statuses = {c["name"]: c["status"] for c in r.checks}
        self.assertEqual(statuses["Exposed services (port check)"], "skipped")
        self.assertEqual(statuses["Exposed sensitive files and admin pages"], "skipped")
        self.assertNotIn("/.env", {f.subject for f in r.findings})


class TestStorageAndReport(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        storage.DB_PATH = os.path.join(self.tmp, "t.db")

    def test_history_and_diff(self):
        a, b = demo_result(previous=True), demo_result()
        a_id = storage.save_scan(a)
        b_id = storage.save_scan(b)
        prev = storage.previous_scan(b.domain, b_id)
        self.assertEqual(prev.score, a.score)
        d = storage.diff(prev, b)
        self.assertEqual([f.id for f in d["new"]], ["DNS-SPF-MISSING"])
        self.assertEqual([f.id for f in d["resolved"]], ["PORT-EXPOSED"])
        self.assertEqual(len(storage.list_scans(b.domain)), 2)

    def test_authorization_roundtrip(self):
        a = consent.Authorization("C", "P", "R", "REF", dt.date.today().isoformat(), ["x.ug"])
        storage.save_authorization(a)
        self.assertEqual(storage.list_authorizations()[0].domains, ["x.ug"])

    def test_pdf(self):
        p = os.path.join(self.tmp, "r.pdf")
        r = demo_result()
        build_report(r, p, delta=storage.diff(demo_result(previous=True), r))
        self.assertGreater(os.path.getsize(p), 5000)
        with open(p, "rb") as fh:
            self.assertEqual(fh.read(4), b"%PDF")

    def test_pdf_clean_scan(self):
        r = demo_result()
        r.findings, r.passed = [], ["All good."]
        r.score, r.rating, _ = scoring.compute([])
        p = os.path.join(self.tmp, "clean.pdf")
        build_report(r, p)
        with open(p, "rb") as fh:
            self.assertEqual(fh.read(4), b"%PDF")


if __name__ == "__main__":
    unittest.main(verbosity=2)
