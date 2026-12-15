"""End-to-end tests: real HTTP scans of local lab servers through the Flask API."""
import os
import shutil
import tempfile
import unittest

from config import scan_settings
from modules.module1_configuration import run_module1
from scanners.ssl_checker import check_ssl
from tests.helpers import (LabServer, TEST_SETTINGS, cleanup, make_self_signed_cert, make_test_app,
                           start_hardened, start_vulnerable)


class ApiClient:
    def __init__(self, app):
        self.c = app.test_client()
        self.token = None

    def _login_token(self):
        page = self.c.get("/login").get_data(as_text=True)
        return page.split('name="csrf_token" value="')[1].split('"')[0]

    def login(self, user="admin", pw="Admin@123"):
        resp = self.c.post("/login", data={"username": user, "password": pw, "csrf_token": self._login_token()})
        if resp.status_code == 302:  # session is rotated on login, so pick up the new CSRF token
            page = self.c.get("/").get_data(as_text=True)
            self.token = page.split('name="csrf-token" content="')[1].split('"')[0]
        return resp

    def register(self, user, pw):
        return self.c.post("/register", data={"username": user, "password": pw, "csrf_token": self._login_token()})

    def post(self, path, body):
        return self.c.post(path, json=body, headers={"X-CSRF-Token": self.token})

    def delete(self, path):
        return self.c.delete(path, headers={"X-CSRF-Token": self.token})


class WorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vuln = start_vulnerable().__enter__()
        cls.hard = start_hardened().__enter__()
        cls.app, cls.tmp = make_test_app()
        cls.api = ApiClient(cls.app)
        cls.api.login()

    @classmethod
    def tearDownClass(cls):
        cls.vuln.__exit__(None, None, None)
        cls.hard.__exit__(None, None, None)
        cleanup(cls.tmp)

    # ---------------------------------------------------------- auth / guards
    def test_01_login_required_and_csrf(self):
        anon = self.app.test_client()
        self.assertEqual(anon.get("/").status_code, 302)
        self.assertEqual(anon.get("/api/scans").status_code, 401)
        self.assertEqual(anon.post("/login", data={"username": "admin", "password": "Admin@123"}).status_code, 403)
        bad = ApiClient(self.app)
        self.assertEqual(bad.login(pw="wrong").status_code, 200)  # re-renders login with error
        self.assertEqual(bad.c.get("/").status_code, 302)

    def test_02_authorization_and_validation(self):
        self.assertEqual(self.api.post("/api/module1/scan", {"url": self.vuln.url, "authorized": False}).status_code, 400)
        self.assertEqual(self.api.post("/api/module1/scan", {"url": "", "authorized": True}).status_code, 400)
        self.assertEqual(self.api.post("/api/module1/scan", {"url": "ftp://x", "authorized": True}).status_code, 400)
        r = self.api.post("/api/module1/scan", {"url": "http://169.254.169.254/latest/meta-data/", "authorized": True})
        self.assertEqual(r.status_code, 400)
        self.assertIn("metadata", r.get_json()["error"].lower())
        self.assertEqual(self.api.post("/api/module2/detect", {"scan_id": 9999}).status_code, 404)
        self.assertEqual(self.api.post("/api/module3/assess", {"scan_id": "x"}).status_code, 400)

    def test_03_localhost_blocked_outside_dev_mode(self):
        app, tmp = make_test_app(ALLOW_LOCALHOST=False)
        try:
            api = ApiClient(app); api.login()
            r = api.post("/api/module1/scan", {"url": self.vuln.url, "authorized": True})
            self.assertEqual(r.status_code, 400)
        finally:
            cleanup(tmp)

    def test_04_unreachable_target(self):
        r = self.api.post("/api/module1/scan", {"url": "http://127.0.0.1:1/", "authorized": True})
        body = r.get_json()
        self.assertEqual(r.status_code, 200)
        self.assertFalse(body["reachable"])
        self.assertEqual(self.api.post("/api/module2/detect", {"scan_id": body["scan_id"]}).status_code, 400)

    # ------------------------------------------------------- full workflow
    def test_10_vulnerable_lab_workflow(self):
        r = self.api.post("/api/module1/scan", {"url": self.vuln.url, "authorized": True})
        self.assertEqual(r.status_code, 200)
        m1 = r.get_json()
        sid = m1["scan_id"]
        cfg = m1["config"]
        self.assertEqual(cfg["connectivity"]["primary"]["status"], 200)
        self.assertIsNotNone(cfg["connectivity"]["response_time"]["avg_ms"])
        self.assertFalse(cfg["is_https"])
        self.assertIn("Content-Security-Policy", cfg["missing_headers"])
        self.assertEqual({c["name"] for c in cfg["cookies"]}, {"sessionid", "tracking"})
        self.assertTrue(all("value" not in c for c in cfg["cookies"]))
        self.assertTrue(cfg["weaknesses"])

        # Module 3 must refuse until Module 2 ran
        self.assertEqual(self.api.post("/api/module3/assess", {"scan_id": sid}).status_code, 400)

        m2 = self.api.post("/api/module2/detect", {"scan_id": sid}).get_json()
        codes = [(f["code"], f["affected"]) for f in m2["findings"]]
        self.assertIn(("DIR-LISTING", "URL path: /uploads/"), codes)
        self.assertIn(("DIR-LISTING", "URL path: /backup/"), codes)
        self.assertIn(("FILE-GIT-EXPOSED", "URL path: /.git/"), codes)
        self.assertIn(("FILE-ENV-EXPOSED", "URL path: /.env"), codes)
        names = {c for c, _ in codes}
        for expected in ("HDR-CSP-MISSING", "HDR-XFO-MISSING", "HDR-XCTO-MISSING", "HDR-REFERRER-MISSING",
                         "COOKIE-NO-SECURE", "COOKIE-NO-HTTPONLY", "COOKIE-SAMESITE-NONE-INSECURE",
                         "INFO-SERVER-VERSION", "INFO-TECH-HEADER", "HDR-CORS-WILDCARD", "TRANSPORT-HTTP-ONLY"):
            self.assertIn(expected, names)
        sev = {f["code"] + f["affected"]: f["severity"] for f in m2["findings"]}
        self.assertEqual(sev["DIR-LISTINGURL path: /uploads/"], "Critical")   # contains db_backup.sql
        self.assertEqual(sev["DIR-LISTINGURL path: /images/"], "High")        # benign files only
        self.assertTrue(all(f["evidence"] for f in m2["findings"]))
        self.assertIn("Potential", {f["confidence"] for f in m2["findings"]})
        self.assertNotIn("lab-only-not-real", str(m2))                        # secrets never echoed

        m3 = self.api.post("/api/module3/assess", {"scan_id": sid}).get_json()["risk"]
        self.assertEqual(m3["total"], len(m2["findings"]))
        self.assertEqual(sum(m3["counts"].values()), m3["total"])
        self.assertEqual(m3["risk_level"], "Critical")
        self.assertEqual(len(m3["remediations"]), m3["total"])
        self.assertEqual(m3["remediations"][0]["priority_rank"], 1)
        self.assertEqual(m3["remediations"][0]["severity"], "Critical")

        # persistence / retrieval
        full = self.api.c.get(f"/api/scans/{sid}").get_json()
        self.assertEqual(full["scan"]["status"], "completed")
        self.assertEqual(len(full["findings"]), m3["total"])
        self.assertEqual(full["risk"]["security_score"], m3["security_score"])
        hist = self.api.c.get("/api/scans").get_json()["scans"]
        self.assertTrue(any(s["id"] == sid and s["security_score"] == m3["security_score"] for s in hist))

        # pdf
        pdf = self.api.c.get(f"/scans/{sid}/report.pdf")
        self.assertEqual(pdf.status_code, 200)
        self.assertEqual(pdf.mimetype, "application/pdf")
        self.assertTrue(pdf.data.startswith(b"%PDF") and len(pdf.data) > 5000)

        # dashboard reflects real data
        dash = self.api.c.get("/api/dashboard").get_json()
        self.assertGreaterEqual(dash["total_scans"], 1)
        self.assertGreaterEqual(dash["critical"], 4)
        self.assertEqual(dash["total_findings"], sum(dash["severity"].values()))

        # pages render
        for path in ("/", "/module1", "/module2", "/module3", "/history", "/reports", f"/scan/{sid}"):
            self.assertEqual(self.api.c.get(path).status_code, 200, path)

        # isolation: a second user cannot see the scan
        other = ApiClient(self.app)
        other.register("second", "password123")
        self.assertEqual(other.login("second", "password123").status_code, 302)
        self.assertEqual(other.c.get(f"/api/scans/{sid}").status_code, 404)
        self.assertEqual(other.c.get(f"/scans/{sid}/report.pdf").status_code, 404)

        # delete
        self.assertEqual(self.api.delete(f"/api/scans/{sid}").status_code, 200)
        self.assertEqual(self.api.c.get(f"/api/scans/{sid}").status_code, 404)

    def test_11_hardened_lab_scores_high(self):
        body = self.api.post("/api/scan/full", {"url": self.hard.url, "authorized": True}).get_json()
        self.assertTrue(body["ok"])
        sid = body["scan_id"]
        full = self.api.c.get(f"/api/scans/{sid}").get_json()
        codes = {f["code"] for f in full["findings"]}
        self.assertFalse({c for c in codes if c.startswith(("HDR-", "COOKIE-", "DIR-", "FILE-"))} - {"HDR-HSTS-MISSING"},
                         f"unexpected findings on hardened target: {codes}")
        self.assertGreaterEqual(full["risk"]["security_score"], 90)

    def test_12_full_scan_and_rerun_replaces_results(self):
        sid = self.api.post("/api/scan/full", {"url": self.vuln.url, "authorized": True}).get_json()["scan_id"]
        n1 = len(self.api.c.get(f"/api/scans/{sid}").get_json()["findings"])
        self.api.post("/api/module2/detect", {"scan_id": sid})
        n2 = len(self.api.c.get(f"/api/scans/{sid}").get_json()["findings"])
        self.assertEqual(n1, n2)  # no duplicate accumulation
        self.assertIsNone(self.api.c.get(f"/api/scans/{sid}").get_json()["risk"])  # stale risk was cleared

    def test_13_pdf_requires_module3(self):
        sid = self.api.post("/api/module1/scan", {"url": self.hard.url, "authorized": True}).get_json()["scan_id"]
        self.assertEqual(self.api.c.get(f"/scans/{sid}/report.pdf").status_code, 400)

    def test_14_rate_limit(self):
        app, tmp = make_test_app(SCAN_RATE_LIMIT=2)
        try:
            api = ApiClient(app); api.login()
            codes = [api.post("/api/module1/scan", {"url": self.hard.url, "authorized": True}).status_code for _ in range(3)]
            self.assertEqual(codes, [200, 200, 429])
        finally:
            cleanup(tmp)


class RedirectSafetyTests(unittest.TestCase):
    def test_redirect_to_metadata_is_blocked(self):
        from flask import Flask, redirect
        evil = Flask(__name__)
        evil.add_url_rule("/", "r", lambda: redirect("http://169.254.169.254/latest/meta-data/"))
        with LabServer(evil) as srv:
            cfg = run_module1(srv.url, scan_settings(TEST_SETTINGS))
        self.assertIn("blocked", (cfg["connectivity"]["primary"]["blocked_redirect"] or "").lower())


class TlsTests(unittest.TestCase):
    def test_self_signed_certificate_is_inspected(self):
        tmp = tempfile.mkdtemp()
        try:
            pair = make_self_signed_cert(tmp)
            if not pair:
                self.skipTest("openssl CLI not available")
            from flask import Flask
            app = Flask(__name__)
            app.add_url_rule("/", "i", lambda: "ok")
            import ssl
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(*pair)
            with LabServer(app, ssl_context=ctx) as srv:
                info = check_ssl("127.0.0.1", srv.port, "127.0.0.1", 4)
                self.assertTrue(info["checked"])
                self.assertFalse(info["valid"])
                self.assertIn("self_signed", info["problems"])
                self.assertNotIn("hostname_mismatch", info["problems"])
                self.assertEqual(info["subject"], "localhost")
                self.assertTrue(28 <= info["days_remaining"] <= 30)
                self.assertTrue(info["tls_version"].startswith("TLSv1"))
                cfg = run_module1(f"https://127.0.0.1:{srv.port}/", scan_settings(TEST_SETTINGS))
                self.assertTrue(cfg["reachable"] and cfg["is_https"])
                self.assertIn("self_signed", cfg["ssl"]["problems"])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
