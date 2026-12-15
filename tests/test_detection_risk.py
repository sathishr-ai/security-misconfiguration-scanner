import unittest

from modules.module2_detection import detect_cookies, detect_headers, detect_tls, detect_transport, dedupe
from modules.module3_risk_assessment import assess, compute_risk_level, REMEDIATION_KB
from scanners.cookie_analyzer import parse_cookies
from scanners.header_analyzer import analyze_security_headers


def cfg(headers=None, https=True, cookies=(), ssl=None, http_redirects=True):
    headers = headers or {}
    return {
        "host": "t.example", "input_url": "https://t.example/",
        "connectivity": {"primary": {"final_url": "https://t.example/", "final_scheme": "https" if https else "http", "status": 200},
                         "http": {"tested": True, "available": True, "status": 301, "redirects_to_https": http_redirects, "url": "http://t.example/"},
                         "https": {"tested": True, "available": https, "status": 200, "url": "https://t.example/", "error": None},
                         "target": {"host": "t.example"}},
        "header_analysis": analyze_security_headers(headers, https), "cookies": parse_cookies(list(cookies)),
        "disclosure": [], "cors": {}, "ssl": ssl or {"checked": False}}


def f(sev, conf="Confirmed", code="X", cat="c"):
    return {"code": code, "affected": code, "severity": sev, "confidence": conf, "category": cat, "title": code}


class DetectionTests(unittest.TestCase):
    def test_missing_headers_severities(self):
        by = {x["code"]: x for x in detect_headers(cfg())}
        self.assertEqual(by["HDR-HSTS-MISSING"]["severity"], "Medium")
        self.assertEqual(by["HDR-CSP-MISSING"]["severity"], "Medium")
        self.assertEqual(by["HDR-XCTO-MISSING"]["severity"], "Low")
        self.assertEqual(by["HDR-PERMISSIONS-MISSING"]["severity"], "Informational")
        self.assertTrue(all(x["evidence"] for x in by.values()))

    def test_no_hsts_finding_over_http(self):
        codes = {x["code"] for x in detect_headers(cfg(https=False))}
        self.assertNotIn("HDR-HSTS-MISSING", codes)

    def test_secure_config_has_no_header_findings(self):
        h = {"Strict-Transport-Security": "max-age=31536000", "Content-Security-Policy": "default-src 'self'",
             "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
             "Permissions-Policy": "camera=()"}
        self.assertEqual(detect_headers(cfg(h)), [])

    def test_cookie_grouping_and_severity(self):
        out = {x["code"]: x for x in detect_cookies(cfg(cookies=["sessionid=1", "theme=dark"]))}
        self.assertEqual(out["COOKIE-NO-SECURE"]["severity"], "Medium")  # one is session-like
        self.assertIn("sessionid", out["COOKIE-NO-SECURE"]["evidence"])
        out2 = {x["code"]: x for x in detect_cookies(cfg(cookies=["theme=dark"]))}
        self.assertEqual(out2["COOKIE-NO-SECURE"]["severity"], "Low")

    def test_transport_findings(self):
        c = cfg(https=False)
        c["connectivity"]["https"]["error"] = "refused"
        self.assertEqual(detect_transport(c)[0]["code"], "TRANSPORT-NO-HTTPS")
        c2 = cfg(http_redirects=False)
        self.assertIn("TRANSPORT-NO-REDIRECT", [x["code"] for x in detect_transport(c2)])

    def test_tls_findings(self):
        base = {"checked": True, "valid": False, "subject": "x", "issuer": "y", "not_after": "d", "san": [],
                "verification_error": "e", "legacy_protocols_accepted": [], "details_available": True}
        c = cfg(ssl={**base, "problems": ["expired"], "days_remaining": -3})
        self.assertEqual([x["severity"] for x in detect_tls(c)], ["Critical"])
        c = cfg(ssl={**base, "problems": [], "valid": True, "days_remaining": 10})
        self.assertEqual(detect_tls(c)[0]["code"], "SSL-EXPIRING")
        c = cfg(ssl={**base, "problems": ["self_signed", "hostname_mismatch"], "days_remaining": 200})
        self.assertEqual({x["code"] for x in detect_tls(c)}, {"SSL-SELF-SIGNED", "SSL-HOSTNAME-MISMATCH"})
        c = cfg(ssl={**base, "problems": [], "valid": True, "days_remaining": 200, "legacy_protocols_accepted": ["TLSv1"]})
        self.assertEqual(detect_tls(c)[0]["code"], "SSL-LEGACY-TLS")

    def test_dedupe(self):
        self.assertEqual(len(dedupe([f("Low", code="A"), f("Low", code="A")])), 1)


class RiskTests(unittest.TestCase):
    def test_score_formula(self):
        r = assess([f("Critical"), f("Medium", "Potential", code="Y")])
        self.assertEqual(r["risk_points"], 29.0)           # 25*1.0 + 8*0.5
        self.assertEqual(r["security_score"], 71)
        self.assertEqual(r["risk_level"], "High")
        self.assertEqual(r["counts"]["Critical"], 1)
        self.assertEqual((r["confirmed"], r["potential"]), (1, 1))

    def test_empty_is_perfect(self):
        r = assess([])
        self.assertEqual((r["security_score"], r["risk_level"], r["remediations"]), (100, "Low", []))

    def test_floor_at_zero_and_levels(self):
        self.assertEqual(assess([f("Critical", code=str(i)) for i in range(6)])["security_score"], 0)
        self.assertEqual(compute_risk_level(95, []), "Low")
        self.assertEqual(compute_risk_level(80, []), "Moderate")
        self.assertEqual(compute_risk_level(60, []), "High")
        self.assertEqual(compute_risk_level(10, []), "Critical")
        self.assertEqual(compute_risk_level(95, [f("Critical")]), "High")   # confirmed critical override
        self.assertEqual(compute_risk_level(95, [f("Critical", "Potential")]), "Low")

    def test_priority_order_and_remediation_for_every_finding(self):
        findings = [f("Low", code="HDR-XCTO-MISSING"), f("Critical", code="DIR-LISTING"), f("Medium", code="HDR-CSP-MISSING")]
        r = assess(findings)
        self.assertEqual([x["finding_code"] for x in r["remediations"]], ["DIR-LISTING", "HDR-CSP-MISSING", "HDR-XCTO-MISSING"])
        self.assertEqual([x["priority_rank"] for x in r["remediations"]], [1, 2, 3])
        for x in r["remediations"]:
            self.assertTrue(x["why_risky"] and x["recommendation"] and x["config_example"])

    def test_every_emitted_code_has_remediation(self):
        import re, modules.module2_detection as m2
        with open(m2.__file__, encoding="utf-8") as fh:
            src = fh.read()
        codes = set(re.findall(r'"((?:HDR|SSL|COOKIE|TRANSPORT|INFO|DIR|FILE)-[A-Z0-9-]+)"', src))
        missing = [c for c in codes if c not in REMEDIATION_KB]
        self.assertEqual(missing, [])


if __name__ == "__main__":
    unittest.main()
