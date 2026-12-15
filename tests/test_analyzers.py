import unittest

from scanners.cookie_analyzer import analyze_cookies, parse_cookies, parse_set_cookie
from scanners.directory_checker import _entries, _signature, SENSITIVE_ENTRY_RE
from scanners.header_analyzer import (analyze_cors, analyze_disclosure, analyze_security_headers,
                                      missing_security_headers)


class HeaderTests(unittest.TestCase):
    def test_all_missing_on_https(self):
        a = analyze_security_headers({}, True)
        self.assertEqual(set(missing_security_headers(a)),
                         {"Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options",
                          "X-Content-Type-Options", "Referrer-Policy"})

    def test_hsts_not_applicable_over_http(self):
        a = {r["header"]: r for r in analyze_security_headers({}, False)}
        self.assertEqual(a["Strict-Transport-Security"]["status"], "not_applicable")

    def test_good_headers_ok_and_case_insensitive(self):
        h = {"strict-transport-security": "max-age=31536000", "CONTENT-SECURITY-POLICY": "default-src 'self'",
             "x-frame-options": "DENY", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer"}
        a = {r["header"]: r for r in analyze_security_headers(h, True)}
        for name in ("Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options",
                     "X-Content-Type-Options", "Referrer-Policy"):
            self.assertEqual(a[name]["status"], "ok", name)

    def test_weak_values(self):
        h = {"Strict-Transport-Security": "max-age=300", "Content-Security-Policy": "script-src 'self' 'unsafe-inline'",
             "X-Frame-Options": "ALLOW-FROM x", "X-Content-Type-Options": "sniff", "Referrer-Policy": "unsafe-url"}
        a = {r["header"]: r for r in analyze_security_headers(h, True)}
        for name in h:
            self.assertEqual(a[name]["status"], "weak", name)

    def test_xfo_covered_by_csp_frame_ancestors(self):
        a = {r["header"]: r for r in analyze_security_headers({"Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'"}, True)}
        self.assertEqual(a["X-Frame-Options"]["status"], "ok")

    def test_disclosure_and_cors(self):
        d = analyze_disclosure({"Server": "Apache/2.4.1", "X-Powered-By": "PHP/8"})
        self.assertTrue(all(x["reveals_version"] for x in d))
        self.assertFalse(analyze_disclosure({"Server": "nginx"})[0]["reveals_version"])
        self.assertTrue(analyze_cors({"Access-Control-Allow-Origin": "*"})["wildcard"])


class CookieTests(unittest.TestCase):
    def test_parse_attributes(self):
        c = parse_set_cookie("sid=abc; Path=/; Secure; HttpOnly; SameSite=lax")
        self.assertTrue(c["secure"] and c["httponly"])
        self.assertEqual(c["samesite"], "Lax")
        self.assertTrue(c["sensitive"])
        self.assertNotIn("value", c)  # values are never kept

    def test_issue_detection(self):
        cookies = parse_cookies(["sessionid=1; Path=/", "t=1; SameSite=None", "csrftoken=x; Secure; SameSite=Lax"])
        res = {r["cookie"]: r["issues"] for r in analyze_cookies(cookies)}
        self.assertEqual(set(res["sessionid"]), {"no_secure", "no_httponly", "no_samesite"})
        self.assertIn("samesite_none_insecure", res["t"])
        self.assertEqual(res["csrftoken"], [])  # CSRF tokens legitimately readable by JS

    def test_duplicates_collapsed(self):
        self.assertEqual(len(parse_cookies(["a=1", "a=2"])), 1)


class DirectoryTests(unittest.TestCase):
    APACHE = '<html><head><title>Index of /x</title></head><h1>Index of /x</h1><a href="?C=N;O=D">Name</a><a href="/">Parent</a><a href="a.txt">a.txt</a><a href="db.sql">db.sql</a>'

    def test_signatures(self):
        self.assertIsNotNone(_signature(self.APACHE))
        self.assertIsNotNone(_signature("<title>listing directory /ftp</title>"))
        self.assertIsNotNone(_signature("<h1>Directory listing for /</h1>"))
        self.assertIsNone(_signature("<html><title>Welcome</title><a href='a'>Index</a></html>"))

    def test_entries_and_sensitive(self):
        names = _entries(self.APACHE)
        self.assertEqual(names, ["a.txt", "db.sql"])
        self.assertTrue(SENSITIVE_ENTRY_RE.search("db.sql"))
        self.assertFalse(SENSITIVE_ENTRY_RE.search("logo.png"))


if __name__ == "__main__":
    unittest.main()
