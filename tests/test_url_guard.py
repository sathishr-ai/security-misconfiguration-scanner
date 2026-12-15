import unittest

from scanners.url_guard import URLValidationError, normalize_url, validate_target


class UrlValidationTests(unittest.TestCase):
    def test_empty_and_malformed(self):
        for bad in ("", "   ", "http://", "ftp://example.com", "file:///etc/passwd", "http://a b.com",
                    "javascript:alert(1)", "http://user:pass@example.com", "http://example.com:99999"):
            with self.assertRaises(URLValidationError, msg=bad):
                normalize_url(bad)

    def test_scheme_defaulting(self):
        self.assertTrue(normalize_url("example.com").startswith("https://"))
        self.assertTrue(normalize_url("localhost:3000").startswith("http://"))

    def test_metadata_endpoints_always_blocked(self):
        for url in ("http://169.254.169.254/latest/meta-data/", "http://metadata.google.internal/",
                    "http://[fd00:ec2::254]/", "http://100.100.100.200/", "http://169.254.1.1/"):
            for allow in (False, True):
                with self.assertRaises(URLValidationError, msg=url):
                    validate_target(url, allow_localhost=allow, allow_private=allow)

    def test_private_ranges_blocked_by_default(self):
        for url in ("http://10.0.0.5/", "http://192.168.1.10/", "http://172.16.4.4/", "http://0.0.0.0/"):
            with self.assertRaises(URLValidationError, msg=url):
                validate_target(url, allow_localhost=True)
        self.assertEqual(validate_target("http://192.168.1.10/", allow_private=True)["ips"], ["192.168.1.10"])

    def test_obfuscated_loopback_blocked_outside_dev(self):
        for url in ("http://127.0.0.1/", "http://localhost/", "http://[::1]/", "http://2130706433/",
                    "http://[::ffff:127.0.0.1]/"):
            with self.assertRaises(URLValidationError, msg=url):
                validate_target(url, allow_localhost=False)

    def test_localhost_allowed_in_dev_mode(self):
        t = validate_target("http://localhost:3000/", allow_localhost=True)
        self.assertEqual(t["port"], 3000)
        self.assertTrue(t["explicit_port"])
        self.assertEqual(t["origin"], "http://localhost:3000")

    def test_public_ip_allowed(self):
        self.assertEqual(validate_target("https://93.184.216.34/")["ips"], ["93.184.216.34"])

    def test_unresolvable_host(self):
        with self.assertRaises(URLValidationError):
            validate_target("http://this-host-does-not-exist.invalid/")


if __name__ == "__main__":
    unittest.main()
