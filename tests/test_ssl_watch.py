"""Unit tests for ssl-watch. No network access required.

Run: python3 -m unittest discover -s tests -v
"""

import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import ssl_watch
from ssl_watch import (
    STATUS_CRITICAL,
    STATUS_ERROR,
    STATUS_EXPIRED,
    STATUS_OK,
    STATUS_WARN,
    CertResult,
    check_host,
    exit_code_for,
    host_bypasses_proxy,
    parse_cert_time,
    parse_proxy,
    parse_target,
    status_for,
)

FAKE_CERT = {
    "notBefore": "Jan  1 00:00:00 2026 GMT",
    "notAfter": "Jan 31 00:00:00 2026 GMT",
    "issuer": ((("commonName", "Test CA"),),),
    "subject": ((("commonName", "example.com"),),),
    "subjectAltName": (("DNS", "example.com"), ("DNS", "www.example.com")),
}


class ParseTargetTests(unittest.TestCase):
    def test_plain_host(self):
        self.assertEqual(parse_target("example.com", 443), ("example.com", 443))

    def test_host_with_port(self):
        self.assertEqual(parse_target("example.com:8443", 443), ("example.com", 8443))

    def test_ipv6_with_port(self):
        self.assertEqual(parse_target("[::1]:8443", 443), ("::1", 8443))

    def test_ipv6_default_port(self):
        self.assertEqual(parse_target("[2001:db8::1]", 443), ("2001:db8::1", 443))

    def test_empty_raises(self):
        with self.assertRaises(ValueError):
            parse_target("  ", 443)


class ParseCertTimeTests(unittest.TestCase):
    def test_double_space_day(self):
        dt = parse_cert_time("Jan  5 01:02:03 2026 GMT")
        self.assertEqual(dt, datetime(2026, 1, 5, 1, 2, 3, tzinfo=timezone.utc))

    def test_normal(self):
        dt = parse_cert_time("Dec 12 13:28:28 2026 GMT")
        self.assertEqual(dt.year, 2026)
        self.assertEqual(dt.month, 12)


class StatusTests(unittest.TestCase):
    def test_boundaries(self):
        self.assertEqual(status_for(-1, 30, 7), STATUS_EXPIRED)
        self.assertEqual(status_for(0, 30, 7), STATUS_CRITICAL)
        self.assertEqual(status_for(7, 30, 7), STATUS_CRITICAL)
        self.assertEqual(status_for(8, 30, 7), STATUS_WARN)
        self.assertEqual(status_for(30, 30, 7), STATUS_WARN)
        self.assertEqual(status_for(31, 30, 7), STATUS_OK)


class ExitCodeTests(unittest.TestCase):
    def _r(self, status):
        return CertResult(host="h", port=443, status=status)

    def test_all_ok(self):
        self.assertEqual(exit_code_for([self._r(STATUS_OK)]), 0)

    def test_warn(self):
        self.assertEqual(exit_code_for([self._r(STATUS_OK), self._r(STATUS_WARN)]), 1)

    def test_expired(self):
        self.assertEqual(exit_code_for([self._r(STATUS_EXPIRED)]), 1)

    def test_error_dominates(self):
        self.assertEqual(exit_code_for([self._r(STATUS_WARN), self._r(STATUS_ERROR)]), 2)


class CheckHostTests(unittest.TestCase):
    def test_ok_cert(self):
        now = datetime(2026, 1, 10, tzinfo=timezone.utc)
        with mock.patch.object(ssl_watch, "_fetch_cert", return_value=(FAKE_CERT, None)):
            r = check_host("example.com", 443, now=now)
        self.assertEqual(r.status, STATUS_WARN)  # 21 days left
        self.assertEqual(r.days_left, 21)
        self.assertEqual(r.issuer, "commonName=Test CA")
        self.assertEqual(r.sans, ["example.com", "www.example.com"])
        self.assertIsNone(r.error)

    def test_expired_cert(self):
        now = datetime(2026, 3, 1, tzinfo=timezone.utc)
        with mock.patch.object(ssl_watch, "_fetch_cert", return_value=(FAKE_CERT, None)):
            r = check_host("example.com", 443, now=now)
        self.assertEqual(r.status, STATUS_EXPIRED)
        self.assertLess(r.days_left, 0)

    def test_verify_error_escalates_ok_to_critical(self):
        now = datetime(2025, 12, 1, tzinfo=timezone.utc)
        with mock.patch.object(
            ssl_watch, "_fetch_cert", return_value=(FAKE_CERT, "self-signed certificate")
        ):
            r = check_host("example.com", 443, now=now, warn_days=30, crit_days=7)
        self.assertEqual(r.status, STATUS_CRITICAL)
        self.assertEqual(r.verify_error, "self-signed certificate")

    def test_network_error(self):
        with mock.patch.object(
            ssl_watch, "_fetch_cert", side_effect=ConnectionRefusedError("refused")
        ):
            r = check_host("example.com", 443)
        self.assertEqual(r.status, STATUS_ERROR)
        self.assertIn("ConnectionRefusedError", r.error)

    def test_to_dict_shape(self):
        r = CertResult(host="example.com", port=443, status=STATUS_OK, days_left=90)
        d = r.to_dict()
        self.assertEqual(d["host"], "example.com")
        self.assertEqual(d["days_left"], 90)
        self.assertEqual(d["sans"], [])


class ProxyTests(unittest.TestCase):
    def test_parse_with_auth(self):
        p = parse_proxy("http://user:p%40ss@proxy.local:3128")
        self.assertEqual((p.host, p.port, p.username, p.password),
                         ("proxy.local", 3128, "user", "p@ss"))

    def test_parse_bare_host(self):
        p = parse_proxy("proxy.local:8080")
        self.assertEqual((p.host, p.port), ("proxy.local", 8080))
        self.assertIsNone(p.username)

    def test_parse_bad_scheme(self):
        with self.assertRaises(ValueError):
            parse_proxy("socks5://proxy.local:1080")

    def test_no_proxy_suffix_match(self):
        self.assertTrue(host_bypasses_proxy("api.internal", "localhost,.internal"))
        self.assertTrue(host_bypasses_proxy("localhost", "localhost,.internal"))
        self.assertFalse(host_bypasses_proxy("example.com", "localhost,.internal"))
        self.assertFalse(host_bypasses_proxy("notinternal", ".internal"))

    def test_no_proxy_star(self):
        self.assertTrue(host_bypasses_proxy("anything.example", "*"))


if __name__ == "__main__":
    unittest.main()
