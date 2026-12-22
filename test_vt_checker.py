import unittest
from unittest.mock import Mock

import requests

import vt_checker as vt


def session(status=200, attributes=None):
    response = Mock(status_code=status)
    response.json.return_value = {"data": {"attributes": attributes or {}}}
    return Mock(get=Mock(return_value=response))


class VtCheckerTests(unittest.TestCase):
    def test_detect_type(self):
        cases = {
            "8.8.8.8": "ip", "2001:4860:4860::8888": "ip", "999.1.1.1": None,
            "example.com": "domain", "https://example.com/a": "url",
            "d" * 32: "hash", "a" * 40: "hash", "b" * 64: "hash", "c" * 33: None, "hello": None,
        }
        for value, expected in cases.items():
            self.assertEqual(vt.detect_type(value), expected, value)

    def test_refang(self):
        self.assertEqual(vt.refang("hxxps://evil[.]com/x"), "https://evil.com/x")

    def test_to_domain(self):
        self.assertEqual(vt.to_domain("https://user@evil.com:8080/login?x=1"), "evil.com")

    def test_verdicts(self):
        self.assertEqual(vt.verdict("ip", 5, 0), "MALICIOUS")
        self.assertEqual(vt.verdict("hash", 5, 0), "SUSPICIOUS")
        self.assertEqual(vt.verdict("domain", 0, 3), "SUSPICIOUS")
        self.assertEqual(vt.verdict("domain", 0, 0), "NO DETECTIONS")

    def test_lookup_counts_engines(self):
        attrs = {"last_analysis_stats": {"malicious": 6, "suspicious": 1, "harmless": 60}, "country": "DE"}
        result = vt.lookup(session(attributes=attrs), "185.220.101[.]45")
        self.assertEqual((result["verdict"], result["total"]), ("MALICIOUS", 67))
        self.assertEqual(result["details"], {"Country": "DE"})

    def test_not_found_is_unknown_not_clean(self):
        self.assertEqual(vt.lookup(session(404), "a" * 64)["verdict"], "UNKNOWN")

    def test_bad_key_is_reported(self):
        result = vt.lookup(session(401), "8.8.8.8")
        self.assertEqual(result["verdict"], "UNCHECKED")
        self.assertIn("API key", result["error"])

    def test_network_error_is_reported(self):
        broken = Mock(get=Mock(side_effect=requests.ConnectionError()))
        self.assertEqual(vt.lookup(broken, "8.8.8.8")["verdict"], "UNCHECKED")


if __name__ == "__main__":
    unittest.main()
