"""Synthetic parity and privacy regressions for the migrated phishing engine."""
import json
import unittest
from unittest.mock import Mock, patch

import httpx

from phishing import parse_phishing_url, screen_phishing, web_risk_lookup, WEB_RISK_URL


class PhishingTests(unittest.TestCase):
    def test_devguard_brand_indicators_and_official_hosts(self):
        for url in ("https://paypal.com", "https://login.microsoftonline.com", "https://support.apple.com"):
            with self.subTest(url=url):
                self.assertEqual(screen_phishing(url)["verdict"], "No warning signs detected")
        for url in ("https://paypa1.example.org", "https://microsfot.example.org", "https://apple.com.example.org"):
            with self.subTest(url=url):
                result = screen_phishing(url)
                self.assertEqual(result["verdict"], "Suspicious indicators")
                self.assertTrue(any("resembles" in x["title"] for x in result["findings"]))

    def test_legacy_signals_and_idna(self):
        for url, title in (
            ("http://example.org", "Unencrypted URL"),
            ("https://192.0.2.8", "IP address used in place of a domain"),
            ("https://a.b.c.example.org", "Deeply nested hostname"),
            ("https://example.org:8443", "Nonstandard web port"),
            ("https://éxample.org", "Internationalized domain deserves a closer look"),
        ):
            with self.subTest(url=url):
                self.assertIn(title, [x["title"] for x in screen_phishing(url)["findings"]])
        self.assertTrue(parse_phishing_url("https://éxample.org").host.startswith("xn--"))

    def test_invalid_urls_are_rejected(self):
        for raw in ("", "file:///etc/passwd", "https://a_b.example.org", "https://example.org:99999",
                    "https://example.org\\other", "https://%65xample.org", "http://127.1",
                    "https://a.example.org/with space", "https://example.org/" + "a" * 2048):
            with self.subTest(raw=raw[:35]):
                with self.assertRaises(ValueError):
                    parse_phishing_url(raw)

    def test_report_does_not_echo_credentials_path_query_or_fragment(self):
        marker = "synthetic-private-value"
        lookup = Mock()
        url = f"https://user:{marker}@example.org/reset/{marker}?token={marker}#{marker}"
        result = screen_phishing(url, reputation_consent=True, lookup=lookup)
        self.assertEqual(result["origin"], "https://example.org")
        self.assertEqual(result["verdict"], "Suspicious indicators")
        self.assertNotIn(marker, json.dumps(result))
        self.assertEqual(result["reputation"]["status"], "skipped")
        lookup.assert_not_called()

    def test_lookup_requires_consent_and_skips_obvious_private_or_test_targets(self):
        lookup = Mock()
        result = screen_phishing("https://shield-fixture.org/path", lookup=lookup)
        self.assertEqual(result["reputation"]["reason"], "consent_required")
        for target in ("http://127.0.0.1", "http://10.0.0.1", "https://[::1]",
                       "https://service.internal", "https://example.org/path", "https://site.test"):
            with self.subTest(target=target):
                result = screen_phishing(target, reputation_consent=True, lookup=lookup)
                self.assertEqual(result["reputation"]["reason"], "ineligible_url")
        lookup.assert_not_called()

    def test_consented_lookup_match_and_no_match_are_distinct(self):
        url = "https://shield-fixture.org/reset/private?x=synthetic"
        lookup = Mock(return_value={"status": "matched", "threat_types": ["SOCIAL_ENGINEERING"]})
        matched = screen_phishing(url + "#not-sent", reputation_consent=True, lookup=lookup)
        lookup.assert_called_once_with(url)
        self.assertEqual(matched["verdict"], "Known phishing listing")
        self.assertNotIn("synthetic", json.dumps(matched))
        lookup.return_value = {"status": "no_match", "threat_types": []}
        unmatched = screen_phishing(url, reputation_consent=True, lookup=lookup)
        self.assertEqual(unmatched["verdict"], "No warning signs detected")
        self.assertEqual(unmatched["reputation"]["status"], "no_match")

    def test_provider_disabled_and_unavailable_do_not_claim_safety(self):
        result = screen_phishing("https://paypa1.fixture.org", reputation_consent=True)
        self.assertEqual(result["reputation"]["status"], "unconfigured")
        self.assertEqual(result["verdict"], "Suspicious indicators")
        self.assertEqual(web_risk_lookup("https://shield-fixture.org", "")["status"], "unconfigured")

    def test_provider_transport_fixed_endpoint_and_strict_bounded_response(self):
        cases = [
            (200, b"{}", "no_match"),
            (200, b'{"threat":{"threatTypes":["SOCIAL_ENGINEERING"]}}', "matched"),
            (200, b'{"threat":{"threatTypes":["UNEXPECTED"]}}', "unavailable"),
            (200, b'{"error":"synthetic"}', "unavailable"),
            (200, b" " * 65537, "unavailable"),
            (302, b"{}", "unavailable"),
            (429, b"{}", "unavailable"),
        ]
        actual_client = httpx.Client
        marker = "synthetic-test-key"
        for status, body, expected in cases:
            with self.subTest(status=status, expected=expected, size=len(body)):
                def handle(request):
                    self.assertEqual(str(request.url).split("?")[0], WEB_RISK_URL)
                    self.assertEqual(request.headers["X-Goog-Api-Key"], marker)
                    self.assertNotIn(marker, str(request.url))
                    self.assertEqual(request.url.params["threatTypes"], "SOCIAL_ENGINEERING")
                    return httpx.Response(status, stream=httpx.ByteStream(body), headers={"Location": "https://not-contacted.example/"})

                def factory(**kwargs):
                    self.assertFalse(kwargs["follow_redirects"])
                    self.assertFalse(kwargs["trust_env"])
                    return actual_client(transport=httpx.MockTransport(handle), **kwargs)

                with patch("phishing.httpx.Client", side_effect=factory):
                    self.assertEqual(web_risk_lookup("https://shield-fixture.org", marker)["status"], expected)


if __name__ == "__main__":
    unittest.main()
