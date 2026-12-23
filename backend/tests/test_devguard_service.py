"""Disabled-by-default service contract; all traffic and credentials are synthetic."""
import os
import unittest
from collections import OrderedDict
from unittest.mock import patch

from fastapi.testclient import TestClient

from main import app
import service

KEY = "s" * 43
PATH = "/api/v1/integrations/devguard/phishing/scan"


class DevGuardServiceTests(unittest.TestCase):
    def setUp(self):
        env = patch.dict(os.environ, {
            "SHIELD_ENV": "development", "REDIS_URL": "",
            "SHIELD_DEVGUARD_SERVICE_KEY": KEY,
            "SHIELD_WEB_RISK_ENABLED": "false", "SHIELD_WEB_RISK_API_KEY": "",
        })
        env.start()
        self.addCleanup(env.stop)
        windows = patch.object(service, "_windows", OrderedDict())
        windows.start()
        self.addCleanup(windows.stop)
        self.client = TestClient(app)
        self.addCleanup(self.client.close)

    def scan(self, url="https://example.org", headers=None, **options):
        return self.client.post(PATH, json={"url": url, **options}, headers=(
            {"X-UBIX-DevGuard-Key": KEY} if headers is None else headers
        ))

    def test_disabled_or_malformed_configuration_fails_closed(self):
        for key in ("", "short"):
            with self.subTest(key=key), patch.dict(os.environ, {"SHIELD_DEVGUARD_SERVICE_KEY": key}):
                self.assertEqual(self.scan().status_code, 503)

    def test_requires_dedicated_header_and_rejects_duplicates(self):
        for headers in ({}, {"Authorization": "Bearer " + KEY},
                        {"X-UBIX-DevGuard-Key": "x" * 43},
                        [("X-UBIX-DevGuard-Key", KEY), ("X-UBIX-DevGuard-Key", KEY)]):
            with self.subTest(headers=headers):
                self.assertEqual(self.scan(headers=headers).status_code, 401)

    def test_key_rotation_immediately_rejects_old_key(self):
        with patch.dict(os.environ, {"SHIELD_DEVGUARD_SERVICE_KEY": "r" * 43}):
            self.assertEqual(self.scan().status_code, 401)
            self.assertEqual(self.scan(headers={"X-UBIX-DevGuard-Key": "r" * 43}).status_code, 200)

    def test_report_contract_and_no_user_storage(self):
        with patch("service.store", side_effect=AssertionError("No account store")), \
             patch("service.web_risk_lookup") as provider:
            response = self.scan("https://paypa1.example.org")
        self.assertEqual(response.status_code, 200)
        report = response.json()
        self.assertEqual(report["contract_version"], 1)
        self.assertEqual(report["origin"], "https://paypa1.example.org")
        self.assertEqual(report["verdict"], "Suspicious indicators")
        self.assertEqual(report["reputation"]["status"], "skipped")
        self.assertEqual(response.headers["cache-control"], "no-store")
        provider.assert_not_called()
        self.assertNotIn(KEY, response.text)

    def test_rejects_private_url_data_without_consent_and_raw_credentials(self):
        for url, options in (
            ("https://example.org/private", {}),
            ("https://example.org/?secret=synthetic", {}),
            ("https://example.org/#synthetic", {"reputation_consent": True}),
            ("https://fixture:synthetic@example.org", {"reputation_consent": True}),
            ("https://example.org/private", {"credentials_present": True, "reputation_consent": True}),
        ):
            with self.subTest(url=url):
                response = self.scan(url, **options)
                self.assertEqual(response.status_code, 422)
                self.assertNotIn("synthetic", response.text)
                self.assertNotIn("private", response.text)

    def test_redacted_credentials_flag_preserves_warning_and_blocks_provider(self):
        with patch.dict(os.environ, {"SHIELD_WEB_RISK_ENABLED": "true", "SHIELD_WEB_RISK_API_KEY": "fixture"}), \
             patch("service.web_risk_lookup") as provider:
            response = self.scan("https://shield-fixture.org", credentials_present=True, reputation_consent=True)
        self.assertEqual(response.status_code, 200)
        result = response.json()
        self.assertEqual(result["findings"][0]["title"], "URL contains user information before the host")
        self.assertEqual(result["reputation"]["reason"], "ineligible_url")
        provider.assert_not_called()

    def test_consented_url_forwarded_only_to_configured_provider(self):
        with patch.dict(os.environ, {"SHIELD_WEB_RISK_ENABLED": "true", "SHIELD_WEB_RISK_API_KEY": "fixture"}), \
             patch("service.web_risk_lookup", return_value={"status": "no_match", "threat_types": []}) as provider:
            response = self.scan("https://shield-fixture.org/private?secret=synthetic", reputation_consent=True)
        self.assertEqual(response.status_code, 200)
        provider.assert_called_once_with("https://shield-fixture.org/private?secret=synthetic", "fixture")
        self.assertNotIn("synthetic", response.text)
        self.assertEqual(response.json()["reputation"]["status"], "no_match")

    def test_service_scope_cannot_access_user_history(self):
        headers = {"X-UBIX-DevGuard-Key": KEY}
        self.assertEqual(self.client.get("/api/v1/history", headers=headers).status_code, 401)
        self.assertEqual(self.client.post("/api/v1/phishing/scan", json={"url":"https://example.org"}, headers=headers).status_code, 401)

    def test_authenticated_shared_budget(self):
        for _ in range(30):
            self.assertEqual(self.scan().status_code, 200)
        self.assertEqual(self.scan().status_code, 429)

    def test_production_without_shared_limiter_fails_closed(self):
        with patch.dict(os.environ, {"SHIELD_ENV": "production", "REDIS_URL": ""}):
            self.assertEqual(self.scan().status_code, 503)

    def test_validation_is_strict_and_redacts_unknown_fields(self):
        response = self.scan(credentials_present="true", synthetic_secret="synthetic")
        self.assertEqual(response.status_code, 422)
        self.assertNotIn("synthetic", response.text)


if __name__ == "__main__":
    unittest.main()
