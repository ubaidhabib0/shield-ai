"""Exercise the migrated endpoint through the actual app and session store."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi import HTTPException
from fastapi.testclient import TestClient

import service
from main import app
from security import Store


class PhishingAPITests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.env = patch.dict(os.environ, {
            "SHIELD_ENV": "development", "REDIS_URL": "",
            "SHIELD_WEB_RISK_ENABLED": "false", "SHIELD_WEB_RISK_API_KEY": "",
        })
        self.env.start()
        self.addCleanup(self.env.stop)
        db = Store("sqlite:///" + str(Path(self.directory.name) / "test.sqlite3"))
        self.store_patch = patch.object(service, "_store", db)
        self.store_patch.start()
        self.addCleanup(self.store_patch.stop)
        self.windows_patch = patch.object(service, "_windows", service.OrderedDict())
        self.windows_patch.start()
        self.addCleanup(self.windows_patch.stop)
        self.client = TestClient(app)
        self.addCleanup(self.client.close)
        token = db.register("fixture", "synthetic-test-password")
        self.assertTrue(token)
        self.headers = {"Authorization": "Bearer " + db.login("fixture", "synthetic-test-password")}
        self.path = "/api/v1/phishing/scan"

    def scan(self, url="https://shield-fixture.org", **options):
        return self.client.post(self.path, json={"url": url, **options}, headers=self.headers)

    def test_auth_and_revoked_session(self):
        self.assertEqual(self.client.post(self.path, json={"url": "https://example.org"}).status_code, 401)
        self.assertEqual(self.scan().status_code, 200)
        self.assertEqual(self.client.post("/api/v1/auth/logout", headers=self.headers).status_code, 200)
        self.assertEqual(self.scan().status_code, 401)

    def test_legacy_scan_still_public_and_compatible(self):
        response = self.client.post("/api/v1/scan", json={"url": "https://example.org"})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["engine"], "Server rules")
        self.assertIn("score", response.json())

    def test_response_metadata_and_no_provider_by_default(self):
        marker = "synthetic-private"
        with patch("service.web_risk_lookup") as lookup:
            response = self.scan("https://paypa1.fixture.org/" + marker + "?token=" + marker)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.headers["cache-control"], "no-store")
            self.assertEqual(response.json()["origin"], "https://paypa1.fixture.org")
            self.assertEqual(response.json()["verdict"], "Suspicious indicators")
            self.assertNotIn(marker, response.text)
            self.assertEqual(response.json()["reputation"]["reason"], "consent_required")
            disabled = self.scan(reputation_consent=True)
            self.assertEqual(disabled.json()["reputation"]["status"], "unconfigured")
            lookup.assert_not_called()

    def test_validation_never_echoes_values_or_unknown_key(self):
        marker = "synthetic-private"
        for payload in ({"url": "file:///" + marker}, {"url": [marker]},
                        {"url": "https://example.org", "reputation_consent": "true"},
                        {"url": "https://example.org", marker: marker}):
            with self.subTest(payload=payload):
                response = self.client.post(self.path, json=payload, headers=self.headers)
                self.assertEqual(response.status_code, 422)
                self.assertNotIn(marker, response.text)

    def test_external_lookup_requires_consent_and_eligible_target(self):
        with patch.dict(os.environ, {"SHIELD_WEB_RISK_ENABLED": "true",
                                     "SHIELD_WEB_RISK_API_KEY": "synthetic-key"}):
            with patch("service.web_risk_lookup", return_value={"status": "matched", "threat_types": ["SOCIAL_ENGINEERING"]}) as lookup:
                self.scan()
                self.scan("https://example.org", reputation_consent=True)
                lookup.assert_not_called()
                result = self.scan("https://shield-fixture.org/path#private-fragment", reputation_consent=True)
                self.assertEqual(result.status_code, 200)
                self.assertEqual(result.json()["verdict"], "Known phishing listing")
                lookup.assert_called_once_with("https://shield-fixture.org/path", "synthetic-key")
                self.assertNotIn("synthetic-key", result.text)

    def test_provider_rate_budget_falls_back_without_external_call(self):
        actual_limit = service.limit
        def limited(request, scope="scan", count=30, **kwargs):
            if scope == "phishing_reputation_shared_day":
                raise HTTPException(429, "Budget exhausted")
            return actual_limit(request, scope, count, **kwargs)
        with patch.dict(os.environ, {"SHIELD_WEB_RISK_ENABLED": "true",
                                     "SHIELD_WEB_RISK_API_KEY": "synthetic-key"}):
            with patch("service.limit", side_effect=limited), patch("service.web_risk_lookup") as lookup:
                response = self.scan("https://paypa1.fixture.org", reputation_consent=True)
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.json()["reputation"]["reason"], "budget_or_limiter_unavailable")
                self.assertEqual(response.json()["verdict"], "Suspicious indicators")
                lookup.assert_not_called()

    def test_phishing_rate_limit_is_enforced(self):
        for _ in range(20):
            self.assertEqual(self.scan().status_code, 200)
        self.assertEqual(self.scan().status_code, 429)

    def test_scan_does_not_persist_history(self):
        before = self.client.get("/api/v1/history", headers=self.headers).json()
        self.assertEqual(self.scan().status_code, 200)
        self.assertEqual(self.client.get("/api/v1/history", headers=self.headers).json(), before)


if __name__ == "__main__":
    unittest.main()
