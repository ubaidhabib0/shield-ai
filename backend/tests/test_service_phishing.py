"""Test the default-off, scope-bound service route through FastAPI."""
import hashlib
import os
import secrets
import tempfile
import unittest
from collections import OrderedDict
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient
from main import app
import service
from security import Store


class ServicePhishingTests(unittest.TestCase):
    def setUp(self):
        self.token = "ubix_dg1_" + secrets.token_urlsafe(32)
        self.env = patch.dict(os.environ, {
            "SHIELD_ENV": "development", "REDIS_URL": "",
            "SHIELD_DEVGUARD_SERVICE_ENABLED": "true",
            "SHIELD_DEVGUARD_SERVICE_TOKEN_SHA256": hashlib.sha256(self.token.encode()).hexdigest(),
            "SHIELD_WEB_RISK_ENABLED": "false", "SHIELD_WEB_RISK_API_KEY": "",
        })
        self.env.start()
        self.addCleanup(self.env.stop)
        windows = patch.object(service, "_windows", OrderedDict())
        windows.start()
        self.addCleanup(windows.stop)
        self.client = TestClient(app)
        self.addCleanup(self.client.close)
        self.headers = {"Authorization": "Bearer " + self.token}
        self.path = "/api/v1/service/phishing/scan"

    def scan(self, *, headers=None, **overrides):
        return self.client.post(self.path, headers=self.headers if headers is None else headers,
                                json={"url": "https://paypa1.fixture.org", "assessment_consent": True, **overrides})

    def test_default_off_and_invalid_config(self):
        with patch.dict(os.environ, {"SHIELD_DEVGUARD_SERVICE_ENABLED": "false"}):
            self.assertEqual(self.scan().status_code, 503)
        with patch.dict(os.environ, {"SHIELD_DEVGUARD_SERVICE_TOKEN_SHA256": ""}):
            self.assertEqual(self.scan().status_code, 503)
        self.assertEqual(self.scan().status_code, 200)

    def test_authentication_rejects_missing_malformed_and_wrong_credential(self):
        for header in ({}, {"Authorization": "Basic invalid"},
                       {"Authorization": "Bearer " + secrets.token_urlsafe(32)},
                       {"Authorization": "Bearer ubix_dg1_" + secrets.token_urlsafe(32)}):
            with self.subTest(kind=bool(header)):
                response = self.scan(headers=header)
                self.assertEqual(response.status_code, 401)
                self.assertNotIn(self.token, response.text)

    def test_service_scope_and_no_account_database_access(self):
        with patch("service.store", side_effect=AssertionError("service must not access accounts")) as store:
            response = self.scan(url="https://paypa1.fixture.org/private?token=synthetic")
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json()["verdict"], "Suspicious indicators")
            self.assertNotIn("synthetic", response.text)
            self.assertNotIn("private", response.text)
            self.assertEqual(response.headers["cache-control"], "no-store")
            # A service credential is not an account session or recovery code.
            response = self.client.get("/api/v1/history", headers=self.headers)
            self.assertEqual(response.status_code, 401)
            response = self.client.post("/api/v1/phishing/scan", headers=self.headers,
                                        json={"url": "https://example.org"})
            self.assertEqual(response.status_code, 401)
            store.assert_not_called()

    def test_actual_account_session_cannot_authorize_service(self):
        with tempfile.TemporaryDirectory() as temp:
            db = Store("sqlite:///" + str(Path(temp) / "service.sqlite3"))
            db.register("fixture", "synthetic-test-password")
            token = db.login("fixture", "synthetic-test-password")
            with patch.object(service, "_store", db):
                self.assertEqual(self.scan(headers={"Authorization": "Bearer " + token}).status_code, 401)

    def test_assessment_requires_explicit_boolean_consent(self):
        self.assertEqual(self.scan(assessment_consent=False).status_code, 403)
        self.assertEqual(self.scan(assessment_consent="true").status_code, 422)
        self.assertEqual(self.client.post(self.path, headers=self.headers,
                                         json={"url": "https://example.org"}).status_code, 422)

    def test_reputation_consent_independent_and_default_off(self):
        with patch("service.web_risk_lookup") as lookup:
            self.assertEqual(self.scan().json()["reputation"]["reason"], "consent_required")
            self.assertEqual(self.scan(reputation_consent=True).json()["reputation"]["status"], "unconfigured")
            lookup.assert_not_called()

    def test_provider_daily_limit_shared_with_account_route(self):
        actual_limit = service.limit
        from fastapi import HTTPException
        def limited(request, scope="scan", count=30, **kwargs):
            if scope == "phishing_reputation_shared_day":
                self.assertTrue(kwargs["shared"])
                raise HTTPException(429, "budget")
            return actual_limit(request, scope, count, **kwargs)
        with patch.dict(os.environ, {"SHIELD_WEB_RISK_ENABLED": "true",
                                     "SHIELD_WEB_RISK_API_KEY": "synthetic-only"}):
            with patch("service.limit", side_effect=limited), patch("service.web_risk_lookup") as lookup:
                response = self.scan(reputation_consent=True)
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.json()["reputation"]["reason"], "budget_or_limiter_unavailable")
                lookup.assert_not_called()

    def test_service_rate_limit(self):
        for _ in range(20):
            self.assertEqual(self.scan().status_code, 200)
        self.assertEqual(self.scan().status_code, 429)

    def test_credential_revocation_and_rotation(self):
        replacement = "ubix_dg1_" + secrets.token_urlsafe(32)
        with patch.dict(os.environ, {"SHIELD_DEVGUARD_SERVICE_TOKEN_SHA256": hashlib.sha256(replacement.encode()).hexdigest()}):
            self.assertEqual(self.scan().status_code, 401)
            self.assertEqual(self.scan(headers={"Authorization": "Bearer " + replacement}).status_code, 200)


if __name__ == "__main__":
    unittest.main()
