import unittest
from unittest.mock import patch
from fastapi.testclient import TestClient
from main import app
from verify_deployment import check, validate_base


class DeploymentSmokeTests(unittest.TestCase):
    def test_synthetic_endpoints_in_process(self):
        import os
        # This is intentionally independent of any real database or Redis account.
        with patch.dict(os.environ, {"REDIS_URL": "", "SHIELD_ENV": "development"}):
            with TestClient(app) as client:
                results = check(client)
        self.assertTrue(all(results.values()), results)

    def test_rejects_credentials_and_non_https_origins(self):
        for origin in ("http://example.org", "https://user:password@example.org",
                       "https://example.org/path", "https://example.org?private=1",
                       "https://example.org#fragment"):
            with self.subTest(origin=origin), self.assertRaises(ValueError):
                validate_base(origin)
        self.assertEqual(validate_base("https://example.org/"), "https://example.org")
