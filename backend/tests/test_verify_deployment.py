import contextlib
import io
import unittest
import httpx
from unittest.mock import patch
from fastapi.testclient import TestClient
from main import app
from verify_deployment import check, validate_base, wait_for_health, main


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

    def test_transient_health_retries_before_post_requests(self):
        calls = []

        def handler(request):
            calls.append((request.method, request.url.path))
            if len(calls) == 1:
                return httpx.Response(503)
            return httpx.Response(200, json={"status": "ok"})

        with httpx.Client(base_url="https://example.org", transport=httpx.MockTransport(handler)) as client:
            with patch("verify_deployment.time.sleep") as sleep:
                response = wait_for_health(client, 30)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(calls, [("GET", "/health"), ("GET", "/health")])
        sleep.assert_called_once()

    def test_exhausted_readiness_or_bad_status_fails_without_posting(self):
        for status in (502, 401, 404, 500):
            calls = []

            def handler(request):
                calls.append(request.method)
                return httpx.Response(status)

            with self.subTest(status=status):
                with httpx.Client(base_url="https://example.org", transport=httpx.MockTransport(handler)) as client:
                    self.assertFalse(check(client)["health"])
                self.assertEqual(calls, ["GET"])

    def test_invalid_json_shapes_fail_without_posting(self):
        for response in (httpx.Response(200, json=[]), httpx.Response(200, text="<html>loading</html>")):
            with self.subTest(response=response):
                with httpx.Client(base_url="https://example.org", transport=httpx.MockTransport(lambda request: response)) as client:
                    self.assertFalse(check(client)["health"])

    def test_boolean_score_is_not_a_valid_numeric_result(self):
        def handler(request):
            if request.url.path == "/health":
                return httpx.Response(200, json={"status": "ok"})
            return httpx.Response(200, json={"score": False, "url": "https://example.org"})

        with httpx.Client(base_url="https://example.org", transport=httpx.MockTransport(handler)) as client:
            self.assertFalse(check(client)["url_scan"])

    def test_transport_dependency_error_is_sanitized(self):
        with patch("sys.argv", ["verify_deployment.py", "https://example.org"]), \
                patch("verify_deployment.httpx.Client", side_effect=ImportError("private details")), \
                contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(main(), 1)
        self.assertNotIn("private details", output.getvalue())
