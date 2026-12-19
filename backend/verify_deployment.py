"""Non-destructive Shield development deployment smoke check."""
import argparse
import json
import time
from urllib.parse import urlsplit

import httpx


def json_object(response):
    try:
        payload = response.json()
    except ValueError:
        return {}
    return payload if isinstance(payload, dict) else {}


def wait_for_health(client, wait_seconds=0):
    """Retry only transient readiness failures, never a scan or assertion."""
    deadline = time.monotonic() + wait_seconds
    while True:
        try:
            response = client.get("/health")
            if response.status_code not in (502, 503, 504):
                return response
        except (httpx.TimeoutException, httpx.ConnectError):
            if time.monotonic() >= deadline:
                raise
            response = None
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            if response is not None:
                return response
            raise httpx.ConnectError("Readiness deadline exceeded")
        time.sleep(min(5, remaining))


def check(client, wait_seconds=0):
    checks = {}
    health = wait_for_health(client, wait_seconds)
    checks["health"] = health.status_code == 200 and json_object(health).get("status") == "ok"
    checks["security_headers"] = (
        health.headers.get("cache-control") == "no-store"
        and health.headers.get("x-content-type-options") == "nosniff"
        and health.headers.get("x-frame-options") == "DENY"
    )
    if not checks["health"]:
        # Avoid sending synthetic POST requests to an unconfirmed service.
        return checks
    scan = client.post("/api/v1/scan", json={"url": "https://example.org"})
    scan_payload = json_object(scan)
    scan_score = scan_payload.get("score")
    checks["url_scan"] = (
        scan.status_code == 200 and type(scan_score) in (int, float) and scan_score == 0
        and scan_payload.get("url") == "https://example.org"
    )
    message = client.post("/api/v1/messages/scan",
                          json={"text": "Synthetic test: please send your verification code."})
    message_score = json_object(message).get("score")
    checks["message_scan"] = (
        message.status_code == 200 and type(message_score) in (int, float)
        and message_score > 0 and "Synthetic test:" not in message.text
    )
    # Invalid input should be rejected before any account lookup.
    marker = "qa7"
    invalid = client.post("/api/v1/auth/login",
                          json={"username": "synthetic_probe", "password": marker})
    checks["validation_redaction"] = (
        invalid.status_code == 422 and marker not in invalid.text
        and invalid.headers.get("cache-control") == "no-store"
    )
    return checks


def validate_base(url):
    parsed = urlsplit(url)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
            or parsed.password is not None or parsed.query or parsed.fragment
            or parsed.path not in ("", "/")):
        raise ValueError("Use an HTTPS origin without credentials, a path, or query.")
    return url.rstrip("/")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base_url", help="Shield API HTTPS origin")
    parser.add_argument("--wait-seconds", type=int, default=0,
                        choices=range(181), metavar="0..180",
                        help="Maximum readiness retry window for a cold start")
    args = parser.parse_args()
    try:
        with httpx.Client(base_url=validate_base(args.base_url), timeout=15,
                          follow_redirects=False) as client:
            results = check(client, wait_seconds=args.wait_seconds)
    except (ValueError, ImportError, httpx.HTTPError):
        # Do not print response bodies or exception details that may contain URLs.
        print("Smoke check failed: invalid origin, unavailable API, missing transport dependency or unexpected response.")
        return 1
    print(json.dumps(results, indent=2))
    return 0 if all(results.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
