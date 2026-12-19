"""Non-destructive Shield development deployment smoke check."""
import argparse
import json
from urllib.parse import urlsplit

import httpx


def check(client):
    checks = {}
    health = client.get("/health")
    checks["health"] = health.status_code == 200 and health.json().get("status") == "ok"
    checks["security_headers"] = (
        health.headers.get("cache-control") == "no-store"
        and health.headers.get("x-content-type-options") == "nosniff"
        and health.headers.get("x-frame-options") == "DENY"
    )
    scan = client.post("/api/v1/scan", json={"url": "https://example.org"})
    checks["url_scan"] = (
        scan.status_code == 200 and scan.json().get("score") == 0
        and scan.json().get("url") == "https://example.org"
    )
    message = client.post("/api/v1/messages/scan",
                          json={"text": "Synthetic test: please send your verification code."})
    checks["message_scan"] = (
        message.status_code == 200 and message.json().get("score", 0) > 0
        and "Synthetic test:" not in message.text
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
    args = parser.parse_args()
    try:
        with httpx.Client(base_url=validate_base(args.base_url), timeout=15,
                          follow_redirects=False) as client:
            results = check(client)
    except (ValueError, httpx.HTTPError):
        # Do not print response bodies or exception details that may contain URLs.
        print("Smoke check failed: invalid origin, unavailable API or unexpected response.")
        return 1
    print(json.dumps(results, indent=2))
    return 0 if all(results.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
