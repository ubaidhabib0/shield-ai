"""Privacy-preserving phishing screening; never contacts the inspected destination.

Migrates the explainable hostname indicators and Web Risk result semantics from
UBIX DevGuard AI. This module has no database, session, or UI dependencies.
"""
from dataclasses import dataclass
import ipaddress
import json
import re
import time
from urllib.parse import quote, urlsplit, urlunsplit

import httpx
import idna


DOMAIN_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
BRANDS = {
    "paypal": ("paypal.com",),
    "microsoft": ("microsoft.com", "microsoftonline.com", "live.com", "office.com"),
    "google": ("google.com",),
    "apple": ("apple.com", "icloud.com"),
    "github": ("github.com",),
    "netflix": ("netflix.com",),
    "facebook": ("facebook.com", "meta.com"),
}
WEB_RISK_URL = "https://webrisk.googleapis.com/v1/uris:search"
MAX_PROVIDER_BYTES = 65536


@dataclass(frozen=True)
class ParsedURL:
    normalized: str
    origin: str
    host: str
    scheme: str
    port: int | None
    credentials: bool
    unusual_port: bool
    address: ipaddress.IPv4Address | ipaddress.IPv6Address | None


def parse_phishing_url(raw: str, *, max_input_length: int = 2048) -> ParsedURL:
    raw = raw.strip()
    if (not raw or len(raw) > max_input_length or
            any(ch.isspace() or ord(ch) < 33 or ord(ch) == 127 or ch == "\\" for ch in raw)):
        raise ValueError("Enter a valid HTTP or HTTPS URL without whitespace.")
    if "://" not in raw:
        raw = "https://" + raw
    try:
        parts = urlsplit(raw)
        host = parts.hostname
        port = parts.port
        if not host or parts.scheme not in {"https", "http"} or "%" in host:
            raise ValueError
        credentials = parts.username is not None or parts.password is not None
        unusual = port not in (None, 443 if parts.scheme == "https" else 80)
        host = host.rstrip(".")
        try:
            address = ipaddress.ip_address(host)
            host = str(address)
        except ValueError:
            address = None
            host = idna.encode(host, uts46=True, std3_rules=True).decode("ascii").lower()
            if ("." not in host or not all(DOMAIN_LABEL.fullmatch(label) for label in host.split("."))
                    or not re.search(r"[a-z]", host.rsplit(".", 1)[-1])):
                raise ValueError
        authority = f"[{host}]" if address and address.version == 6 else host
        if unusual:
            authority += f":{port}"
        origin = urlunsplit((parts.scheme, authority, "", "", ""))
        normalized = urlunsplit((
            parts.scheme, authority,
            quote(parts.path or "/", safe="/%:@!$&'()*+,;=-._~"),
            quote(parts.query, safe="/?%:@!$&'()*+,;=-._~"), "",
        ))
        if len(normalized) > 8192:
            raise ValueError
        return ParsedURL(normalized, origin, host, parts.scheme, port, credentials, unusual, address)
    except (ValueError, UnicodeError) as exc:
        raise ValueError("Enter a valid HTTP or HTTPS URL with a valid host and port.") from None


def edit_distance_one(left: str, right: str) -> bool:
    if len(left) == len(right):
        differences = [i for i, pair in enumerate(zip(left, right)) if pair[0] != pair[1]]
        return len(differences) == 1 or (
            len(differences) == 2 and differences[1] == differences[0] + 1
            and left[differences[0]] == right[differences[1]]
            and left[differences[1]] == right[differences[0]]
        )
    shorter, longer = sorted((left, right), key=len)
    return len(longer) - len(shorter) == 1 and any(
        longer[:i] + longer[i+1:] == shorter for i in range(len(longer))
    )


def reputation_eligible(target: ParsedURL) -> bool:
    """No credentials, obvious private addresses or local/test names leave Shield."""
    if target.credentials:
        return False
    if target.address is not None:
        address = target.address
        return (address.is_global and not address.is_multicast and not address.is_reserved
                and not getattr(address, "ipv4_mapped", None)
                and not getattr(address, "sixtofour", None)
                and not getattr(address, "teredo", None))
    return (
        not target.host.endswith((".localhost", ".local", ".internal", ".test", ".invalid", ".example", ".onion"))
        and not any(target.host == h or target.host.endswith("." + h)
                    for h in ("example.com", "example.net", "example.org"))
    )


def reputation_result(status: str, *, reason: str | None = None) -> dict:
    result = {"status": status, "threat_types": ["SOCIAL_ENGINEERING"] if status == "matched" else []}
    if reason:
        result["reason"] = reason
    return result


def web_risk_lookup(normalized_url: str, api_key: str) -> dict:
    """Bounded Lookup API request to one fixed provider; never follows redirects."""
    if not api_key:
        return reputation_result("unconfigured")
    try:
        deadline = time.monotonic() + 5
        with httpx.Client(timeout=5, follow_redirects=False, trust_env=False) as client:
            with client.stream(
                "GET", WEB_RISK_URL,
                params={"threatTypes": "SOCIAL_ENGINEERING", "uri": normalized_url},
                headers={"X-Goog-Api-Key": api_key, "Accept": "application/json", "Accept-Encoding": "identity"},
            ) as response:
                response.raise_for_status()
                body = bytearray()
                for chunk in response.iter_raw(chunk_size=4096):
                    if time.monotonic() > deadline or len(chunk) > MAX_PROVIDER_BYTES - len(body):
                        raise ValueError
                    body.extend(chunk)
        data = json.loads(body)
        if data == {}:
            return reputation_result("no_match")
        if not isinstance(data, dict):
            raise ValueError
        threat = data.get("threat")
        if not isinstance(threat, dict) or threat.get("threatTypes") != ["SOCIAL_ENGINEERING"]:
            raise ValueError
        return reputation_result("matched")
    except (httpx.HTTPError, ValueError, TypeError, RecursionError):
        # Do not log the request, response, URL, key, or provider exception.
        return reputation_result("unavailable")


def screen_phishing(raw: str, *, reputation_consent: bool = False, lookup=None) -> dict:
    """DevGuard-compatible findings and verdict; no path/query/credentials in report."""
    return screen_parsed_phishing(parse_phishing_url(raw), reputation_consent=reputation_consent, lookup=lookup)


def screen_parsed_phishing(target: ParsedURL, *, reputation_consent: bool = False, lookup=None) -> dict:
    """Screen a validated target, including flags retained after credential redaction."""
    host = target.host
    findings = []

    def signal(severity, title, evidence):
        findings.append({
            "module": "Phishing signals", "severity": severity, "title": title,
            "evidence": evidence, "location": "",
            "recommendation": "Verify the destination through an official app or a bookmark before sharing information.",
        })

    if target.credentials:
        signal("high", "URL contains user information before the host", f"Actual host: {host}")
    if target.unusual_port:
        signal("low", "Nonstandard web port", str(target.port))
    if target.scheme == "http":
        signal("low", "Unencrypted URL", "The link uses HTTP.")
    if target.address is not None:
        signal("medium", "IP address used in place of a domain", str(target.address))
    labels = host.split(".")
    if any(label.startswith("xn--") for label in labels):
        signal("medium", "Internationalized domain deserves a closer look", host)
    if len(labels) >= 5 and target.address is None:
        signal("low", "Deeply nested hostname", host)
    tokens = re.split(r"[.\-]", host)
    for brand, official in BRANDS.items():
        if any(host == domain or host.endswith("." + domain) for domain in official):
            continue
        if brand in tokens or any(edit_distance_one(brand, token) for token in tokens[:-1]):
            signal("medium", f"Hostname resembles {brand} outside its listed domains", host)

    if not reputation_consent:
        reputation = reputation_result("skipped", reason="consent_required")
    elif not reputation_eligible(target):
        reputation = reputation_result("skipped", reason="ineligible_url")
    elif lookup is None:
        reputation = reputation_result("unconfigured")
    else:
        reputation = lookup(target.normalized)
    if reputation["status"] == "matched":
        signal("high", "Google Web Risk lists this URL for social engineering", "Google Cloud Web Risk Lookup API")
        verdict = "Known phishing listing"
    elif any(item["severity"] in {"high", "medium"} for item in findings) or len(findings) >= 2:
        verdict = "Suspicious indicators"
    elif findings:
        verdict = "Limited warning signs"
    else:
        verdict = "No warning signs detected"
    return {
        "engine": "Shield phishing rules v1", "host": host, "origin": target.origin,
        "findings": findings, "verdict": verdict, "reputation": reputation,
        "notes": [
            "URL indicators and available reputation data cannot establish who controls a site or guarantee that it is safe.",
            "The inspected destination is never opened. An eligible full URL is sent to Google only with explicit consent and enabled provider configuration.",
        ],
    }
