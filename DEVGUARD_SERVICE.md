# Shield–DevGuard service integration (candidate)

This document describes the new versioned Shield service contract. It does not
indicate that DevGuard has been connected or that the integration has been enabled.

## Trust boundary

The DevGuard **backend**, not its browser or Flutter client, may call a dedicated
Shield endpoint over HTTPS. Shield owns the phishing engine. User account sessions
are not valid service credentials and service credentials cannot access account
history or authenticated account scans. The caller must verify its user's identity,
authorization and affirmative consent before forwarding an assessment. No user
ID or account credentials are part of this request.

### Request

`POST https://ubix-shield-api-h2b6.onrender.com/api/v1/service/phishing/scan`

Headers: `Authorization: Bearer <service credential>`, `Content-Type: application/json`.

Example (synthetic URL):

```json
{
  "url": "https://example.org",
  "assessment_consent": true,
  "reputation_consent": false
}
```

The second consent flag is independent and defaults to false. The caller must
clearly disclose the destination of the URL data before collecting either
consent. Never forward credentials, fragments, private query parameters, or
user-identifying paths from DevGuard. Do not automatically retry with external
reputation enabled. Shield never opens the inspected site; if Web Risk is
explicitly enabled at the server and separately consented to, Shield may send
an eligible full URL to the provider.

The response is the existing Shield phishing report: `engine`, `host`, `origin`,
`findings`, `verdict`, `reputation`, and `notes`. It contains an explainable
heuristic verdict, not a guarantee. Service assessments do not create account
history entries.

| Status | Handling |
| --- | --- |
| 200 | Display findings and reputation status distinctly. |
| 401 | Treat as configuration/authentication failure; never expose credentials. |
| 403 | Assessment consent is missing or denied; do not retry. |
| 422 | Reject invalid input; do not echo raw input or credentials. |
| 429 | Show rate-limit guidance; do not loop retries. |
| 503 | Show integration unavailable; preserve working DevGuard features. |

## Provisioning (disabled until approved and verified)

Generate a cryptographically random, 256-bit opaque token using the
format `ubix_dg1_` followed by 43 URL-safe characters, through a secure
credential workflow. Do not print it, include it in a Git commit, or place it
in a frontend bundle. DevGuard stores only the raw service credential in its
backend secret store. Shield stores its lowercase SHA-256 digest in
`SHIELD_DEVGUARD_SERVICE_TOKEN_SHA256`. The Shield service endpoint remains
unavailable unless `SHIELD_DEVGUARD_SERVICE_ENABLED=true` and a structurally
valid digest is configured.

A replacement digest invalidates the old credential. Disabling the enable flag
revokes all service access. Rate limiting uses the existing Redis-compatible
limiter and fails closed in production. Authentication attempts are restricted
per source; successful service calls share a service-wide 20/minute limit and
the existing optional Web Risk daily budget.

## Migration acceptance

1. Pass the Shield engine, account API, contract and service API tests, including
   PostgreSQL and Redis CI integration; confirm Flutter mandatory native tests.
2. Deploy Shield with integration disabled; verify its ordinary account/client
   route is preserved.
3. Implement DevGuard's authorization-checked adapter, fixed HTTPS origin,
   bounded response size/time, explicit consent and safe outage UI.
4. Test both directions of credential isolation, rate-limit behavior, and
   provider-off fallback; activate credentials only in authorized secret stores.
5. Run live synthetic interoperability checks. Keep DevGuard's existing detector,
   history and unrelated functionality intact until verified parity and cutover.
6. Document independent accuracy evaluation and release/device/signing gaps.

No paid provider activation, live service credential generation or duplicate
detector removal is implied by this implementation.
