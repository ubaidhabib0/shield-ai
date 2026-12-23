# Shield / DevGuard integration contract (v1)

Shield owns phishing signals and optional reputation. DevGuard owns software
assessment queues, account ownership checks, quotas, and historical reports.
This is a disabled-by-default integration boundary, **not a live cutover**.

## Request

POST /api/v1/integrations/devguard/phishing/scan

- HTTPS only in hosted environments.
- Content-Type: application/json
- X-UBIX-DevGuard-Key: secret provisioned in the two backend secret stores.
- User bearer sessions are not accepted for service authentication.
- The credential is limited to this route. Never expose it to browsers, Flutter,
  source control, logs, or URLs.
- Generate a dedicated random URL-safe value from at least 32 random bytes;
  the accepted syntax is 43–128 URL-safe ASCII characters. Configure
  SHIELD_DEVGUARD_SERVICE_KEY on Shield. Leaving it unset disables this route.
  Changing/removing it revokes the previous value; coordinate rotation with
  DevGuard and verify the configuration before switching new assessments.

Example body for offline-origin-only screening:

```json
{"url":"https://example.org","credentials_present":false,"reputation_consent":false}
```

Before sending, DevGuard must remove user information and fragments. Without
explicit reputation consent, transmit only the normalized origin; when user
information was present, send the redacted origin with credentials_present=true.
Shield preserves the warning and suppresses all external lookups in that case.
With explicit consent and no credentials, the normalized path/query may be
sent for an eligible Google Web Risk lookup. No destination is opened.
The endpoint rejects extra fields, non-boolean flags, raw user information,
fragments and non-root paths/queries without appropriate consent. The encoded
URL limit is 8,192 characters; the global request limit remains 16 KiB.

## Response

HTTP 200 contains contract_version (integer 1), engine, host, origin, verdict,
findings, reputation and notes. No path, query, raw credentials or service key
is returned. The existing Shield account endpoint returns its prior shape.
Reputation states distinguish skipped, unconfigured, unavailable, no_match and
matched. An absent warning or unmatched provider response is not proof of safety.

- 401: missing/invalid dedicated credential.
- 422: invalid or insufficiently redacted input.
- 429: rate budget exceeded.
- 503: integration disabled or production shared limiter unavailable.

Only authenticated calls consume the 30-per-minute shared integration budget.
A separate per-address auth limiter and existing shared reputation budget also
apply. There is no account database or history access through this route.

## Cutover gates

1. Run the complete CI suite, including PostgreSQL and Redis.
2. Build a DevGuard backend-only client that validates the versioned response,
   uses a fixed HTTPS destination and bounded timeouts/response sizes, never
   follows redirects, never sends an account token or secret in a URL, and fails
   an unavailable assessment rather than claiming a safe verdict.
3. Provision the dedicated credential in protected backend settings only,
   then run authorized synthetic staging smoke tests with both services and
   check rate limiting, privacy, revocation, outage behavior and report parity.
4. Keep the legacy DevGuard engine until verified; do not remove existing
   historical data, assessment APIs, quota logic, billing or unrelated scans.
5. Enable new routing only behind a rollback-capable server configuration after
   staging/production smoke evidence. Remove duplication only after verification.

Native mobile signing and real-device testing are separate release gates.
