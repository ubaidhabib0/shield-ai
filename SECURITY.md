# Security review and release gates

Review date: 2026-12-18. This is a first-party source review and regression hardening pass, not independent penetration testing or certification.

## Implemented controls
- HTTPS only for remote account requests and a fixed DevGuard origin; redirects disabled.
- Separate DevGuard sign-in uses an expiring, narrowly scoped bearer token for phishing submissions and owner-specific phishing result reads. Passwords cleared from UI; tokens kept in memory. Disconnect clears local credentials, not all server sessions; the token expires within 15 minutes.
- Optional web API scans and DevGuard reputation requests require informed user action. Local history retains origin and risk metadata only. URL paths can contain sensitive information and explicit remote scans may disclose submitted URLs to the server.
- Backend response security headers, bounded requests, per-client and global AI rate limits, and fail-closed shared AI limits.
- Regression tests for privacy, scope, expiry, limits and headers. CI adds a Python runtime dependency vulnerability audit.

## Release gates still to verify
- Latest backend and all six Flutter target builds; disposable PostgreSQL and Redis integration tests; dependency audit results and remediation.
- Live scoped login, rejected untrusted origin, scope enforcement, assessment submission and retrieval after deploy.
- Independent security review, secret rotation procedure, server token revocation for disconnect, MFA/account recovery, account deletion and retention policies.
- Physical phone/tablet/desktop testing (including camera permissions and accessibility); native production signing, store developer accounts and review.
- Detection performance needs a representative labeled evaluation set. Heuristic labels are not guaranteed safety or verified phishing verdicts.

Report security concerns privately to the repository maintainer; do not post credentials or private URLs in public issues.
