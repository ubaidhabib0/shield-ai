# Security review and release gates

Review date: 2026-12-18. This is a first-party source review and regression hardening pass, not independent penetration testing or certification.

## Implemented controls
- HTTPS only for remote account requests and a fixed DevGuard origin; redirects disabled.
- Separate DevGuard sign-in uses an expiring, narrowly scoped bearer token for phishing submissions and owner-specific phishing result reads. Passwords cleared from UI; tokens kept in memory. Disconnect clears local credentials, not all server sessions; the token expires within 15 minutes.
- Optional web API scans and DevGuard reputation requests require informed user action. Local history retains origin and risk metadata only. URL paths can contain sensitive information and explicit remote scans may disclose submitted URLs to the server.
- Backend response security headers, bounded requests, per-client and global AI rate limits, and fail-closed shared AI limits.
- Regression tests for privacy, scope, expiry, limits and headers. CI adds a Python runtime dependency vulnerability audit.

## Verified evidence (2026-12-18)
- [Seven successful CI jobs](https://github.com/ubaidhabib0/shield-ai/actions/runs/50321754368): backend and all six Flutter targets; PostgreSQL and Redis integration tests; pip-audit found no known Python runtime vulnerabilities in this run.
- A synthetic DevGuard account received a scoped 900-second bearer without a cookie; trusted-origin preflight passed, foreign-origin preflight failed, general account and assessment listing access returned 403, phishing submission returned 202. Result retrieval after the latest change requires repeat live verification.
- A weekly Python dependency audit is configured; it checks known advisories, not every vulnerability. Desktop and unsigned iOS artifact packaging is configured for subsequent CI builds.

## Release gates still to verify
- Verify availability after free-tier service idle shutdown, complete the latest live assessment retrieval and validate newly configured artifacts.
- Independent security review, secret rotation procedure, server token revocation for disconnect, MFA/account recovery, account deletion and retention policies.
- Physical phone/tablet/desktop testing (including camera permissions and accessibility); native production signing, store developer accounts and review.
- Detection performance needs a representative labeled evaluation set. Heuristic labels are not guaranteed safety or verified phishing verdicts.

Report security concerns privately to the repository maintainer; do not post credentials or private URLs in public issues.
