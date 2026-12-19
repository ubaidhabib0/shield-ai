# Security review and release gates

Review date: 2026-12-19. This is a first-party source review and regression hardening pass, not independent penetration testing or certification.

## Implemented controls
- HTTPS only for remote account requests and a fixed DevGuard origin; redirects disabled.
- Separate DevGuard sign-in uses an expiring, narrowly scoped bearer token for phishing submissions and owner-specific phishing result reads. Passwords cleared from UI; tokens kept in memory. Disconnect clears local credentials, not all server sessions; the token expires within 15 minutes.
- Optional web API scans and DevGuard reputation requests require informed user action. Local history retains origin and risk metadata only. URL paths can contain sensitive information and explicit remote scans may disclose submitted URLs to the server.
- Backend response security headers, bounded requests, per-client and global AI rate limits, and fail-closed shared AI limits.
- Regression tests for privacy, scope, expiry, limits and headers. CI adds a Python runtime dependency vulnerability audit.

- Password hashes are versioned; new registrations use scrypt N=32768, r=8, p=3 with at most four concurrent derivations per process; existing hashes upgrade at successful login. No forced password reset. Older backend revisions cannot read v2 hashes; roll back only to a compatible build.
- Password-confirmed account deletion removes the account, active sessions and stored server metadata by cascading foreign keys. Local sign-out clears the client immediately, including on a network failure.

- Optional recovery codes use 256 bits of randomness, are stored as SHA-256 digests, rotate on issuance, expire after one year, and are atomically consumed on successful reset. Password recovery revokes all Shield sessions; create and privately keep a code before losing access. No email identity or MFA is implied.

## Verified evidence (2026-12-18)
- [Seven successful CI jobs](https://github.com/ubaidhabib0/shield-ai/actions/runs/50321754368): backend and all six Flutter targets; PostgreSQL and Redis integration tests; pip-audit found no known Python runtime vulnerabilities in this run.
- A synthetic DevGuard account received a scoped 900-second bearer without a cookie; trusted-origin preflight passed, foreign-origin preflight failed, general account and assessment listing access returned 403, phishing submission returned 202. After a subsequent redeploy, the production synthetic assessment returned 200 with completed status, Shield health and scans returned 200, and the AI explanation returned 200.
- A weekly Python dependency audit is configured; it checks known advisories, not every vulnerability. Desktop and unsigned iOS artifact packaging is configured for subsequent CI builds.

## Verified evidence (2026-12-19)
- [CI run #20](https://github.com/ubaidhabib0/shield-ai/actions/runs/50485214093) passed all seven jobs, including native iOS and macOS integration tests for offline scans and history behavior. [CI run #21](https://github.com/ubaidhabib0/shield-ai/actions/runs/50486396071) repeated the iOS success and passed 35 backend tests, including disposable PostgreSQL and Redis. Its strict Python runtime dependency audit reported no known vulnerabilities at run time.
- Python runtime pins and direct CI action commit pins were added after the earlier review. This does not constitute a hash-locked SBOM or prove supply-chain security.
- Render reported the run #21 commit live and startup logs showed successful Uvicorn startup following idle shutdown. This is platform evidence, not a live endpoint test; the separate non-destructive live smoke workflow is intended to verify the public API. Free-tier cold starts and cache resets remain operational limitations.

## Release gates still to verify
- Free-tier APIs may spin down; confirm availability after idle shutdown. v0.3.0 passed 24/24 backend tests including PostgreSQL/Redis and no known Python vulnerabilities; live synthetic deletion revoked both sessions and blocked subsequent login. The final candidate requires repeat CI and live verification; independent security review is still pending.
- Independent security review, secret rotation procedure, server token revocation for disconnect, MFA, email-based recovery, production backup retention and independent privacy review.
- Physical phone/tablet/desktop testing (including camera permissions and accessibility); native production signing, store developer accounts and review.
- Detection performance needs a representative labeled evaluation set. Heuristic labels are not guaranteed safety or verified phishing verdicts.

Report security concerns privately to the repository maintainer; do not post credentials or private URLs in public issues.
