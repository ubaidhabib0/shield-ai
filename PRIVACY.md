# UBIX Shield AI — development release privacy notice

Effective: 2026-12-19. Maintainer: UBIX / Ubaid Habib. This describes the implemented development release, not a certification of privacy compliance.

## Local features
URL and message heuristic analysis can run on-device without an account. QR scanning uses the camera when you grant permission; the decoded link is reviewed rather than automatically opened. Optional local history stores up to 50 URL origins, timestamps, scores and signals, not complete URL paths, queries or fragments. Clear history in Settings or disable saving to remove locally stored history.

## Optional external features
- The official Shield server address is preconfigured for explicitly requested account and AI actions, and saved server preferences contain only the selected origin and the origin you consented to use for cloud scans. No network request is made merely by launching the app. A connection check sends only a health request (no submitted content). URL scanning stays local by default; if you explicitly enable server URL scanning, eligible URLs may be sent to the selected server when you analyze a link. Changing the server clears that opt-in. Existing signed-in account operations remain bound to the account's original server until sign-out. URLs with embedded credentials, query strings or fragments are kept local by the Shield scanner. Do not submit URLs carrying sensitive information in their paths.
- Optional AI explanations send risk type, score and signal count to the configured AI service via the Shield backend, not raw URL or message content.
- A Shield account stores username, salted one-way password hash, session-token hash and expiry, optional recovery-code hash and expiry, and explicitly saved risk metadata (type, time, score and signal count; maximum 100 entries).
- DevGuard is separate. Sign-in sends credentials to the official DevGuard server and keeps its restricted short-lived token in memory. Submitting an assessment sends the URL to DevGuard; optional reputation lookup can share data with its configured provider. Remove private information first. DevGuard's separate data practices apply.
- Hosting and infrastructure providers may process network metadata and operational logs; provider log and backup retention is not independently verified. The application does not guarantee anonymity.

## Recovery codes
If signed in, you can generate an optional recovery code after confirming your current password. It is displayed once, never stored in plaintext by the backend, and you must save it privately. Creating a new code invalidates the previous one; successful reset consumes the code and revokes all Shield sessions. Codes expire after one year. If you lose both password and recovery code, recovery is not available. No email service or MFA is provided.

## Deletion and control
Delete saved local history in Settings. Clear server history or permanently delete your Shield account in More security tools while signed in; account deletion requires your current password, removes the live account and associated sessions/history, and does not delete separate DevGuard data or local history. Historical provider backups and logs may remain subject to the provider's retention policy. Sign out revokes the Shield token when the service is reachable; local sign-out clears it immediately. No account is required for offline screening.

## Contact
For privacy or security inquiries, contact the project maintainer privately via the GitHub profile: https://github.com/ubaidhabib0. Do not post credentials or private URLs in public issues.
