# UBIX Shield AI
**Scan smarter. Stay safer.** Privacy-first cross-platform security screening by UBIX.

**Live development web app:** [Open Shield AI](https://ubix-shield-web.onrender.com/) · [API docs](https://ubix-shield-api-h2b6.onrender.com/docs) · [API health](https://ubix-shield-api-h2b6.onrender.com/health)

> **Development release 0.3.4 (build 7):** [CI run #23](https://github.com/ubaidhabib0/shield-ai/actions/runs/50494466867) passed all seven jobs. [CI run #24](https://github.com/ubaidhabib0/shield-ai/actions/runs/50498005072) repeated the successful six-platform matrix and backend validation at commit `6983b07`, including mandatory native iOS and macOS integration tests. No production signing, physical-device testing, or perfect phishing detection is implied.

## Features
- Responsive Flutter/Dart overview, URL scanner, reports, privacy settings and tools.
- On-device, offline URL and message screening; never automatically opens a scanned destination.
- QR link decoding on supported platforms (Android, iOS, macOS, web); paste fallback on Windows/Linux.
- Opt-in local history of up to 50 URL reports, limited to origin and risk metadata, with deletion.
- FastAPI JSON API with bounded request bodies, rate limits, versioned OWASP-aligned scrypt password hashes with transparent legacy migration, eight-hour opaque revocable bearer sessions, and isolated account history.
- Optional PostgreSQL storage and Redis shared rate limits; local SQLite development mode.
- Optional AI explanations receive only type, score, and signal count; no URL/message text. No model provider is configured by default.
- Optional DevGuard AI integration uses its documented authenticated phishing submission and result polling endpoints. Sign in with an existing DevGuard account; a scoped 15-minute memory-only token replaces manual token entry. Reputation lookup is off by default; enable only with consent. This is not OAuth single sign-on.
- CI for Flutter web, Android, Windows, macOS, unsigned iOS and Linux; backend tests including optional PostgreSQL and Redis integration tests. Build verification passed for all six targets; physical-device validation is still pending.

## Local setup
Prerequisites: Flutter SDK, Python 3.12, applicable target SDK. iOS requires 15.5 or newer because of the QR scanner dependency. The platform runners are generated using the official Flutter CLI to avoid overwriting app source. Platform camera and Internet permissions are configured by the bootstrap script.

Windows PowerShell:
```powershell
flutter doctor
cd mobile
.\bootstrap.ps1
flutter analyze
flutter test
flutter run -d chrome
```
If script execution policy prevents running PowerShell, use Git Bash with `bash bootstrap.sh` (Python 3 must be available as `python3`). The script generates Android, iOS, web, Windows, macOS and Linux runner templates; building requires the applicable host SDK. On later runs use `flutter pub get` rather than bootstrap. The app runs offline without the backend.

Backend:
```sh
cd backend
python -m venv .venv
# Activate the environment for your shell.
pip install -r requirements-dev.txt
python -m unittest discover -s tests -v
uvicorn main:app --host 127.0.0.1 --port 8000 --no-access-log
```
For a custom development backend, save `http://localhost:8000` as the Shield server in app Settings in a debug build for web/desktop development. Android emulator development may use `http://10.0.2.2:8000` with Android debug networking configured. Account authentication requires HTTPS for release builds.

## Live development deployment

- API base: https://ubix-shield-api-h2b6.onrender.com
- [Health endpoint](https://ubix-shield-api-h2b6.onrender.com/health) · [Interactive API documentation](https://ubix-shield-api-h2b6.onrender.com/docs)
- Render free API and private Redis-compatible cache; dedicated Neon PostgreSQL database.
- Previously observed live smoke test: URL and message scans, local advice, registration/login, authenticated metadata history create/read/clear, logout and rejected revoked token all passed.
- The official HTTPS Shield API is preconfigured in all new installations from 0.3.4 (build 7). No manual server entry is required for sign-in, registration, recovery and AI explanations. Settings can save a trusted custom origin, restore the official server, check connectivity or disable the Shield API; the selection persists across restarts. URL screening remains on-device by default: enable **Use Shield server for URL scans** in Scanner only if you intend to transmit eligible URLs. Changing the server resets that opt-in. Existing sessions remain bound to the signed-in server until sign-out. Readiness checks send only GET /health; account and scan submissions are not automatically retried. The hosted web app is https://ubix-shield-web.onrender.com; its exact HTTPS origin is allowed by the API.
- The hosted API has an optional configured AI-provider integration with fallback to local guidance. The provider receives risk metadata only. A free Render instance can cold-start. Explicit official-server requests can wait up to 85 seconds for readiness; local scans work without connectivity. If the service remains unavailable, retry later.

## Reproducible validation

From `backend/`, run `python -m unittest discover -s tests -v` and `python evaluate_screening.py`. The evaluation uses sixteen fictional labeled scenarios and reports false-positive and false-negative tradeoffs for several thresholds; it is not evidence of real-world detection accuracy. The Python dependency versions are pinned to the observed Linux/Python 3.12 CI resolution, not a hash-locked multi-platform dependency manifest. Update the pins together with the dependency audit and tests.

For an authorized Shield API HTTPS deployment, run `python verify_deployment.py https://ubix-shield-api-h2b6.onrender.com --wait-seconds 180`. This checks health, headers, synthetic scans and invalid-input redaction; it does not create an account or verify production identity, storage, camera functionality or complete security. Readiness retries are bounded and limited to transient health failures; scan assertions are not retried. The separate **Shield live development smoke** workflow runs on relevant main-branch pushes and can be dispatched manually. It checks the currently served public API; confirm Render's deployed revision separately. Normal push and pull request validation runs all seven jobs, while manual dispatch supports targeted diagnostics. Review [release gates](RELEASE_CHECKLIST.md) before publishing.

## Deployment
`compose.yaml` provisions local Docker PostgreSQL, Redis and API containers. Copy `.env.example` to `.env`, choose a strong URL-safe random database password and set `SHIELD_ALLOWED_ORIGINS` to exact trusted web origins, then run `docker compose up --build`. It binds the API to loopback; use a properly configured TLS proxy for external access.

The Render blueprint defines a free web API and a free, private Redis-compatible cache in Singapore. PostgreSQL is provisioned separately; supply a database connection URL through the platform's secret settings. The cache has no disk persistence on the free plan and rate-limit counters may reset after restarts. For a web client, configure its exact HTTPS origin in SHIELD_ALLOWED_ORIGINS. Review plan availability and limits before applying it. Do not provision paid resources without approval. Use a separate least-privilege database, TLS for remote services, restrict proxy trust, and avoid logging credentials or request bodies. Configure exact HTTPS web origins. Optional AI configuration consists of `AI_CHAT_URL` (complete HTTPS OpenAI-compatible chat-completions endpoint), `AI_API_KEY` and `AI_MODEL`; never commit them. Changes to DevGuard and AI integrations require repeat service validation.

### API
- GET /health
- POST /api/v1/scan — URL heuristic
- POST /api/v1/phishing/scan — authenticated migrated phishing screen
- POST /api/v1/integrations/devguard/phishing/scan — [disabled-by-default service contract](DEVGUARD_INTEGRATION.md)
- POST /api/v1/messages/scan — message heuristic
- POST /api/v1/auth/register, /login, /logout, /delete-account, /recovery-code, /recover — account/session (deletion requires password and active bearer)
- GET, POST, DELETE /api/v1/history — metadata only, bearer required
- POST /api/v1/explain — optional AI explanation or local fallback

## Security boundaries
No blanket guarantee of safety or detection accuracy. No verified reputation service is available by default. The API's optional history accepts client-reported metadata, not authoritative server audit evidence. Account sessions are kept in app memory; logout revokes the current token. Basic username/password accounts support password-confirmed deletion (including all live sessions and server history), and optional single-use recovery codes (created while authenticated with password confirmation, valid for one year); email reset/verification and MFA are not available. See [Privacy notice](PRIVACY.md). The SQLite mode and local rate-limiter fallback are development-only. Database integration tests must use a disposable instance. Native signing and app store publication have not been performed. Before a public production launch, complete independent review, real endpoint integration, camera and accessibility testing, secret and infrastructure configuration, dependency audits, and appropriate account recovery/privacy controls.

## Build artifacts

Development artifacts for v0.3.4 (build 7) from [CI run #24](https://github.com/ubaidhabib0/shield-ai/actions/runs/50498005072). GitHub reports the SHA-256 archive digests; these archive bytes were not independently rehashed in this review.

- [Android development-signed APK](https://github.com/ubaidhabib0/shield-ai/actions/runs/50498005072/artifacts/17314310229)
- [Windows x64](https://github.com/ubaidhabib0/shield-ai/actions/runs/50498005072/artifacts/17313574210)
- [Linux x64](https://github.com/ubaidhabib0/shield-ai/actions/runs/50498005072/artifacts/17312949257)
- [Web](https://github.com/ubaidhabib0/shield-ai/actions/runs/50498005072/artifacts/17312879376)
- [macOS development application](https://github.com/ubaidhabib0/shield-ai/actions/runs/50498005072/artifacts/17314076161)
- [iOS unsigned device build (not installable)](https://github.com/ubaidhabib0/shield-ai/actions/runs/50498005072/artifacts/17312819950)
- [iOS simulator diagnostics](https://github.com/ubaidhabib0/shield-ai/actions/runs/50498005072/artifacts/17314670020)

These are development builds, not store releases. GitHub Actions artifacts expire according to retention. See [Apple release checklist](APPLE_RELEASE.md), [release gates](RELEASE_CHECKLIST.md), and [security policy](SECURITY.md). Desktop binaries are not production-signed, and macOS is not notarized.

## Planned UBIX product boundary

Shield AI is being developed as the dedicated personal phishing and threat-screening service; DevGuard AI remains the software security and quality assessment platform. The existing optional DevGuard phishing integration must remain available while the migration is incomplete. The planned sequence is to port and validate the explainable phishing engine in Shield, integrate a versioned authenticated API into the clients, then verify availability, consent, least-privilege service authorization, rate limits, historical-report compatibility and end-to-end parity before retiring duplicate new-scan functionality in DevGuard. No historical assessment records or unrelated features should be removed. The current release still uses the existing integration, not the proposed architecture.
