# UBIX Shield AI
**Scan smarter. Stay safer.** Privacy-first cross-platform security screening by UBIX.

> Development release 0.3.3 (build 6) has six compiled platform artifacts. The previous iOS simulator connection timed out twice in [CI run #15](https://github.com/ubaidhabib0/shield-ai/actions/runs/50389403456). [CI run #20](https://github.com/ubaidhabib0/shield-ai/actions/runs/50485214093) validates the revised simulator startup; at this review, six jobs had passed and the iOS native test was running. No physical-device or production signing validation is implied. Scores reflect warning indicators rather than verified safety or phishing verdicts.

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
Set the Shield server in app Settings to `http://localhost:8000` for web/desktop development. Android emulator development may use `http://10.0.2.2:8000` with Android debug networking configured. Account authentication requires HTTPS for release builds.

## Live development deployment

- API base: https://ubix-shield-api-h2b6.onrender.com
- [Health endpoint](https://ubix-shield-api-h2b6.onrender.com/health) · [Interactive API documentation](https://ubix-shield-api-h2b6.onrender.com/docs)
- Render free API and private Redis-compatible cache; dedicated Neon PostgreSQL database.
- Live smoke test: URL and message scans, local advice, registration/login, authenticated metadata history create/read/clear, logout and rejected revoked token all passed.
- To connect the installed native app, enter the API base in Settings → Server URL; leave it blank to keep screening on-device. The hosted web app is https://ubix-shield-web.onrender.com; its exact HTTPS origin is allowed by the API.
- The hosted API has an optional configured AI-provider integration with fallback to local guidance. The provider receives risk metadata only. A free Render instance can cold-start, so retry after it wakes if the app falls back to offline screening.

## Reproducible validation

From `backend/`, run `python -m unittest discover -s tests -v` and `python evaluate_screening.py`. The evaluation uses sixteen fictional labeled scenarios and reports false-positive and false-negative tradeoffs for several thresholds; it is not evidence of real-world detection accuracy. The Python dependency versions are pinned to the observed Linux/Python 3.12 CI resolution, not a hash-locked multi-platform dependency manifest. Update the pins together with the dependency audit and tests.

For an authorized Shield API HTTPS deployment, run `python verify_deployment.py https://ubix-shield-api-h2b6.onrender.com`. This checks health, headers, synthetic scans and invalid-input redaction; it does not create an account or verify production identity, storage, camera functionality or complete security. Review [release gates](RELEASE_CHECKLIST.md) before publishing.

## Deployment
`compose.yaml` provisions local Docker PostgreSQL, Redis and API containers. Copy `.env.example` to `.env`, choose a strong URL-safe random database password and set `SHIELD_ALLOWED_ORIGINS` to exact trusted web origins, then run `docker compose up --build`. It binds the API to loopback; use a properly configured TLS proxy for external access.

The Render blueprint defines a free web API and a free, private Redis-compatible cache in Singapore. PostgreSQL is provisioned separately; supply a database connection URL through the platform's secret settings. The cache has no disk persistence on the free plan and rate-limit counters may reset after restarts. For a web client, configure its exact HTTPS origin in SHIELD_ALLOWED_ORIGINS. Review plan availability and limits before applying it. Do not provision paid resources without approval. Use a separate least-privilege database, TLS for remote services, restrict proxy trust, and avoid logging credentials or request bodies. Configure exact HTTPS web origins. Optional AI configuration consists of `AI_CHAT_URL` (complete HTTPS OpenAI-compatible chat-completions endpoint), `AI_API_KEY` and `AI_MODEL`; never commit them. Changes to DevGuard and AI integrations require repeat service validation.

### API
- GET /health
- POST /api/v1/scan — URL heuristic
- POST /api/v1/messages/scan — message heuristic
- POST /api/v1/auth/register, /login, /logout, /delete-account, /recovery-code, /recover — account/session (deletion requires password and active bearer)
- GET, POST, DELETE /api/v1/history — metadata only, bearer required
- POST /api/v1/explain — optional AI explanation or local fallback

## Security boundaries
No blanket guarantee of safety or detection accuracy. No verified reputation service is available by default. The API's optional history accepts client-reported metadata, not authoritative server audit evidence. Account sessions are kept in app memory; logout revokes the current token. Basic username/password accounts support password-confirmed deletion (including all live sessions and server history), and optional single-use recovery codes (created while authenticated with password confirmation, valid for one year); email reset/verification and MFA are not available. See [Privacy notice](PRIVACY.md). The SQLite mode and local rate-limiter fallback are development-only. Database integration tests must use a disposable instance. Native signing and app store publication have not been performed. Before a public production launch, complete independent review, real endpoint integration, camera and accessibility testing, secret and infrastructure configuration, dependency audits, and appropriate account recovery/privacy controls.

## Build artifacts

Development artifacts for v0.3.3 (build 6), from CI run #15. GitHub reports SHA-256 digests; archive contents have not been independently downloaded and rehashed during this review.

- [Android development-signed APK and SHA-256](https://github.com/ubaidhabib0/shield-ai/actions/runs/50389403456/artifacts/17267573195)
- [Windows x64](https://github.com/ubaidhabib0/shield-ai/actions/runs/50389403456/artifacts/17267592365)
- [Linux x64](https://github.com/ubaidhabib0/shield-ai/actions/runs/50389403456/artifacts/17267347903)
- [Web](https://github.com/ubaidhabib0/shield-ai/actions/runs/50389403456/artifacts/17265799925)
- [macOS development application](https://github.com/ubaidhabib0/shield-ai/actions/runs/50389403456/artifacts/17268936626)
- [iOS unsigned device build (not installable)](https://github.com/ubaidhabib0/shield-ai/actions/runs/50389403456/artifacts/17271991283)

All six builds completed on the same application source revision. Android, Windows, Linux, web and macOS CI jobs passed; the iOS native test remains a separate open validation gate. The original backend run passed 25 tests and its strict Python dependency audit. A subsequent backend patch redacts validation error inputs; [patch CI](https://github.com/ubaidhabib0/shield-ai/actions/runs/50401185410) passed, and [regression-test CI](https://github.com/ubaidhabib0/shield-ai/actions/runs/50401414858) was queued at review. Deployment of that patch is not yet verified. GitHub Actions artifacts expire according to retention. See [Apple release checklist](APPLE_RELEASE.md) for signing, personal-device testing, and distribution requirements. Desktop binaries are not production-signed; macOS is not notarized. A weekly Python dependency audit runs separately; see [SECURITY.md](SECURITY.md).
