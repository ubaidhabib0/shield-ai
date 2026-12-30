# Shield AI development-to-production release gates

Status recorded 2026-12-19. This is an acceptance checklist, not a release or security certification.

## Automated engineering
- [x] Original v0.3.3 development builds produced for six platforms (CI #15).
- [x] [CI #20](https://github.com/ubaidhabib0/shield-ai/actions/runs/50485214093) passed all seven jobs, including iOS native integration test (one test passed).
- [x] [CI #21](https://github.com/ubaidhabib0/shield-ai/actions/runs/50486396071) repeated the native iOS test and passed 35 backend tests, including PostgreSQL/Redis integration, with no known Python runtime vulnerabilities reported by pip-audit.
- [x] Confirm Android build after Maven Central HTTP 429 interrupted run #21; Android release compilation, packaging and upload succeeded in [CI #23](https://github.com/ubaidhabib0/shield-ai/actions/runs/50494466867).
- [x] All seven CI jobs passed on v0.3.4 build 7, commit `f742ac6a7e51de6b41fc73592a9848e1b8a1240a` ([CI #23](https://github.com/ubaidhabib0/shield-ai/actions/runs/50494466867), 25m 18s). The [backend job](https://github.com/ubaidhabib0/shield-ai/actions/runs/50494466867/job/155804077682) passed its tests and runtime dependency audit, including PostgreSQL/Redis integration; the [native iOS integration log](https://github.com/ubaidhabib0/shield-ai/actions/runs/50494466867/job/155804078246#step:25:867) reports one test passed and exit code 0. The macOS native integration job also succeeded. This is a development candidate, not a production release.
- [ ] Download candidate artifacts, verify supplied SHA-256 checksums where available, and perform install/startup checks.
- [ ] Repeat the synthetic screening evaluation and obtain representative, independently labeled real-world data before any accuracy claims. Synthetic threshold results alone are insufficient.
- [ ] Run the non-destructive deployment smoke check against the intended live version. Use the separate live-smoke workflow and compare the deployed Render commit to the candidate. A free instance may cold-start.

## v0.3.4 build 7 development artifacts

GitHub Actions #23 produced the following six platform artifacts. The SHA-256 values below are the GitHub-reported archive digests, not a claim of independent rehashing or physical-device testing. Access and retention depend on GitHub. These are not production-signed distribution packages.

| Target | Download | SHA-256 (GitHub metadata) |
| --- | --- | --- |
| Android (debug-signed APK) | [Artifact](https://github.com/ubaidhabib0/shield-ai/actions/runs/50494466867/artifacts/17312183172) | `e3c19bf3aacae57f1417c4866f1d2787f9f105d58a069a13a2595edeb87e1617` |
| Windows x64 | [Artifact](https://github.com/ubaidhabib0/shield-ai/actions/runs/50494466867/artifacts/17312367656) | `94428ce74ad2b815be089ad337278a825111fb63e82dec97cc3524870f101ce2` |
| Linux x64 | [Artifact](https://github.com/ubaidhabib0/shield-ai/actions/runs/50494466867/artifacts/17312042844) | `143d90d84c7cfedd1b11919a06eb48cf4f66127acef0d0ef9a9e599bdf630a8e` |
| Web | [Artifact](https://github.com/ubaidhabib0/shield-ai/actions/runs/50494466867/artifacts/17312456876) | `bd9f99a926254e1e05722299e9392a04fa99df7c6c5621927c41573b5b6fa20f` |
| macOS (development) | [Artifact](https://github.com/ubaidhabib0/shield-ai/actions/runs/50494466867/artifacts/17311594940) | `78e02a78db200793dff598626f77e52219d40c609ec20f6f58639a2d1199bfc7` |
| iOS (unsigned; not installable) | [Artifact](https://github.com/ubaidhabib0/shield-ai/actions/runs/50494466867/artifacts/17311923584) | `0ace7e2b69868acb961134289862115d4477cfd981ba0a1a21cceb035cfa6477` |

[Simulator diagnostics](https://github.com/ubaidhabib0/shield-ai/actions/runs/50494466867/artifacts/17313337067) are available for troubleshooting; they are not an application package.

## Device acceptance evidence
Record device model, OS version, candidate commit/build, date, observed outcome and sanitized screenshots or logs. Never include passwords, private URLs, session tokens or recovery codes.
- [ ] Android phone/tablet: install, startup, rotate, camera permission grant/denial/revocation and QR paste fallback.
- [ ] iPhone/iPad: signed development installation, same camera and offline screening checks, accessibility and history deletion.
- [ ] macOS: startup, resize, camera permission and permission recovery.
- [ ] Windows/Linux: install/startup, resize, paste fallback and history deletion.
- [ ] Web: supported browsers, mobile responsive layout, secure-origin camera consent and offline fallback.
- [ ] All connected clients: test account registration, login, recovery code rotation, deletion, logout, revoked token and explicit DevGuard consent using a disposable account.

## Security and operational release
- [ ] Independent security and privacy review; verify production secret storage, rotation and backup retention.
- [ ] Validate production DB/cache readiness, HTTPS, exact CORS origins, fail-closed shared rate limits and cold-start behavior.
- [ ] Confirm dependency audit results on the exact candidate. Pin container base-image digests and generate hash-locked dependencies/SBOM for the release environment.
- [ ] Decide whether MFA and email recovery are release requirements; these are not currently implemented.
- [ ] Verify DevGuard integration against its current API without using personal credentials or changing DevGuard's repository.

## Distribution (requires owner access and signing material)
- [ ] Android release signing key and final app ID; keep credentials outside Git.
- [ ] Apple developer signing/provisioning and TestFlight/App Store review; macOS signing/notarization as appropriate.
- [ ] Windows/Linux production installer/distribution format and signing as appropriate.
- [ ] Privacy disclosures, store metadata, supported OS versions, versioned release notes and rollback plan.

Never treat a compiled unsigned artifact, a passing simulator test, or a vulnerability scanner result as proof of production readiness. Do not mark an item complete without evidence.

## DevGuard-AI integration evidence — 30 December 2026

The server-only scoped integration contract is already present on Shield main at `8f95a0f022234a4ea5172ade69338a013239efe9`; production DevGuard routing remains a separately reviewed decision. [Shield validation](https://github.com/ubaidhabib0/shield-ai/actions/runs/51438413487) passed seven jobs, including all six platform builds, and [public API smoke](https://github.com/ubaidhabib0/shield-ai/actions/runs/51438413494) succeeded. The subsequent weekly Python audit also passed. DevGuard's [staging API acceptance](https://github.com/ubaidhabib0/devguard-ai-backend/actions/runs/52168853577) and [Flutter live transport](https://github.com/ubaidhabib0/devguard-ai-frontend/actions/runs/52168524250) verified the Shield v1 provider, scoped server authentication, origin-only report history, reputation opt-out and PDF ownership. These are staging results, using synthetic accounts and separate credentials.

Keep the DevGuard production routing flag disabled and retain the independent Shield and DevGuard databases. Before any production cutover, confirm the candidate revisions, private credential rotation, availability and privacy behavior, fallback and operator rollback plan. Do not publish personal credentials, shared service keys or test codes. No actual payments, service account changes or production deployment are part of this evidence update.
