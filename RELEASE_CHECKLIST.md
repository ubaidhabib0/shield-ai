# Shield AI development-to-production release gates

Status recorded 2026-12-19. This is an acceptance checklist, not a release or security certification.

## Automated engineering
- [x] Original v0.3.3 development builds produced for six platforms (CI #15).
- [x] [CI #20](https://github.com/ubaidhabib0/shield-ai/actions/runs/50485214093) passed all seven jobs, including iOS native integration test (one test passed).
- [x] [CI #21](https://github.com/ubaidhabib0/shield-ai/actions/runs/50486396071) repeated the native iOS test and passed 35 backend tests, including PostgreSQL/Redis integration, with no known Python runtime vulnerabilities reported by pip-audit.
- [ ] Confirm Android build after Maven Central HTTP 429 interrupted run #21; caching and bounded cooldown changes must be validated by a successful build.
- [ ] All seven jobs pass on the final candidate commit, including runtime dependency audit and database/cache integration tests where configured.
- [ ] Download candidate artifacts, verify supplied SHA-256 checksums where available, and perform install/startup checks.
- [ ] Repeat the synthetic screening evaluation and obtain representative, independently labeled real-world data before any accuracy claims. Synthetic threshold results alone are insufficient.
- [ ] Run the non-destructive deployment smoke check against the intended live version. Use the separate live-smoke workflow and compare the deployed Render commit to the candidate. A free instance may cold-start.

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
