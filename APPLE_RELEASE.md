# Apple platform validation and release checklist

## Verified development build — 0.3.1 (build 4)

Flutter 3.50.3, GitHub-hosted macOS arm64 runner. Application source revision `c145f4dcc2c6133b96a1288dfe189282c63cb535`. The subsequent Android CI fix did not change the app source.

| Target | Build | Artifact |
| --- | --- | --- |
| iOS | Release-mode device build without signing; not installable | [Unsigned Runner.app ZIP](https://github.com/ubaidhabib0/shield-ai/actions/runs/50354842601/artifacts/17252134827) |
| macOS | Release-mode development .app, not distribution-signed or notarized | [macOS development ZIP](https://github.com/ubaidhabib0/shield-ai/actions/runs/50354842601/artifacts/17252104856) |

[Apple build and test logs](https://github.com/ubaidhabib0/shield-ai/actions/runs/50354842601): both Apple jobs completed successfully, including platform configuration tests, analysis, Flutter tests, compilation and packaging. Artifacts require GitHub access and expire according to repository retention. These are not App Store releases or proof of on-device functionality.

## Revision 0.3.3 validation (native simulator gate passed in CI #20)

The 0.3.2 iOS simulator failed to compile `mobile_scanner` 6.x, which lacks iOS Swift Package Manager support, and the overall 15-minute simulator step timed out. Version 0.3.3 pins scanner 7.5.1 (Apple Vision and native SwiftPM support), raises the Dart SDK minimum to 3.7, and allows 35 minutes for simulator startup, build and testing. The real unsigned iOS release artifact is now built and checksummed before simulator testing; any integration test failure still fails CI. [CI run #15](https://github.com/ubaidhabib0/shield-ai/actions/runs/50389403456), source commit `d8d1e26ab4631f765613da0312e7460327072d92`, published all six target builds. The macOS job passed, including one native smoke test. The iOS release build and packaging passed, but attempt 1 of the mandatory simulator test timed out after boot and successful Xcode compilation; the exact post-build stall is not yet diagnosed. Attempt 2 also timed out waiting for the Flutter debug connection. The follow-up [CI run #20](https://github.com/ubaidhabib0/shield-ai/actions/runs/50485214093) uses a pinned macOS 15 runner, isolated debug build, bounded pre-test connection retry and diagnostics. All seven jobs passed, including the mandatory iOS integration test (log: `00:15 +1: All tests passed!`). [CI run #21](https://github.com/ubaidhabib0/shield-ai/actions/runs/50486396071) independently passed the same iOS test (log: `00:12 +1: All tests passed!`). The test covers offline URL screening and native opt-in local history, redaction and deletion, not physical-device or camera functionality.

| Target | Native smoke test | Development artifact |
| --- | --- | --- |
| macOS | Passed in run #20 | [Development ZIP](https://github.com/ubaidhabib0/shield-ai/actions/runs/50485214093/artifacts/17308887096) |
| iOS | Passed in run #20 and run #21 | [Unsigned Runner.app ZIP](https://github.com/ubaidhabib0/shield-ai/actions/runs/50485214093/artifacts/17308652002) |

GitHub artifact metadata includes SHA-256 digests; archive bytes have not been independently rehashed during this review. The iOS file is not installable. No physical-device camera or distribution validation is implied.

## Revision 0.3.2 validation

The macOS native test found a Material surface assertion while rendering history tiles in 0.3.1. The panel now uses a Material surface with the same shape, color and padding, preserving ink effects. Version 0.3.2 is being validated on all six targets before replacing the previous artifacts. Real-device and Apple distribution gates remain pending.

## Automated native testing

Apple CI now runs an offline URL scan and checks native SharedPreferences opt-in history, query/path redaction, and deletion using a macOS application and an available iPhone simulator. This test uses a synthetic URL; no network access or secret is needed. Native camera and real-device tests are still separate. Apple archives now include SHA-256 checksums. New native test results must be verified in Actions before claiming success.

## Local development and testing

On a Mac with Xcode, the applicable iOS SDK, Flutter and Python 3 installed, clone this repository. From a fresh clone:

```sh
cd mobile
flutter doctor
bash bootstrap.sh
flutter analyze
flutter test
flutter run -d macos
```

For iOS, open Simulator and use `flutter devices` then `flutter run -d DEVICE_ID`. For testing on a physical iPhone or iPad, select a signing team in Xcode's Runner workspace and use a supported device (project minimum is iOS 15.5; actual device/SDK compatibility also depends on Flutter and Xcode). A free Apple account can sign development builds for personal devices with time-limited provisioning. Do not try to install the unsigned CI artifact on a physical device.

Rebuild the Apple targets without touching primary-platform CI: GitHub Actions → Shield validation → Run workflow → platforms: apple. A manual run also validates the backend.

## Real-device acceptance checklist (pending)

- [ ] Verify startup on supported iPhone, iPad, and Mac; test resizing, rotation and accessibility.
- [ ] Verify QR camera permission granted, denied, and revoked; check paste fallback.
- [ ] Verify offline URL and message screening without visiting scanned destinations.
- [ ] Verify opt-in history, deletion and logout; confirm no secrets appear in logs.
- [ ] Verify HTTPS connectivity to Shield and optional consent-based DevGuard lookup in a test account; test cold start and offline fallback.
- [ ] Verify account recovery, logout, and account deletion on-device.
- [ ] Validate Apple privacy disclosures, bundled privacy manifests, release icons and metadata, minimum supported OS versions, and CPU architecture compatibility.

## Distribution gates (pending)

For iOS TestFlight or App Store delivery, enroll in the Apple Developer Program, register the final app identifier, configure signing/provisioning in Xcode, build a signed archive using `flutter build ipa`, validate it and upload to App Store Connect. Complete privacy and review requirements. For macOS, configure appropriate Apple distribution signing and use App Store Connect or Developer ID signing plus notarization for direct distribution. No private signing keys, Apple credentials, or provisioning materials should be committed to this repository. Keep them in a secure keychain or protected CI secret store. Do not disable Gatekeeper or security protections to distribute development builds.

No paid Apple enrollment or store submission has been made. Independent security testing and physical-device tests remain release gates.

Official references:
- [Apple developer account and membership](https://developer.apple.com/programs/)
- [Flutter iOS distribution](https://docs.flutter.dev/deployment/ios)
- [Flutter macOS distribution](https://docs.flutter.dev/platform-integration/macos/building)
