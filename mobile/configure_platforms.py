"""Configure generated Flutter runners without lowering existing platform minimums."""
from pathlib import Path
import plistlib
import re

IOS_MINIMUM = "15.5"

def version(value: str) -> tuple[int, ...]:
    return tuple(int(part) for part in value.split("."))

def ios_floor(value: str) -> str:
    # Preserve deployment targets above the scanner's minimum.
    return max(value, IOS_MINIMUM, key=version)

def configure_ios(root: Path) -> None:
    project = root / "ios/Runner.xcodeproj/project.pbxproj"
    if project.exists():
        original = project.read_text()
        updated = re.sub(
            r"(IPHONEOS_DEPLOYMENT_TARGET\s*=\s*)([\"']?)(\d+(?:\.\d+)*)([\"']?)(\s*;)",
            lambda m: m[1] + m[2] + ios_floor(m[3]) + m[4] + m[5],
            original,
        )
        project.write_text(updated)

    # Flutter may create the Podfile only after dependencies resolve.
    # The Xcode project target is also updated so CocoaPods can infer it
    # correctly when the Podfile is generated later by Flutter.
    podfile = root / "ios/Podfile"
    if podfile.exists():
        source = podfile.read_text()
        platform = re.compile(r"(?m)^\s*#?\s*platform\s+:ios\s*,\s*(['\"])(\d+(?:\.\d+)*)\1\s*$")
        if platform.search(source):
            updated = platform.sub(lambda m: "platform :ios, '" + ios_floor(m[2]) + "'", source, count=1)
        else:
            updated = "platform :ios, '" + IOS_MINIMUM + "'\n" + source
        podfile.write_text(updated)

    framework = root / "ios/Flutter/AppFrameworkInfo.plist"
    if framework.exists():
        with framework.open("rb") as fp:
            data = plistlib.load(fp)
        minimum = data.get("MinimumOSVersion")
        if isinstance(minimum, str) and re.fullmatch(r"\d+(?:\.\d+)*", minimum):
            data["MinimumOSVersion"] = ios_floor(minimum)
        elif minimum is None:
            data["MinimumOSVersion"] = IOS_MINIMUM
        with framework.open("wb") as fp:
            plistlib.dump(data, fp)

def configure(root: Path) -> None:
    configure_ios(root)
    manifest = root / "android/app/src/main/AndroidManifest.xml"
    if manifest.exists():
        text = manifest.read_text()
        for permission in ("INTERNET", "CAMERA"):
            if f"android.permission.{permission}" not in text:
                text = text.replace("<application", f'<uses-permission android:name="android.permission.{permission}" />\n    <application', 1)
        manifest.write_text(text)
    for rel in ("ios/Runner/Info.plist", "macos/Runner/Info.plist"):
        path = root / rel
        if path.exists():
            with path.open("rb") as fp:
                data = plistlib.load(fp)
            data["NSCameraUsageDescription"] = "Scan QR codes when you choose to use the scanner."
            with path.open("wb") as fp:
                plistlib.dump(data, fp)
    for rel in ("macos/Runner/DebugProfile.entitlements", "macos/Runner/Release.entitlements"):
        path = root / rel
        if path.exists():
            with path.open("rb") as fp:
                data = plistlib.load(fp)
            data["com.apple.security.network.client"] = True
            data["com.apple.security.device.camera"] = True
            with path.open("wb") as fp:
                plistlib.dump(data, fp)
    for rel in ("android/app/build.gradle.kts", "android/app/build.gradle"):
        path = root / rel
        if path.exists():
            text = path.read_text().replace("minSdk = flutter.minSdkVersion", "minSdk = 24").replace("minSdkVersion flutter.minSdkVersion", "minSdkVersion 24")
            path.write_text(text)

if __name__ == "__main__":
    configure(Path(__file__).resolve().parent)
