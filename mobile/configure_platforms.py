"""Configure generated runners for network access and supported QR camera permission."""
from pathlib import Path
import plistlib

root=Path(__file__).resolve().parent
manifest=root/"android/app/src/main/AndroidManifest.xml"
if manifest.exists():
    text=manifest.read_text()
    for permission in ("INTERNET","CAMERA"):
        if f'android.permission.{permission}' not in text:
            text=text.replace("<application",f'<uses-permission android:name="android.permission.{permission}" />\n    <application',1)
    manifest.write_text(text)
for rel in ("ios/Runner/Info.plist","macos/Runner/Info.plist"):
    path=root/rel
    if path.exists():
        with path.open("rb") as fp: data=plistlib.load(fp)
        data["NSCameraUsageDescription"]="Scan QR codes when you choose to use the scanner."
        with path.open("wb") as fp: plistlib.dump(data,fp)
for rel in ("macos/Runner/DebugProfile.entitlements","macos/Runner/Release.entitlements"):
    path=root/rel
    if path.exists():
        with path.open("rb") as fp: data=plistlib.load(fp)
        data["com.apple.security.network.client"]=True
        data["com.apple.security.device.camera"]=True
        with path.open("wb") as fp: plistlib.dump(data,fp)

for rel in ("android/app/build.gradle.kts","android/app/build.gradle"):
    path=root/rel
    if path.exists():
        text=path.read_text().replace("minSdk = flutter.minSdkVersion", "minSdk = 24").replace("minSdkVersion flutter.minSdkVersion", "minSdkVersion 24")
        path.write_text(text)
