"""Regression tests for generated iOS platform configuration."""
import plistlib
import tempfile
import unittest
from pathlib import Path
from configure_platforms import configure_ios

class PlatformConfigTests(unittest.TestCase):
    def test_raises_all_targets_and_preserves_higher_versions(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            project = root / "ios/Runner.xcodeproj/project.pbxproj"
            project.parent.mkdir(parents=True)
            project.write_text("IPHONEOS_DEPLOYMENT_TARGET = 15.0;\nIPHONEOS_DEPLOYMENT_TARGET = 13.0;\nIPHONEOS_DEPLOYMENT_TARGET = 16.0;\n")
            pod = root / "ios/Podfile"
            pod.write_text("# platform :ios, '13.0'\ntarget 'Runner' do\nend\n")
            framework = root / "ios/Flutter/AppFrameworkInfo.plist"
            framework.parent.mkdir(parents=True)
            framework.write_bytes(plistlib.dumps({"MinimumOSVersion": "13.0"}))

            configure_ios(root)
            self.assertEqual(project.read_text().count("IPHONEOS_DEPLOYMENT_TARGET = 15.5;"), 2)
            self.assertIn("IPHONEOS_DEPLOYMENT_TARGET = 16.0;", project.read_text())
            self.assertIn("platform :ios, '15.5'", pod.read_text())
            self.assertEqual(plistlib.loads(framework.read_bytes())["MinimumOSVersion"], "15.5")
            first = [p.read_bytes() for p in (project, pod, framework)]
            configure_ios(root)
            self.assertEqual([p.read_bytes() for p in (project, pod, framework)], first)

    def test_podfile_added_later(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            project = root / "ios/Runner.xcodeproj/project.pbxproj"
            project.parent.mkdir(parents=True)
            project.write_text('IPHONEOS_DEPLOYMENT_TARGET = "15.0";')
            configure_ios(root)
            self.assertIn('IPHONEOS_DEPLOYMENT_TARGET = "15.5";', project.read_text())
            pod = root / "ios/Podfile"
            pod.write_text("target 'Runner' do\nend\n")
            configure_ios(root)
            self.assertTrue(pod.read_text().startswith("platform :ios, '15.5'"))

    def test_already_higher_podfile(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pod = root / "ios/Podfile"
            pod.parent.mkdir(parents=True)
            pod.write_text("platform :ios, '17.0'\n")
            configure_ios(root)
            self.assertIn("platform :ios, '17.0'", pod.read_text())

if __name__ == "__main__":
    unittest.main()
