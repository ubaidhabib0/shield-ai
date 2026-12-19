import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:ubix_shield_ai/main.dart';
import 'package:ubix_shield_ai/server_config.dart';

void main() {
  testWidgets('default server is embedded and cloud scan stays opt-in', (tester) async {
    SharedPreferences.setMockInitialValues({});
    await tester.pumpWidget(const ShieldApp());
    await tester.pumpAndSettle();
    Future<void> tapLabel(String label) async {
      final finder = find.text(label).first;
      await tester.ensureVisible(finder);
      await tester.tap(finder);
      await tester.pumpAndSettle();
    }

    await tapLabel('Settings');
    final field = find.byKey(const Key('serverUrl'));
    expect(tester.widget<TextField>(field).controller!.text, officialShieldOrigin);
    await tapLabel('Scanner');
    final cloud = find.byKey(const Key('cloudUrlScans'));
    expect(tester.widget<SwitchListTile>(cloud).value, isFalse);
    await tester.ensureVisible(cloud);
    await tester.tap(cloud);
    await tester.pumpAndSettle();
    expect(tester.widget<SwitchListTile>(cloud).value, isTrue);

    await tapLabel('Settings');
    await tester.ensureVisible(field);
    await tester.enterText(field, 'https://custom.example');
    FocusManager.instance.primaryFocus?.unfocus();
    await tester.pumpAndSettle();
    await tapLabel('Save server');
    final prefs = await SharedPreferences.getInstance();
    expect(prefs.getString(shieldOriginPreference), 'https://custom.example');
    expect(prefs.getString(cloudScansPreference), isNull);
    await tapLabel('Scanner');
    expect(tester.widget<SwitchListTile>(cloud).value, isFalse);

    await tapLabel('Settings');
    await tapLabel('Disable Shield server');
    expect(prefs.getString(shieldOriginPreference), '');
    await tester.pumpWidget(const SizedBox.shrink());
    await tester.pumpAndSettle();
    await tester.pumpWidget(const ShieldApp());
    await tester.pumpAndSettle();
    await tapLabel('Settings');
    expect(tester.widget<TextField>(field).controller!.text, '');
    await tapLabel('Use official UBIX server');
    expect(prefs.getString(shieldOriginPreference), officialShieldOrigin);
    await tapLabel('Scanner');
    expect(tester.widget<SwitchListTile>(cloud).value, isFalse);
  });
}
