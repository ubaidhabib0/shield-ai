import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:ubix_shield_ai/main.dart';
import 'package:ubix_shield_ai/server_config.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('Offline scanning and opt-in history on native device', (tester) async {
    final preferences = await SharedPreferences.getInstance();
    // This test runs in an isolated CI app installation, never on a user account.
    await preferences.setBool('saveHistory', false);
    await preferences.remove('history');
    await preferences.remove(shieldOriginPreference);
    await preferences.remove(cloudScansPreference);
    await tester.pumpWidget(const ShieldApp());
    await tester.pumpAndSettle();

    Future<void> tapText(String label) async {
      final target = find.text(label).first;
      await tester.ensureVisible(target);
      await tester.tap(target);
      await tester.pumpAndSettle();
    }

    expect(find.text('Security overview'), findsOneWidget);
    await tapText('Settings');
    expect(tester.widget<TextField>(find.byKey(const Key('serverUrl'))).controller!.text, officialShieldOrigin);
    final historySwitch = find.widgetWithText(SwitchListTile, 'Save scan history locally');
    expect(tester.widget<SwitchListTile>(historySwitch).value, isFalse);
    await tester.tap(historySwitch);
    await tester.pumpAndSettle();
    expect(tester.widget<SwitchListTile>(historySwitch).value, isTrue);

    await tapText('Scanner');
    expect(tester.widget<SwitchListTile>(find.byKey(const Key('cloudUrlScans'))).value, isFalse);
    final urlField = find.widgetWithText(TextField, 'Website URL');
    expect(urlField, findsOneWidget);
    await tester.enterText(urlField, 'https://example.com/private-path?secret=synthetic');
    FocusManager.instance.primaryFocus?.unfocus();
    await tester.pumpAndSettle();
    await tapText('Analyze link');
    expect(find.text('Risk-signal score / 100'), findsOneWidget);
    expect(find.text('What we found'), findsOneWidget);

    await tapText('History');
    expect(find.text('Scan history'), findsOneWidget);
    expect(find.text('https://example.com'), findsOneWidget);
    await preferences.reload();
    final saved = preferences.getStringList('history')!;
    expect(saved, hasLength(1));
    expect(saved.single, isNot(contains('private-path')));
    expect(saved.single, isNot(contains('synthetic')));

    await tapText('Settings');
    await tapText('Save scan history locally');
    expect(find.text('Disable and clear history?'), findsOneWidget);
    await tapText('Clear');
    await tapText('History');
    expect(find.text('No saved scans yet.'), findsOneWidget);
    await preferences.reload();
    expect(preferences.getBool('saveHistory'), isFalse);
    expect(preferences.getStringList('history'), isEmpty);
  });
}
