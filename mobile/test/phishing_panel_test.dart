import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:ubix_shield_ai/phishing_panel.dart';

Map<String, dynamic> fixture({String origin = 'https://paypa1.example.org'}) => {
  'engine': 'Shield phishing rules v1',
  'origin': origin,
  'verdict': 'Suspicious indicators',
  'reputation': {'status': 'skipped', 'threat_types': <String>[]},
  'findings': [
    {'severity': 'medium', 'title': 'Hostname resembles paypal outside its listed domains',
      'evidence': 'paypa1.example.org', 'recommendation': 'Verify the destination independently.'},
  ],
};

void main() {
  test('rejects sensitive URL components before network submission', () {
    for (final url in [
      'https://user:secret@example.org',
      'https://example.org/reset?token=secret',
      'https://example.org/path#secret',
    ]) {
      expect(() => phishingSubmissionUrl(url), throwsFormatException);
    }
    expect(phishingSubmissionUrl('paypa1.example.org/path'),
        'https://paypa1.example.org/path');
  });

  test('structured assessment rejects unexpected privacy and status fields', () {
    final assessment = PhishingAssessment.fromJson(fixture());
    expect(assessment.verdict, 'Suspicious indicators');
    expect(assessment.findings.single.severity, 'medium');
    for (final origin in ['https://example.org/private', 'https://user:secret@example.org',
      'https://example.org?q=secret', 'https://example.org#secret']) {
      expect(() => PhishingAssessment.fromJson(fixture(origin: origin)), throwsFormatException);
    }
    final invalid = fixture();
    invalid['reputation'] = {'status': 'matched', 'threat_types': ['SOCIAL_ENGINEERING']};
    expect(() => PhishingAssessment.fromJson(invalid), throwsFormatException);
  });

  testWidgets('consent is explicit, bound to input, and reset after one submission', (tester) async {
    final sent = <(String, bool)>[];
    await tester.pumpWidget(MaterialApp(home: Scaffold(body: SingleChildScrollView(
      child: ShieldPhishingPanel(origin: 'https://shield.example.org', onScan: (url, consent) async {
        sent.add((url, consent));
        return fixture();
      }),
    ))));
    final input = find.byKey(const Key('advancedPhishingUrl'));
    final consent = find.byKey(const Key('advancedPhishingConsent'));
    final submit = find.byKey(const Key('advancedPhishingSubmit'));
    await tester.enterText(input, 'paypa1.example.org');
    await tester.ensureVisible(consent);
    expect(tester.widget<SwitchListTile>(consent).value, isFalse);
    await tester.tap(consent);
    await tester.pumpAndSettle();
    expect(tester.widget<SwitchListTile>(consent).value, isTrue);
    await tester.enterText(input, 'paypa1.example.org/path');
    await tester.pumpAndSettle();
    expect(tester.widget<SwitchListTile>(consent).value, isFalse);
    await tester.ensureVisible(consent);
    await tester.tap(consent);
    await tester.pumpAndSettle();
    await tester.ensureVisible(submit);
    await tester.tap(submit);
    await tester.pumpAndSettle();
    expect(sent, [('https://paypa1.example.org/path', true)]);
    expect(tester.widget<SwitchListTile>(consent).value, isFalse);
    expect(tester.widget<TextField>(input).controller!.text, isEmpty);
    expect(find.text('Suspicious indicators'), findsOneWidget);
  });

  testWidgets('sensitive link is rejected and disabled session clears the report', (tester) async {
    var calls = 0;
    Future<Map<String, dynamic>> request(String url, bool consent) async {
      calls++;
      return fixture();
    }
    Widget app(String origin, PhishingRequest? send) => MaterialApp(home: Scaffold(
      body: SingleChildScrollView(child: ShieldPhishingPanel(origin: origin, onScan: send))));
    await tester.pumpWidget(app('https://shield.example.org', request));
    final input = find.byKey(const Key('advancedPhishingUrl'));
    final submit = find.byKey(const Key('advancedPhishingSubmit'));
    await tester.enterText(input, 'https://example.org/?token=secret');
    await tester.ensureVisible(submit);
    await tester.tap(submit);
    await tester.pumpAndSettle();
    expect(calls, 0);
    expect(find.textContaining('Remove credentials'), findsOneWidget);
    await tester.enterText(input, 'paypa1.example.org');
    await tester.ensureVisible(submit);
    await tester.tap(submit);
    await tester.pumpAndSettle();
    expect(calls, 1);
    expect(find.text('Suspicious indicators'), findsOneWidget);
    await tester.pumpWidget(app('', null));
    await tester.pumpAndSettle();
    expect(find.text('Suspicious indicators'), findsNothing);
    expect(find.byKey(const Key('advancedPhishingSubmit')), findsNothing);
  });
}
