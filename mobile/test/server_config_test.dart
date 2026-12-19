import 'dart:convert';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:ubix_shield_ai/server_config.dart';

void main() {
  test('first launch embeds the hosted origin; explicit offline is preserved', () {
    expect(restoredShieldOrigin(null), officialShieldOrigin);
    expect(restoredShieldOrigin(''), '');
    expect(restoredShieldOrigin('https://custom.example/'), 'https://custom.example');
    expect(restoredShieldOrigin('https://user:secret@custom.example'), '');
  });

  test('cloud consent is scoped to a single server origin', () {
    expect(restoredCloudScans(officialShieldOrigin, null), isFalse);
    expect(restoredCloudScans(officialShieldOrigin, officialShieldOrigin), isTrue);
    expect(restoredCloudScans('https://custom.example', officialShieldOrigin), isFalse);
    expect(restoredCloudScans('', ''), isFalse);
  });

  test('server configuration accepts origins only', () {
    expect(normalizeShieldOrigin(' https://custom.example/ '), 'https://custom.example');
    for (final value in [
      'http://example.org', 'https://example.org/path',
      'https://user:secret@example.org', 'https://example.org?private=1',
      'https://example.org#fragment',
    ]) {
      expect(() => normalizeShieldOrigin(value), throwsFormatException);
    }
  });

  test('health probe retries temporary failure without sending private data', () async {
    var calls = 0;
    final client = MockClient((request) async {
      calls++;
      expect(request.method, 'GET');
      expect(request.url.toString(), '$officialShieldOrigin/health');
      expect(request.body, isEmpty);
      expect(request.headers.keys.map((key) => key.toLowerCase()), isNot(contains('authorization')));
      return calls == 1 ? http.Response('', 503) :
        http.Response(jsonEncode({'status': 'ok'}), 200);
    });
    addTearDown(client.close);
    await checkShieldHealth(client, officialShieldOrigin, pause: Duration.zero);
    expect(calls, 2);
  });

  test('invalid health response and non-transient status fail without retry', () async {
    for (final response in [http.Response('[]', 200), http.Response('{}', 200), http.Response('', 401)]) {
      var calls = 0;
      final client = MockClient((request) async { calls++; return response; });
      addTearDown(client.close);
      await expectLater(checkShieldHealth(client, officialShieldOrigin), throwsFormatException);
      expect(calls, 1);
    }
  });

  test('readiness is bounded even if the server remains unavailable', () async {
    final client = MockClient((request) async => http.Response('', 503));
    addTearDown(client.close);
    await expectLater(checkShieldHealth(client, officialShieldOrigin,
      budget: const Duration(milliseconds: 30), pause: const Duration(milliseconds: 10)),
      throwsFormatException);
  });
}
