import 'package:flutter_test/flutter_test.dart';
import 'package:ubix_shield_ai/risk.dart';
void main() {
  test('saved history strips credentials, path, query and fragment', () {
    final r=scanUrl('https://user:secret@example.org/private?token=secret#fragment');
    expect(r.forHistory().url,'https://example.org');
    expect(r.forHistory().score,r.score);
  });
  test('ordinary URL has few signals, not a safety verdict', () {
    expect(scanUrl('https://example.org').score, 0);
    expect(scanUrl('https://example.org').level, 'Few signals');
  });
  test('userinfo, HTTP, IP address and verification wording are flagged', () {
    final r = scanUrl('http://example.org@192.0.2.5/verify');
    expect(r.score, 100);
    expect(r.signals.length, 4);
  });
  test('non-web and malformed inputs rejected', () {
    expect(() => scanUrl('ftp://example.org'), throwsFormatException);
    expect(() => scanUrl('hello world'), throwsFormatException);
  });
  test('report round trip', () {
    final r = scanUrl('https://bit.ly/example');
    expect(RiskReport.fromJson(r.toJson()).score, 20);
  });
}
