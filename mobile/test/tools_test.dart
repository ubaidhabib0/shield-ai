import 'package:flutter_test/flutter_test.dart';
import 'package:ubix_shield_ai/tools.dart';
void main() {
  test('message screening returns warning signals without repeating text', () {
    final result=analyzeMessage('Urgent: send OTP and claim reward');
    expect(result.score,65);
    expect(result.url, 'Message (content not retained)');
  });
  test('DevGuard session validates shape and maximum duration', () {
    final now=DateTime.utc(2026,12,18);
    final session=DevGuardSession.fromJson({'access_token':'aaa.bbb.ccc','token_type':'bearer','expires_in':900},now);
    expect(session.expired(now),isFalse);
    expect(session.expired(now.add(const Duration(minutes:15))),isTrue);
    expect(()=>DevGuardSession.fromJson({'access_token':'aaa.bbb.ccc','token_type':'bearer','expires_in':901},now),throwsFormatException);
    expect(()=>DevGuardSession.fromJson({'access_token':'bad','token_type':'bearer','expires_in':900},now),throwsFormatException);
  });
  test('reject insecure remote APIs and URLs with embedded credentials', () {
    expect(()=>apiUri('http://example.org','/health'),throwsFormatException);
    expect(()=>apiUri('https://me:secret@example.org','/health'),throwsFormatException);
    expect(apiUri('https://example.org','/health').toString(),'https://example.org/health');
  });
}
