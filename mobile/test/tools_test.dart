import 'package:flutter_test/flutter_test.dart';
import 'package:ubix_shield_ai/tools.dart';
void main() {
  test('message screening returns warning signals without repeating text', () {
    final result=analyzeMessage('Urgent: send OTP and claim reward');
    expect(result.score,65);
    expect(result.url, 'Message (content not retained)');
  });
  test('reject insecure remote APIs and URLs with embedded credentials', () {
    expect(()=>apiUri('http://example.org','/health'),throwsFormatException);
    expect(()=>apiUri('https://me:secret@example.org','/health'),throwsFormatException);
    expect(apiUri('https://example.org','/health').toString(),'https://example.org/health');
  });
}
