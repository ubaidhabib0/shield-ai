import 'dart:async';
import 'dart:convert';
import 'package:flutter/foundation.dart';
import 'package:http/http.dart' as http;

/// Public API origin only. No credentials or signing material ship in the app.
const officialShieldOrigin = 'https://ubix-shield-api-h2b6.onrender.com';
const shieldOriginPreference = 'shieldServerOrigin';
const cloudScansPreference = 'shieldCloudUrlScansOrigin';

/// Empty is an explicit offline selection. Local HTTP is debug-only.
String normalizeShieldOrigin(String input) {
  final value = input.trim();
  if (value.isEmpty) return '';
  final uri = Uri.tryParse(value);
  if (uri == null || !uri.hasAuthority || uri.host.isEmpty ||
      uri.userInfo.isNotEmpty || uri.hasQuery || uri.hasFragment ||
      (uri.path.isNotEmpty && uri.path != '/') ||
      !(uri.scheme == 'https' || (kDebugMode && uri.scheme == 'http' &&
        ['localhost', '127.0.0.1', '10.0.2.2'].contains(uri.host)))) {
    throw const FormatException('Enter an HTTPS server origin without paths, credentials or query fields.');
  }
  return uri.origin;
}

/// A missing preference means a new install, not a deliberate offline choice.
String restoredShieldOrigin(String? saved) {
  if (saved == null) return officialShieldOrigin;
  try {
    return normalizeShieldOrigin(saved);
  } on FormatException {
    return '';
  }
}

/// Consent is bound to the exact origin, never carried over to a different host.
bool restoredCloudScans(String origin, String? consentOrigin) =>
    origin.isNotEmpty && origin == consentOrigin;

/// Wait for the official free-tier API to wake using only non-mutating health
/// requests. No account credentials, scanned URLs or AI data enter this probe.
Future<void> checkShieldHealth(http.Client client, String origin, {
  Duration budget = const Duration(seconds: 85),
  Duration requestTimeout = const Duration(seconds: 20),
  Duration pause = const Duration(seconds: 3),
}) async {
  final normalized = normalizeShieldOrigin(origin);
  if (normalized.isEmpty) {
    throw const FormatException('Shield server is disabled. Choose a server in Settings.');
  }
  final clock = Stopwatch()..start();
  // Custom servers use the same bounded health check. Only explicit calls use it.
  while (true) {
    final remaining = budget - clock.elapsed;
    if (remaining <= Duration.zero) {
      throw const FormatException('Shield server is not ready. Try again shortly.');
    }
    final timeout = remaining < requestTimeout ? remaining : requestTimeout;
    try {
      final request = http.Request('GET', Uri.parse('$normalized/health'))
        ..followRedirects = false
        ..headers['Accept'] = 'application/json';
      final response = await client.send(request)
          .then(http.Response.fromStream).timeout(timeout);
      if (response.statusCode == 200) {
        final Object? body;
        try {
          body = jsonDecode(response.body);
        } on FormatException {
          throw const FormatException('Server returned an invalid health response.');
        }
        if (body is Map && body['status'] == 'ok') return;
        throw const FormatException('Server did not report a healthy Shield API.');
      }
      if (![502, 503, 504].contains(response.statusCode)) {
        throw FormatException('Server health check returned HTTP ${response.statusCode}.');
      }
    } on TimeoutException {
      // Retry health only, never a submitted scan, registration or account mutation.
    } on http.ClientException {
      // A short-lived startup/network failure can recover within the budget.
    }
    final left = budget - clock.elapsed;
    if (left <= Duration.zero) {
      throw const FormatException('Shield server is not ready. Try again shortly.');
    }
    await Future<void>.delayed(left < pause ? left : pause);
  }
}
