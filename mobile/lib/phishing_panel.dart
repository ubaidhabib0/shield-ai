import 'package:flutter/material.dart';

import 'risk.dart';

/// Reuse the existing URL parser and reject sensitive URL components before any
/// submission. Other private data may be in a path; the screen warns about this.
String phishingSubmissionUrl(String input) {
  final report = scanUrl(input);
  final uri = Uri.parse(report.url);
  if (uri.authority.contains('@') || uri.hasQuery || uri.hasFragment) {
    throw const FormatException(
        'Remove credentials, query values and fragments before sending a link.');
  }
  return report.url;
}

String _boundedText(Object? value, int maximum) {
  if (value is! String || value.isEmpty || value.length > maximum ||
      RegExp(r'[\x00-\x1f\x7f]').hasMatch(value)) {
    throw const FormatException('Unexpected phishing response.');
  }
  return value;
}

class PhishingFinding {
  const PhishingFinding(this.severity, this.title, this.evidence, this.recommendation);
  final String severity, title, evidence, recommendation;

  factory PhishingFinding.fromJson(Object? data) {
    if (data is! Map) throw const FormatException('Unexpected phishing response.');
    final severity = _boundedText(data['severity'], 16);
    if (!['low', 'medium', 'high'].contains(severity)) {
      throw const FormatException('Unexpected phishing response.');
    }
    return PhishingFinding(
      severity,
      _boundedText(data['title'], 256),
      _boundedText(data['evidence'], 1024),
      _boundedText(data['recommendation'], 1024),
    );
  }
}

class PhishingAssessment {
  const PhishingAssessment(this.origin, this.verdict, this.reputation, this.findings);
  final String origin, verdict, reputation;
  final List<PhishingFinding> findings;

  factory PhishingAssessment.fromJson(Map<String, dynamic> data) {
    final origin = _boundedText(data['origin'], 1024);
    final uri = Uri.tryParse(origin);
    const verdicts = [
      'Known phishing listing', 'Suspicious indicators',
      'Limited warning signs', 'No warning signs detected',
    ];
    const statuses = ['skipped', 'unconfigured', 'unavailable', 'matched', 'no_match'];
    final verdict = data['verdict'];
    final reputation = data['reputation'];
    final findings = data['findings'];
    if (data['engine'] != 'Shield phishing rules v1' ||
        uri == null || !uri.hasAuthority || uri.host.isEmpty ||
        !['http', 'https'].contains(uri.scheme) || uri.authority.contains('@') ||
        uri.path.isNotEmpty || uri.hasQuery || uri.hasFragment ||
        verdict is! String || !verdicts.contains(verdict) ||
        reputation is! Map || findings is! List || findings.length > 32) {
      throw const FormatException('Unexpected phishing response.');
    }
    final status = reputation['status'];
    final threats = reputation['threat_types'];
    if (status is! String || !statuses.contains(status) || threats is! List ||
        (status == 'matched'
            ? threats.length != 1 || threats.first != 'SOCIAL_ENGINEERING'
            : threats.isNotEmpty) ||
        ((status == 'matched') != (verdict == 'Known phishing listing'))) {
      throw const FormatException('Unexpected phishing response.');
    }
    return PhishingAssessment(
      origin, verdict, status,
      List.unmodifiable(findings.map(PhishingFinding.fromJson)),
    );
  }

  String get reputationLabel => switch (reputation) {
    'matched' => 'Reputation source lists the URL for social engineering.',
    'no_match' => 'No reputation match. This does not establish safety.',
    'unconfigured' => 'Reputation lookup is not configured.',
    'unavailable' => 'Reputation lookup unavailable; local indicators still shown.',
    _ => 'Reputation lookup was not performed.',
  };
}

typedef PhishingRequest = Future<Map<String, dynamic>> Function(
    String url, bool reputationConsent);

/// A separate advanced tool; the offline scanner and existing DevGuard
/// integration remain independent. The parent binds requests to its account
/// session and exact configured origin, never persisting scan content.
class ShieldPhishingPanel extends StatefulWidget {
  const ShieldPhishingPanel({
    super.key, required this.origin, required this.onScan,
  });
  final String origin;
  final PhishingRequest? onScan;

  @override
  State<ShieldPhishingPanel> createState() => _ShieldPhishingPanelState();
}

class _ShieldPhishingPanelState extends State<ShieldPhishingPanel> {
  final _url = TextEditingController();
  bool _consent = false, _busy = false;
  int _generation = 0;
  PhishingAssessment? _result;
  String? _feedback;

  @override
  void didUpdateWidget(covariant ShieldPhishingPanel oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.origin != widget.origin ||
        (oldWidget.onScan == null) != (widget.onScan == null)) {
      // Never show stale assessment data after a session or origin changes.
      _generation++;
      _url.clear();
      _consent = false;
      _busy = false;
      _result = null;
      _feedback = null;
    }
  }

  @override
  void dispose() {
    _url.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    final send = widget.onScan;
    if (send == null || _busy) return;
    final String candidate;
    try {
      candidate = phishingSubmissionUrl(_url.text);
    } on FormatException catch (e) {
      setState(() { _feedback = e.message; _result = null; _consent = false; });
      return;
    }
    final consent = _consent;
    final generation = ++_generation;
    setState(() {
      _url.clear();
      _busy = true;
      _consent = false;
      _result = null;
      _feedback = null;
    });
    try {
      final assessment = PhishingAssessment.fromJson(await send(candidate, consent));
      if (mounted && generation == _generation) {
        setState(() => _result = assessment);
      }
    } catch (e) {
      if (!mounted || generation != _generation) return;
      setState(() {
        _feedback = e is FormatException && e.message == 'Service returned HTTP 401.'
            ? 'Session rejected. Sign out and sign in again.'
            : 'Advanced assessment unavailable. Try again later or use offline screening.';
      });
    } finally {
      if (mounted && generation == _generation) {
        setState(() => _busy = false);
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final enabled = widget.onScan != null;
    final result = _result;
    return Card(
      margin: const EdgeInsets.only(bottom: 16),
      child: Padding(
        padding: const EdgeInsets.all(18),
        child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          const Text('Advanced Shield phishing assessment',
              style: TextStyle(fontSize: 20, fontWeight: FontWeight.bold)),
          const SizedBox(height: 8),
          const Text('Checks domain impersonation and other explainable signals. '
              'A low-risk result is not proof of safety. The destination is never opened.'),
          if (!enabled) ...[
            const SizedBox(height: 10),
            const Text('Sign in to your configured Shield server to use this tool. '
                'Offline URL screening remains available without an account.'),
          ] else ...[
            const SizedBox(height: 10),
            Text('Assessment server: ${widget.origin}'),
            const Text('Remove personal information and private path segments before submitting. '
                'Credentials, query values and fragments are not accepted.'),
            TextField(
              key: const Key('advancedPhishingUrl'),
              controller: _url,
              enabled: !_busy,
              maxLength: 2048,
              keyboardType: TextInputType.url,
              autocorrect: false,
              enableSuggestions: false,
              decoration: const InputDecoration(labelText: 'Link to assess'),
              onChanged: (_) => setState(() {
                _consent = false; _result = null; _feedback = null;
              }),
            ),
            SwitchListTile(
              key: const Key('advancedPhishingConsent'),
              contentPadding: EdgeInsets.zero,
              value: _consent,
              onChanged: _busy ? null : (value) => setState(() => _consent = value),
              title: const Text('Allow Google Web Risk lookup for this link'),
              subtitle: const Text('If enabled by the server, the URL and path may be '
                  'sent to Google. Consent is reset after each submission.'),
            ),
            FilledButton(
              key: const Key('advancedPhishingSubmit'),
              onPressed: _busy ? null : _submit,
              child: Text(_busy ? 'Assessing…' : 'Send link to Shield'),
            ),
            if (_busy) const Padding(
              padding: EdgeInsets.only(top: 10),
              child: LinearProgressIndicator(),
            ),
            if (_feedback != null) Padding(
              padding: const EdgeInsets.only(top: 12),
              child: Text(_feedback!, key: const Key('advancedPhishingFeedback')),
            ),
            if (result != null) ...[
              const SizedBox(height: 16),
              Text(result.verdict, style: Theme.of(context).textTheme.titleLarge),
              SelectableText(result.origin),
              Text(result.reputationLabel),
              for (final finding in result.findings) Padding(
                padding: const EdgeInsets.only(top: 12),
                child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                  Text('${finding.severity.toUpperCase()} · ${finding.title}',
                      style: const TextStyle(fontWeight: FontWeight.bold)),
                  Text(finding.evidence),
                  Text(finding.recommendation),
                ]),
              ),
              const SizedBox(height: 12),
              const Text('Assessment not automatically saved to history.'),
              OutlinedButton(
                onPressed: () => setState(() => _result = null),
                child: const Text('Clear assessment'),
              ),
            ],
          ],
        ]),
      ),
    );
  }
}
