class RiskReport {
  final String url;
  final int score;
  final List<String> signals;
  final DateTime timestamp;
  final String engine;
  const RiskReport(this.url, this.score, this.signals, this.timestamp,
      {this.engine = 'On-device rules'});
  String get level => score >= 60 ? 'High concern' : score >= 30 ? 'Caution' : 'Few signals';
  RiskReport forHistory() {
    final uri=Uri.tryParse(url);
    final safe=uri!=null && uri.host.isNotEmpty && ['http','https'].contains(uri.scheme)
        ? Uri(scheme:uri.scheme,host:uri.host,port:uri.hasPort?uri.port:null).toString()
        : 'URL redacted';
    return RiskReport(safe,score,signals,timestamp,engine:engine);
  }
  Map<String, dynamic> toJson() => {
    'url': url, 'score': score, 'signals': signals,
    'timestamp': timestamp.toUtc().toIso8601String(), 'engine': engine,
  };
  factory RiskReport.fromJson(Map<String, dynamic> json) => RiskReport(
    json['url'] as String, json['score'] as int,
    List<String>.from(json['signals'] as List),
    DateTime.parse(json['timestamp'] as String),
    engine: json['engine'] as String? ?? 'Rules');
}

RiskReport scanUrl(String raw) {
  final input = raw.trim();
  if (input.isEmpty || input.length > 2048 || RegExp(r'\s').hasMatch(input)) {
    throw const FormatException('Enter a single URL, up to 2,048 characters, without spaces.');
  }
  final candidate = RegExp(r'^[a-zA-Z][a-zA-Z0-9+.-]*://').hasMatch(input)
      ? input : 'https://$input';
  final uri = Uri.tryParse(candidate);
  if (uri == null || !['http', 'https'].contains(uri.scheme.toLowerCase()) ||
      uri.host.isEmpty || (!uri.host.contains('.') && !uri.host.contains(':'))) {
    throw const FormatException('Enter a valid HTTP or HTTPS URL.');
  }
  final host = uri.host.toLowerCase();
  final signals = <String>[];
  var score = 0;
  void add(int points, String message) { score += points; signals.add(message); }
  if (uri.scheme == 'http') add(25, 'Uses unencrypted HTTP.');
  if (uri.userInfo.isNotEmpty) add(40, 'Contains user information before the actual host.');
  if (RegExp(r'^\d{1,3}(\.\d{1,3}){3}$').hasMatch(host) || host.contains(':')) {
    add(25, 'Uses an IP address rather than a domain name.');
  }
  if (host.split('.').any((s) => s.startsWith('xn--'))) add(30, 'Uses an internationalized domain encoding (punycode).');
  if (host.split('.').length >= 5) add(10, 'Contains multiple subdomain levels.');
  if (host.length > 55) add(10, 'Domain name is unusually long.');
  if (RegExp(r'(verify|login|secure|wallet|password|account|update|reward)', caseSensitive: false).hasMatch('$host ${uri.path}')) {
    add(15, 'Includes sign-in, verification, or reward-related wording.');
  }
  if (['bit.ly', 'tinyurl.com', 't.co', 'ow.ly', 'is.gd'].contains(host)) add(20, 'Shortened URL hides its destination.');
  if (input.length > 180) add(10, 'URL is unusually long.');
  return RiskReport(uri.toString(), score.clamp(0, 100).toInt(), signals, DateTime.now());
}
