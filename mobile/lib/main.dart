import 'dart:convert';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:http/http.dart' as http;
import 'package:shared_preferences/shared_preferences.dart';
import 'risk.dart';
import 'tools.dart';
import 'server_config.dart';

const bg = Color(0xff0b1220);
const surface = Color(0xff142134);
const mint = Color(0xff59e5c0);
const muted = Color(0xffa1b3c8);
void main() => runApp(const ShieldApp());

class ShieldApp extends StatelessWidget {
  const ShieldApp({super.key});
  @override
  Widget build(BuildContext context) => MaterialApp(
    debugShowCheckedModeBanner: false,
    title: 'UBIX Shield AI',
    theme: ThemeData(
      brightness: Brightness.dark,
      scaffoldBackgroundColor: bg,
      colorScheme: const ColorScheme.dark(primary: mint, secondary: mint, surface: surface),
      useMaterial3: true,
      inputDecorationTheme: InputDecorationTheme(
        filled: true, fillColor: bg,
        border: OutlineInputBorder(borderRadius: BorderRadius.circular(14)),
      ),
      navigationBarTheme: const NavigationBarThemeData(backgroundColor: surface, indicatorColor: Color(0xff20594f)),
    ),
    home: const ShieldHome(),
  );
}

class ShieldHome extends StatefulWidget {
  const ShieldHome({super.key});
  @override
  State<ShieldHome> createState() => _ShieldHomeState();
}
class _ShieldHomeState extends State<ShieldHome> {
  final url = TextEditingController();
  final endpoint = TextEditingController();
  final endpointDraft = TextEditingController(text: officialShieldOrigin);
  bool cloudUrlScans = false;
  bool serverChecking = false;
  bool settingsLoaded = false;
  String? serverStatus;
  final List<RiskReport> history = [];
  RiskReport? result;
  String? error;
  String? status;
  int page = 0;
  bool busy = false;
  bool saveHistory = false;
  SharedPreferences? prefs;
  @override
  void initState() { super.initState(); load(); }
  Future<void> load() async {
    final p = await SharedPreferences.getInstance();
    if (!mounted) return;
    setState(() {
      prefs = p;
      endpoint.text = restoredShieldOrigin(p.getString(shieldOriginPreference));
      endpointDraft.text = endpoint.text;
      cloudUrlScans = restoredCloudScans(endpoint.text, p.getString(cloudScansPreference));
      settingsLoaded = true;
      saveHistory = p.getBool('saveHistory') ?? false;
      for (final row in saveHistory ? (p.getStringList('history') ?? <String>[]) : <String>[]) {
        try { history.add(RiskReport.fromJson(jsonDecode(row) as Map<String, dynamic>).forHistory()); } catch (_) {}
      }
    });
    await persist();
  }
  Future<void> persist() async {
    await prefs?.setBool('saveHistory', saveHistory);
    await prefs?.setStringList('history', saveHistory ? history.take(50).map((e) => jsonEncode(e.toJson())).toList() : []);
  }
  Future<void> setServer(String candidate) async {
    if (!settingsLoaded || serverChecking || busy) return;
    try {
      final origin = normalizeShieldOrigin(candidate);
      final changed = origin != endpoint.text;
      setState(() {
        if (changed) cloudUrlScans = false;
        endpoint.text = origin;
        endpointDraft.text = origin;
        serverStatus = origin.isEmpty ? 'Shield API disabled.' : 'Server saved.';
      });
      if (changed) await prefs?.remove(cloudScansPreference);
      await prefs?.setString(shieldOriginPreference, origin);
    } on FormatException catch (e) {
      if (mounted) setState(() => serverStatus = e.message);
    }
  }
  Future<void> setCloudScans(bool enabled) async {
    if (!settingsLoaded || endpoint.text.isEmpty || busy) return;
    setState(() => cloudUrlScans = enabled);
    if (enabled) {
      await prefs?.setString(cloudScansPreference, endpoint.text);
    } else {
      await prefs?.remove(cloudScansPreference);
    }
  }
  Future<void> testServer() async {
    if (!settingsLoaded || endpoint.text.isEmpty || serverChecking || busy) return;
    final origin = endpoint.text;
    setState(() {
      serverChecking = true;
      serverStatus = 'Checking server… The free server may need time to wake.';
    });
    final client = http.Client();
    try {
      await checkShieldHealth(client, origin);
      if (mounted) setState(() => serverStatus = 'Shield API is reachable.');
    } on FormatException catch (e) {
      if (mounted) setState(() => serverStatus = e.message);
    } catch (_) {
      if (mounted) setState(() => serverStatus = 'Could not reach Shield API. Local screening still works.');
    } finally {
      client.close();
      if (mounted) setState(() => serverChecking = false);
    }
  }
  Future<void> scan() async {
    if (busy) return;
    RiskReport report;
    try { report = scanUrl(url.text); } on FormatException catch (e) {
      setState(() { error = e.message; result = null; }); return;
    }
    setState(() { busy = true; error = null; status = null; });
    final server = endpoint.text.trim();
    if (cloudUrlScans && server.isNotEmpty) {
      try {
        final uri=apiUri(server,'/api/v1/scan');
        final scanned=Uri.parse(report.url);
        if (scanned.userInfo.isNotEmpty || scanned.hasQuery || scanned.hasFragment) {
          throw const FormatException('Sensitive URL fields are not sent to the server.');
        }
        final client=http.Client();
        late http.Response response;
        try {
          if (server == officialShieldOrigin) {
            if (mounted) setState(() => status = 'Connecting to Shield API…');
            await checkShieldHealth(client, server);
          }
          final request=http.Request('POST',uri)..followRedirects=false
            ..headers['Content-Type']='application/json'
            ..body=jsonEncode({'url':report.url});
          response=await http.Response.fromStream(await client.send(request).timeout(const Duration(seconds:8))).timeout(const Duration(seconds:8));
        } finally { client.close(); }
        if (response.statusCode != 200) throw Exception('API unavailable');
        report = RiskReport.fromJson(jsonDecode(response.body) as Map<String, dynamic>);
        if (mounted) setState(() => status = 'Shield server scan completed.');
      } catch (_) {
        if (mounted) setState(() => status = 'Server unavailable, invalid, or URL has private fields. Used on-device rules instead.');
      }
    }
    if (!mounted) return;
    setState(() {
      result = report; busy = false;
      if (saveHistory) { history.insert(0, report.forHistory()); if (history.length > 50) history.removeLast(); }
    });
    await persist();
  }
  @override
  void dispose() { url.dispose(); endpoint.dispose(); endpointDraft.dispose(); super.dispose(); }

  Widget panel(Widget child) => Padding(
    padding: const EdgeInsets.only(bottom: 16),
    child: Material(
      color: surface,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(20),
        side: const BorderSide(color: Color(0xff294056)),
      ),
      clipBehavior: Clip.antiAlias,
      child: Padding(padding: const EdgeInsets.all(20), child: child),
    ),
  );
  Widget sectionTitle(String title, String subtitle) => Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
    Text(title, style: const TextStyle(fontSize: 28, fontWeight: FontWeight.w800)),
    const SizedBox(height: 6), Text(subtitle, style: const TextStyle(color: muted)),
    const SizedBox(height: 24),
  ]);
  Color riskColor(int score) => score >= 60 ? const Color(0xffff858a) : score >= 30 ? const Color(0xffffc473) : mint;
  Widget reportCard(RiskReport r) => panel(Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
    Row(children: [
      SizedBox(width: 72, height: 72, child: Stack(alignment: Alignment.center, children: [
        Positioned.fill(child: CircularProgressIndicator(value: r.score / 100, color: riskColor(r.score), backgroundColor: bg, strokeWidth: 6)),
        Text('${r.score}', style: const TextStyle(fontSize: 24, fontWeight: FontWeight.bold)),
      ])), const SizedBox(width: 18),
      Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        Text(r.level, style: TextStyle(color: riskColor(r.score), fontSize: 22, fontWeight: FontWeight.w800)),
        const Text('Risk-signal score / 100', style: TextStyle(color: muted)),
        Text(r.engine, style: const TextStyle(color: muted, fontSize: 12)),
      ])),
    ]),
    const SizedBox(height: 16), SelectableText(r.url, style: const TextStyle(color: muted)),
    const Divider(height: 30),
    const Text('What we found', style: TextStyle(fontWeight: FontWeight.bold, fontSize: 17)),
    if (r.signals.isEmpty) const Padding(padding: EdgeInsets.only(top: 12), child: Text('No configured warning signals were detected. The destination is not verified.')),
    for (final signal in r.signals) Padding(padding: const EdgeInsets.only(top: 12), child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
      Icon(Icons.warning_amber_rounded, color: riskColor(r.score), size: 20), const SizedBox(width: 10), Expanded(child: Text(signal))
    ])),
    const SizedBox(height: 16),
    const Text('Do not treat this score as proof of safety. Confirm the destination independently before sharing credentials or money.', style: TextStyle(color: muted, fontSize: 13)),
    const SizedBox(height: 12),
    OutlinedButton.icon(onPressed: () async {
      await Clipboard.setData(ClipboardData(text: '${r.url}\n${r.level} (${r.score}/100)\n${r.signals.join('\n')}\nNot a safety guarantee.'));
      if (mounted) ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('Report copied')));
    }, icon: const Icon(Icons.copy), label: const Text('Copy report')),
  ]));
  Widget scanner() => Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
    sectionTitle('Scan a link', 'Investigate warning signs before you open a URL.'),
    panel(Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      const Row(children: [Icon(Icons.shield_outlined, color: mint, size: 36), SizedBox(width: 12), Expanded(child: Text('Link risk analysis', style: TextStyle(fontSize: 22, fontWeight: FontWeight.bold)))]),
      const SizedBox(height: 12), const Text('Paste a link to assess its structure. Shield never opens the website being scanned.', style: TextStyle(color: muted)),
      const SizedBox(height: 22),
      TextField(controller: url, autocorrect: false, keyboardType: TextInputType.url,
        textInputAction: TextInputAction.search, onSubmitted: (_) => scan(), decoration: const InputDecoration(labelText: 'Website URL', hintText: 'https://example.com', prefixIcon: Icon(Icons.link))),
      if (error != null) Padding(padding: const EdgeInsets.only(top: 10), child: Text(error!, style: const TextStyle(color: Colors.redAccent))),
      const SizedBox(height: 14),
      SwitchListTile(
        key: const Key('cloudUrlScans'),
        contentPadding: EdgeInsets.zero, value: cloudUrlScans,
        onChanged: settingsLoaded && endpoint.text.isNotEmpty && !busy ? setCloudScans : null,
        title: const Text('Use Shield server for URL scans'),
        subtitle: const Text('Optional: sends eligible URLs to the configured server. Keep private paths local.'),
      ),
      SizedBox(width: double.infinity, child: FilledButton.icon(
        onPressed: busy ? null : scan, icon: busy ? const SizedBox(width: 18, height: 18, child: CircularProgressIndicator(strokeWidth: 2)) : const Icon(Icons.radar),
        label: Text(busy ? 'Analyzing…' : 'Analyze link'), style: FilledButton.styleFrom(minimumSize: const Size(0, 52), foregroundColor: bg, backgroundColor: mint))),
      if (status != null) Padding(padding: const EdgeInsets.only(top: 10), child: Text(status!, style: const TextStyle(color: muted))),
      const SizedBox(height: 8),
      TextButton.icon(onPressed: () async { final data = await Clipboard.getData(Clipboard.kTextPlain); if (mounted && data?.text != null) url.text = data!.text!; }, icon: const Icon(Icons.content_paste), label: const Text('Paste from clipboard')),
    ])),
    if (result != null) reportCard(result!),
    if (result == null) panel(const Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
      Icon(Icons.info_outline, color: mint), SizedBox(width: 12),
      Expanded(child: Text('Screening is rule-based in this release. No live reputation database or AI verdict is connected.', style: TextStyle(color: muted)))
    ])),
  ]);
  Widget dashboard() => Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
    sectionTitle('Security overview', 'Your recent security checks.'),
    panel(Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      const Icon(Icons.shield_outlined, color: mint, size: 52),
      const SizedBox(height: 14),
      const Text('Think before you click.', style: TextStyle(fontSize: 29, fontWeight: FontWeight.w800)),
      const SizedBox(height: 10), const Text('Check suspicious links, understand warning signals and build safer online habits.', style: TextStyle(color: muted)),
      const SizedBox(height: 20), FilledButton.icon(onPressed: () => setState(() => page = 1), icon: const Icon(Icons.radar), label: const Text('Start a scan')),
    ])),
    Row(children: [
      Expanded(child: panel(Column(crossAxisAlignment: CrossAxisAlignment.start, children: [Text('${history.length}', style: const TextStyle(fontSize: 30, fontWeight: FontWeight.bold)), const Text('Saved scans', style: TextStyle(color: muted))]))),
      const SizedBox(width: 12),
      Expanded(child: panel(Column(crossAxisAlignment: CrossAxisAlignment.start, children: [Text('${history.where((r) => r.score >= 60).length}', style: const TextStyle(fontSize: 30, fontWeight: FontWeight.bold, color: Color(0xffff858a))), const Text('High concern', style: TextStyle(color: muted))]))),
    ]),
    const Text('Recent activity', style: TextStyle(fontSize: 20, fontWeight: FontWeight.bold)),
    const SizedBox(height: 12),
    if (history.isEmpty) panel(const Text('Enable local history in Settings to keep your scan results.', style: TextStyle(color: muted))),
    for (final r in history.take(3)) historyItem(r),
  ]);
  Widget historyItem(RiskReport r) => panel(ListTile(contentPadding: EdgeInsets.zero,
    leading: Icon(Icons.shield_outlined, color: riskColor(r.score)),
    title: Text(r.url, maxLines: 1, overflow: TextOverflow.ellipsis),
    subtitle: Text('${r.level} · ${r.timestamp.toLocal().toString().substring(0,16)}'),
    trailing: Text('${r.score}', style: TextStyle(color: riskColor(r.score), fontWeight: FontWeight.bold)),
    onTap: () => setState(() { result = r; url.text = r.url; page = 1; error = null; status = null; })));
  Widget historyPage() => Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
    sectionTitle('Scan history', 'Review your saved on-device assessments.'),
    if (history.isEmpty) panel(const Text('No saved scans yet.', style: TextStyle(color: muted))),
    for (final item in history) historyItem(item),
  ]);
  Widget settings() => Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
    sectionTitle('Settings', 'Control privacy and optional server integration.'),
    panel(Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      SwitchListTile(contentPadding: EdgeInsets.zero, value: saveHistory, title: const Text('Save scan history locally'),
        subtitle: const Text('Only URL origins and risk metadata are stored. Turn off to clear and stop storing scans.'),
        onChanged: (value) async { if (!value) {
          final approved = await confirmClear('Disable and clear history?'); if (approved != true) return;
        }
        if (!mounted) return;
        setState(() { saveHistory = value; if (!value) history.clear(); }); await persist(); }),
      const Divider(),
      OutlinedButton.icon(onPressed: history.isEmpty ? null : () async {
        if (await confirmClear('Clear all saved scans?') == true && mounted) { setState(history.clear); await persist(); }
      }, icon: const Icon(Icons.delete_outline), label: const Text('Clear history')),
    ])),
    panel(Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      const Text('Shield API server', style: TextStyle(fontSize: 18, fontWeight: FontWeight.bold)),
      const SizedBox(height: 10),
      Text(endpoint.text.isEmpty ? 'Offline mode' : 'Active server: ${endpoint.text}', style: const TextStyle(color: muted)),
      const SizedBox(height: 8),
      const Text('The official API is configured for account and AI features. URL scans stay on-device unless you enable server scanning. Choose a trusted custom server or disable the Shield API for new requests. Existing account operations stay with the signed-in server until you sign out.', style: TextStyle(color: muted)),
      const SizedBox(height: 14),
      TextField(key: const Key('serverUrl'), controller: endpointDraft,
        enabled: settingsLoaded && !serverChecking && !busy,
        autocorrect: false, keyboardType: TextInputType.url,
        decoration: const InputDecoration(labelText: 'Server URL', hintText: officialShieldOrigin)),
      const SizedBox(height: 10),
      Wrap(spacing: 8, runSpacing: 8, children: [
        FilledButton(onPressed: settingsLoaded && !serverChecking && !busy ? () => setServer(endpointDraft.text) : null, child: const Text('Save server')),
        OutlinedButton(onPressed: settingsLoaded && !serverChecking && !busy ? () => setServer(officialShieldOrigin) : null, child: const Text('Use official UBIX server')),
        OutlinedButton(onPressed: settingsLoaded && endpoint.text.isNotEmpty && !serverChecking && !busy ? testServer : null, child: Text(serverChecking ? 'Checking…' : 'Check connection')),
        TextButton(onPressed: settingsLoaded && !serverChecking && !busy ? () => setServer('') : null, child: const Text('Disable Shield server')),
      ]),
      if (serverStatus != null) Padding(padding: const EdgeInsets.only(top: 8), child: Text(serverStatus!, style: const TextStyle(color: muted))),
    ])),
    panel(const Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      Text('Privacy and your data', style: TextStyle(fontSize: 18, fontWeight: FontWeight.bold)),
      SizedBox(height: 8),
      Text('Offline scans stay on your device. Server scans and DevGuard assessments send submitted URLs only when requested; AI explanations send risk metadata. You can clear local history here or delete your Shield account and server history in More security tools. DevGuard is a separate account.'),
      SizedBox(height: 8),
      SelectableText('https://github.com/ubaidhabib0/shield-ai/blob/main/PRIVACY.md', style: TextStyle(color: mint)),
    ])),
    const Text('UBIX Shield AI • Version 0.3.4', style: TextStyle(color: muted)),
  ]);
  Future<bool?> confirmClear(String title) => showDialog<bool>(context: context, builder: (c) => AlertDialog(
    title: Text(title), content: const Text('This removes saved scans from this device.'),
    actions: [TextButton(onPressed: () => Navigator.pop(c, false), child: const Text('Cancel')),
      FilledButton(onPressed: () => Navigator.pop(c, true), child: const Text('Clear'))]));
  static const destinations = [
    NavigationDestination(icon: Icon(Icons.space_dashboard_outlined), label: 'Overview'),
    NavigationDestination(icon: Icon(Icons.radar), label: 'Scanner'),
    NavigationDestination(icon: Icon(Icons.history), label: 'History'),
    NavigationDestination(icon: Icon(Icons.settings_outlined), label: 'Settings'),
    NavigationDestination(icon: Icon(Icons.security), label: 'Tools'),
  ];
  @override
  Widget build(BuildContext context) {
    final wide = MediaQuery.sizeOf(context).width >= 850;
    return Scaffold(
      appBar: AppBar(backgroundColor: bg, title: const Row(children: [
        Icon(Icons.shield, color: mint), SizedBox(width: 10), Text('UBIX', style: TextStyle(fontWeight: FontWeight.w900, letterSpacing: 2)), SizedBox(width: 8), Text('SHIELD AI', style: TextStyle(color: mint, fontSize: 15, fontWeight: FontWeight.w700)),
      ]), actions: const [Padding(padding: EdgeInsets.all(16), child: Icon(Icons.lock_outline, color: muted))]),
      bottomNavigationBar: wide ? null : NavigationBar(selectedIndex: page, destinations: destinations, onDestinationSelected: (i) => setState(() => page = i)),
      body: SafeArea(child: Row(children: [
        if (wide) NavigationRail(backgroundColor: surface, selectedIndex: page, extended: true, onDestinationSelected: (i) => setState(() => page = i), destinations: [
          for (final d in destinations) NavigationRailDestination(icon: d.icon, label: Text(d.label))
        ]),
        Expanded(child: SingleChildScrollView(padding: EdgeInsets.all(wide ? 36 : 20), child: Center(child: ConstrainedBox(constraints: const BoxConstraints(maxWidth: 760), child: Column(children: [Offstage(offstage: page != 0, child: dashboard()), Offstage(offstage: page != 1, child: scanner()), Offstage(offstage: page != 2, child: historyPage()), Offstage(offstage: page != 3, child: settings()), Offstage(offstage: page != 4, child: ShieldTools(endpoint: endpoint, onUrl: (value) => setState(() { url.text = value; result = null; error = null; status = null; page = 1; })))]))))),
      ])),
    );
  }
}
