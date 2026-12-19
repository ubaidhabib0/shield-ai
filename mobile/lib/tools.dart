import 'dart:async';
import 'dart:convert';
import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:http/http.dart' as http;
import 'package:mobile_scanner/mobile_scanner.dart';

import 'risk.dart';
import 'phishing_panel.dart';
import 'server_config.dart';

RiskReport analyzeMessage(String message) {
  if (message.trim().isEmpty || message.length > 4000) {
    throw const FormatException('Enter a message of up to 4,000 characters.');
  }
  final rules = <(int, String, String)>[
    (25, r'\b(otp|one.time password|verification code|pin|password|seed phrase)\b', 'Requests credentials or verification information.'),
    (20, r'\b(urgent|immediately|final notice|within \d+ hours?|act now)\b', 'Uses time pressure or urgency.'),
    (20, r'\b(winner|won|prize|lottery|free gift|claim reward)\b', 'Promises a prize or reward.'),
    (20, r'\b(wire transfer|gift cards?|crypto|bitcoin|processing fee|advance fee)\b', 'Mentions potentially risky payment methods or fees.'),
    (15, r'https?://\S+', 'Includes an external link. Inspect its actual destination.'),
  ];
  var score = 0;
  final signals = <String>[];
  for (final (points, pattern, signal) in rules) {
    if (RegExp(pattern, caseSensitive: false).hasMatch(message)) {
      score += points;
      signals.add(signal);
    }
  }
  return RiskReport('Message (content not retained)', score.clamp(0,100).toInt(), signals, DateTime.now(), engine: 'Message rules');
}

Uri apiUri(String input, String path, {bool httpsOnly = false}) {
  final origin = Uri.tryParse(input.trim());
  if (origin == null || origin.host.isEmpty || origin.userInfo.isNotEmpty ||
      origin.query.isNotEmpty || origin.fragment.isNotEmpty ||
      !(origin.scheme == 'https' || (!httpsOnly && origin.scheme == 'http' &&
        ['localhost','127.0.0.1','10.0.2.2'].contains(origin.host)))) {
    throw const FormatException('Use a valid HTTPS server origin or a local development URL.');
  }
  return origin.replace(path: path, query: null, fragment: null);
}

const devGuardOrigin = 'https://devguard-ai-backend-ylat.onrender.com';

class DevGuardSession {
  const DevGuardSession(this.token, this.expiresAt);
  final String token;
  final DateTime expiresAt;
  factory DevGuardSession.fromJson(Map<String,dynamic> data, DateTime now) {
    final token = data['access_token'];
    final seconds = data['expires_in'];
    if (token is! String || token.length > 4096 ||
        !RegExp(r'^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$').hasMatch(token) ||
        data['token_type'] != 'bearer' || seconds is! int || seconds < 1 || seconds > 900) {
      throw const FormatException('Invalid DevGuard session response.');
    }
    return DevGuardSession(token, now.add(Duration(seconds: seconds)));
  }
  bool expired(DateTime now) => !now.isBefore(expiresAt);
}

class ShieldTools extends StatefulWidget {
  const ShieldTools({super.key, required this.endpoint, required this.onUrl});
  final TextEditingController endpoint;
  final ValueChanged<String> onUrl;
  @override
  State<ShieldTools> createState() => _ShieldToolsState();
}
class _ShieldToolsState extends State<ShieldTools> {
  final message = TextEditingController(), username = TextEditingController(), password = TextEditingController();
  final deletePassword = TextEditingController();
  final recoveryCode = TextEditingController(), newPassword = TextEditingController();
  final devEmail = TextEditingController(), devPassword = TextEditingController(), devUrl = TextEditingController();
  DevGuardSession? devSession;
  Timer? devExpiry;
  RiskReport? report;
  String? guidance;
  String? token;
  String? accountOrigin;
  String? feedback;
  String? devFeedback;
  List<dynamic> remoteHistory = [];
  bool busy = false;
  bool devBusy = false;
  bool reputation = false;

  @override
  void dispose() {
    devExpiry?.cancel();
    for (final c in [message,username,password,deletePassword,recoveryCode,newPassword,devEmail,devPassword,devUrl]) { c.dispose(); }
    super.dispose();
  }

  Widget section(String title, String text, List<Widget> children) => Card(
    margin: const EdgeInsets.only(bottom: 16), child: Padding(
      padding: const EdgeInsets.all(18), child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        Text(title, style: const TextStyle(fontSize: 20, fontWeight: FontWeight.bold)),
        const SizedBox(height: 6), Text(text), const SizedBox(height: 16),
        for (final c in children) Padding(padding: const EdgeInsets.only(bottom: 10), child: c),
      ])));

  Future<Map<String,dynamic>> request(String origin, String path, {String method='POST',Map<String,dynamic>? data,String? bearer,bool httpsOnly=false}) async {
    final client = http.Client();
    try {
      // Only the non-mutating readiness request may retry during a cold start.
      // Never retry registration, password changes or other POST requests.
      if (origin.trim() == officialShieldOrigin) {
        await checkShieldHealth(client, officialShieldOrigin);
      }
      final req = http.Request(method,apiUri(origin,path,httpsOnly:httpsOnly))
        ..followRedirects = false
        ..headers['Content-Type']='application/json';
      if (bearer != null) req.headers['Authorization']='Bearer $bearer';
      if (data != null) req.body=jsonEncode(data);
      final response=await http.Response.fromStream(await client.send(req).timeout(const Duration(seconds: 12))).timeout(const Duration(seconds: 12));
      if (response.statusCode<200 || response.statusCode>=300) {
        throw FormatException('Service returned HTTP ${response.statusCode}.');
      }
      if (response.body.isEmpty) return {};
      return jsonDecode(response.body) as Map<String,dynamic>;
    } finally { client.close(); }
  }

  Future<void> perform(Future<void> Function() task) async {
    if (busy) return;
    setState(() { busy=true; feedback=null; });
    try { await task(); } catch (e) {
      if (mounted) setState(() => feedback=e is FormatException ? e.message : 'Request failed. Check server availability and try again.');
    } finally { if (mounted) setState(() => busy=false); }
  }
  Future<void> account(bool register) => perform(() async {
    final origin=widget.endpoint.text.trim();
    apiUri(origin,'/api/v1/auth/login',httpsOnly: !kDebugMode);
    final data={'username':username.text.trim(),'password':password.text};
    password.clear();
    if (register) await request(origin,'/api/v1/auth/register',data:data,httpsOnly: !kDebugMode);
    final response=await request(origin,'/api/v1/auth/login',data:data,httpsOnly: !kDebugMode);
    if (!mounted) return;
    password.clear();
    setState(() { token=response['access_token'] as String; accountOrigin=origin; feedback='Signed in. No scan content is uploaded automatically.'; });
  });
  Future<void> saveMetadata() => perform(() async {
    if (token==null || accountOrigin==null || report==null) return;
    await request(accountOrigin!,'/api/v1/history',bearer:token,data:{
      'kind':'message','score':report!.score,'signal_count':report!.signals.length});
    if (mounted) setState(() => feedback='Only score, type and signal count saved.');
  });
  Future<void> showHistory() => perform(() async {
    final r=await request(accountOrigin!,'/api/v1/history',method:'GET',bearer:token);
    if (mounted) setState(() => remoteHistory=r['items'] as List<dynamic>);
  });
  Future<void> signOut() => perform(() async {
    final origin=accountOrigin!, bearer=token!;
    // Always clear the local session, including during a network outage.
    if (mounted) setState(() { token=null; accountOrigin=null; remoteHistory=[]; password.clear(); });
    try {
      await request(origin,'/api/v1/auth/logout',bearer:bearer);
      if (mounted) setState(()=>feedback='Signed out; server session revoked.');
    } catch (_) {
      if (mounted) setState(()=>feedback='Signed out locally. Server revocation could not be confirmed; the session expires automatically.');
    }
  });
  Future<void> deleteAccount() async {
    if (busy || token==null || accountOrigin==null) return;
    deletePassword.clear();
    final yes=await showDialog<bool>(context:context,builder:(c)=>AlertDialog(
      title:const Text('Permanently delete Shield account?'),
      scrollable:true,
      content:Column(mainAxisSize:MainAxisSize.min,children:[
        const Text('This removes your Shield account, all its server sessions and stored account history. Your separate DevGuard account is not affected.'),
        const SizedBox(height:12),
        TextField(controller:deletePassword,obscureText:true,autocorrect:false,enableSuggestions:false,decoration:const InputDecoration(labelText:'Confirm your Shield password')),
      ]),
      actions:[
        TextButton(onPressed:()=>Navigator.pop(c,false),child:const Text('Cancel')),
        FilledButton(onPressed:()=>Navigator.pop(c,true),child:const Text('Delete account')),
      ],
    ));
    if (!mounted) return;
    final secret=deletePassword.text;
    deletePassword.clear();
    if (yes!=true) return;
    if (secret.length<12) {
      setState(()=>feedback='Enter your current Shield password.');
      return;
    }
    await perform(() async {
      await request(accountOrigin!,'/api/v1/auth/delete-account',data:{'password':secret},bearer:token,httpsOnly:!kDebugMode);
      if (mounted) setState(() {
        token=null;accountOrigin=null;remoteHistory=[];password.clear();username.clear();
        feedback='Shield account deleted and server sessions revoked.';
      });
    });
  }
  Future<void> generateRecoveryCode() async {
    if (busy || token==null || accountOrigin==null) return;
    deletePassword.clear();
    final yes=await showDialog<bool>(context:context,builder:(c)=>AlertDialog(
      title:const Text('Create a recovery code'),
      scrollable:true,
      content:Column(mainAxisSize:MainAxisSize.min,children:[
        const Text('Save the new code privately. It is shown once, is valid for one year and replaces any previous recovery code. It can reset your Shield password.'),
        const SizedBox(height:12),
        TextField(controller:deletePassword,obscureText:true,autocorrect:false,enableSuggestions:false,decoration:const InputDecoration(labelText:'Current Shield password')),
      ]),
      actions:[TextButton(onPressed:()=>Navigator.pop(c,false),child:const Text('Cancel')),
        FilledButton(onPressed:()=>Navigator.pop(c,true),child:const Text('Generate'))],
    ));
    if (!mounted) return;
    final secret=deletePassword.text;
    deletePassword.clear();
    if (yes!=true) return;
    await perform(() async {
      final response=await request(accountOrigin!,'/api/v1/auth/recovery-code',data:{'password':secret},bearer:token,httpsOnly:!kDebugMode);
      if (!mounted) return;
      final code=response['recovery_code'];
      if (code is! String || !RegExp(r'^[A-Za-z0-9_-]{43}$').hasMatch(code)) throw const FormatException('Unexpected recovery response.');
      await showDialog<void>(context:context,barrierDismissible:false,builder:(c)=>AlertDialog(
        title:const Text('Save this recovery code'),
        scrollable:true,
        content:Column(mainAxisSize:MainAxisSize.min,children:[
          const Text('Store it in your password manager or another private place. Do not send it to anyone. This code will not be shown again.'),
          const SizedBox(height:12), SelectableText(code),
        ]),
        actions:[TextButton(onPressed:()=>Navigator.pop(c),child:const Text('I have saved it'))],
      ));
      if(mounted) setState(()=>feedback='Recovery code created. The previous code is invalid.');
    });
  }
  Future<void> recoverPassword() => perform(() async {
    final name=username.text.trim(), code=recoveryCode.text.trim(), secret=newPassword.text;
    recoveryCode.clear();newPassword.clear();password.clear();
    if(name.isEmpty || !RegExp(r'^[A-Za-z0-9_-]{43}$').hasMatch(code) || secret.length<12) {
      throw const FormatException('Enter your username, full recovery code and a new password of at least 12 characters.');
    }
    final origin=widget.endpoint.text.trim();
    await request(origin,'/api/v1/auth/recover',
      data:{'username':name,'recovery_code':code,'password':secret},httpsOnly:!kDebugMode);
    if(mounted) setState(()=>feedback='Password reset. All old sessions are revoked. Sign in with the new password and generate a new recovery code.');
  });
  Future<void> clearRemote() async {
    final yes = await showDialog<bool>(context:context,builder:(c)=>AlertDialog(title:const Text('Delete saved account metadata?'),actions:[
      TextButton(onPressed:()=>Navigator.pop(c,false),child:const Text('Cancel')),
      FilledButton(onPressed:()=>Navigator.pop(c,true),child:const Text('Delete'))
    ]));
    if (yes==true && mounted) await perform(() async {
      await request(accountOrigin!,'/api/v1/history',method:'DELETE',bearer:token);
      if (mounted) setState(() {remoteHistory=[];feedback='Account history cleared.';});
    });
  }
  Future<void> explain() => perform(() async {
    final r=report!;
    final result=await request(widget.endpoint.text,'/api/v1/explain',data:{
      'kind':'message','score':r.score,'signal_count':r.signals.length});
    if (mounted) setState(()=>guidance='${result['engine']}: ${result['text']}');
  });

  Future<void> qr() async {
    final supported=kIsWeb || [TargetPlatform.android,TargetPlatform.iOS,TargetPlatform.macOS].contains(defaultTargetPlatform);
    if (!supported) {
      setState(()=>feedback='Camera QR scanning is not supported on this platform. Paste the decoded link into the scanner.');
      return;
    }
    var closed=false;
    final value=await showDialog<String>(context:context,builder:(c)=>AlertDialog(
      title:const Text('Scan a QR code'),
      content:SizedBox(width:320,height:320,child:MobileScanner(onDetect:(capture) {
        if (closed) return;
        for(final barcode in capture.barcodes) {
          final raw=barcode.rawValue;
          if (raw!=null && raw.isNotEmpty) {closed=true;Navigator.pop(c,raw);break;}
        }
      })),
      actions:[TextButton(onPressed:(){closed=true;Navigator.pop(c);},child:const Text('Cancel'))],
    ));
    if (!mounted || value==null) return;
    try {scanUrl(value); widget.onUrl(value);} on FormatException {
      setState(()=>feedback='The QR code did not contain an HTTP(S) URL. Nothing was opened.');
    }
  }
  Future<void> connectDevGuard() async {
    if (devBusy) return;
    final email = devEmail.text.trim(), secret = devPassword.text;
    if (email.isEmpty || secret.isEmpty) {
      setState(()=>devFeedback='Enter your DevGuard email and password.');
      return;
    }
    setState(() {devBusy=true;devFeedback=null;});
    devPassword.clear();
    try {
      final response = await request(devGuardOrigin,'/api/v1/auth/shield/login',
        data:{'email':email,'password':secret},httpsOnly:true);
      final session = DevGuardSession.fromJson(response, DateTime.now());
      if (!mounted) return;
      devEmail.clear();
      devExpiry?.cancel();
      setState(() {devSession=session;devFeedback='Connected for up to 15 minutes.';});
      devExpiry=Timer(session.expiresAt.difference(DateTime.now()), () {
        if (mounted && identical(devSession,session)) disconnectDevGuard(expired:true);
      });
    } catch (e) {
      if (mounted) setState(()=>devFeedback=e is FormatException ? e.message : 'DevGuard sign-in failed. Try again when the service is ready.');
    } finally {
      if (mounted) setState(()=>devBusy=false);
    }
  }

  void disconnectDevGuard({bool expired=false}) {
    devExpiry?.cancel();
    devPassword.clear();
    setState(() {
      devSession=null;
      devUrl.clear();
      reputation=false;
      devFeedback=expired?'DevGuard session expired. Sign in again.':'Disconnected on this device.';
    });
  }

  Future<void> devGuard() async {
    if (devBusy) return;
    setState(() {devBusy=true;devFeedback='Submitting assessment…';});
    try {
      final session=devSession;
      if (session==null || session.expired(DateTime.now())) {
        disconnectDevGuard(expired:true);
        return;
      }
      final token=session.token;
      final scanned=scanUrl(devUrl.text);
      if (Uri.parse(scanned.url).userInfo.isNotEmpty) {
        throw const FormatException('Remove embedded credentials before sending a URL to DevGuard.');
      }
      final submit=await request(devGuardOrigin,'/api/v1/assessments/phishing',data:{'url':scanned.url,'reputation':reputation},bearer:token,httpsOnly:true);
      final id=submit['id'].toString();
      if (!RegExp(r'^[a-fA-F0-9-]{36}$').hasMatch(id)) throw const FormatException('Unexpected assessment ID.');
      for(var i=0;i<10;i++){
        if (!mounted || !identical(devSession,session)) return;
        if (i>0) await Future<void>.delayed(const Duration(seconds:2));
        final review=await request(devGuardOrigin,'/api/v1/assessments/$id',method:'GET',bearer:token,httpsOnly:true);
        if (!mounted || !identical(devSession,session)) return;
        final state=review['status'];
        setState(()=>devFeedback='Assessment $id\nStatus: $state');
        if (state=='completed') {
          final formatted=const JsonEncoder.withIndent('  ').convert(review['results']);
          setState(()=>devFeedback='Assessment $id\n$formatted');
          break;
        }
        if (state=='failed') break;
        if(i==9) setState(()=>devFeedback='Assessment $id is still queued. Review it in DevGuard AI.');
      }
    } catch (e) {
      if (mounted && e is FormatException && e.message == 'Service returned HTTP 401.') {
        disconnectDevGuard(expired:true);
      } else if (mounted && devSession!=null) {
        setState(()=>devFeedback=e is FormatException ? e.message : 'DevGuard connection failed. Check the service and try again.');
      }
    }
    finally { if (mounted) setState(()=>devBusy=false); }
  }

  @override
  Widget build(BuildContext context) => Column(crossAxisAlignment:CrossAxisAlignment.stretch,children:[
    const Text('More security tools',style:TextStyle(fontSize:28,fontWeight:FontWeight.w800)),
    const SizedBox(height:14),
    section('QR scanner','Scan a camera QR code; a decoded URL is reviewed, never opened automatically.',[
      FilledButton.icon(onPressed:qr,icon:const Icon(Icons.qr_code_scanner),label:const Text('Scan QR code')),
    ]),
    section('Scam message screening','Screen text locally for common warning signs. Do not enter actual passwords or sensitive information.',[
      TextField(controller:message,maxLength:4000,maxLines:4,decoration:const InputDecoration(labelText:'Suspicious message')),
      FilledButton(onPressed:(){
        try {final r=analyzeMessage(message.text);setState((){report=r;guidance=null;feedback=null;});}
        on FormatException catch(e){setState(()=>feedback=e.message);}
      },child:const Text('Analyze message')),
      if(report!=null)...[
        Text('${report!.level} · ${report!.score}/100',style:const TextStyle(fontWeight:FontWeight.bold)),
        if(report!.signals.isEmpty) const Text('No configured signals found. This does not verify a sender.'),
        for(final signal in report!.signals) Text('• $signal'),
        OutlinedButton(onPressed:busy?null:explain,child:const Text('Explain score (send metadata only)')),
        if(guidance!=null) Text(guidance!),
        if(token!=null) OutlinedButton(onPressed:busy?null:saveMetadata,child:const Text('Save score to account')),
      ]
    ]),
    section('Shield account','The official Shield backend is configured by default. Change or disable it in Settings. Sessions are held only in memory.',[
      if(accountOrigin!=null) Text('Signed-in server: $accountOrigin'),
      if(token==null)...[
        TextField(controller:username,decoration:const InputDecoration(labelText:'Username')),
        TextField(controller:password,obscureText:true,autocorrect:false,enableSuggestions:false,decoration:const InputDecoration(labelText:'Password (12+ characters)')),
        Wrap(spacing:8,children:[
          FilledButton(onPressed:busy?null:()=>account(false),child:const Text('Sign in')),
          OutlinedButton(onPressed:busy?null:()=>account(true),child:const Text('Register')),
        ]),
        ExpansionTile(title:const Text('Recover with saved code'),children:[
          const Text('Enter your username above. A previously generated recovery code is required; email reset is not available.'),
          TextField(controller:recoveryCode,obscureText:true,autocorrect:false,enableSuggestions:false,decoration:const InputDecoration(labelText:'Recovery code')),
          TextField(controller:newPassword,obscureText:true,autocorrect:false,enableSuggestions:false,decoration:const InputDecoration(labelText:'New password (12+ characters)')),
          OutlinedButton(onPressed:busy?null:recoverPassword,child:const Text('Reset password')),
        ]),
      ] else ...[
        Wrap(spacing:8,children:[
          OutlinedButton(onPressed:busy?null:showHistory,child:const Text('View account history')),
          OutlinedButton(onPressed:busy?null:clearRemote,child:const Text('Clear account history')),
          TextButton(onPressed:busy?null:signOut,child:const Text('Sign out')),
          TextButton(onPressed:busy?null:generateRecoveryCode,child:const Text('Create recovery code')),
          TextButton(onPressed:busy?null:deleteAccount,child:const Text('Delete Shield account')),
        ]),
        for(final item in remoteHistory) Text('${item['kind']} · ${item['score']}/100 · ${item['signal_count']} signals'),
      ],
      if(busy) const Text('Connecting or processing… A free server may take a moment to wake.'),
      if(feedback!=null) Text(feedback!),
    ]),
    ShieldPhishingPanel(
      origin: widget.endpoint.text.trim(),
      onScan: token != null && accountOrigin != null &&
              accountOrigin == widget.endpoint.text.trim()
          ? (url, consent) {
              final origin = accountOrigin!;
              final bearer = token!;
              return request(origin, '/api/v1/phishing/scan',
                bearer: bearer, httpsOnly: !kDebugMode,
                data: {'url': url, 'reputation_consent': consent});
            }
          : null,
    ),
    section('DevGuard AI connection','Sign in directly to the official UBIX DevGuard backend. Your password and 15-minute assessment token are never saved. Shield and DevGuard accounts remain separate.',[
      if(devSession==null)...[
        TextField(controller:devEmail,keyboardType:TextInputType.emailAddress,autocorrect:false,decoration:const InputDecoration(labelText:'DevGuard email')),
        TextField(controller:devPassword,obscureText:true,autocorrect:false,enableSuggestions:false,decoration:const InputDecoration(labelText:'DevGuard password')),
        FilledButton(onPressed:devBusy?null:connectDevGuard,child:Text(devBusy?'Connecting…':'Connect DevGuard account')),
      ] else ...[
        const Text('Connected • limited phishing assessment access'),
        TextField(controller:devUrl,keyboardType:TextInputType.url,autocorrect:false,decoration:const InputDecoration(labelText:'URL to assess')),
        const Text('The URL is sent to DevGuard. Remove private query values and personal information before submitting.'),
        SwitchListTile(contentPadding:EdgeInsets.zero,value:reputation,onChanged:devBusy?null:(v)=>setState(()=>reputation=v),title:const Text('Request third-party reputation lookup (optional)')),
        FilledButton(onPressed:devBusy?null:devGuard,child:Text(devBusy?'Checking…':'Submit assessment')),
        OutlinedButton(onPressed:devBusy?null:()=>disconnectDevGuard(),child:const Text('Disconnect this device')),
        const Text('Disconnect clears the local token. DevGuard expires it within 15 minutes; signing out from DevGuard revokes account sessions.'),
      ],
      if(devFeedback!=null) SelectableText(devFeedback!),
      if(devFeedback!=null && devSession!=null) TextButton(onPressed:()=>Clipboard.setData(ClipboardData(text:devFeedback!)),child:const Text('Copy result')),
    ]),
  ]);
}
