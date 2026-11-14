import 'dart:convert';
import 'package:flutter/material.dart';
import 'package:http/http.dart' as http;

void main() => runApp(const AuditApp());

class AuditApp extends StatelessWidget {
  const AuditApp({super.key});
  @override
  Widget build(BuildContext context) => MaterialApp(
    title: 'TrillionAI Audit',
    theme: ThemeData(colorScheme: ColorScheme.fromSeed(seedColor: const Color(0xFF14B8A6), brightness: Brightness.dark), useMaterial3: true),
    home: const AuditHome(),
  );
}

class AuditHome extends StatefulWidget {
  const AuditHome({super.key});
  @override
  State<AuditHome> createState() => _AuditHomeState();
}

class _AuditHomeState extends State<AuditHome> {
  final urlController = TextEditingController(text: 'http://127.0.0.1:8788');
  final tokenController = TextEditingController();
  bool loading = false;
  String? error;
  List<String> ids = [];
  Map<String,dynamic>? selected;
  @override
  void dispose() {urlController.dispose(); tokenController.dispose(); super.dispose();}
  Uri endpoint(String suffix) {
    final base = Uri.parse(urlController.text.trim());
    if (!['http', 'https'].contains(base.scheme) || base.userInfo.isNotEmpty || base.query.isNotEmpty || base.fragment.isNotEmpty) {
      throw const FormatException('Invalid API address');
    }
    if (base.scheme != 'https' && !['127.0.0.1','localhost'].contains(base.host)) {
      throw const FormatException('TLS is required for a remote API');
    }
    return base.resolve(suffix);
  }
  Future<Map<String,dynamic>> request(String suffix) async {
    final response = await http.get(endpoint(suffix),
      headers: {'authorization': 'Bearer ${tokenController.text.trim()}'})
      .timeout(const Duration(seconds: 12));
    if(response.statusCode != 200) throw Exception('Request failed: HTTP ${response.statusCode}');
    final parsed = jsonDecode(response.body);
    if(parsed is! Map<String,dynamic>) throw const FormatException('Invalid response');
    return parsed;
  }
  Future<void> refresh() async {
    setState(() {loading=true;error=null;selected=null;});
    try {
      final data = await request('/v1/evidence');
      final value = data['items'];
      if(value is! List) throw const FormatException('Invalid list');
      if(mounted) setState(() {ids=value.whereType<String>().toList();});
    } catch(e) {
      if(mounted) setState(() {error=e.toString();});
    } finally {
      if(mounted) setState(() {loading=false;});
    }
  }
  Future<void> openEvidence(String id) async {
    setState(() {loading=true;error=null;});
    try {
      final data=await request('/v1/evidence/$id');
      if(mounted) setState(() {selected=data['item'] is Map<String,dynamic> ? data['item'] as Map<String,dynamic> : null;});
    } catch(e) {
      if(mounted) setState(() {error=e.toString();});
    } finally {if(mounted) setState(() {loading=false;});}
  }
  @override
  Widget build(BuildContext context) => Scaffold(
    appBar: AppBar(title: const Text('TrillionAI Audit'), actions: [
      IconButton(onPressed: loading?null:refresh,tooltip:'Reload evidence',icon:const Icon(Icons.refresh)),
    ]),
    body: Padding(padding: const EdgeInsets.all(20), child: ListView(children: [
      const Text('Internal evidence console', style: TextStyle(fontSize: 24,fontWeight: FontWeight.bold)),
      const SizedBox(height:8),
      const Text('Read-only API viewer. A report is not an independent certification. Tokens are kept in memory only; use a short-lived read-only token.'),
      const SizedBox(height:16),
      TextField(controller:urlController, decoration:const InputDecoration(labelText:'Audit API address',border:OutlineInputBorder())),
      const SizedBox(height:12),
      TextField(controller:tokenController,obscureText:true,enableSuggestions:false,autocorrect:false,
        decoration:const InputDecoration(labelText:'15-minute read-only bearer token',border:OutlineInputBorder())),
      const SizedBox(height:12),
      FilledButton.icon(onPressed:loading?null:refresh,icon:const Icon(Icons.fact_check),label:const Text('Load audit evidence')),
      if(error!=null) Padding(padding:const EdgeInsets.only(top:12),child:Text(error!,style:TextStyle(color:Theme.of(context).colorScheme.error))),
      if(loading)const LinearProgressIndicator(),
      const Divider(height:32),
      Text('Evidence records (${ids.length})',style:Theme.of(context).textTheme.titleMedium),
      for (final id in ids) ListTile(leading:const Icon(Icons.description_outlined),title:Text(id),
        trailing:const Icon(Icons.chevron_right),onTap:()=>openEvidence(id)),
      if(selected!=null)...[
        const Divider(),
        Text('Selected evidence',style:Theme.of(context).textTheme.titleMedium),
        SelectableText(const JsonEncoder.withIndent('  ').convert(selected)),
      ]
    ])),
  );
}
