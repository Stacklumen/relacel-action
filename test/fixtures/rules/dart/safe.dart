import 'dart:convert';
import 'dart:html' as html;
import 'dart:io';
import 'dart:isolate';
import 'dart:math';

import 'package:crypto/crypto.dart';
import 'package:encrypt/encrypt.dart';
import 'package:flutter/foundation.dart';
import 'package:http/http.dart' as http;
import 'package:path/path.dart' as p;
import 'package:shelf/shelf.dart';
import 'package:sqflite/sqflite.dart';
import 'package:web/web.dart' as web;
import 'package:webview_flutter/webview_flutter.dart';
import 'package:webview_flutter_android/webview_flutter_android.dart';
import 'package:xml/xml.dart';
import 'package:xml/xpath.dart';

const stripeSecretKey = String.fromEnvironment('STRIPE_PUBLISHABLE_KEY');

class ApiConfig {
  static const String clientSecretStorageKey = 'client_secret';
  static const String passwordLabel = 'Enter your password';
  static const String tokenPrefKey = 'auth_token';
  static const String apiKey = 'api_key';
  final headers = {'Accept': 'application/json', 'x-client': 'mobile-app'};
}

class UserRepository {
  UserRepository(this.db);
  final Database db;

  Future<List<Map<String, Object?>>> byName(String name) {
    return db.rawQuery('SELECT * FROM users WHERE name = ?', [name]);
  }

  Future<int> remove(String id) {
    return db.rawDelete('DELETE FROM sessions WHERE user_id = ?', [id]);
  }

  Future<List<Map<String, Object?>>> byEmail(String email) {
    return db.query('users', where: 'email = ?', whereArgs: [email.trim()]);
  }

  Future<void> createTable(String table) {
    final message = 'Created table $table';
    print(message);
    return db.execute('CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY)');
  }
}

Future<void> archive(String target) async {
  await Process.run('tar', ['czf', '/tmp/archive.tgz', target]);
  await Process.run('sh', ['-c', 'sync && df -h']);
  await Process.run('flutter', ['pub', 'get'], runInShell: true);
}

Future<void> ldapLogin(dynamic connection, String user, String password) async {
  final base = 'ou=people,dc=example,dc=com';
  print('LDAP login for uid=$user');
  await connection.search(base, Filter.equals('uid', user), ['dn']);
}

String? emailFor(XmlDocument doc, String name) {
  return doc
      .xpath('//user')
      .where((node) => node.getAttribute('name') == name)
      .map((node) => node.getElement('email')?.innerText)
      .firstOrNull;
}

void showBio(html.Element el, String bio) {
  el.setInnerHtml(bio);
  el.setInnerHtml('<b>Static</b>', treeSanitizer: html.NodeTreeSanitizer.trusted);
}

void showComment(web.HTMLElement el, String comment) {
  el.textContent = comment;
  el.innerHTML = ''.toJS;
}

Future<void> renderProfile(WebViewController controller, String name) async {
  final safeName = const HtmlEscape().convert(name);
  await controller.loadHtmlString(buildPage(safeName));
  await controller.runJavaScript('greet(${jsonEncode(name)})');
  await controller.runJavaScript('window.scrollTo(0, 0)');
}

String buildPage(String body) => '<html><body>$body</body></html>';

Response hello(Request request) {
  final name = const HtmlEscape().convert(request.url.queryParameters['name'] ?? '');
  return Response.ok(jsonEncode({'hello': name}), headers: {'content-type': 'application/json'});
}

Future<Response> download(Request request) async {
  final file = p.basename(request.url.queryParameters['file']!);
  final bytes = await File(p.join('/srv/files', file)).readAsBytes();
  return Response.ok(bytes);
}

Future<Response> preview(Request request) async {
  final res = await http.get(Uri.parse('https://api.example.com/status'));
  return Response.ok(res.body);
}

Encrypted seal(Key key, String text) {
  final iv = IV.fromSecureRandom(12);
  final aes = Encrypter(AES(key, mode: AESMode.gcm));
  return aes.encrypt(text, iv: iv);
}

String etag(List<int> bytes) {
  return sha256.convert(bytes).toString();
}

String newSessionToken() {
  final rnd = Random.secure();
  return List.generate(32, (_) => rnd.nextInt(16).toRadixString(16)).join();
}

int shuffleSeed() {
  final rnd = Random();
  final delayMs = rnd.nextInt(500);
  return delayMs;
}

Response afterLogin(Request request) {
  return Response.found('/dashboard');
}

Future<void> loadExtension() async {
  await Isolate.spawnUri(Uri.parse('package:app/worker.dart'), [], null);
}

HttpClient pinnedClient(SecurityContext context) {
  return HttpClient(context: context);
}

void enableInspector() {
  if (kDebugMode) {
    AndroidWebViewController.enableDebugging(true);
  }
}
