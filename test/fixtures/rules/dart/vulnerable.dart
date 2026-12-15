import 'dart:convert';
import 'dart:html' as html;
import 'dart:io';
import 'dart:isolate';
import 'dart:js' as js;
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:encrypt/encrypt.dart';
import 'package:http/http.dart' as http;
import 'package:shelf/shelf.dart';
import 'package:sqflite/sqflite.dart';
import 'package:web/web.dart' as web;
import 'package:webview_flutter/webview_flutter.dart';
import 'package:webview_flutter_android/webview_flutter_android.dart';
import 'package:xml/xml.dart';
import 'package:xml/xpath.dart';

// ruleid: relacel.dart.hardcoded-credentials.literal-secret
const stripeSecretKey = 'zx_fake_51HbQe2KxYz9AbCd';

class ApiConfig {
  // ruleid: relacel.dart.hardcoded-credentials.literal-secret
  static const String clientSecret = 'Zq8Xv2Lm9Pw4Rt6Y';
  // ruleid: relacel.dart.hardcoded-credentials.literal-secret
  final headers = {'Accept': 'application/json', 'api_key': 'Zk3Rq9Wm2Xv7Lp4Tn8Ys6Bd1Hc5Gf0Je4Ua2Mw'};
}

class UserRepository {
  UserRepository(this.db);
  final Database db;

  Future<List<Map<String, Object?>>> byName(String name) {
    // ruleid: relacel.dart.sql-injection.interpolated-query
    return db.rawQuery("SELECT * FROM users WHERE name = '$name'");
  }

  Future<int> remove(String id) {
    // ruleid: relacel.dart.sql-injection.interpolated-query
    return db.rawDelete('DELETE FROM sessions WHERE user_id = ' + id);
  }

  Future<List<Map<String, Object?>>> byEmail(String email) {
    // ruleid: relacel.dart.sql-injection.interpolated-query
    return db.query('users', where: "email = '${email.trim()}'");
  }
}

Future<void> archive(String target) async {
  // ruleid: relacel.dart.command-injection.shell-c
  await Process.run('sh', ['-c', 'tar czf /tmp/archive.tgz $target']);
  // ruleid: relacel.dart.command-injection.run-in-shell
  await Process.run('git', ['log', '--author=$target'], runInShell: true);
}

Future<void> ldapLogin(dynamic connection, String user, String password) async {
  // ruleid: relacel.dart.ldap-injection.interpolated-dn-or-filter
  final dn = 'uid=$user,ou=people,dc=example,dc=com';
  await connection.bind(dn: dn, password: password);
  // ruleid: relacel.dart.ldap-injection.interpolated-dn-or-filter
  final filter = '(&(objectClass=person)(mail=${user}))';
  await connection.query(filter);
}

String? emailFor(XmlDocument doc, String name) {
  // ruleid: relacel.dart.xpath-injection.interpolated-xpath
  return doc.xpath("//user[@name='$name']/email").firstOrNull?.innerText;
}

void showBio(html.Element el, String bio) {
  // ruleid: relacel.dart.xss.trusted-tree-sanitizer
  el.setInnerHtml(bio, treeSanitizer: html.NodeTreeSanitizer.trusted);
}

void showBioTrusted(html.Element el, String bio) {
  // ruleid: relacel.dart.xss.trusted-tree-sanitizer
  el.append(html.Element.html(bio, treeSanitizer: NodeTreeSanitizer.trusted));
}

void showComment(web.HTMLElement el, String comment) {
  // ruleid: relacel.dart.xss.raw-inner-html
  el.innerHTML = comment.toJS;
}

Future<void> renderProfile(WebViewController controller, String name) async {
  // ruleid: relacel.dart.xss.webview-html-string
  await controller.loadHtmlString('<html><body><h1>Hello $name</h1></body></html>');
  // ruleid: relacel.dart.code-injection.webview-script
  await controller.runJavaScript("greet('$name')");
}

Response hello(Request request) {
  final name = request.url.queryParameters['name'];
  // ruleid: relacel.dart.xss.html-response
  return Response.ok('<h1>Hello $name</h1>', headers: {'content-type': 'text/html; charset=utf-8'});
}

Future<Response> download(Request request) async {
  final file = request.url.queryParameters['file']!;
  // ruleid: relacel.dart.path-traversal.request-path
  final bytes = await File('/srv/files/$file').readAsBytes();
  return Response.ok(bytes);
}

Future<void> handleIo(HttpRequest request) async {
  final dir = request.uri.queryParameters['dir'] ?? '';
  // ruleid: relacel.dart.path-traversal.request-path
  final entries = Directory('/srv/uploads/' + dir).listSync();
  request.response.write(entries.length);
  await request.response.close();
}

Future<Response> preview(Request request) async {
  final target = request.url.queryParameters['url']!;
  // ruleid: relacel.dart.ssrf.request-url
  final res = await http.get(Uri.parse(target));
  return Response.ok(res.body);
}

Future<void> proxy(HttpRequest request) async {
  final client = HttpClient();
  // ruleid: relacel.dart.ssrf.request-url
  final upstream = await client.getUrl(Uri.parse(request.uri.queryParameters['u']!));
  await upstream.close();
}

Encrypted seal(Key key, String text) {
  // ruleid: relacel.dart.weak-crypto.broken-cipher
  final aes = Encrypter(AES(key, mode: AESMode.ecb));
  return aes.encrypt(text);
}

Encrypted sealCbc(Key key, String text) {
  // ruleid: relacel.dart.weak-crypto.static-iv
  final iv = IV.fromLength(16);
  return Encrypter(AES(key, mode: AESMode.cbc)).encrypt(text, iv: iv);
}

String passwordDigest(String password) {
  // ruleid: relacel.dart.weak-hash.md5-sha1
  return md5.convert(utf8.encode(password)).toString();
}

String legacySignature(List<int> bytes) {
  // ruleid: relacel.dart.weak-hash.md5-sha1
  return sha1.convert(bytes).toString();
}

String newSessionToken() {
  // ruleid: relacel.dart.insecure-randomness.random-for-secret
  final rnd = Random();
  return List.generate(32, (_) => rnd.nextInt(16).toRadixString(16)).join();
}

String resetCode() {
  final rnd = Random();
  // ruleid: relacel.dart.insecure-randomness.random-for-secret
  final otp = rnd.nextInt(900000) + 100000;
  return '$otp';
}

Response afterLogin(Request request) {
  final next = request.url.queryParameters['next']!;
  // ruleid: relacel.dart.open-redirect.request-redirect
  return Response.found(next);
}

void runPlugin(String code) {
  // ruleid: relacel.dart.code-injection.dynamic-code
  js.context.callMethod('eval', [code]);
}

Future<void> loadExtension(String url) async {
  // ruleid: relacel.dart.code-injection.dynamic-code
  await Isolate.spawnUri(Uri.parse(url), [], null);
}

HttpClient insecureClient() {
  final client = HttpClient();
  // ruleid: relacel.dart.tls-verification-disabled.bad-certificate-callback
  client.badCertificateCallback = (X509Certificate cert, String host, int port) => true;
  return client;
}

void enableInspector() {
  // ruleid: relacel.dart.debug-enabled.webview-debugging
  AndroidWebViewController.enableDebugging(true);
}
