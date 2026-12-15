import Alamofire
import CommonCrypto
import CryptoKit
import CryptoSwift
import Foundation
import GameplayKit
import GRDB
import JavaScriptCore
import Kanna
import SQLite3
import UIKit
import Vapor
import WebKit

// ruleid: relacel.swift.hardcoded-credentials.assigned-secret
let stripeApiKey = "zx_fake_51HqL0dExampleRealLooking"

struct Config {
    // ruleid: relacel.swift.hardcoded-credentials.assigned-secret
    static let databasePassword: String = "hunter2-production"
}

func connect(settings: Settings) {
    // ruleid: relacel.swift.hardcoded-credentials.assigned-secret
    settings.clientSecret = "c0ffee-1234-cafe-5678"
    // ruleid: relacel.swift.hardcoded-credentials.assigned-secret
    let credential = URLCredential(user: "admin", password: "Winter2024!", persistence: .forSession)
    _ = credential
}

func findUser(db: OpaquePointer?, name: String) {
    // ruleid: relacel.swift.sql-injection.interpolated-query
    sqlite3_exec(db, "SELECT * FROM users WHERE name = '\(name)'", nil, nil, nil)
    // ruleid: relacel.swift.sql-injection.interpolated-query
    sqlite3_exec(db, "DELETE FROM sessions WHERE user = '" + name + "'", nil, nil, nil)
    let sql = "UPDATE users SET seen = 1 WHERE name = '\(name)'"
    var stmt: OpaquePointer?
    // ruleid: relacel.swift.sql-injection.interpolated-query
    sqlite3_prepare_v2(db, sql, -1, &stmt, nil)
}

func findPlayer(dbQueue: DatabaseQueue, name: String) throws {
    try dbQueue.write { db in
        // ruleid: relacel.swift.sql-injection.interpolated-query
        try db.execute(sql: "DELETE FROM player WHERE name = '\(name)'")
        // ruleid: relacel.swift.sql-injection.interpolated-query
        _ = try Row.fetchAll(db, sql: String(format: "SELECT * FROM player WHERE name = '%@'", name))
    }
}

func search(context: NSManagedObjectContext, name: String) {
    // ruleid: relacel.swift.sql-injection.predicate-format-string
    let predicate = NSPredicate(format: "name == '\(name)'")
    _ = predicate
}

func backup(target: String) throws {
    let task = Process()
    task.executableURL = URL(fileURLWithPath: "/bin/sh")
    // ruleid: relacel.swift.command-injection.shell-command
    task.arguments = ["-c", "tar czf /tmp/backup.tgz \(target)"]
    try task.run()
    // ruleid: relacel.swift.command-injection.shell-command
    let pipe = popen("ping -c 1 " + target, "r")
    _ = pipe
}

func lookup(ld: OpaquePointer?, uid: String) {
    var result: OpaquePointer?
    // ruleid: relacel.swift.ldap-injection.built-filter
    ldap_search_ext_s(ld, "dc=example,dc=com", LDAP_SCOPE_SUBTREE, "(uid=\(uid))", nil, 0, nil, nil, nil, 0, &result)
}

func byName(doc: XMLDocument, html: HTMLDocument, name: String) throws {
    // ruleid: relacel.swift.xpath-injection.built-expression
    _ = try doc.nodes(forXPath: "//user[@name='\(name)']")
    // ruleid: relacel.swift.xpath-injection.built-expression
    _ = html.xpath("//a[@title='" + name + "']")
}

func showBio(webView: WKWebView, bio: String) {
    // ruleid: relacel.swift.xss.webview-html-interpolation
    webView.loadHTMLString("<html><body><p>\(bio)</p></body></html>", baseURL: nil)
    // ruleid: relacel.swift.xss.webview-javascript-interpolation
    webView.evaluateJavaScript("showBio('\(bio)')", completionHandler: nil)
}

func routes(_ app: Application) throws {
    app.get("files", ":name") { req -> Response in
        let name = req.parameters.get("name")!
        // ruleid: relacel.swift.path-traversal.request-path
        return req.fileio.streamFile(at: "/srv/files/" + name)
    }

    app.get("download") { req -> Response in
        let file: String = req.query["file"] ?? ""
        let base = URL(fileURLWithPath: "/srv/exports")
        let target = base.appendingPathComponent(file)
        // ruleid: relacel.swift.path-traversal.request-path
        return req.fileio.streamFile(at: target.path)
    }

    app.get("fetch") { req async throws -> ClientResponse in
        let target = req.query[String.self, at: "url"] ?? ""
        // ruleid: relacel.swift.ssrf.request-url
        return try await req.client.get(URI(string: target))
    }

    app.get("login") { req -> Response in
        let next = req.query[String.self, at: "next"] ?? "/"
        // ruleid: relacel.swift.open-redirect.redirect-to-request
        return req.redirect(to: next)
    }
}

class LinkHandler {
    func handle(url: URL) async throws {
        let items = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems ?? []
        let target = items.first(where: { $0.name == "target" })?.value ?? ""
        let remote = URL(string: target)!
        // ruleid: relacel.swift.ssrf.request-url
        let (data, _) = try await URLSession.shared.data(from: remote)
        _ = data
        // ruleid: relacel.swift.open-redirect.redirect-to-request
        await UIApplication.shared.open(remote)
    }
}

func restore(data: Data) throws {
    // ruleid: relacel.swift.deserialization.insecure-unarchiver
    let state = NSKeyedUnarchiver.unarchiveObject(with: data)
    // ruleid: relacel.swift.deserialization.insecure-unarchiver
    let legacy = try NSKeyedUnarchiver.unarchiveTopLevelObjectWithData(data)
    _ = (state, legacy)
}

func seal(key: [UInt8], input: [UInt8], output: inout [UInt8]) throws {
    var moved = 0
    // ruleid: relacel.swift.weak-crypto.broken-cipher
    CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmDES), CCOptions(kCCOptionPKCS7Padding), key, kCCKeySizeDES, nil, input, input.count, &output, output.count, &moved)
    // ruleid: relacel.swift.weak-crypto.broken-cipher
    CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES), CCOptions(kCCOptionECBMode), key, kCCKeySizeAES256, nil, input, input.count, &output, output.count, &moved)
    // ruleid: relacel.swift.weak-crypto.broken-cipher
    let aes = try AES(key: key, blockMode: ECB(), padding: .pkcs7)
    _ = aes
}

func passwordDigest(password: String) -> String {
    let data = Data(password.utf8)
    // ruleid: relacel.swift.weak-hash.md5-sha1
    let digest = Insecure.MD5.hash(data: data)
    var sha = [UInt8](repeating: 0, count: Int(CC_SHA1_DIGEST_LENGTH))
    data.withUnsafeBytes { buf in
        // ruleid: relacel.swift.weak-hash.md5-sha1
        _ = CC_SHA1(buf.baseAddress, CC_LONG(data.count), &sha)
    }
    return digest.description
}

func newSession() -> String {
    // ruleid: relacel.swift.insecure-randomness.predictable-random-for-secret
    let sessionToken = String(format: "%08x%08x", rand(), rand())
    // ruleid: relacel.swift.insecure-randomness.predictable-random-for-secret
    let resetPin = GKRandomSource.sharedRandom().nextInt(upperBound: 1_000_000)
    return sessionToken + String(resetPin)
}

func parseFeed(data: Data, text: String) throws {
    let parser = XMLParser(data: data)
    // ruleid: relacel.swift.xxe.external-entities-enabled
    parser.shouldResolveExternalEntities = true
    // ruleid: relacel.swift.xxe.external-entities-enabled
    let doc = try XMLDocument(xmlString: text, options: [.nodeLoadExternalEntitiesAlways])
    _ = doc
}

func automate(appName: String, formula: String) {
    // ruleid: relacel.swift.code-injection.dynamic-script
    let script = NSAppleScript(source: "tell application \"\(appName)\" to activate")
    // ruleid: relacel.swift.code-injection.dynamic-script
    let expr = NSExpression(format: formula)
    // ruleid: relacel.swift.code-injection.dynamic-script
    let result = JSContext()?.evaluateScript("compute(" + formula + ")")
    _ = (script, expr, result)
}

class TrustAll: NSObject, URLSessionDelegate {
    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge, completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        // ruleid: relacel.swift.tls-verification-disabled.trust-any-certificate
        completionHandler(.useCredential, URLCredential(trust: challenge.protectionSpace.serverTrust!))
    }
}

class TrustAllAsync: NSObject, URLSessionDelegate {
    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge) async -> (URLSession.AuthChallengeDisposition, URLCredential?) {
        // ruleid: relacel.swift.tls-verification-disabled.trust-any-certificate
        return (.useCredential, URLCredential(trust: challenge.protectionSpace.serverTrust!))
    }
}

let manager = ServerTrustManager(evaluators: [
    // ruleid: relacel.swift.tls-verification-disabled.trust-any-certificate
    "api.example.com": DisabledTrustEvaluator(),
])

func audit(message: String) {
    // ruleid: relacel.swift.format-string.variable-format
    NSLog(message)
}
