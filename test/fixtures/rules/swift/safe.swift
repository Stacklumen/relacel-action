import CommonCrypto
import CryptoKit
import Foundation
import GRDB
import JavaScriptCore
import Security
import SQLite3
import UIKit
import Vapor
import WebKit

let stripeApiKey = ProcessInfo.processInfo.environment["STRIPE_API_KEY"] ?? ""
let passwordKey = "user_password"
let placeholderPassword = "changeme"

struct Keys {
    static let refreshToken = "refresh_token"
}

func connect(settings: Settings, keychain: Keychain) {
    settings.clientSecret = keychain.read("client-secret")
    let credential = URLCredential(user: "admin", password: keychain.read("admin"), persistence: .forSession)
    _ = credential
}

func findUser(db: OpaquePointer?, name: String) {
    var stmt: OpaquePointer?
    sqlite3_prepare_v2(db, "SELECT * FROM users WHERE name = ?", -1, &stmt, nil)
    sqlite3_bind_text(stmt, 1, name, -1, nil)
    sqlite3_exec(db, "VACUUM", nil, nil, nil)
    let table = "users"
    let sql = "SELECT count(*) FROM users"
    sqlite3_prepare_v2(db, sql, -1, &stmt, nil)
    _ = table
}

func findPlayer(dbQueue: DatabaseQueue, name: String) throws {
    try dbQueue.write { db in
        try db.execute(sql: "DELETE FROM player WHERE name = ?", arguments: [name])
        try db.execute(literal: "DELETE FROM player WHERE name = \(name)")
        _ = try Row.fetchAll(db, sql: "SELECT * FROM player WHERE name = ?", arguments: [name])
    }
}

func search(context: NSManagedObjectContext, name: String) {
    let predicate = NSPredicate(format: "name == %@", name)
    _ = predicate
}

func backup(target: String) throws {
    let task = Process()
    task.executableURL = URL(fileURLWithPath: "/usr/bin/tar")
    task.arguments = ["czf", "/tmp/backup.tgz", target]
    try task.run()
    let shell = Process()
    shell.arguments = ["-c", "sync"]
    let runner = Runner()
    runner.run("build \(target)")
}

func lookup(ld: OpaquePointer?, uid: String) {
    var result: OpaquePointer?
    ldap_search_ext_s(ld, "dc=example,dc=com", LDAP_SCOPE_SUBTREE, "(objectClass=person)", nil, 0, nil, nil, nil, 0, &result)
}

func byName(doc: XMLDocument, users: [XMLElement], name: String) throws {
    let nodes = try doc.nodes(forXPath: "//user")
    _ = nodes.filter { ($0 as? XMLElement)?.attribute(forName: "name")?.stringValue == name }
}

func showBio(webView: WKWebView, bio: String) async throws {
    webView.loadHTMLString("<html><body><p id=\"bio\"></p></body></html>", baseURL: nil)
    _ = try await webView.callAsyncJavaScript("document.getElementById('bio').textContent = text", arguments: ["text": bio], contentWorld: .page)
    webView.evaluateJavaScript("window.scrollTo(0, 0)", completionHandler: nil)
}

func routes(_ app: Application) throws {
    app.get("files", ":name") { req -> Response in
        let name = req.parameters.get("name")!
        let safeName = (name as NSString).lastPathComponent
        return req.fileio.streamFile(at: "/srv/files/" + safeName)
    }

    app.get("fetch") { req async throws -> ClientResponse in
        return try await req.client.get(URI(string: "https://api.example.com/status"))
    }

    app.get("login") { req -> Response in
        return req.redirect(to: "/dashboard")
    }
}

class LinkHandler {
    func handle(url: URL) async throws {
        let items = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems ?? []
        let screen = items.first(where: { $0.name == "screen" })?.value ?? "home"
        let (data, _) = try await URLSession.shared.data(from: URL(string: "https://api.example.com/config")!)
        _ = (data, screen)
        await UIApplication.shared.open(URL(string: "https://example.com/help")!)
    }
}

func restore(data: Data) throws {
    let state = try NSKeyedUnarchiver.unarchivedObject(ofClass: NSDictionary.self, from: data)
    let decoded = try JSONDecoder().decode([String: String].self, from: data)
    _ = (state, decoded)
}

func seal(key: SymmetricKey, input: Data) throws -> Data {
    let box = try AES.GCM.seal(input, using: key)
    var moved = 0
    var output = [UInt8](repeating: 0, count: 64)
    let k = [UInt8](repeating: 0, count: 32)
    let iv = [UInt8](repeating: 1, count: 16)
    CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES), CCOptions(kCCOptionPKCS7Padding), k, kCCKeySizeAES256, iv, [UInt8](input), input.count, &output, output.count, &moved)
    return box.combined!
}

func passwordDigest(password: String) -> String {
    let digest = SHA256.hash(data: Data(password.utf8))
    return digest.description
}

func newSession() -> String {
    var bytes = [UInt8](repeating: 0, count: 32)
    _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
    let sessionToken = Data(bytes).base64EncodedString()
    let resetPin = Int.random(in: 0..<1_000_000)
    let diceRoll = Int(rand() % 6)
    return sessionToken + String(resetPin) + String(diceRoll)
}

func parseFeed(data: Data, text: String) throws {
    let parser = XMLParser(data: data)
    parser.shouldResolveExternalEntities = false
    let doc = try XMLDocument(xmlString: text, options: [])
    _ = doc
}

func automate(formula: String) {
    let script = NSAppleScript(source: "tell application \"Finder\" to activate")
    let expr = NSExpression(format: "%@ * 2", NSNumber(value: Double(formula) ?? 0))
    let context = JSContext()
    context?.setObject(formula, forKeyedSubscript: "input" as NSString)
    let result = context?.evaluateScript("compute(input)")
    _ = (script, expr, result)
}

class PinnedTrust: NSObject, URLSessionDelegate {
    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge, completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard let trust = challenge.protectionSpace.serverTrust else {
            completionHandler(.performDefaultHandling, nil)
            return
        }
        if SecTrustEvaluateWithError(trust, nil) {
            completionHandler(.useCredential, URLCredential(trust: trust))
        } else {
            completionHandler(.cancelAuthenticationChallenge, nil)
        }
    }
}

class PinnedTrustAsync: NSObject, URLSessionDelegate {
    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge) async -> (URLSession.AuthChallengeDisposition, URLCredential?) {
        guard let trust = challenge.protectionSpace.serverTrust else { return (.performDefaultHandling, nil) }
        guard SecTrustEvaluateWithError(trust, nil) else { return (.cancelAuthenticationChallenge, nil) }
        return (.useCredential, URLCredential(trust: trust))
    }
}

let manager = ServerTrustManager(evaluators: [
    "api.example.com": PinnedCertificatesTrustEvaluator(),
])

func audit(message: String, count: Int) {
    NSLog("%@", message)
    let label = String(format: NSLocalizedString("items_count", comment: ""), count)
    let line = String(format: "%d items", count)
    _ = (label, line)
}
