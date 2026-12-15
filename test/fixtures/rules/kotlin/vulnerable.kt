package com.example.fixtures

import com.auth0.jwt.algorithms.Algorithm
import com.fasterxml.jackson.annotation.JsonTypeInfo
import com.fasterxml.jackson.databind.ObjectMapper
import com.mongodb.client.MongoCollection
import com.mongodb.client.model.Filters
import io.jsonwebtoken.Jwts
import org.apache.velocity.VelocityContext
import org.apache.velocity.app.Velocity
import org.bson.Document
import org.springframework.expression.spel.standard.SpelExpressionParser
import org.springframework.jdbc.core.JdbcTemplate
import org.springframework.web.bind.annotation.*
import org.springframework.web.client.RestTemplate
import org.springframework.web.servlet.config.annotation.CorsRegistry
import org.yaml.snakeyaml.Yaml
import java.io.File
import java.io.InputStream
import java.io.ObjectInputStream
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.sql.Connection
import javax.crypto.Cipher
import javax.naming.directory.DirContext
import javax.naming.directory.SearchControls
import javax.net.ssl.SSLContext
import javax.net.ssl.X509TrustManager
import javax.script.ScriptEngineManager
import javax.servlet.http.HttpServletRequest
import javax.servlet.http.HttpServletResponse
import javax.xml.parsers.DocumentBuilderFactory
import javax.xml.xpath.XPathFactory
import kotlin.random.Random

// ruleid: relacel.kotlin.hardcoded-credentials.assigned-secret
const val DB_PASSWORD = "hunter2-production"

@JsonTypeInfo(
    // ruleid: relacel.kotlin.deserialization.unsafe-type-handling
    use = JsonTypeInfo.Id.CLASS,
)
open class Event

@RestController
@RequestMapping("/api")
class UserController(private val jdbcTemplate: JdbcTemplate, private val connection: Connection) {
    private val restTemplate = RestTemplate()

    @GetMapping("/users")
    fun users(@RequestParam("sort") sort: String): List<Map<String, Any>> {
        // ruleid: relacel.kotlin.sql-injection.built-query
        return jdbcTemplate.queryForList("SELECT id, email FROM users ORDER BY $sort")
    }

    @GetMapping("/orders")
    fun orders(@RequestParam status: String): Int {
        val statement = connection.createStatement()
        // ruleid: relacel.kotlin.sql-injection.built-query
        val rs = statement.executeQuery("SELECT count(*) FROM orders WHERE status = '" + status + "'")
        return if (rs.next()) rs.getInt(1) else 0
    }

    @GetMapping("/greet")
    fun greet(@RequestParam name: String): String {
        // ruleid: relacel.kotlin.xss.spring-string-response
        return "<p>Hello $name</p>"
    }

    @GetMapping("/preview")
    fun preview(@RequestParam("url") url: String): Map<String, Int> {
        // ruleid: relacel.kotlin.ssrf.request-url
        val body = restTemplate.getForObject(url, String::class.java)
        return mapOf("bytes" to (body?.length ?: 0))
    }

    @PostMapping("/calc")
    fun calc(@RequestBody body: Map<String, String>): Any? {
        // ruleid: relacel.kotlin.code-injection.expression-language
        return SpelExpressionParser().parseExpression(body["expression"]).value
    }

    @PostMapping("/render")
    fun render(@RequestParam("template") template: String): Map<String, Int> {
        val out = java.io.StringWriter()
        // ruleid: relacel.kotlin.template-injection.request-template
        Velocity.evaluate(VelocityContext(), out, "preview", template)
        return mapOf("length" to out.toString().length)
    }

    @GetMapping("/files")
    fun file(@RequestParam("name") name: String): String {
        // ruleid: relacel.kotlin.path-traversal.request-file-path
        return File("/srv/files", name).readText()
    }

    @GetMapping("/ping")
    fun ping(@RequestParam host: String): Int {
        // ruleid: relacel.kotlin.command-injection.os-command
        return ProcessBuilder("sh", "-c", "ping -c 1 $host").start().waitFor()
    }

    fun addCorsMappings(registry: CorsRegistry) {
        // ruleid: relacel.kotlin.cors-misconfiguration.any-origin-credentials
        registry.addMapping("/**").allowedOriginPatterns("*").allowCredentials(true)
    }
}

fun backup(request: HttpServletRequest, response: HttpServletResponse) {
    val target = request.getParameter("target")
    // ruleid: relacel.kotlin.command-injection.os-command
    Runtime.getRuntime().exec("tar czf /tmp/backup.tgz $target")
    // ruleid: relacel.kotlin.open-redirect.redirect-to-request
    response.sendRedirect(request.getParameter("next"))
}

fun member(ctx: DirContext, uid: String) =
    // ruleid: relacel.kotlin.ldap-injection.built-filter
    ctx.search("ou=people,dc=example,dc=com", "(&(objectClass=person)(uid=$uid))", SearchControls())

fun role(doc: org.w3c.dom.Document, user: String): String {
    val xpath = XPathFactory.newInstance().newXPath()
    // ruleid: relacel.kotlin.xpath-injection.built-expression
    return xpath.evaluate("//user[@name='$user']/role", doc)
}

fun restore(input: InputStream): Any? {
    val stream = ObjectInputStream(input)
    // ruleid: relacel.kotlin.deserialization.object-stream
    return stream.readObject()
}

fun loadConfig(text: String): Any {
    // ruleid: relacel.kotlin.deserialization.unsafe-type-handling
    return Yaml().load(text)
}

fun mapper(): ObjectMapper {
    val mapper = ObjectMapper()
    // ruleid: relacel.kotlin.deserialization.unsafe-type-handling
    mapper.enableDefaultTyping()
    return mapper
}

fun seal(data: ByteArray): ByteArray {
    // ruleid: relacel.kotlin.weak-crypto.broken-cipher
    val cipher = Cipher.getInstance("DES/CBC/PKCS5Padding")
    // ruleid: relacel.kotlin.weak-crypto.broken-cipher
    val ecb = Cipher.getInstance("AES/ECB/PKCS5Padding")
    return cipher.doFinal(data) + ecb.doFinal(data)
}

fun signingKeys() {
    val generator = KeyPairGenerator.getInstance("RSA")
    // ruleid: relacel.kotlin.weak-crypto.broken-cipher
    generator.initialize(1024)
}

// ruleid: relacel.kotlin.weak-crypto.legacy-tls-protocol
fun legacyContext(): SSLContext = SSLContext.getInstance("TLSv1.1")

fun passwordDigest(password: String): ByteArray {
    // ruleid: relacel.kotlin.weak-hash.md5-sha1
    return MessageDigest.getInstance("MD5").digest(password.toByteArray())
}

// ruleid: relacel.kotlin.hardcoded-credentials.literal-key-material
val jwtAlgorithm: Algorithm = Algorithm.HMAC256("my-super-secret-signing-key")

fun newResetToken(): String {
    val chars = ('a'..'z') + ('0'..'9')
    // ruleid: relacel.kotlin.insecure-randomness.predictable-random-secret
    val resetToken = (1..32).map { chars.random() }.joinToString("")
    return resetToken
}

// ruleid: relacel.kotlin.insecure-randomness.predictable-random-secret
fun sessionId(): String = Random.nextLong().toString(16)

fun parse(xml: InputStream): org.w3c.dom.Document {
    val factory = DocumentBuilderFactory.newInstance()
    // ruleid: relacel.kotlin.xxe.parser-not-hardened
    val builder = factory.newDocumentBuilder()
    return builder.parse(xml)
}

fun calculate(formula: String): Any? {
    val engine = ScriptEngineManager().getEngineByName("js")
    // ruleid: relacel.kotlin.code-injection.script-eval
    return engine.eval("var total = $formula; total")
}

val trustAll = object : X509TrustManager {
    override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}

    // ruleid: relacel.kotlin.tls-verification-disabled.trust-all
    override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}

    override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
}

fun claims(token: String, key: ByteArray): Any =
    // ruleid: relacel.kotlin.jwt-misuse.unverified-token
    Jwts.parser().setSigningKey(key).parseClaimsJwt(token).body

fun findByName(users: MongoCollection<Document>, name: String): Document? =
    // ruleid: relacel.kotlin.nosql-injection.mongo-built-query
    users.find(Filters.where("this.name == '$name'")).first()
