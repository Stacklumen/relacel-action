package com.example.fixtures

import com.auth0.jwt.algorithms.Algorithm
import com.fasterxml.jackson.annotation.JsonTypeInfo
import com.fasterxml.jackson.databind.ObjectMapper
import com.mongodb.client.MongoCollection
import com.mongodb.client.model.Filters
import io.jsonwebtoken.Jwts
import org.bson.Document
import org.springframework.expression.spel.standard.SpelExpressionParser
import org.springframework.expression.spel.support.SimpleEvaluationContext
import org.springframework.jdbc.core.JdbcTemplate
import org.springframework.web.bind.annotation.*
import org.springframework.web.client.RestTemplate
import org.springframework.web.servlet.config.annotation.CorsRegistry
import org.springframework.web.util.HtmlUtils
import org.yaml.snakeyaml.LoaderOptions
import org.yaml.snakeyaml.Yaml
import org.yaml.snakeyaml.constructor.SafeConstructor
import java.io.File
import java.io.InputStream
import java.io.ObjectInputFilter
import java.io.ObjectInputStream
import java.nio.file.Path
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.sql.Connection
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.naming.directory.DirContext
import javax.naming.directory.SearchControls
import javax.net.ssl.SSLContext
import javax.script.ScriptEngineManager
import javax.servlet.http.HttpServletRequest
import javax.servlet.http.HttpServletResponse
import javax.xml.parsers.DocumentBuilderFactory
import javax.xml.xpath.XPathFactory

val dbPassword: String = System.getenv("DB_PASSWORD")
const val PASSWORD_FIELD = "password"
const val PLACEHOLDER_PASSWORD = "changeme"
private val FILES: Path = Path.of("/srv/files").toAbsolutePath().normalize()

@JsonTypeInfo(use = JsonTypeInfo.Id.NAME)
open class Event

@RestController
@RequestMapping("/api")
class UserController(private val jdbcTemplate: JdbcTemplate, private val connection: Connection) {
    private val restTemplate = RestTemplate()

    @GetMapping("/users")
    fun users(@RequestParam("name") name: String): List<Map<String, Any>> {
        return jdbcTemplate.queryForList("SELECT id, email FROM users WHERE name = ?", name)
    }

    @GetMapping("/orders")
    fun orders(@RequestParam status: String): Int {
        val statement = connection.prepareStatement("SELECT count(*) FROM orders WHERE status = ?")
        statement.setString(1, status)
        val rs = statement.executeQuery()
        return if (rs.next()) rs.getInt(1) else 0
    }

    @GetMapping("/greet")
    fun greet(@RequestParam name: String): String {
        return "<p>Hello ${HtmlUtils.htmlEscape(name)}</p>"
    }

    @GetMapping("/view")
    fun view(@RequestParam section: String): String {
        return "account/settings"
    }

    @GetMapping("/preview")
    fun preview(@RequestParam("id") id: String): Map<String, Int> {
        val body = restTemplate.getForObject("https://api.example.com/items/{id}", String::class.java, id)
        return mapOf("bytes" to (body?.length ?: 0))
    }

    @PostMapping("/calc")
    fun calc(@RequestBody body: Map<String, Int>): Any? {
        val context = SimpleEvaluationContext.forReadOnlyDataBinding().build()
        return SpelExpressionParser().parseExpression("#a + #b").getValue(context)
    }

    @GetMapping("/files")
    fun file(@RequestParam("name") name: String): String {
        return File("/srv/files", File(name).name).readText()
    }

    @GetMapping("/export")
    fun export(@RequestParam("name") name: String): String {
        val target = FILES.resolve(name).normalize()
        if (!target.startsWith(FILES)) {
            throw SecurityException("outside the export folder")
        }
        return target.toFile().readText()
    }

    @GetMapping("/ping")
    fun ping(@RequestParam host: String): Int {
        return ProcessBuilder("ping", "-c", "1", host).start().waitFor()
    }

    fun addCorsMappings(registry: CorsRegistry) {
        registry.addMapping("/**").allowedOrigins("https://app.example.com").allowCredentials(true)
    }
}

fun backup(request: HttpServletRequest, response: HttpServletResponse) {
    ProcessBuilder("tar", "czf", "/tmp/backup.tgz", request.getParameter("target")).start()
    response.sendRedirect("/backups")
}

fun member(ctx: DirContext, uid: String) =
    ctx.search("ou=people,dc=example,dc=com", "(&(objectClass=person)(uid={0}))", arrayOf<Any>(uid), SearchControls())

fun role(doc: org.w3c.dom.Document, user: String): String {
    val xpath = XPathFactory.newInstance().newXPath()
    xpath.setXPathVariableResolver { name -> if (name.localPart == "name") user else null }
    return xpath.evaluate("//user[@name=\$name]/role", doc)
}

fun restore(input: InputStream): Any? {
    val stream = ObjectInputStream(input)
    stream.setObjectInputFilter(ObjectInputFilter.Config.createFilter("com.example.Session;!*"))
    return stream.readObject()
}

fun loadConfig(text: String): Any {
    return Yaml(SafeConstructor(LoaderOptions())).load(text)
}

fun mapper(): ObjectMapper = ObjectMapper()

fun seal(key: SecretKey, data: ByteArray): ByteArray {
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(Cipher.ENCRYPT_MODE, key)
    return cipher.doFinal(data)
}

fun signingKeys() {
    val generator = KeyPairGenerator.getInstance("RSA")
    generator.initialize(3072)
}

fun modernContext(): SSLContext = SSLContext.getInstance("TLSv1.3")

fun checksum(body: String): ByteArray {
    return MessageDigest.getInstance("SHA-256").digest(body.toByteArray())
}

val jwtAlgorithm: Algorithm = Algorithm.HMAC256(System.getenv("JWT_SECRET"))

fun newResetToken(): String {
    val bytes = ByteArray(32)
    SecureRandom().nextBytes(bytes)
    val resetToken = bytes.joinToString("") { "%02x".format(it) }
    return resetToken
}

fun shuffleOffset(cards: List<String>): Int {
    val offset = cards.indices.random()
    return offset
}

fun parse(xml: InputStream): org.w3c.dom.Document {
    val factory = DocumentBuilderFactory.newInstance()
    factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
    val builder = factory.newDocumentBuilder()
    return builder.parse(xml)
}

fun calculate(total: Double): Any? {
    val engine = ScriptEngineManager().getEngineByName("js")
    val bindings = engine.createBindings()
    bindings["total"] = total
    return engine.eval("total * 1.2", bindings)
}

fun claims(token: String, key: SecretKey): Any =
    Jwts.parser().verifyWith(key).build().parseSignedClaims(token).payload

fun findByName(users: MongoCollection<Document>, name: String): Document? =
    users.find(Filters.eq("name", name)).first()
