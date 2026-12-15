package controllers

import java.io.{ByteArrayInputStream, File, ObjectInputStream}
import java.net.URL
import java.security.MessageDigest
import java.sql.{Connection, DriverManager, Statement}
import javax.crypto.Cipher
import javax.naming.directory.{DirContext, SearchControls}
import javax.net.ssl.{HostnameVerifier, HttpsURLConnection, SSLSession, X509TrustManager}
import javax.script.ScriptEngineManager
import javax.xml.parsers.DocumentBuilderFactory
import javax.xml.xpath.XPathFactory
import java.security.cert.X509Certificate

import scala.reflect.runtime.currentMirror
import scala.sys.process._
import scala.tools.reflect.ToolBox
import scala.util.Random
import scala.xml.XML

import akka.http.scaladsl.Http
import akka.http.scaladsl.model.HttpRequest
import akka.http.scaladsl.server.Directives._
import pdi.jwt.{Jwt, JwtOptions}
import play.api.mvc._
import play.twirl.api.Html
import slick.jdbc.PostgresProfile.api._

class UserController(cc: ControllerComponents, conn: Connection) extends AbstractController(cc) {

  def find(name: String): Unit = {
    val stmt: Statement = conn.createStatement()
    // ruleid: relacel.scala.sql-injection.built-query
    stmt.executeQuery("SELECT * FROM users WHERE name = '" + name + "'")
    val sql = s"DELETE FROM users WHERE name = '$name'"
    // ruleid: relacel.scala.sql-injection.built-query
    stmt.executeUpdate(sql)
  }

  def byTable(table: String, id: Int) = {
    // ruleid: relacel.scala.sql-injection.literal-splice
    sql"SELECT name FROM #$table WHERE id = $id".as[String]
  }

  def backup(target: String): String = {
    // ruleid: relacel.scala.command-injection.built-command-line
    val out = s"tar czf /tmp/b.tgz $target".!!
    // ruleid: relacel.scala.command-injection.built-command-line
    Runtime.getRuntime.exec("ping -c 1 " + target)
    // ruleid: relacel.scala.command-injection.shell-wrapper
    Seq("sh", "-c", s"du -sh $target").!
    out
  }

  def lookup(ctx: DirContext, uid: String) = {
    val controls = new SearchControls()
    // ruleid: relacel.scala.ldap-injection.built-filter
    ctx.search("dc=example,dc=com", s"(&(objectClass=person)(uid=$uid))", controls)
  }

  def byName(doc: org.w3c.dom.Document, name: String) = {
    val xpath = XPathFactory.newInstance().newXPath()
    // ruleid: relacel.scala.xpath-injection.built-expression
    xpath.evaluate(s"//user[@name='$name']/email", doc)
  }

  def hello = Action { request =>
    val name = request.getQueryString("name").getOrElse("")
    // ruleid: relacel.scala.xss.html-from-request
    Ok(Html(s"<h1>Hello $name</h1>"))
  }

  def greet = Action { request =>
    val name = request.queryString.get("name").flatMap(_.headOption).getOrElse("")
    // ruleid: relacel.scala.xss.html-from-request
    Ok(s"<p>$name</p>").as(HTML)
  }

  def download = Action { request =>
    request.getQueryString("file") match {
      // ruleid: relacel.scala.path-traversal.request-path
      case Some(f) => Ok.sendFile(new File("/srv/files/" + f))
      case None    => NotFound
    }
  }

  def fetch = Action { request =>
    val target = request.getQueryString("url").get
    // ruleid: relacel.scala.ssrf.request-url
    val body = scala.io.Source.fromURL(new URL(target)).mkString
    Ok(body)
  }

  def restore(bytes: Array[Byte]): AnyRef = {
    // ruleid: relacel.scala.deserialization.java-serialization
    val in = new ObjectInputStream(new ByteArrayInputStream(bytes))
    in.readObject()
  }

  def seal(): Unit = {
    // ruleid: relacel.scala.weak-crypto.broken-cipher
    val des = Cipher.getInstance("DESede/CBC/PKCS5Padding")
    // ruleid: relacel.scala.weak-crypto.broken-cipher
    val ecb = Cipher.getInstance("AES/ECB/PKCS5Padding")
  }

  def passwordDigest(password: String): Array[Byte] = {
    // ruleid: relacel.scala.weak-hash.md5-sha1
    MessageDigest.getInstance("MD5").digest(password.getBytes("UTF-8"))
  }

  // ruleid: relacel.scala.hardcoded-credentials.literal-secret
  private val dbPassword = "hunter2-production"

  def connect(): Connection =
    // ruleid: relacel.scala.hardcoded-credentials.literal-secret
    DriverManager.getConnection("jdbc:postgresql://db/app", "app", "hunter2-production")

  def newSession(): String = {
    // ruleid: relacel.scala.insecure-randomness.random-for-secret
    val sessionToken = Random.alphanumeric.take(32).mkString
    sessionToken
  }

  def login = Action { request =>
    val next = request.getQueryString("next").getOrElse("/")
    // ruleid: relacel.scala.open-redirect.redirect-to-request
    Redirect(next)
  }

  def parse(xmlText: String) = {
    // ruleid: relacel.scala.xxe.scala-xml-default-parser
    val doc = XML.loadString(xmlText)
    // ruleid: relacel.scala.xxe.jaxp-factory-defaults
    val dbf = DocumentBuilderFactory.newInstance()
    (doc, dbf.newDocumentBuilder())
  }

  def calc(code: String): Any = {
    val tb = currentMirror.mkToolBox()
    // ruleid: relacel.scala.code-injection.dynamic-eval
    tb.eval(tb.parse(code))
  }

  def script(expr: String): AnyRef = {
    val engine = new ScriptEngineManager().getEngineByName("nashorn")
    // ruleid: relacel.scala.code-injection.dynamic-eval
    engine.eval(expr)
  }

  def insecureTls(): Unit = {
    // ruleid: relacel.scala.tls-verification-disabled.trust-all
    HttpsURLConnection.setDefaultHostnameVerifier((_, _) => true)
    // ruleid: relacel.scala.tls-verification-disabled.trust-all
    val trustAll = new X509TrustManager {
      override def getAcceptedIssuers: Array[X509Certificate] = Array.empty
      override def checkClientTrusted(chain: Array[X509Certificate], authType: String): Unit = {}
      override def checkServerTrusted(chain: Array[X509Certificate], authType: String): Unit = {}
    }
  }

  def claims(token: String) = {
    // ruleid: relacel.scala.jwt-misuse.unverified-token
    Jwt.decode(token, JwtOptions(signature = false))
  }
}

object Routes {
  val route =
    path("proxy") {
      parameter("url") { url =>
        // ruleid: relacel.scala.ssrf.request-url
        complete(Http().singleRequest(HttpRequest(uri = url)))
      }
    }
}
