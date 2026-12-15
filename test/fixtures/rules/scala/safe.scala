package controllers

import java.io.{ByteArrayInputStream, File, ObjectInputFilter, ObjectInputStream}
import java.math.BigInteger
import java.security.{MessageDigest, SecureRandom}
import java.sql.{Connection, DriverManager}
import javax.crypto.{Cipher, KeyGenerator}
import javax.naming.directory.{DirContext, SearchControls}
import javax.xml.parsers.{DocumentBuilderFactory, SAXParserFactory}
import javax.xml.xpath.XPathFactory
import javax.script.ScriptEngineManager

import scala.sys.process._
import scala.util.Random
import scala.xml.XML

import akka.http.scaladsl.Http
import akka.http.scaladsl.model.HttpRequest
import akka.http.scaladsl.server.Directives._
import com.unboundid.ldap.sdk.{Filter, LDAPConnection, SearchScope}
import org.apache.commons.io.FilenameUtils
import pdi.jwt.{Jwt, JwtAlgorithm, JwtOptions}
import play.api.libs.json.Json
import play.api.libs.ws.WSClient
import play.api.mvc._
import play.twirl.api.{Html, HtmlFormat}
import slick.jdbc.PostgresProfile.api._

class UserController(cc: ControllerComponents, conn: Connection, ws: WSClient) extends AbstractController(cc) {

  def find(name: String): Unit = {
    val ps = conn.prepareStatement("SELECT * FROM users WHERE name = ?")
    ps.setString(1, name)
    ps.executeQuery()
    conn.createStatement().executeQuery("SELECT count(*) FROM users")
  }

  def byId(id: Int) = {
    sql"SELECT name FROM users WHERE id = $id".as[String]
  }

  def backup(target: String, dir: String): String = {
    val out = Seq("tar", "czf", "/tmp/b.tgz", target).!!
    Process(Seq("ping", "-c", "1", target)).!
    Seq("ls", s"$dir/logs").!
    Seq("sh", "-c", "sync").!
    out
  }

  def lookup(ctx: DirContext, ldap: LDAPConnection, uid: String) = {
    val controls = new SearchControls()
    ctx.search("dc=example,dc=com", "(&(objectClass=person)(uid={0}))", Array[AnyRef](uid), controls)
    ldap.search("dc=example,dc=com", SearchScope.SUB, Filter.createEqualityFilter("uid", uid))
  }

  def byName(doc: org.w3c.dom.Document, name: String) = {
    val xpath = XPathFactory.newInstance().newXPath()
    xpath.setXPathVariableResolver(q => if (q.getLocalPart == "name") name else null)
    xpath.evaluate("//user[@name=$name]/email", doc)
  }

  def hello = Action { request =>
    val name = request.getQueryString("name").getOrElse("")
    Ok(Html(s"<h1>Hello ${HtmlFormat.escape(name)}</h1>"))
  }

  def greet = Action { request =>
    val name = request.queryString.get("name").flatMap(_.headOption).getOrElse("")
    Ok(s"Hello $name")
  }

  def download = Action { request =>
    request.getQueryString("file") match {
      case Some(f) => Ok.sendFile(new File("/srv/files", FilenameUtils.getName(f)))
      case None    => NotFound
    }
  }

  def fetch = Action { request =>
    val _ = request.getQueryString("url")
    Ok(scala.io.Source.fromURL("https://api.example.com/status").mkString)
  }

  def status = ws.url("https://api.example.com/status").get()

  def restore(bytes: Array[Byte], text: String): (AnyRef, play.api.libs.json.JsValue) = {
    val in = new ObjectInputStream(new ByteArrayInputStream(bytes))
    in.setObjectInputFilter(ObjectInputFilter.Config.createFilter("com.example.model.*;!*"))
    (in.readObject(), Json.parse(text))
  }

  def seal(): Unit = {
    val gcm = Cipher.getInstance("AES/GCM/NoPadding")
    val keys = KeyGenerator.getInstance("AES")
  }

  def etag(body: Array[Byte]): Array[Byte] =
    MessageDigest.getInstance("SHA-256").digest(body)

  private val dbPassword = sys.env("DB_PASSWORD")
  private val placeholderPassword = "changeme"
  private val resetPassword = "Reset your password"

  def connect(): Connection =
    DriverManager.getConnection("jdbc:postgresql://db/app", "app", dbPassword)

  def newSession(): String = {
    val sessionToken = new BigInteger(130, new SecureRandom()).toString(32)
    val retryJitter = Random.nextInt(250)
    s"$sessionToken-$retryJitter"
  }

  def login = Action { request =>
    val _ = request.getQueryString("next")
    Redirect("/dashboard")
  }

  def parse(xmlText: String) = {
    val spf = SAXParserFactory.newInstance()
    spf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
    val doc = XML.withSAXParser(spf.newSAXParser()).loadString(xmlText)
    val dbf = DocumentBuilderFactory.newInstance()
    dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
    (doc, dbf.newDocumentBuilder())
  }

  def script(): AnyRef = {
    val engine = new ScriptEngineManager().getEngineByName("nashorn")
    engine.eval("1 + 1")
  }

  def claims(token: String, key: String) = {
    Jwt.decode(token, key, Seq(JwtAlgorithm.HS256), JwtOptions(leeway = 30))
  }
}

object Routes {
  val route =
    path("proxy") {
      parameter("id") { id =>
        complete(Http().singleRequest(HttpRequest(uri = "https://api.example.com/status")))
      }
    }
}
