package com.example.fixtures;

import java.beans.XMLDecoder;
import java.io.*;
import java.net.URL;
import java.net.HttpURLConnection;
import java.nio.file.*;
import java.security.*;
import java.security.cert.X509Certificate;
import java.sql.*;
import java.util.*;
import javax.crypto.*;
import javax.crypto.spec.SecretKeySpec;
import javax.naming.directory.*;
import javax.net.ssl.*;
import javax.script.*;
import javax.servlet.http.*;
import javax.xml.parsers.*;
import javax.xml.stream.*;
import javax.xml.xpath.*;
import com.fasterxml.jackson.annotation.JsonTypeInfo;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.mongodb.client.MongoCollection;
import com.mongodb.client.model.Filters;
import io.jsonwebtoken.Jwts;
import org.apache.commons.codec.digest.DigestUtils;
import org.w3c.dom.Document;
import org.yaml.snakeyaml.Yaml;

public class VulnerableServlet extends HttpServlet {
    // ruleid: relacel.java.hardcoded-credentials.assigned-secret
    private static final String DB_PASSWORD = "hunter2-production";

    private Connection connection;
    private DirContext directory;

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String name = request.getParameter("name");
        try {
            Statement statement = connection.createStatement();
            // ruleid: relacel.java.sql-injection.built-query
            ResultSet rs = statement.executeQuery("SELECT * FROM users WHERE name = '" + name + "'");
            StringBuilder sql = new StringBuilder("SELECT * FROM orders WHERE status = '");
            sql.append(request.getParameter("status")).append("'");
            // ruleid: relacel.java.sql-injection.built-query
            PreparedStatement ps = connection.prepareStatement(sql.toString());
        } catch (SQLException e) {
            throw new IOException(e);
        }
        PrintWriter out = response.getWriter();
        // ruleid: relacel.java.xss.servlet-response-writer
        out.println("<h1>Hello " + name + "</h1>");
    }

    protected void ping(HttpServletRequest request) throws IOException {
        String host = request.getParameter("host");
        // ruleid: relacel.java.command-injection.os-command
        Runtime.getRuntime().exec("ping -c 1 " + host);
        // ruleid: relacel.java.command-injection.os-command
        new ProcessBuilder("sh", "-c", "convert " + request.getParameter("file") + " out.png").start();
    }

    NamingEnumeration<SearchResult> member(String uid) throws Exception {
        SearchControls controls = new SearchControls();
        controls.setSearchScope(SearchControls.SUBTREE_SCOPE);
        // ruleid: relacel.java.ldap-injection.built-filter
        return directory.search("ou=people,dc=example,dc=com", "(&(objectClass=person)(uid=" + uid + "))", controls);
    }

    String role(Document doc, String user) throws Exception {
        XPath xpath = XPathFactory.newInstance().newXPath();
        // ruleid: relacel.java.xpath-injection.built-expression
        return xpath.evaluate("//user[@name='" + user + "']/role", doc);
    }

    void download(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String file = request.getParameter("file");
        // ruleid: relacel.java.path-traversal.request-file-path
        try (InputStream in = new FileInputStream("/srv/files/" + file)) {
            in.transferTo(response.getOutputStream());
        }
    }

    void export(HttpServletRequest request) throws IOException {
        Path target = Paths.get("/srv/exports").resolve(request.getParameter("name"));
        // ruleid: relacel.java.path-traversal.request-file-path
        Files.writeString(target, "report");
    }

    void fetch(HttpServletRequest request) throws IOException {
        URL url = new URL(request.getParameter("url"));
        // ruleid: relacel.java.ssrf.request-url
        HttpURLConnection conn = (HttpURLConnection) url.openConnection();
        conn.getResponseCode();
    }

    Object restore(InputStream body) throws Exception {
        ObjectInputStream in = new ObjectInputStream(body);
        // ruleid: relacel.java.deserialization.object-stream
        return in.readObject();
    }

    Object restoreBean(InputStream body) {
        // ruleid: relacel.java.deserialization.object-stream
        return new XMLDecoder(body).readObject();
    }

    Object loadConfig(String text) {
        Yaml yaml = new Yaml();
        // ruleid: relacel.java.deserialization.unsafe-type-handling
        return yaml.load(text);
    }

    // ruleid: relacel.java.deserialization.unsafe-type-handling
    @JsonTypeInfo(use = JsonTypeInfo.Id.CLASS)
    abstract static class Event {}

    ObjectMapper mapper() {
        ObjectMapper mapper = new ObjectMapper();
        // ruleid: relacel.java.deserialization.unsafe-type-handling
        mapper.enableDefaultTyping();
        return mapper;
    }

    byte[] seal(byte[] key, byte[] data) throws Exception {
        // ruleid: relacel.java.weak-crypto.broken-cipher
        Cipher des = Cipher.getInstance("DESede/CBC/PKCS5Padding");
        // ruleid: relacel.java.weak-crypto.broken-cipher
        Cipher aes = Cipher.getInstance("AES");
        // ruleid: relacel.java.weak-crypto.broken-cipher
        Cipher ecb = Cipher.getInstance("AES/ECB/PKCS5Padding");
        aes.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"));
        return aes.doFinal(data);
    }

    KeyPair signingKeys() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        // ruleid: relacel.java.weak-crypto.broken-cipher
        generator.initialize(1024);
        return generator.generateKeyPair();
    }

    SSLContext legacyContext() throws Exception {
        // ruleid: relacel.java.weak-crypto.legacy-tls-protocol
        return SSLContext.getInstance("TLSv1");
    }

    byte[] passwordDigest(String password) throws Exception {
        // ruleid: relacel.java.weak-hash.md5-sha1
        MessageDigest md = MessageDigest.getInstance("MD5");
        return md.digest(password.getBytes());
    }

    String signature(String body) {
        // ruleid: relacel.java.weak-hash.md5-sha1
        return DigestUtils.sha1Hex(body);
    }

    Connection open(String url) throws SQLException {
        // ruleid: relacel.java.hardcoded-credentials.literal-key-material
        return DriverManager.getConnection(url, "app", "Pr0duction-Pa55");
    }

    String newResetToken() {
        Random random = new Random();
        // ruleid: relacel.java.insecure-randomness.util-random-secret
        String resetToken = Long.toHexString(random.nextLong());
        return resetToken;
    }

    void login(HttpServletRequest request, HttpServletResponse response) throws IOException {
        Cookie session = new Cookie("SESSIONID", UUID.randomUUID().toString());
        session.setHttpOnly(true);
        // ruleid: relacel.java.insecure-cookie.flags-missing
        response.addCookie(session);
        // ruleid: relacel.java.open-redirect.redirect-to-request
        response.sendRedirect(request.getParameter("next"));
    }

    Document parse(InputStream xml) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        // ruleid: relacel.java.xxe.parser-not-hardened
        DocumentBuilder builder = factory.newDocumentBuilder();
        return builder.parse(xml);
    }

    void stream(InputStream xml) throws Exception {
        XMLInputFactory factory = XMLInputFactory.newFactory();
        // ruleid: relacel.java.xxe.parser-not-hardened
        XMLStreamReader reader = factory.createXMLStreamReader(xml);
        reader.next();
    }

    Object calculate(String formula) throws ScriptException {
        ScriptEngine engine = new ScriptEngineManager().getEngineByName("js");
        // ruleid: relacel.java.code-injection.script-eval
        return engine.eval("var total = " + formula + "; total");
    }

    static class TrustEverything implements X509TrustManager {
        public void checkClientTrusted(X509Certificate[] chain, String authType) {}

        // ruleid: relacel.java.tls-verification-disabled.trust-all
        public void checkServerTrusted(X509Certificate[] chain, String authType) {}

        public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
    }

    void allowAllHosts(HttpsURLConnection conn) {
        // ruleid: relacel.java.tls-verification-disabled.trust-all
        conn.setHostnameVerifier((host, session) -> true);
    }

    void corsFilter(HttpServletRequest request, HttpServletResponse response) {
        String origin = request.getHeader("Origin");
        // ruleid: relacel.java.cors-misconfiguration.any-origin-credentials
        response.setHeader("Access-Control-Allow-Origin", origin);
        response.setHeader("Access-Control-Allow-Credentials", "true");
    }

    Object claims(String token, byte[] key) {
        // ruleid: relacel.java.jwt-misuse.unverified-token
        return Jwts.parser().setSigningKey(key).parseClaimsJwt(token).getBody();
    }

    Object findByName(MongoCollection<org.bson.Document> users, String name) {
        // ruleid: relacel.java.nosql-injection.mongo-built-query
        return users.find(Filters.where("this.name == '" + name + "'")).first();
    }
}
