package com.example.fixtures;

import java.io.*;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.sql.*;
import java.util.*;
import javax.crypto.*;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import javax.naming.directory.*;
import javax.net.ssl.*;
import javax.script.*;
import javax.servlet.http.*;
import javax.xml.XMLConstants;
import javax.xml.parsers.*;
import javax.xml.stream.*;
import javax.xml.xpath.*;
import com.fasterxml.jackson.annotation.JsonTypeInfo;
import com.mongodb.client.MongoCollection;
import com.mongodb.client.model.Filters;
import io.jsonwebtoken.Jwts;
import org.owasp.encoder.Encode;
import org.w3c.dom.Document;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

public class SafeServlet extends HttpServlet {
    private static final String DB_PASSWORD = System.getenv("DB_PASSWORD");
    private static final String PASSWORD_PARAM = "password";
    private static final String PLACEHOLDER_PASSWORD = "changeme";
    private static final Set<String> ALLOWED_HOSTS = Set.of("api.example.com");
    private static final Set<String> ALLOWED_ORIGINS = Set.of("https://app.example.com");
    private static final Path FILES = Paths.get("/srv/files").toAbsolutePath().normalize();

    private Connection connection;
    private DirContext directory;

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String name = request.getParameter("name");
        try {
            PreparedStatement ps = connection.prepareStatement("SELECT * FROM users WHERE name = ?");
            ps.setString(1, name);
            ps.executeQuery();
            StringBuilder sql = new StringBuilder("SELECT * FROM orders WHERE 1=1");
            sql.append(" AND status = ?");
            PreparedStatement orders = connection.prepareStatement(sql.toString());
            orders.setString(1, request.getParameter("status"));
            Statement statement = connection.createStatement();
            statement.executeQuery("SELECT * FROM orders LIMIT " + Integer.parseInt(request.getParameter("limit")));
        } catch (SQLException e) {
            throw new IOException(e);
        }
        PrintWriter out = response.getWriter();
        out.println("<h1>Hello " + Encode.forHtml(name) + "</h1>");
    }

    protected void plain(HttpServletRequest request, HttpServletResponse response) throws IOException {
        response.setContentType("text/plain;charset=UTF-8");
        response.getWriter().println("Hello " + request.getParameter("name"));
    }

    protected void ping(HttpServletRequest request) throws IOException {
        new ProcessBuilder("ping", "-c", "1", request.getParameter("host")).start();
        Runtime.getRuntime().exec(new String[]{"convert", request.getParameter("file"), "out.png"});
        Runtime.getRuntime().exec("uptime");
    }

    NamingEnumeration<SearchResult> member(String uid) throws Exception {
        SearchControls controls = new SearchControls();
        controls.setSearchScope(SearchControls.SUBTREE_SCOPE);
        return directory.search("ou=people,dc=example,dc=com", "(&(objectClass=person)(uid={0}))", new Object[]{uid}, controls);
    }

    String role(Document doc, String user) throws Exception {
        XPath xpath = XPathFactory.newInstance().newXPath();
        xpath.setXPathVariableResolver(variable -> "name".equals(variable.getLocalPart()) ? user : null);
        return xpath.evaluate("//user[@name=$name]/role", doc);
    }

    void download(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String file = Paths.get(request.getParameter("file")).getFileName().toString();
        try (InputStream in = new FileInputStream("/srv/files/" + file)) {
            in.transferTo(response.getOutputStream());
        }
    }

    void export(HttpServletRequest request) throws IOException {
        Path target = FILES.resolve(request.getParameter("name")).normalize();
        if (!target.startsWith(FILES)) {
            throw new SecurityException("outside the export folder");
        }
        Files.writeString(target, "report");
    }

    void fetch(HttpServletRequest request) throws Exception {
        URI uri = URI.create(request.getParameter("url"));
        if (!ALLOWED_HOSTS.contains(uri.getHost())) {
            throw new SecurityException("host not allowed");
        }
        HttpClient.newHttpClient().send(HttpRequest.newBuilder(uri).build(), HttpResponse.BodyHandlers.ofString());
        String item = "https://api.example.com/items/" + URLEncoder.encode(request.getParameter("id"), StandardCharsets.UTF_8);
        HttpClient.newHttpClient().send(HttpRequest.newBuilder(URI.create(item)).build(), HttpResponse.BodyHandlers.ofString());
    }

    Object restore(InputStream body) throws Exception {
        ObjectInputStream in = new ObjectInputStream(body);
        in.setObjectInputFilter(ObjectInputFilter.Config.createFilter("com.example.Session;!*"));
        return in.readObject();
    }

    @JsonTypeInfo(use = JsonTypeInfo.Id.NAME)
    abstract static class Event {}

    Object loadConfig(String text) {
        Yaml yaml = new Yaml(new SafeConstructor(new LoaderOptions()));
        return yaml.load(text);
    }

    byte[] seal(byte[] key, byte[] iv, byte[] data) throws Exception {
        Cipher aes = Cipher.getInstance("AES/GCM/NoPadding");
        aes.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
        Cipher rsa = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        return aes.doFinal(data);
    }

    KeyPair signingKeys() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(3072);
        return generator.generateKeyPair();
    }

    SSLContext context() throws Exception {
        return SSLContext.getInstance("TLSv1.3");
    }

    byte[] checksum(String body) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(body.getBytes(StandardCharsets.UTF_8));
    }

    Connection open(String url) throws SQLException {
        return DriverManager.getConnection(url, "app", System.getenv("DB_PASSWORD"));
    }

    String newResetToken() {
        SecureRandom random = new SecureRandom();
        byte[] bytes = new byte[32];
        random.nextBytes(bytes);
        String resetToken = HexFormat.of().formatHex(bytes);
        return resetToken;
    }

    int shuffleSeed() {
        Random random = new Random();
        int offset = random.nextInt(52);
        return offset;
    }

    void login(HttpServletRequest request, HttpServletResponse response) throws IOException {
        Cookie session = new Cookie("SESSIONID", UUID.randomUUID().toString());
        session.setHttpOnly(true);
        session.setSecure(true);
        response.addCookie(session);
        Cookie theme = new Cookie("theme", "dark");
        response.addCookie(theme);
        String next = Objects.requireNonNullElse(request.getParameter("next"), "/dashboard");
        if (next.startsWith("/") && !next.startsWith("//")) {
            response.sendRedirect(next);
            return;
        }
        response.sendRedirect("/dashboard");
    }

    Document parse(InputStream xml) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        DocumentBuilder builder = factory.newDocumentBuilder();
        return builder.parse(xml);
    }

    void stream(InputStream xml) throws Exception {
        XMLInputFactory factory = XMLInputFactory.newFactory();
        factory.setProperty(XMLInputFactory.SUPPORT_DTD, false);
        XMLStreamReader reader = factory.createXMLStreamReader(xml);
        reader.next();
    }

    Object calculate(double total) throws ScriptException {
        ScriptEngine engine = new ScriptEngineManager().getEngineByName("js");
        Bindings bindings = engine.createBindings();
        bindings.put("total", total);
        return engine.eval("total * 1.2", bindings);
    }

    void corsFilter(HttpServletRequest request, HttpServletResponse response) {
        String origin = request.getHeader("Origin");
        if (ALLOWED_ORIGINS.contains(origin)) {
            response.setHeader("Access-Control-Allow-Origin", origin);
        }
    }

    Object claims(String token, SecretKey key) {
        return Jwts.parser().verifyWith(key).build().parseSignedClaims(token).getPayload();
    }

    Object findByName(MongoCollection<org.bson.Document> users, String name) {
        return users.find(Filters.eq("name", name)).first();
    }
}
