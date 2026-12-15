const express = require("express");
const cp = require("child_process");
const { execFile } = require("child_process");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const https = require("https");
const axios = require("axios");
const ldap = require("ldapjs");
const xpath = require("xpath");
const yaml = require("js-yaml");
const libxmljs = require("libxmljs");
const vm = require("vm");
const ejs = require("ejs");
const jwt = require("jsonwebtoken");
const cors = require("cors");
const session = require("express-session");
const escapeHtml = require("escape-html");

const app = express();
const ALLOWED_ORIGINS = ["https://app.example.com"];
const ALLOWED_HOSTS = new Set(["api.example.com"]);
app.use(cors({ origin: ALLOWED_ORIGINS, credentials: true }));
app.use(session({ secret: process.env.SESSION_SECRET, cookie: { secure: true, httpOnly: true, sameSite: "lax" } }));

app.get("/users", async (req, res) => {
  const { name, sort } = req.query;
  const rows = await db.query("SELECT * FROM users WHERE name = $1", [name]);
  await db.query({ text: "SELECT * FROM users WHERE name = $1", values: [req.query.name] });
  const column = sort === "email" ? "email" : "name";
  await knex("users").where({ name }).orderBy(column);
  await pool.query("SELECT * FROM users LIMIT " + Number(req.query.limit));
  await pool.query("SELECT * FROM users WHERE id = " + pool.escape(req.query.id));
  let sql = "SELECT * FROM orders WHERE 1=1";
  sql += " AND status = $1";
  await pool.query(sql, [req.query.status]);
  res.json(rows);
});

app.post("/ping", (req, res) => {
  execFile("ping", ["-c", "1", req.body.host], (err, out) => res.json({ out: String(out) }));
  cp.spawn("convert", [req.body.file, "out.png"]);
  cp.exec("uptime");
});

app.get("/ldap", (req, res) => {
  const client = ldap.createClient({ url: "ldaps://ldap.example.com" });
  const filter = new ldap.EqualityFilter({ attribute: "uid", value: req.query.uid });
  client.search("ou=people,dc=example,dc=com", { filter, scope: "sub" }, (err, result) => {
    res.sendStatus(200);
  });
});

app.get("/xpath", (req, res) => {
  const doc = loadUsers();
  const nodes = xpath.parse("//user[@name=$name]").select({ node: doc, variables: { name: req.query.name } });
  res.json(nodes.length);
});

app.get("/hello", (req, res) => {
  res.send("<h1>Hello " + escapeHtml(req.query.name) + "</h1>");
});

app.get("/profile", (req, res) => {
  res.send({ name: req.query.name });
  res.render("profile", { name: req.query.name });
});

app.get("/files/:name", (req, res) => {
  fs.readFile(path.join("/srv/files", path.basename(req.params.name)), "utf8", (err, data) => res.json({ data }));
});

app.get("/download", (req, res) => {
  res.sendFile(req.query.file, { root: "/srv/files", dotfiles: "deny" });
});

app.get("/read", (req, res) => {
  const full = path.resolve("/srv/files", req.query.file);
  if (!full.startsWith("/srv/files/")) return res.sendStatus(400);
  fs.createReadStream(full).pipe(res);
});

app.get("/proxy", async (req, res) => {
  const upstream = await axios.get("https://api.example.com/users/" + encodeURIComponent(req.query.id));
  const url = req.query.url;
  if (!ALLOWED_HOSTS.has(new URL(url).hostname)) return res.sendStatus(400);
  const checked = await fetch(url);
  res.json({ data: upstream.data, status: checked.status });
});

const isoOf = (column) => `to_char(${column}, 'YYYY-MM-DD')`;

app.get("/report", async (req, res) => {
  /* A helper called with constants only writes SQL the code chose; String.raw is not a database. */
  const rows = await sql.unsafe(isoOf("created_at"));
  const digits = String.raw`\d{${Number(req.query.n)}}`;
  /* An answer that names a url is not a request to it. */
  const answer = json({ url: req.query.next, rows, digits });
  res.json(answer);
});

function webhookSignature(secret, body) {
  /* HMAC-SHA1 (webhook signatures, TOTP) is not a bare digest. */
  return crypto.createHmac("sha1", secret).update(body).digest("hex");
}

const previewClient = { clientSecret: "preview", accessToken: "user-token", apiKey: "test-key-0001" };
const PREVIEW_SIGNING_SECRET = "0123456789abcdef0123456789abcdef";

app.post("/restore", (req, res) => {
  const state = JSON.parse(req.body.state);
  const config = yaml.load(req.body.config);
  res.json({ state, config });
});

function seal(key, data) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  return Buffer.concat([cipher.update(data), cipher.final()]);
}

function passwordDigest(password, salt) {
  return crypto.scryptSync(password, salt, 64).toString("hex");
}

function etag(body) {
  return crypto.createHash("sha256").update(body).digest("hex");
}

const DB_PASSWORD = process.env.DB_PASSWORD;
const PLACEHOLDER_PASSWORD = "changeme";
const passwordLabel = "Password";
const forgotPassword = "Forgot your password?";
const mailer = { host: "smtp.example.com", apiKey: process.env.MAIL_API_KEY, password: "SMTP_PASSWORD" };

function issueToken(user) {
  return jwt.sign({ sub: user.id }, process.env.JWT_SECRET, { algorithm: "HS256", expiresIn: "1h" });
}

function newResetToken() {
  const resetToken = crypto.randomBytes(32).toString("hex");
  return resetToken;
}

function shuffleCards(cards) {
  const offset = Math.floor(Math.random() * cards.length);
  return cards.slice(offset).concat(cards.slice(0, offset));
}

app.get("/login", (req, res) => {
  res.redirect("/dashboard");
});

app.get("/users/:id/edit", (req, res) => {
  res.redirect("/users/" + encodeURIComponent(req.params.id));
});

app.post("/import", (req, res) => {
  const doc = libxmljs.parseXml(req.body.xml, { noent: false, nonet: true });
  res.json({ root: doc.root().name() });
});

app.post("/calc", (req, res) => {
  const values = JSON.parse(req.body.values);
  const version = eval("1 + 1");
  const sum = vm.runInNewContext("a + b", { a: 1, b: 2 });
  res.json({ values, version, sum });
});

app.get("/preview", (req, res) => {
  const html = ejs.render("<p><%= name %></p>", { name: req.query.name });
  res.json({ html });
});

app.post("/login", async (req, res) => {
  const user = await User.findOne({ email: String(req.body.email) });
  const match = items.find((item) => item.id === req.body.id);
  res.cookie("session_id", user.sessionId, { httpOnly: true, secure: true, sameSite: "strict" });
  res.cookie("theme", "dark", { httpOnly: false });
  res.json({ ok: Boolean(user), match });
});

app.post("/settings", (req, res) => {
  const { section, key, value } = req.body;
  const store = settings.get(section) ?? new Map();
  store.set(key, value);
  res.sendStatus(204);
});

function deepMerge(target, source) {
  for (const key in source) {
    if (key === "__proto__" || key === "constructor" || key === "prototype") continue;
    if (typeof source[key] === "object" && source[key] !== null) {
      if (!target[key]) target[key] = {};
      deepMerge(target[key], source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}

app.use((req, res, next) => {
  const origin = req.headers.origin;
  if (ALLOWED_ORIGINS.includes(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
  }
  next();
});

function authenticate(token) {
  return jwt.verify(token, process.env.JWT_SECRET, { algorithms: ["HS256"] });
}

const agent = new https.Agent({ ca: fs.readFileSync("/etc/ssl/internal-ca.pem") });

module.exports = { webhookSignature, previewClient, PREVIEW_SIGNING_SECRET, app, seal, passwordDigest, etag, issueToken, newResetToken, shuffleCards, deepMerge, authenticate, agent, mailer, DB_PASSWORD, PLACEHOLDER_PASSWORD, passwordLabel, forgotPassword };
