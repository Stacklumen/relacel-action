const express = require("express");
const cp = require("child_process");
const { execSync } = require("child_process");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const https = require("https");
const axios = require("axios");
const ldap = require("ldapjs");
const xpath = require("xpath");
const serialize = require("node-serialize");
const yaml = require("js-yaml");
const libxmljs = require("libxmljs");
const vm = require("vm");
const ejs = require("ejs");
const jwt = require("jsonwebtoken");
const cors = require("cors");
const session = require("express-session");
const CryptoJS = require("crypto-js");

const app = express();
// ruleid: relacel.javascript.cors-misconfiguration.reflected-origin-credentials
app.use(cors({ origin: true, credentials: true }));
// ruleid: relacel.javascript.insecure-cookie.flags-off
app.use(session({ secret: process.env.SESSION_SECRET, cookie: { secure: false, httpOnly: true } }));

app.get("/users", async (req, res) => {
  const { name, sort } = req.query;
  // ruleid: relacel.javascript.sql-injection.built-query
  const rows = await db.query("SELECT * FROM users WHERE name = '" + name + "'");
  // ruleid: relacel.javascript.sql-injection.built-query
  await knex.raw(`SELECT * FROM users ORDER BY ${sort}`);
  let sql = "SELECT * FROM orders WHERE 1=1";
  sql += " AND status = '" + req.query.status + "'";
  // ruleid: relacel.javascript.sql-injection.built-query
  await pool.query(sql);
  res.json(rows);
});

app.post("/ping", (req, res) => {
  const host = req.body.host;
  // ruleid: relacel.javascript.command-injection.child-process-shell
  cp.exec("ping -c 1 " + host, (err, out) => res.send(String(out)));
});

app.post("/archive", (req, res) => {
  // ruleid: relacel.javascript.command-injection.child-process-shell
  execSync(`tar czf /tmp/out.tgz ${req.body.dir}`);
  // ruleid: relacel.javascript.command-injection.child-process-shell
  cp.spawn("sh", ["-c", "convert " + req.body.file + " out.png"]);
  res.sendStatus(204);
});

app.get("/ldap", (req, res) => {
  const client = ldap.createClient({ url: "ldaps://ldap.example.com" });
  // ruleid: relacel.javascript.ldap-injection.built-filter
  client.search("ou=people,dc=example,dc=com", { filter: "(uid=" + req.query.uid + ")", scope: "sub" }, (err, result) => {
    res.sendStatus(200);
  });
});

app.get("/xpath", (req, res) => {
  const doc = loadUsers();
  // ruleid: relacel.javascript.xpath-injection.built-expression
  const nodes = xpath.select("//user[@name='" + req.query.name + "']", doc);
  res.json(nodes.length);
});

app.get("/hello", (req, res) => {
  // ruleid: relacel.javascript.xss.response-from-request
  res.send("<h1>Hello " + req.query.name + "</h1>");
});

app.get("/error", (req, res) => {
  // ruleid: relacel.javascript.xss.response-from-request
  res.status(400).send(`Unknown page ${req.params.page}`);
});

app.get("/files/:name", (req, res) => {
  // ruleid: relacel.javascript.path-traversal.request-file-path
  fs.readFile(path.join("/srv/files", req.params.name), "utf8", (err, data) => res.json({ data }));
});

app.get("/download", (req, res) => {
  // ruleid: relacel.javascript.path-traversal.request-file-path
  res.sendFile(req.query.file);
});

app.get("/proxy", async (req, res) => {
  // ruleid: relacel.javascript.ssrf.request-url
  const upstream = await axios.get(req.query.url);
  res.json(upstream.data);
});

const isoOf = (column) => `to_char(${column}, 'YYYY-MM-DD')`;

app.get("/report", async (req, res) => {
  // ruleid: relacel.javascript.sql-injection.built-query
  const rows = await db.query(isoOf(req.query.column));
  // ruleid: relacel.javascript.ssrf.request-url
  const upstream = await axios({ url: req.query.feed, method: "GET" });
  res.json({ rows, status: upstream.status });
});

app.post("/webhook-test", async (req, res) => {
  const target = req.body.callback;
  // ruleid: relacel.javascript.ssrf.request-url
  await fetch(target, { method: "POST" });
  res.sendStatus(202);
});

app.post("/restore", (req, res) => {
  // ruleid: relacel.javascript.deserialization.unsafe-deserializer
  const state = serialize.unserialize(req.body.state);
  // ruleid: relacel.javascript.deserialization.unsafe-deserializer
  const config = yaml.load(req.body.config, { schema: yaml.DEFAULT_FULL_SCHEMA });
  res.json({ state, config });
});

function seal(key, iv, data) {
  // ruleid: relacel.javascript.weak-crypto.broken-cipher
  const legacy = crypto.createCipheriv("des-ede3-cbc", key, iv);
  // ruleid: relacel.javascript.weak-crypto.broken-cipher
  const ecb = crypto.createCipheriv("aes-256-ecb", key, null);
  // ruleid: relacel.javascript.weak-crypto.broken-cipher
  const old = crypto.createCipher("aes192", key);
  // ruleid: relacel.javascript.weak-crypto.broken-cipher
  const js = CryptoJS.TripleDES.encrypt(data, key);
  return [legacy, ecb, old, js];
}

function passwordDigest(password) {
  // ruleid: relacel.javascript.weak-hash.md5-sha1
  return crypto.createHash("md5").update(password).digest("hex");
}

function apiSignature(body) {
  // ruleid: relacel.javascript.weak-hash.md5-sha1
  return crypto.createHash("sha1").update(body).digest("hex");
}

// ruleid: relacel.javascript.hardcoded-credentials.assigned-secret
const DB_PASSWORD = "hunter2-production";

const mailer = {
  host: "smtp.example.com",
  // ruleid: relacel.javascript.hardcoded-credentials.assigned-secret
  apiKey: "a8f5f167f44f4964e6c998dee827110c",
};

function issueToken(user) {
  // ruleid: relacel.javascript.hardcoded-credentials.jwt-literal-secret
  return jwt.sign({ sub: user.id }, "my-super-secret-signing-key", { expiresIn: "1h" });
}

function newResetToken() {
  // ruleid: relacel.javascript.insecure-randomness.math-random-secret
  const resetToken = Math.random().toString(36).slice(2);
  return resetToken;
}

function generateSessionId() {
  // ruleid: relacel.javascript.insecure-randomness.math-random-secret
  return Math.floor(Math.random() * 1e16).toString(16);
}

app.get("/login", (req, res) => {
  // ruleid: relacel.javascript.open-redirect.redirect-to-request
  res.redirect(req.query.next);
});

app.get("/logout", (req, res) => {
  const returnTo = req.query.returnTo;
  // ruleid: relacel.javascript.open-redirect.redirect-to-request
  res.redirect(302, returnTo);
});

app.post("/import", (req, res) => {
  // ruleid: relacel.javascript.xxe.libxml-entities
  const doc = libxmljs.parseXml(req.body.xml, { noent: true });
  res.json({ root: doc.root().name() });
});

app.post("/calc", (req, res) => {
  // ruleid: relacel.javascript.code-injection.eval-like
  const result = eval(req.body.expression);
  // ruleid: relacel.javascript.code-injection.eval-like
  const fn = new Function("row", req.body.formula);
  // ruleid: relacel.javascript.code-injection.eval-like
  const out = vm.runInNewContext(req.body.script, { row: {} });
  res.json({ result, fn: fn({}), out });
});

function renderPreview(req) {
  // ruleid: relacel.javascript.template-injection.request-template
  return ejs.render(req.query.template, { user: req.user });
}

app.post("/login", async (req, res) => {
  // ruleid: relacel.javascript.nosql-injection.request-in-query
  const user = await User.findOne({ email: req.body.email, password: req.body.password });
  // ruleid: relacel.javascript.insecure-cookie.flags-off
  res.cookie("session_id", user.sessionId, { httpOnly: false, secure: true });
  res.json({ ok: Boolean(user) });
});

app.post("/settings", (req, res) => {
  const { section, key, value } = req.body;
  // ruleid: relacel.javascript.prototype-pollution.request-key-assignment
  settings[section][key] = value;
  res.sendStatus(204);
});

function deepMerge(target, source) {
  for (const key in source) {
    if (typeof source[key] === "object" && source[key] !== null) {
      if (!target[key]) target[key] = {};
      deepMerge(target[key], source[key]);
    } else {
      // ruleid: relacel.javascript.prototype-pollution.unguarded-deep-merge
      target[key] = source[key];
    }
  }
  return target;
}

app.use((req, res, next) => {
  const origin = req.headers.origin;
  // ruleid: relacel.javascript.cors-misconfiguration.reflected-origin-credentials
  res.setHeader("Access-Control-Allow-Origin", origin);
  res.setHeader("Access-Control-Allow-Credentials", "true");
  next();
});

function authenticate(token) {
  // ruleid: relacel.javascript.jwt-misuse.weak-verification
  return jwt.verify(token, process.env.JWT_SECRET, { algorithms: ["HS256", "none"] });
}

// ruleid: relacel.javascript.tls-verification-disabled.reject-unauthorized
const insecureAgent = new https.Agent({ rejectUnauthorized: false });

module.exports = { app, renderPreview, seal, passwordDigest, apiSignature, issueToken, newResetToken, generateSessionId, deepMerge, authenticate, insecureAgent, mailer, DB_PASSWORD };
