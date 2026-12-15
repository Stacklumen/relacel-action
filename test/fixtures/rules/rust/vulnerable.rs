use std::ffi::CString;
use std::process::Command;

use actix_web::{http::header, web, HttpRequest, HttpResponse};
use axum::extract::{Form, Path, Query};
use axum::response::{Html, Redirect};
use ldap3::{LdapConn, Scope};
use maud::{html, Markup, PreEscaped};
use md5;
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
use openssl::symm::Cipher;
use rand::rngs::SmallRng;
use rand::{Rng, SeedableRng};
use rusqlite::Connection;
use serde::Deserialize;
use sha1::{Digest, Sha1};
use sqlx::PgPool;
use sxd_xpath::evaluate_xpath;

#[derive(Deserialize)]
struct Params {
    name: String,
    url: String,
    next: String,
    expr: String,
    tool: String,
}

async fn find_user(pool: &PgPool, name: &str) {
    // ruleid: relacel.rust.sql-injection.format-query
    let rows = sqlx::query(&format!("SELECT * FROM users WHERE name = '{}'", name)).fetch_all(pool).await;
    let q = format!("select id from users where email = '{name}'");
    // ruleid: relacel.rust.sql-injection.format-query
    let one = sqlx::query_as::<_, (i64,)>(&q).fetch_one(pool).await;
    let _ = (rows, one);
}

fn delete_user(conn: &Connection, id: &str) {
    let sql = "DELETE FROM users WHERE id = ".to_string() + id;
    // ruleid: relacel.rust.sql-injection.format-query
    conn.execute(&sql, []).unwrap();
}

fn backup(target: &str) {
    // ruleid: relacel.rust.command-injection.shell-command
    Command::new("sh").arg("-c").arg(format!("tar czf /tmp/b.tgz {}", target)).output().unwrap();
    let mut cmd = Command::new("bash");
    // ruleid: relacel.rust.command-injection.shell-command
    cmd.args(["-c", target]);
    cmd.status().unwrap();
}

async fn run_tool(Query(p): Query<Params>) -> String {
    // ruleid: relacel.rust.command-injection.request-program
    let out = Command::new(&p.tool).arg("--version").output().unwrap();
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn lookup(ldap: &mut LdapConn, uid: &str) {
    let filter = format!("(&(objectClass=person)(uid={}))", uid);
    // ruleid: relacel.rust.ldap-injection.format-filter
    let found = ldap.search("dc=example,dc=com", Scope::Subtree, &filter, vec!["cn"]).unwrap();
    let _ = found;
}

fn by_name(doc: &sxd_document::dom::Document, name: &str) {
    // ruleid: relacel.rust.xpath-injection.format-expression
    let value = evaluate_xpath(doc, &format!("//user[@name='{}']/email", name)).unwrap();
    let _ = value;
}

async fn hello(Query(p): Query<Params>) -> Html<String> {
    // ruleid: relacel.rust.xss.html-response-from-request
    Html(format!("<h1>Hello {}</h1>", p.name))
}

async fn greet(q: web::Query<Params>) -> HttpResponse {
    let body = format!("<p>{}</p>", q.name);
    // ruleid: relacel.rust.xss.html-response-from-request
    HttpResponse::Ok().content_type("text/html; charset=utf-8").body(body)
}

fn bio(text: &str) -> Markup {
    // ruleid: relacel.rust.xss.pre-escaped-markup
    PreEscaped(format!("<div class=\"bio\">{}</div>", text))
}

fn templates(tera: &mut tera::Tera) {
    // ruleid: relacel.rust.xss.template-autoescape-off
    tera.autoescape_on(vec![]);
}

async fn download(Path(name): Path<String>) -> Vec<u8> {
    // ruleid: relacel.rust.path-traversal.request-path
    std::fs::read(format!("/srv/files/{}", name)).unwrap()
}

async fn fetch(Query(p): Query<Params>) -> String {
    // ruleid: relacel.rust.ssrf.request-url
    reqwest::get(&p.url).await.unwrap().text().await.unwrap()
}

async fn proxy(client: web::Data<reqwest::Client>, q: web::Query<Params>) -> String {
    // ruleid: relacel.rust.ssrf.request-url
    client.get(&q.url).send().await.unwrap().text().await.unwrap()
}

fn restore(bytes: &[u8]) -> Params {
    // ruleid: relacel.rust.deserialization.bincode-unbounded
    bincode::deserialize(bytes).unwrap()
}

fn seal(key: &[u8]) {
    // ruleid: relacel.rust.weak-crypto.broken-cipher
    let old = Cipher::des_ede3_cbc();
    // ruleid: relacel.rust.weak-crypto.broken-cipher
    let ecb = ecb::Encryptor::<aes::Aes128>::new(key.into());
    let _ = (old, ecb);
}

fn password_digest(password: &str) -> String {
    // ruleid: relacel.rust.weak-hash.md5-sha1
    let a = md5::compute(password.as_bytes());
    // ruleid: relacel.rust.weak-hash.md5-sha1
    let mut h = Sha1::new();
    h.update(password.as_bytes());
    format!("{:x}{:x}", a, h.finalize())
}

// ruleid: relacel.rust.hardcoded-credentials.literal-secret
const DB_PASSWORD: &str = "hunter2-production";

fn connect() {
    // ruleid: relacel.rust.hardcoded-credentials.literal-secret
    let api_key = "zx_fake_51HxQ2bExampleKey";
    // ruleid: relacel.rust.hardcoded-credentials.literal-secret
    let opts = sqlx::postgres::PgConnectOptions::new().host("db.internal").password("hunter2-production");
    let _ = (api_key, opts);
}

fn new_session() -> String {
    // ruleid: relacel.rust.insecure-randomness.non-crypto-rng-for-secret
    let session_token: String = std::iter::repeat_with(fastrand::alphanumeric).take(32).collect();
    let mut rng = SmallRng::from_entropy();
    // ruleid: relacel.rust.insecure-randomness.non-crypto-rng-for-secret
    let reset_secret: u128 = rng.gen();
    format!("{}{}", session_token, reset_secret)
}

async fn login(Query(p): Query<Params>) -> Redirect {
    // ruleid: relacel.rust.open-redirect.redirect-to-request
    Redirect::to(&p.next)
}

async fn logout(req: HttpRequest) -> HttpResponse {
    let next = req.query_string().trim_start_matches("next=").to_string();
    // ruleid: relacel.rust.open-redirect.redirect-to-request
    HttpResponse::Found().insert_header((header::LOCATION, next)).finish()
}

unsafe fn parse(buf: &[u8]) {
    // ruleid: relacel.rust.xxe.libxml2-entity-options
    let doc = xmlReadMemory(buf.as_ptr() as *const i8, buf.len() as i32, std::ptr::null(), std::ptr::null(), xmlParserOption_XML_PARSE_NOENT as i32);
    let _ = doc;
}

async fn calc(Form(p): Form<Params>) -> String {
    let engine = rhai::Engine::new();
    // ruleid: relacel.rust.code-injection.script-eval-from-request
    engine.eval::<i64>(&p.expr).unwrap().to_string()
}

fn insecure_client() -> reqwest::Client {
    // ruleid: relacel.rust.tls-verification-disabled.accept-invalid-certs
    reqwest::Client::builder().danger_accept_invalid_certs(true).build().unwrap()
}

fn insecure_openssl() {
    let mut b = SslConnector::builder(SslMethod::tls()).unwrap();
    // ruleid: relacel.rust.tls-verification-disabled.accept-invalid-certs
    b.set_verify(SslVerifyMode::NONE);
}

fn claims(token: &str) {
    let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::HS256);
    // ruleid: relacel.rust.jwt-misuse.signature-validation-disabled
    validation.insecure_disable_signature_validation();
    // ruleid: relacel.rust.jwt-misuse.signature-validation-disabled
    validation.validate_exp = false;
    let _ = token;
}

extern "C" {
    fn puts(s: *const i8) -> i32;
}

fn say(text: &str) {
    // ruleid: relacel.rust.memory-safety.dangling-cstring-pointer
    let ptr = CString::new(text).unwrap().as_ptr();
    unsafe { puts(ptr) };
}

fn scratch() -> [u8; 64] {
    // ruleid: relacel.rust.memory-safety.uninitialized-memory
    unsafe { std::mem::uninitialized() }
}
