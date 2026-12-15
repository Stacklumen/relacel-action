use std::ffi::CString;
use std::mem::MaybeUninit;
use std::path::Path as FsPath;
use std::process::Command;

use actix_web::{web, HttpResponse};
use aes_gcm::{Aes256Gcm, KeyInit};
use argon2::{password_hash::SaltString, Argon2, PasswordHasher};
use axum::extract::{Form, Path, Query};
use axum::response::{Html, Redirect};
use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};
use ldap3::{ldap_escape, LdapConn, Scope};
use maud::{html, Markup, PreEscaped};
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
use openssl::symm::Cipher;
use rand::distributions::{Alphanumeric, DistString};
use rand::rngs::{OsRng, SmallRng};
use rand::{Rng, RngCore, SeedableRng};
use rusqlite::{params, Connection};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use sxd_xpath::{Context, Factory};

#[derive(Deserialize)]
struct Params {
    name: String,
    url: String,
    next: String,
    expr: String,
    tool: String,
}

async fn find_user(pool: &PgPool, name: &str) {
    let rows = sqlx::query("SELECT * FROM users WHERE name = $1").bind(name).fetch_all(pool).await;
    let one = sqlx::query_as::<_, (i64,)>("select id from users where email = $1").bind(name).fetch_one(pool).await;
    let _ = (rows, one);
}

fn delete_user(conn: &Connection, id: &str) {
    conn.execute("DELETE FROM users WHERE id = ?1", params![id]).unwrap();
    let note = format!("deleted user {}", id);
    log::info!("{}", note);
}

fn backup(target: &str) {
    Command::new("tar").arg("czf").arg("/tmp/b.tgz").arg(target).output().unwrap();
    Command::new("sh").arg("-c").arg("sync").status().unwrap();
}

async fn run_tool(Query(p): Query<Params>) -> String {
    let out = Command::new("git").arg("log").arg("--author").arg(&p.tool).output().unwrap();
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn lookup(ldap: &mut LdapConn, uid: &str) {
    let filter = format!("(&(objectClass=person)(uid={}))", ldap_escape(uid));
    let found = ldap.search("dc=example,dc=com", Scope::Subtree, &filter, vec!["cn"]).unwrap();
    let _ = found;
}

fn by_name(doc: &sxd_document::dom::Document, name: &str) {
    let factory = Factory::new();
    let xpath = factory.build("//user[@name=$name]/email").unwrap().unwrap();
    let mut context = Context::new();
    context.set_variable("name", name);
    let value = xpath.evaluate(&context, doc.root()).unwrap();
    let _ = value;
}

async fn hello(Query(p): Query<Params>) -> Html<String> {
    Html(format!("<h1>Hello {}</h1>", html_escape::encode_text(&p.name)))
}

async fn greet(q: web::Query<Params>) -> HttpResponse {
    HttpResponse::Ok().content_type("text/plain; charset=utf-8").body(q.name.clone())
}

fn bio(text: &str) -> Markup {
    let rule = PreEscaped("<hr>");
    html! { div { (text) } (rule) }
}

fn templates(tera: &mut tera::Tera) {
    tera.autoescape_on(vec![".html", ".htm"]);
}

async fn download(Path(name): Path<String>) -> Vec<u8> {
    let file = FsPath::new(&name).file_name().unwrap_or_default();
    std::fs::read(FsPath::new("/srv/files").join(file)).unwrap()
}

async fn fetch(Query(p): Query<Params>) -> String {
    let _ = p.url;
    reqwest::get("https://api.example.com/status").await.unwrap().text().await.unwrap()
}

async fn proxy(client: web::Data<reqwest::Client>) -> String {
    client.get("https://api.example.com/status").send().await.unwrap().text().await.unwrap()
}

fn restore(bytes: &[u8]) -> Params {
    use bincode::Options;
    bincode::DefaultOptions::new().with_limit(64 * 1024).deserialize(bytes).unwrap()
}

fn seal(key: &[u8]) {
    let gcm = Cipher::aes_256_gcm();
    let aead = Aes256Gcm::new_from_slice(key).unwrap();
    let _ = (gcm, aead);
}

fn password_digest(password: &str) -> String {
    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default().hash_password(password.as_bytes(), &salt).unwrap().to_string();
    let etag = Sha256::digest(hash.as_bytes());
    format!("{}{:x}", hash, etag)
}

const PLACEHOLDER_PASSWORD: &str = "changeme";

fn connect() {
    let password = std::env::var("DB_PASSWORD").unwrap();
    let opts = sqlx::postgres::PgConnectOptions::new().host("db.internal").password(&password);
    let _ = (PLACEHOLDER_PASSWORD, opts);
}

fn new_session() -> String {
    let session_token = Alphanumeric.sample_string(&mut OsRng, 32);
    let mut reset_secret = [0u8; 32];
    OsRng.fill_bytes(&mut reset_secret);
    let jitter_ms = fastrand::u64(0..250);
    let mut rng = SmallRng::from_entropy();
    let dice_roll: u8 = rng.gen_range(1..=6);
    format!("{}{:?}{}{}", session_token, reset_secret, jitter_ms, dice_roll)
}

async fn login(Query(p): Query<Params>) -> Redirect {
    let _ = p.next;
    Redirect::to("/dashboard")
}

unsafe fn parse(buf: &[u8]) {
    let doc = xmlReadMemory(buf.as_ptr() as *const i8, buf.len() as i32, std::ptr::null(), std::ptr::null(), xmlParserOption_XML_PARSE_NONET as i32);
    let _ = doc;
}

async fn calc(Form(p): Form<Params>) -> String {
    let engine = rhai::Engine::new();
    let _ = p.expr;
    engine.eval::<i64>("40 + 2").unwrap().to_string()
}

fn secure_client() -> reqwest::Client {
    reqwest::Client::builder().danger_accept_invalid_certs(false).build().unwrap()
}

fn secure_openssl() {
    let mut b = SslConnector::builder(SslMethod::tls()).unwrap();
    b.set_verify(SslVerifyMode::PEER);
}

fn claims(token: &str, secret: &[u8]) {
    let mut validation = Validation::new(Algorithm::HS256);
    validation.validate_exp = true;
    let data = decode::<serde_json::Value>(token, &DecodingKey::from_secret(secret), &validation);
    let _ = data;
}

extern "C" {
    fn puts(s: *const i8) -> i32;
}

fn say(text: &str) {
    let owned = CString::new(text).unwrap();
    unsafe { puts(owned.as_ptr()) };
}

fn scratch() -> [u8; 64] {
    let slots: [MaybeUninit<u8>; 64] = unsafe { MaybeUninit::<[MaybeUninit<u8>; 64]>::uninit().assume_init() };
    let _ = slots;
    [0u8; 64]
}
