#include <curl/curl.h>
#include <ldap.h>
#include <libxml/parser.h>
#include <libxml/xpath.h>
#include <lua.h>
#include <lauxlib.h>
#include <mongoose.h>
#include <mysql/mysql.h>
#include <openssl/evp.h>
#include <openssl/md5.h>
#include <openssl/sha.h>
#include <openssl/ssl.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>

// ruleid: relacel.cpp.hardcoded-credentials.assigned-secret
static const char DB_PASSWORD[] = "hunter2-production";
// ruleid: relacel.cpp.hardcoded-credentials.assigned-secret
#define STRIPE_API_KEY "zx_fake_51HqL0dExampleRealLooking"

MYSQL *connect_db(MYSQL *conn) {
    // ruleid: relacel.cpp.hardcoded-credentials.assigned-secret
    return mysql_real_connect(conn, "db.internal", "app", "Winter2024!", "shop", 3306, NULL, 0);
}

int find_user(sqlite3 *db, const char *name) {
    char sql[256];
    snprintf(sql, sizeof(sql), "SELECT * FROM users WHERE name = '%s'", name);
    // ruleid: relacel.cpp.sql-injection.built-query
    return sqlite3_exec(db, sql, NULL, NULL, NULL);
}

int delete_user(sqlite3 *db, const char *name) {
    char *sql = sqlite3_mprintf("DELETE FROM users WHERE name = '%s'", name);
    // ruleid: relacel.cpp.sql-injection.built-query
    int rc = sqlite3_exec(db, sql, NULL, NULL, NULL);
    sqlite3_free(sql);
    return rc;
}

int backup(const char *target) {
    char cmd[512];
    snprintf(cmd, sizeof(cmd), "tar czf /tmp/backup.tgz %s", target);
    // ruleid: relacel.cpp.command-injection.shell-command
    return system(cmd);
}

int lookup(LDAP *ld, const char *uid, LDAPMessage **res) {
    char filter[256];
    snprintf(filter, sizeof(filter), "(uid=%s)", uid);
    // ruleid: relacel.cpp.ldap-injection.built-filter
    return ldap_search_ext_s(ld, "dc=example,dc=com", LDAP_SCOPE_SUBTREE, filter, NULL, 0, NULL, NULL, NULL, 0, res);
}

xmlXPathObjectPtr by_name(xmlXPathContextPtr ctx, const char *name) {
    char expr[256];
    snprintf(expr, sizeof(expr), "//user[@name='%s']", name);
    // ruleid: relacel.cpp.xpath-injection.built-expression
    return xmlXPathEvalExpression((const xmlChar *)expr, ctx);
}

void cgi_greet(void) {
    const char *query = getenv("QUERY_STRING");
    printf("Content-Type: text/html\r\n\r\n");
    // ruleid: relacel.cpp.xss.request-to-html
    printf("<h1>Results for %s</h1>", query);
}

void cgi_login(void) {
    const char *next = getenv("QUERY_STRING");
    // ruleid: relacel.cpp.open-redirect.redirect-to-request
    printf("Location: %s\r\n\r\n", next);
}

void serve_download(struct mg_connection *c, struct mg_http_message *hm) {
    char name[128], path[512];
    mg_http_get_var(&hm->query, "file", name, sizeof(name));
    snprintf(path, sizeof(path), "/srv/files/%s", name);
    // ruleid: relacel.cpp.path-traversal.request-path
    FILE *fp = fopen(path, "rb");
    if (fp) fclose(fp);
}

void proxy(struct mg_connection *c, struct mg_http_message *hm, CURL *curl) {
    char target[1024];
    mg_http_get_var(&hm->query, "url", target, sizeof(target));
    // ruleid: relacel.cpp.ssrf.request-url
    curl_easy_setopt(curl, CURLOPT_URL, target);
    curl_easy_perform(curl);
}

const EVP_CIPHER *legacy_cipher(void) {
    // ruleid: relacel.cpp.weak-crypto.broken-cipher
    const EVP_CIPHER *old = EVP_des_ede3_cbc();
    // ruleid: relacel.cpp.weak-crypto.broken-cipher
    return old ? EVP_aes_128_ecb() : old;
}

void password_digest(const char *password, unsigned char out[MD5_DIGEST_LENGTH]) {
    // ruleid: relacel.cpp.weak-hash.md5-sha1
    MD5((const unsigned char *)password, strlen(password), out);
}

void new_session(char token[33]) {
    static const char charset[] = "abcdefghijklmnopqrstuvwxyz0123456789";
    for (int i = 0; i < 32; i++) {
        // ruleid: relacel.cpp.insecure-randomness.rand-for-secret
        token[i] = charset[rand() % 36];
    }
    token[32] = '\0';
}

xmlDocPtr parse_feed(const char *buf, int len) {
    // ruleid: relacel.cpp.xxe.entity-expansion-enabled
    return xmlReadMemory(buf, len, "feed.xml", NULL, XML_PARSE_NOENT | XML_PARSE_DTDLOAD);
}

int run_rule(lua_State *L, const char *expr) {
    char code[512];
    snprintf(code, sizeof(code), "return %s", expr);
    // ruleid: relacel.cpp.code-injection.embedded-interpreter
    return luaL_dostring(L, code);
}

void read_name(char *dst, const char *src) {
    char line[64];
    // ruleid: relacel.cpp.memory-safety.gets
    gets(line);
    // ruleid: relacel.cpp.memory-safety.unbounded-copy
    strcpy(dst, src);
    char greeting[64];
    // ruleid: relacel.cpp.memory-safety.unbounded-format-write
    sprintf(greeting, "Hello %s", src);
    char word[32];
    // ruleid: relacel.cpp.memory-safety.unbounded-format-write
    scanf("%s", word);
}

void audit(const char *message) {
    // ruleid: relacel.cpp.format-string.variable-format
    printf(message);
    // ruleid: relacel.cpp.format-string.variable-format
    syslog(LOG_INFO, message);
}

void insecure_client(CURL *curl, SSL_CTX *ctx) {
    // ruleid: relacel.cpp.tls-verification-disabled.verify-off
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);
    // ruleid: relacel.cpp.tls-verification-disabled.verify-off
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
}
