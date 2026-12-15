#include <boost/archive/text_iarchive.hpp>
#include <boost/asio/ssl.hpp>
#include <cryptopp/aes.h>
#include <cryptopp/modes.h>
#include <curl/curl.h>
#include <drogon/drogon.h>
#include <httplib.h>
#include <ldap.h>
#include <libxml/parser.h>
#include <lua.hpp>
#include <openssl/evp.h>
#include <pqxx/pqxx>
#include <pugixml.hpp>
#include <random>
#include <sqlite3.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>

struct Settings {
    std::string client_secret;
};

// ruleid: relacel.cpp.hardcoded-credentials.assigned-secret
const std::string kApiKey = "AKIAIOSFODNN7EXAMPLEKEY";

void configure(Settings &settings) {
    // ruleid: relacel.cpp.hardcoded-credentials.assigned-secret
    settings.client_secret = "c0ffee-1234-cafe-5678";
}

int find_user(sqlite3 *db, const std::string &name) {
    std::string sql = "SELECT * FROM users WHERE name = '" + name + "'";
    // ruleid: relacel.cpp.sql-injection.built-query
    return sqlite3_exec(db, sql.c_str(), nullptr, nullptr, nullptr);
}

pqxx::result find_orders(pqxx::work &txn, const std::string &status) {
    // ruleid: relacel.cpp.sql-injection.built-query
    return txn.exec("SELECT * FROM orders WHERE status = '" + status + "'");
}

int ping(const std::string &host) {
    std::string cmd = "ping -c 1 " + host;
    // ruleid: relacel.cpp.command-injection.shell-command
    return std::system(cmd.c_str());
}

int lookup(LDAP *ld, const std::string &uid, LDAPMessage **res) {
    std::string filter = "(&(objectClass=person)(uid=" + uid + "))";
    // ruleid: relacel.cpp.ldap-injection.built-filter
    return ldap_search_ext_s(ld, "dc=example,dc=com", LDAP_SCOPE_SUBTREE, filter.c_str(), nullptr, 0, nullptr, nullptr, nullptr, 0, res);
}

pugi::xpath_node_set by_name(const pugi::xml_document &doc, const std::string &name) {
    std::string query = "//user[@name='" + name + "']";
    // ruleid: relacel.cpp.xpath-injection.built-expression
    return doc.select_nodes(query.c_str());
}

void routes(httplib::Server &svr) {
    svr.Get("/hello", [](const httplib::Request &req, httplib::Response &res) {
        std::string name = req.get_param_value("name");
        // ruleid: relacel.cpp.xss.request-to-html
        res.set_content("<h1>Hello " + name + "</h1>", "text/html");
    });

    svr.Get("/file", [](const httplib::Request &req, httplib::Response &res) {
        std::string file = req.get_param_value("file");
        // ruleid: relacel.cpp.path-traversal.request-path
        std::ifstream in("/srv/files/" + file, std::ios::binary);
        std::stringstream body;
        body << in.rdbuf();
        res.set_content(body.str(), "application/octet-stream");
    });

    svr.Get("/fetch", [](const httplib::Request &req, httplib::Response &res) {
        std::string target = req.get_param_value("url");
        CURL *curl = curl_easy_init();
        // ruleid: relacel.cpp.ssrf.request-url
        curl_easy_setopt(curl, CURLOPT_URL, target.c_str());
        curl_easy_perform(curl);
    });

    svr.Get("/login", [](const httplib::Request &req, httplib::Response &res) {
        // ruleid: relacel.cpp.open-redirect.redirect-to-request
        res.set_redirect(req.get_param_value("next"));
    });

    svr.Post("/state", [](const httplib::Request &req, httplib::Response &res) {
        std::istringstream in(req.body);
        // ruleid: relacel.cpp.deserialization.untrusted-archive
        boost::archive::text_iarchive archive(in);
    });
}

drogon::HttpResponsePtr after_login(const drogon::HttpRequestPtr &req) {
    // ruleid: relacel.cpp.open-redirect.redirect-to-request
    return drogon::HttpResponse::newRedirectionResponse(req->getParameter("return_to"));
}

void legacy_encrypt(const CryptoPP::byte *key, size_t len) {
    // ruleid: relacel.cpp.weak-crypto.broken-cipher
    CryptoPP::ECB_Mode<CryptoPP::AES>::Encryption enc;
    enc.SetKey(key, len);
    // ruleid: relacel.cpp.weak-crypto.broken-cipher
    const EVP_CIPHER *old = EVP_get_cipherbyname("des-ede3-cbc");
    (void)old;
}

void password_digest(EVP_MD_CTX *ctx) {
    // ruleid: relacel.cpp.weak-hash.md5-sha1
    EVP_DigestInit_ex(ctx, EVP_sha1(), nullptr);
}

std::string new_session() {
    static const char charset[] = "abcdefghijklmnopqrstuvwxyz0123456789";
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<int> dist(0, 35);
    std::string session_key(32, ' ');
    for (size_t i = 0; i < session_key.size(); i++) {
        // ruleid: relacel.cpp.insecure-randomness.rand-for-secret
        session_key[i] = charset[dist(gen)];
    }
    // ruleid: relacel.cpp.insecure-randomness.rand-for-secret
    int reset_pin = std::rand() % 1000000;
    return session_key + std::to_string(reset_pin);
}

void parse_feed(xmlParserCtxtPtr ctxt) {
    // ruleid: relacel.cpp.xxe.entity-expansion-enabled
    xmlCtxtUseOptions(ctxt, XML_PARSE_NOENT);
}

int run_rule(lua_State *L, const std::string &expr) {
    std::string code = "return " + expr;
    // ruleid: relacel.cpp.code-injection.embedded-interpreter
    return luaL_dostring(L, code.c_str());
}

void copy_name(char *dst, const std::string &name) {
    // ruleid: relacel.cpp.memory-safety.unbounded-copy
    strcpy(dst, name.c_str());
}

void audit(const std::string &message) {
    // ruleid: relacel.cpp.format-string.variable-format
    printf(message.c_str());
}

void insecure_clients(boost::asio::ssl::context &ctx, httplib::SSLClient &cli) {
    // ruleid: relacel.cpp.tls-verification-disabled.verify-off
    ctx.set_verify_mode(boost::asio::ssl::verify_none);
    // ruleid: relacel.cpp.tls-verification-disabled.verify-off
    cli.enable_server_certificate_verification(false);
}
