package fixtures

import (
	"context"
	"crypto/des"
	"crypto/md5"
	"crypto/rc4"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
	"database/sql"
	"encoding/gob"
	"fmt"
	"math/rand"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"text/template"

	"github.com/antchfx/xmlquery"
	"github.com/dop251/goja"
	"github.com/go-ldap/ldap/v3"
	"github.com/golang-jwt/jwt/v5"
	"github.com/lestrrat-go/libxml2/parser"
	"github.com/rs/cors"
	"go.mongodb.org/mongo-driver/bson"
)

// ruleid: relacel.go.hardcoded-credentials.assigned-secret
const dbPassword = "hunter2-production"

// ruleid: relacel.go.hardcoded-credentials.url-with-password
const reportsDSN = "postgres://reports:Sup3rS3cret@db.internal.example.com:5432/reports"

type Server struct {
	db   *sql.DB
	ldap *ldap.Conn
}

func (s *Server) searchUsers(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	// ruleid: relacel.go.sql-injection.built-query
	rows, err := s.db.Query("SELECT id, email FROM users WHERE name = '" + name + "'")
	if err != nil {
		http.Error(w, "query failed", http.StatusInternalServerError)
		return
	}
	defer rows.Close()
	sort := r.FormValue("sort")
	query := fmt.Sprintf("SELECT id FROM orders ORDER BY %s", sort)
	// ruleid: relacel.go.sql-injection.built-query
	s.db.QueryContext(r.Context(), query)
}

func (s *Server) ping(w http.ResponseWriter, r *http.Request) {
	host := r.FormValue("host")
	// ruleid: relacel.go.command-injection.shell-command
	out, _ := exec.Command("sh", "-c", "ping -c 1 "+host).Output()
	w.Header().Set("Content-Type", "text/plain")
	w.Write(out)
}

func (s *Server) runTool(w http.ResponseWriter, r *http.Request) {
	// ruleid: relacel.go.command-injection.request-program
	exec.Command(r.FormValue("tool"), "--version").Run()
}

func (s *Server) member(uid string) (*ldap.SearchResult, error) {
	req := ldap.NewSearchRequest("ou=people,dc=example,dc=com", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		// ruleid: relacel.go.ldap-injection.built-filter
		fmt.Sprintf("(&(objectClass=person)(uid=%s))", uid),
		[]string{"cn", "mail"}, nil)
	return s.ldap.Search(req)
}

func findUser(doc *xmlquery.Node, name string) *xmlquery.Node {
	// ruleid: relacel.go.xpath-injection.built-expression
	return xmlquery.FindOne(doc, "//user[@name='"+name+"']")
}

func greet(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	// ruleid: relacel.go.xss.response-from-request
	fmt.Fprintf(w, "<h1>Hello %s</h1>", name)
}

func profile(w http.ResponseWriter, r *http.Request) {
	tpl := template.Must(template.ParseFiles("profile.html"))
	// ruleid: relacel.go.xss.text-template-response
	tpl.Execute(w, map[string]string{"bio": r.FormValue("bio")})
}

func download(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("file")
	// ruleid: relacel.go.path-traversal.request-file-path
	data, err := os.ReadFile(filepath.Join("/srv/files", name))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Write(data)
}

func serveReport(w http.ResponseWriter, r *http.Request) {
	// ruleid: relacel.go.path-traversal.request-file-path
	http.ServeFile(w, r, "/srv/reports/"+r.PathValue("name"))
}

func proxy(w http.ResponseWriter, r *http.Request) {
	target := r.URL.Query().Get("url")
	// ruleid: relacel.go.ssrf.request-url
	resp, err := http.Get(target)
	if err != nil {
		http.Error(w, "upstream failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	w.WriteHeader(resp.StatusCode)
}

func callback(ctx context.Context, r *http.Request) error {
	// ruleid: relacel.go.ssrf.request-url
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.Header.Get("X-Callback-URL"), nil)
	if err != nil {
		return err
	}
	_, err = http.DefaultClient.Do(req)
	return err
}

type Session struct{ UserID string }

func restore(w http.ResponseWriter, r *http.Request) {
	var s Session
	// ruleid: relacel.go.deserialization.gob-untrusted
	if err := gob.NewDecoder(r.Body).Decode(&s); err != nil {
		http.Error(w, "bad session", http.StatusBadRequest)
	}
}

func serveSessions(l net.Listener) {
	conn, _ := l.Accept()
	var s Session
	// ruleid: relacel.go.deserialization.gob-untrusted
	gob.NewDecoder(conn).Decode(&s)
}

func legacyEncrypt(key, data []byte) []byte {
	// ruleid: relacel.go.weak-crypto.broken-cipher
	block, _ := des.NewCipher(key)
	out := make([]byte, len(data))
	block.Encrypt(out, data)
	// ruleid: relacel.go.weak-crypto.broken-cipher
	stream, _ := rc4.NewCipher(key)
	stream.XORKeyStream(out, out)
	return out
}

func newSigningKey() (*rsa.PrivateKey, error) {
	// ruleid: relacel.go.weak-crypto.broken-cipher
	return rsa.GenerateKey(nil, 1024)
}

// ruleid: relacel.go.weak-crypto.legacy-tls-version
var legacyTLS = &tls.Config{MinVersion: tls.VersionTLS10}

func passwordDigest(password string) [16]byte {
	// ruleid: relacel.go.weak-hash.md5-sha1
	return md5.Sum([]byte(password))
}

func signRequest(body []byte) []byte {
	// ruleid: relacel.go.weak-hash.md5-sha1
	h := sha1.New()
	h.Write(body)
	return h.Sum(nil)
}

func newResetToken() string {
	// ruleid: relacel.go.insecure-randomness.math-rand-secret
	resetToken := fmt.Sprintf("%x", rand.Int63())
	return resetToken
}

func login(w http.ResponseWriter, r *http.Request) {
	next := r.FormValue("next")
	http.SetCookie(w,
		// ruleid: relacel.go.insecure-cookie.flags-missing
		&http.Cookie{Name: "session_id", Value: "abc", Path: "/"})
	// ruleid: relacel.go.open-redirect.redirect-to-request
	http.Redirect(w, r, next, http.StatusFound)
}

func importXML(xmlText string) {
	// ruleid: relacel.go.xxe.libxml-entities
	p := parser.New(parser.XMLParseNoEnt)
	p.ParseString(xmlText)
}

func evaluate(w http.ResponseWriter, r *http.Request) {
	vm := goja.New()
	// ruleid: relacel.go.code-injection.request-evaluated
	v, _ := vm.RunString(r.FormValue("expr"))
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprint(w, v.Export())
}

func renderGreeting(r *http.Request) (*template.Template, error) {
	// ruleid: relacel.go.template-injection.request-template
	return template.New("greeting").Parse(r.FormValue("template"))
}

func insecureClient() *http.Client {
	return &http.Client{Transport: &http.Transport{
		// ruleid: relacel.go.tls-verification-disabled.insecure-skip-verify
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}}
}

func corsHandler(h http.Handler) http.Handler {
	// ruleid: relacel.go.cors-misconfiguration.any-origin-credentials
	return cors.New(cors.Options{AllowedOrigins: []string{"*"}, AllowCredentials: true}).Handler(h)
}

func reflectOrigin(w http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	// ruleid: relacel.go.cors-misconfiguration.any-origin-credentials
	w.Header().Set("Access-Control-Allow-Origin", origin)
	w.Header().Set("Access-Control-Allow-Credentials", "true")
}

func readClaims(tokenString string) (jwt.MapClaims, error) {
	claims := jwt.MapClaims{}
	// ruleid: relacel.go.jwt-misuse.unverified-token
	_, _, err := jwt.NewParser().ParseUnverified(tokenString, claims)
	return claims, err
}

func verify(tokenString string, key []byte) (*jwt.Token, error) {
	// ruleid: relacel.go.jwt-misuse.unverified-token
	return jwt.Parse(tokenString, func(t *jwt.Token) (interface{}, error) {
		return key, nil
	})
}

func byNameFilter(name string) bson.M {
	// ruleid: relacel.go.nosql-injection.mongo-where
	return bson.M{"$where": "this.name == '" + name + "'"}
}
