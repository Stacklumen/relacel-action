package fixtures

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"html/template"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/antchfx/xmlquery"
	"github.com/go-ldap/ldap/v3"
	"github.com/golang-jwt/jwt/v5"
	"github.com/lestrrat-go/libxml2/parser"
	"github.com/lib/pq"
	"github.com/rs/cors"
	"go.mongodb.org/mongo-driver/bson"
)

var dbPassword = os.Getenv("DB_PASSWORD")

const placeholderPassword = "changeme"

const passwordEnvVar = "DB_PASSWORD"

const localDSN = "postgres://dev:devpass@localhost:5432/app?sslmode=disable"

var allowedHosts = map[string]bool{"api.example.com": true}

var allowedOrigins = []string{"https://app.example.com"}

type Server struct {
	db   *sql.DB
	ldap *ldap.Conn
}

func (s *Server) searchUsers(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	rows, err := s.db.Query("SELECT id, email FROM users WHERE name = $1", name)
	if err != nil {
		http.Error(w, "query failed", http.StatusInternalServerError)
		return
	}
	defer rows.Close()
	limit, _ := strconv.Atoi(r.FormValue("limit"))
	s.db.QueryContext(r.Context(), fmt.Sprintf("SELECT id FROM orders LIMIT %s", strconv.Itoa(limit)))
	s.db.QueryContext(r.Context(), "SELECT id FROM orders ORDER BY "+pq.QuoteIdentifier(r.FormValue("sort")))
}

func (s *Server) ping(w http.ResponseWriter, r *http.Request) {
	out, _ := exec.Command("ping", "-c", "1", r.FormValue("host")).Output()
	w.Header().Set("Content-Type", "text/plain")
	w.Write(out)
	exec.Command("sh", "-c", "uptime").Run()
}

func (s *Server) member(uid string) (*ldap.SearchResult, error) {
	req := ldap.NewSearchRequest("ou=people,dc=example,dc=com", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		fmt.Sprintf("(&(objectClass=person)(uid=%s))", ldap.EscapeFilter(uid)),
		[]string{"cn", "mail"}, nil)
	return s.ldap.Search(req)
}

func findUser(doc *xmlquery.Node, name string) *xmlquery.Node {
	for _, n := range xmlquery.Find(doc, "//user") {
		if n.SelectAttr("name") == name {
			return n
		}
	}
	return nil
}

func greet(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	fmt.Fprintf(w, "<h1>Hello %s</h1>", html.EscapeString(name))
}

func greetJSON(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprintf(w, "{\"name\": %q}", r.URL.Query().Get("name"))
}

func profile(w http.ResponseWriter, r *http.Request) {
	tpl := template.Must(template.ParseFiles("profile.html"))
	tpl.Execute(w, map[string]string{"bio": r.FormValue("bio")})
}

func download(w http.ResponseWriter, r *http.Request) {
	name := filepath.Base(r.URL.Query().Get("file"))
	data, err := os.ReadFile(filepath.Join("/srv/files", name))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Write(data)
}

func serveReport(w http.ResponseWriter, r *http.Request) {
	http.ServeFile(w, r, filepath.Join("/srv/reports", filepath.Clean("/"+r.PathValue("name"))))
}

func proxy(w http.ResponseWriter, r *http.Request) {
	raw := r.URL.Query().Get("url")
	u, err := url.Parse(raw)
	if err != nil {
		http.Error(w, "bad url", http.StatusBadRequest)
		return
	}
	if !allowedHosts[u.Hostname()] {
		http.Error(w, "host not allowed", http.StatusBadRequest)
		return
	}
	resp, err := http.Get(u.String())
	if err != nil {
		http.Error(w, "upstream failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	w.WriteHeader(resp.StatusCode)
}

func itemDetails(ctx context.Context, r *http.Request) error {
	endpoint := "https://api.example.com/items/" + url.PathEscape(r.FormValue("id"))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	_, err = http.DefaultClient.Do(req)
	return err
}

type Session struct{ UserID string }

func restore(w http.ResponseWriter, r *http.Request) {
	var s Session
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&s); err != nil {
		http.Error(w, "bad session", http.StatusBadRequest)
	}
}

func seal(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}

func newSigningKey() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 3072)
}

var modernTLS = &tls.Config{MinVersion: tls.VersionTLS12}

func checksum(body []byte) [32]byte {
	return sha256.Sum256(body)
}

func newResetToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	resetToken := hex.EncodeToString(b)
	return resetToken, nil
}

func login(w http.ResponseWriter, r *http.Request) {
	next := r.FormValue("next")
	http.SetCookie(w, &http.Cookie{Name: "session_id", Value: "abc", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	http.SetCookie(w, &http.Cookie{Name: "theme", Value: "dark"})
	if strings.HasPrefix(next, "/") && !strings.HasPrefix(next, "//") {
		http.Redirect(w, r, next, http.StatusFound)
		return
	}
	http.Redirect(w, r, "/dashboard", http.StatusFound)
}

func importXML(xmlText string) {
	p := parser.New(parser.XMLParseNoNet)
	p.ParseString(xmlText)
}

func renderGreeting(r *http.Request) (*template.Template, error) {
	tpl, err := template.New("greeting").Parse("<p>Hello {{.}}</p>")
	return tpl, err
}

func trustedClient(pool *tls.Config) *http.Client {
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool.RootCAs, MinVersion: tls.VersionTLS12}}}
}

func corsHandler(h http.Handler) http.Handler {
	return cors.New(cors.Options{AllowedOrigins: allowedOrigins, AllowCredentials: true}).Handler(h)
}

func reflectOrigin(w http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	if slices.Contains(allowedOrigins, origin) {
		w.Header().Set("Access-Control-Allow-Origin", origin)
	}
}

func verify(tokenString string, key []byte) (*jwt.Token, error) {
	return jwt.Parse(tokenString, func(t *jwt.Token) (interface{}, error) {
		return key, nil
	}, jwt.WithValidMethods([]string{"HS256"}))
}

func verifyChecked(tokenString string, key []byte) (*jwt.Token, error) {
	return jwt.Parse(tokenString, func(t *jwt.Token) (interface{}, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method %v", t.Header["alg"])
		}
		return key, nil
	})
}

func byNameFilter(name string) bson.M {
	return bson.M{"name": name, "$where": "this.active === true"}
}
