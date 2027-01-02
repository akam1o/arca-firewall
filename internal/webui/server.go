// Package webui implements the authenticated HTTPS Web UI and its server-side
// authorization, CSRF protection and candidate configuration workflow.
package webui

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/akam1o/arca-firewall/internal/auth"
	"github.com/akam1o/arca-firewall/internal/config"
	"github.com/akam1o/arca-firewall/internal/dataplane"
)

// Engine is the daemon interface used by the Web UI server.
type Engine interface {
	WebSnapshot(author string) (Snapshot, error)
	WebLock(owner, author string) error
	WebUnlock(owner, author string) error
	WebApply(owner, author, content string) (string, error)
	WebCheck(owner, author, expectedHash string) (string, error)
	WebCommit(owner, author, action string, minutes int, expectedHash string) (string, error)
	WebTrace(author string, q TraceQuery) (TraceResult, error)
	RecordAudit(author, action, detail string, err error)
}

// Config configures the Web UI server. TLS certificate/key and Users are
// required; Start refuses to listen without them.
type Config struct {
	Addr     string
	CertFile string
	KeyFile  string
	Users    map[string]string
	Logger   *log.Logger
}

// LoadUsers reads a web users file with lines "username:password" or
// "username:sha256:<hex>". Comments and blank lines are ignored.
func LoadUsers(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	users := map[string]string{}
	sc := bufio.NewScanner(f)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		idx := strings.Index(line, ":")
		if idx <= 0 || idx == len(line)-1 {
			return nil, fmt.Errorf("web users line %d: expected username:password", lineNo)
		}
		name := strings.TrimSpace(line[:idx])
		pass := line[idx+1:]
		if name == "" || strings.ContainsAny(name, " \t\r\n") {
			return nil, fmt.Errorf("web users line %d: invalid username", lineNo)
		}
		if strings.HasPrefix(pass, "sha256:") {
			if _, err := hex.DecodeString(strings.TrimPrefix(pass, "sha256:")); err != nil {
				return nil, fmt.Errorf("web users line %d: invalid sha256 password", lineNo)
			}
		}
		users[name] = pass
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(users) == 0 {
		return nil, fmt.Errorf("web users file contains no users")
	}
	return users, nil
}

// Server serves the Web UI over HTTPS.
type Server struct {
	cfg      Config
	engine   Engine
	logger   *log.Logger
	mux      *http.ServeMux
	httpSrv  *http.Server
	listener net.Listener
	authSvc  *auth.Service
	tlsMu    sync.Mutex
	tlsCfg   *tls.Config

	mu       sync.Mutex
	sessions map[string]*webSession
}

type webSession struct {
	ID       string
	User     string
	CSRF     string
	Created  time.Time
	LastSeen time.Time
	Flash    string
	FlashErr bool
}

const sessionCookieName = "arca_web_session"

func NewServer(addr, certFile, keyFile string, users map[string]string, engine Engine, logger *log.Logger) *Server {
	if logger == nil {
		logger = log.New(os.Stderr, "arca-webui: ", log.LstdFlags)
	}
	s := &Server{
		cfg:      Config{Addr: addr, CertFile: certFile, KeyFile: keyFile, Users: users, Logger: logger},
		engine:   engine,
		logger:   logger,
		sessions: map[string]*webSession{},
	}
	s.routes()
	return s
}

// Handler returns the HTTP handler (used by tests with httptest TLS).
func (s *Server) Handler() http.Handler { return s.mux }

// SetAuthService enables external authentication, API tokens and mTLS.
func (s *Server) SetAuthService(svc *auth.Service) { s.authSvc = svc }

func (s *Server) loadTLSConfig() (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(s.cfg.CertFile, s.cfg.KeyFile)
	if err != nil {
		return nil, err
	}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}
	if s.authSvc != nil {
		pool, ok, err := s.authSvc.MTLSClientCAs()
		if err != nil {
			return nil, fmt.Errorf("load mTLS CA: %w", err)
		}
		if ok {
			tlsCfg = auth.TLSClientAuthConfig(tlsCfg, pool)
		}
	}
	return tlsCfg, nil
}

// ReloadTLS reloads the server certificate and mTLS client CA/CRL settings for
// new connections without restarting the listener.
func (s *Server) ReloadTLS() error {
	cfg, err := s.loadTLSConfig()
	if err != nil {
		return err
	}
	s.tlsMu.Lock()
	s.tlsCfg = cfg
	s.tlsMu.Unlock()
	return nil
}

// Start validates TLS/auth configuration, listens and serves HTTPS.
func (s *Server) Start() error {
	if strings.TrimSpace(s.cfg.Addr) == "" {
		return fmt.Errorf("web address is empty")
	}
	if strings.TrimSpace(s.cfg.CertFile) == "" || strings.TrimSpace(s.cfg.KeyFile) == "" {
		return fmt.Errorf("web TLS certificate and key are required")
	}
	if len(s.cfg.Users) == 0 && (s.authSvc == nil || !s.authSvc.Configured()) {
		return fmt.Errorf("web authentication users are required")
	}
	tlsCfg, err := s.loadTLSConfig()
	if err != nil {
		return fmt.Errorf("load web TLS certificate: %w", err)
	}
	s.tlsMu.Lock()
	s.tlsCfg = tlsCfg
	s.tlsMu.Unlock()
	listenerCfg := tlsCfg.Clone()
	listenerCfg.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		s.tlsMu.Lock()
		base := s.tlsCfg
		s.tlsMu.Unlock()
		if base == nil {
			return nil, nil
		}
		cp := base.Clone()
		cp.GetConfigForClient = nil
		return cp, nil
	}
	ln, err := net.Listen("tcp", s.cfg.Addr)
	if err != nil {
		return err
	}
	tlsLn := tls.NewListener(ln, listenerCfg)
	s.listener = tlsLn
	s.httpSrv = &http.Server{
		Handler:           s.mux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12},
	}
	go func() {
		s.logger.Printf("Web UI listening on https://%s", tlsLn.Addr().String())
		if err := s.httpSrv.Serve(tlsLn); err != nil && err != http.ErrServerClosed {
			s.logger.Printf("Web UI server error: %v", err)
		}
	}()
	return nil
}

func (s *Server) Addr() string {
	if s.listener == nil {
		return ""
	}
	return s.listener.Addr().String()
}

func (s *Server) Close() error {
	if s.httpSrv != nil {
		return s.httpSrv.Close()
	}
	if s.listener != nil {
		return s.listener.Close()
	}
	return nil
}

func (s *Server) routes() {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.authPage(s.handleDashboard))
	mux.HandleFunc("GET /sessions", s.authPage(s.handleSessions))
	mux.HandleFunc("GET /policies", s.authPage(s.handlePolicies))
	mux.HandleFunc("GET /nat", s.authPage(s.handleNAT))
	mux.HandleFunc("GET /zones", s.authPage(s.handleZones))
	mux.HandleFunc("GET /network", s.authPage(s.handleNetwork))
	mux.HandleFunc("GET /system", s.authPage(s.handleSystem))
	mux.HandleFunc("GET /audit", s.authPage(s.handleAudit))
	mux.HandleFunc("GET /trace", s.authPage(s.handleTrace))
	mux.HandleFunc("GET /configuration", s.authPage(s.handleConfiguration))
	mux.HandleFunc("POST /configuration/policy-move", s.authPage(s.handlePolicyMove))
	mux.HandleFunc("POST /configuration/address", s.authPage(s.handleAddressEdit))
	mux.HandleFunc("POST /configuration/nat", s.authPage(s.handleNATEdit))
	mux.HandleFunc("POST /configuration/lock", s.authPage(s.handleLock))
	mux.HandleFunc("POST /configuration/unlock", s.authPage(s.handleUnlock))
	mux.HandleFunc("POST /configuration/commands", s.authPage(s.handleCommands))
	mux.HandleFunc("POST /configuration/compare", s.authPage(s.handleCompare))
	mux.HandleFunc("POST /configuration/check", s.authPage(s.handleCheck))
	mux.HandleFunc("POST /configuration/commit", s.authPage(s.handleCommit))
	mux.HandleFunc("POST /logout", s.authPage(s.handleLogout))

	mux.HandleFunc("GET /api/session", s.authAPI(s.handleAPISession))
	mux.HandleFunc("GET /api/snapshot", s.authAPI(s.handleAPISnapshot))
	mux.HandleFunc("GET /api/sessions", s.authAPI(s.handleAPISessions))
	mux.HandleFunc("GET /api/sessions/{id}", s.authAPI(s.handleAPISessionDetail))
	mux.HandleFunc("GET /api/policies", s.authAPI(s.handleAPIPolicies))
	mux.HandleFunc("GET /api/nat", s.authAPI(s.handleAPINAT))
	mux.HandleFunc("GET /api/zones", s.authAPI(s.handleAPIZones))
	mux.HandleFunc("GET /api/network", s.authAPI(s.handleAPINetwork))
	mux.HandleFunc("GET /api/system", s.authAPI(s.handleAPISystem))
	mux.HandleFunc("GET /api/configuration", s.authAPI(s.handleAPIConfiguration))
	mux.HandleFunc("POST /api/trace", s.authAPI(s.handleAPITrace))
	mux.HandleFunc("POST /api/configuration/policy-move", s.authAPI(s.handlePolicyMove))
	mux.HandleFunc("POST /api/configuration/address", s.authAPI(s.handleAddressEdit))
	mux.HandleFunc("POST /api/configuration/nat", s.authAPI(s.handleNATEdit))
	mux.HandleFunc("POST /api/lock", s.authAPI(s.handleLock))
	mux.HandleFunc("POST /api/unlock", s.authAPI(s.handleUnlock))
	mux.HandleFunc("POST /api/candidate", s.authAPI(s.handleCommands))
	mux.HandleFunc("POST /api/compare", s.authAPI(s.handleCompare))
	mux.HandleFunc("POST /api/check", s.authAPI(s.handleCheck))
	mux.HandleFunc("POST /api/commit", s.authAPI(s.handleCommit))
	mux.HandleFunc("POST /api/logout", s.authAPI(s.handleLogout))
	s.mux = mux
}

func (s *Server) checkPassword(user, pass string) bool {
	stored, ok := s.cfg.Users[user]
	if !ok {
		// Still hash to reduce timing differences for unknown users.
		sum := sha256.Sum256([]byte(pass))
		_ = sum
		return false
	}
	if strings.HasPrefix(stored, "sha256:") {
		want, err := hex.DecodeString(strings.TrimPrefix(stored, "sha256:"))
		if err != nil {
			return false
		}
		sum := sha256.Sum256([]byte(pass))
		return subtle.ConstantTimeCompare(sum[:], want) == 1
	}
	return subtle.ConstantTimeCompare([]byte(stored), []byte(pass)) == 1
}

type externalIdentitySetter interface {
	SetExternalIdentity(author, role string, scopes []string)
}

func (s *Server) registerExternal(id auth.Identity) {
	if id.Provider == "local" || id.Provider == "api-token" {
		return
	}
	if e, ok := s.engine.(externalIdentitySetter); ok {
		e.SetExternalIdentity(id.User, id.Role, id.Scopes)
	}
}

func (s *Server) authenticateRequest(r *http.Request) (string, auth.Identity, bool) {
	if s.authSvc != nil && r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		if id, err := s.authSvc.AuthenticateMTLS(r.TLS.PeerCertificates[0]); err == nil {
			s.registerExternal(id)
			return id.User, id, true
		} else if len(s.cfg.Users) == 0 {
			return "", auth.Identity{}, false
		}
	}
	if token := auth.BasicHeaderToken(r.Header.Get("Authorization")); token != "" {
		if s.authSvc == nil {
			return "", auth.Identity{}, false
		}
		id, err := s.authSvc.AuthenticateBearer(token)
		if err != nil {
			return "", auth.Identity{}, false
		}
		if id.Provider != "api-token" {
			s.registerExternal(id)
		}
		return id.User, id, true
	}
	if user, pass, ok := r.BasicAuth(); ok && user != "" {
		if s.checkPassword(user, pass) {
			return user, auth.Identity{User: user, Provider: "local"}, true
		}
		if s.authSvc != nil && s.authSvc.Configured() {
			if id, err := s.authSvc.AuthenticateBasic(user, pass); err == nil {
				s.registerExternal(id)
				return id.User, id, true
			}
		}
	}
	return "", auth.Identity{}, false
}

func (s *Server) authenticate(r *http.Request) (string, bool) {
	user, _, ok := s.authenticateRequest(r)
	return user, ok
}

func randomToken() string {
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

func (s *Server) getSession(r *http.Request, user string) *webSession {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if c, err := r.Cookie(sessionCookieName); err == nil {
		if sess := s.sessions[c.Value]; sess != nil && sess.User == user && now.Sub(sess.LastSeen) < 8*time.Hour {
			sess.LastSeen = now
			return sess
		}
	}
	sess := &webSession{ID: randomToken(), User: user, CSRF: randomToken(), Created: now, LastSeen: now}
	s.sessions[sess.ID] = sess
	return sess
}

func (s *Server) setSessionCookie(w http.ResponseWriter, sess *webSession) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookieName, Value: sess.ID, Path: "/",
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode,
		MaxAge: 8 * 60 * 60,
	})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookieName, Value: "", Path: "/",
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: -1,
	})
}

func (s *Server) requireAuth(w http.ResponseWriter, r *http.Request) (string, *webSession, bool) {
	user, id, ok := s.authenticateRequest(r)
	if !ok || user == "" {
		w.Header().Set("WWW-Authenticate", `Basic realm="arca-firewall", charset="UTF-8", Bearer`)
		http.Error(w, "authentication required", http.StatusUnauthorized)
		return "", nil, false
	}
	if len(id.Scopes) > 0 && !auth.ScopeAllows(id.Scopes, "show") {
		http.Error(w, "permission denied: token scope does not allow read access", http.StatusForbidden)
		return "", nil, false
	}
	sess := s.getSession(r, user)
	s.setSessionCookie(w, sess)
	return user, sess, true
}

func (s *Server) authPage(next func(http.ResponseWriter, *http.Request, string, *webSession)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user, sess, ok := s.requireAuth(w, r)
		if !ok {
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'")
		next(w, r, user, sess)
	}
}

func (s *Server) authAPI(next func(http.ResponseWriter, *http.Request, string, *webSession)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user, sess, ok := s.requireAuth(w, r)
		if !ok {
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		next(w, r, user, sess)
	}
}

func (s *Server) checkCSRF(w http.ResponseWriter, r *http.Request, sess *webSession) bool {
	token := r.Header.Get("X-CSRF-Token")
	if token == "" {
		_ = r.ParseForm()
		token = r.PostFormValue("_csrf")
	}
	if token == "" || subtle.ConstantTimeCompare([]byte(token), []byte(sess.CSRF)) != 1 {
		s.engine.RecordAudit(sess.User, "web-csrf", "csrf token mismatch", fmt.Errorf("csrf token mismatch"))
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return false
	}
	return true
}

func isAPI(r *http.Request) bool { return strings.HasPrefix(r.URL.Path, "/api/") }

func (s *Server) writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) writeAPIError(w http.ResponseWriter, code int, err error) {
	s.writeJSON(w, code, map[string]any{"ok": false, "error": err.Error()})
}

func roleCanEdit(snap Snapshot) bool {
	return snap.RBACEnabled && config.RoleRank(snap.Role) >= config.RoleRank("operator")
}

func roleCanCommit(snap Snapshot) bool {
	return snap.RBACEnabled && config.RoleRank(snap.Role) >= config.RoleRank("admin")
}

func webChangeDenied(snap Snapshot, user, what string) error {
	if !snap.RBACEnabled {
		return fmt.Errorf("web configuration changes require RBAC to be enabled")
	}
	return fmt.Errorf("permission denied: user %q with role %q cannot %s", user, snap.Role, what)
}

func (s *Server) deny(w http.ResponseWriter, r *http.Request, user, action string, err error) {
	s.engine.RecordAudit(user, action, "web permission denied", err)
	if isAPI(r) {
		s.writeAPIError(w, http.StatusForbidden, err)
		return
	}
	http.Error(w, err.Error(), http.StatusForbidden)
}

func ownerFor(sess *webSession) string { return "web-" + sess.ID }

// ---------- Templates ----------

const baseCSS = `
body{font-family:system-ui,-apple-system,sans-serif;margin:0;background:#f6f7f9;color:#1f2933}
header{background:#18232e;color:#fff;padding:.75rem 1.25rem;display:flex;gap:1rem;align-items:center;flex-wrap:wrap}
header a{color:#d9e2ec;text-decoration:none;margin-right:.75rem}
header a:hover{color:#fff}
main{max-width:1200px;margin:1rem auto;padding:0 1rem}
section,article{background:#fff;border:1px solid #d9e2ec;border-radius:6px;padding:1rem;margin-bottom:1rem}
table{border-collapse:collapse;width:100%;font-size:.9rem}
th,td{border-bottom:1px solid #e4e7eb;padding:.35rem .5rem;text-align:left;vertical-align:top}
th{background:#f0f4f8}
.banner{background:#fff3cd;border-bottom:1px solid #ffeeba;padding:.5rem 1.25rem;color:#856404}
.banner form{display:inline}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:.75rem}
.card{background:#f8fafc;border:1px solid #d9e2ec;border-radius:6px;padding:.75rem}
.big{font-size:1.4rem;font-weight:600}
.muted{color:#616e7c}
.error{color:#b71c1c;background:#fdecea;border:1px solid #f5c2c0;padding:.5rem;border-radius:4px}
.ok{color:#1b5e20;background:#e8f5e9;border:1px solid #b7dfb9;padding:.5rem;border-radius:4px}
pre{background:#101820;color:#e4e7eb;padding:.75rem;border-radius:4px;overflow:auto;font-size:.85rem}
button,.button{background:#2f6fab;color:#fff;border:0;border-radius:4px;padding:.4rem .7rem;cursor:pointer;text-decoration:none;display:inline-block}
button.secondary{background:#52606d}
button.danger{background:#b71c1c}
input,select,textarea{padding:.35rem;border:1px solid #bcccdc;border-radius:4px}
textarea{width:100%;min-height:6rem;font-family:ui-monospace,monospace}
.panel{display:grid;grid-template-columns:2fr 1fr;gap:1rem}
form.inline{display:inline}
`

func formatDuration(sec int) string {
	if sec < 0 {
		sec = 0
	}
	m := sec / 60
	ss := sec % 60
	return fmt.Sprintf("%02d:%02d", m, ss)
}

var templateFuncs = template.FuncMap{
	"join": strings.Join,
	"dur":  formatDuration,
	"utc":  func(t time.Time) string { return t.UTC().Format("15:04 UTC") },
	"rfc":  func(t time.Time) string { return t.UTC().Format(time.RFC3339) },
	"add":  func(a, b int) int { return a + b },
	"sub":  func(a, b int) int { return a - b },
	"seq": func(n int) []int {
		out := make([]int, 0, n)
		for i := 1; i <= n; i++ {
			out = append(out, i)
		}
		return out
	},
}

const headerTmpl = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{.Title}} · arca-firewall</title><style>` + baseCSS + `</style></head>
<body>
<header>
<strong>arca-firewall</strong>
<a href="/">Dashboard</a><a href="/sessions">Sessions</a><a href="/trace">Trace</a><a href="/policies">Policies</a><a href="/nat">NAT</a><a href="/zones">Zones</a><a href="/network">Network</a><a href="/system">System</a><a href="/configuration">Configuration</a><a href="/audit">Audit</a>
<span style="margin-left:auto">{{.User}} ({{.Snapshot.Role}}{{if not .Snapshot.RBACEnabled}} / RBAC disabled{{end}})</span>
<form class="inline" method="post" action="/logout"><input type="hidden" name="_csrf" value="{{.CSRF}}"><button class="secondary" type="submit">Logout</button></form>
</header>
{{if .Snapshot.Pending}}
<div class="banner" data-remaining="{{.Snapshot.Pending.RemainingSeconds}}" data-deadline="{{utc .Snapshot.Pending.Deadline}}">
Pending confirmation <strong class="countdown">{{dur .Snapshot.Pending.RemainingSeconds}}</strong> left · Automatic rollback at {{utc .Snapshot.Pending.Deadline}}
<a class="button" href="/configuration">Compare</a>
{{if .CanCommit}}<form class="inline" method="post" action="/configuration/commit"><input type="hidden" name="_csrf" value="{{.CSRF}}"><input type="hidden" name="action" value="confirm"><input type="hidden" name="expected_hash" value="{{.Snapshot.CandidateHash}}"><button type="submit">Commit</button></form>{{end}}
</div>
{{end}}
<main>
{{if .Flash}}<p class="{{if .FlashErr}}error{{else}}ok{{end}}">{{.Flash}}</p>{{end}}
`

const footerTmpl = `</main>
<script>
(function(){var el=document.querySelector('.banner[data-remaining]');if(!el)return;var rem=parseInt(el.dataset.remaining||'0',10);var out=el.querySelector('.countdown');if(!out)return;setInterval(function(){if(rem>0)rem--;var m=Math.floor(rem/60),s=rem%60;out.textContent=(m<10?'0':'')+m+':'+(s<10?'0':'')+s;},1000);})();
</script>
</body></html>`

type pageData struct {
	Capabilities []dataplane.Capability
	Title        string
	Snapshot     Snapshot
	User         string
	CSRF         string
	Owner        string
	CanEdit      bool
	CanCommit    bool
	Flash        string
	FlashErr     bool
	// sessions
	Sessions   []Session
	Total      int
	Page       int
	Pages      int
	Filter     sessionQuery
	Selected   *Session
	CurrentURL string
	// policies/nat
	PolicyFilter   policyQuery
	Policies       []Policy
	SelectedPolicy *Policy
	NATFilter      natQuery
	NATRules       []NATRule
	SelectedNAT    *NATRule
	ReturnURL      string
	// configuration
	ShowDiff      bool
	Diff          string
	CandidateHash string
	LockedByMe    bool
	FilterQuery   string
	PageLinks     []PageLink
	ZoneNames     []string
	Matrix        [][]ZoneCell
	// trace
	TraceQuery TraceQuery
	Trace      *TraceResult
	TraceError string
}

type PageLink struct {
	N   int
	URL string
}

type ZoneCell struct {
	From string
	To   string
	Pair ZonePair
}

func (s *Server) render(w http.ResponseWriter, body string, data pageData) {
	data.CanEdit = roleCanEdit(data.Snapshot)
	data.CanCommit = roleCanCommit(data.Snapshot)
	t, err := template.New("page").Funcs(templateFuncs).Parse(headerTmpl + body + footerTmpl)
	if err != nil {
		http.Error(w, "template error: "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := t.Execute(w, data); err != nil {
		s.logger.Printf("template render: %v", err)
	}
}

// ---------- Read handlers ----------

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request, user string, sess *webSession) {
	snap, err := s.engine.WebSnapshot(user)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	body := `{{define "x"}}{{end}}
<h1>Dashboard</h1>
{{if .Capabilities}}<section><h2>System capabilities</h2>
<table><thead><tr><th>Feature</th><th>Status</th><th>Required</th><th>Setting</th><th>Reason</th></tr></thead><tbody>
{{range .Capabilities}}<tr><td>{{.Name}}</td><td>{{if .Available}}available{{else}}unavailable{{end}}</td><td>{{.Required}}</td><td>{{.Setting}}</td><td>{{.Reason}}</td></tr>{{end}}
</tbody></table></section>{{end}}
<section>
<div class="grid">
<div class="card"><div class="muted">Device</div><div class="big">{{.Snapshot.Dashboard.Hostname}}</div><div class="muted">{{.Snapshot.Dashboard.Version}}</div></div>
<div class="card"><div class="muted">HA role</div><div class="big">{{if .Snapshot.Dashboard.HAEnabled}}{{.Snapshot.Dashboard.HARole}}{{else}}standalone{{end}}</div><div class="muted">{{.Snapshot.Dashboard.HAStatus}}</div></div>
<div class="card"><div class="muted">Sessions</div><div class="big">{{.Snapshot.Dashboard.SessionsActive}} / {{.Snapshot.Dashboard.SessionLimit}}</div><div class="muted">{{printf "%.1f" .Snapshot.Dashboard.SessionUtilization}}% used</div></div>
<div class="card"><div class="muted">Traffic</div><div class="big">{{.Snapshot.Dashboard.TrafficBytes}} bytes</div><div class="muted">{{.Snapshot.Dashboard.TrafficPackets}} packets</div></div>
<div class="card"><div class="muted">Policy hits</div><div class="big">{{.Snapshot.Dashboard.PermitHits}} permit / {{.Snapshot.Dashboard.DenyHits}} deny</div><div class="muted">default drops {{.Snapshot.Dashboard.DefaultDrops}}</div></div>
<div class="card"><div class="muted">Threats</div><div class="big">{{.Snapshot.Dashboard.SuricataAlerts}} alerts</div><div class="muted">{{.Snapshot.Dashboard.SuricataBlocks}} source blocks · {{.Snapshot.Dashboard.SuricataFlowBlocks}} flow blocks · {{.Snapshot.Dashboard.ThreatFeeds}} feeds ({{.Snapshot.Dashboard.ThreatEntries}} entries)</div></div>
</div>
</section>
<section>
<h2>Top sources</h2>
{{if .Snapshot.Dashboard.TopSources}}
<table><thead><tr><th>Source</th><th>Sessions</th><th>Packets</th><th>Bytes</th></tr></thead><tbody>
{{range .Snapshot.Dashboard.TopSources}}<tr><td><a href="/sessions?source={{.Source}}">{{.Source}}</a></td><td>{{.Sessions}}</td><td>{{.Packets}}</td><td>{{.Bytes}}</td></tr>{{end}}
</tbody></table>
{{else}}<p class="muted">No active sessions.</p>{{end}}
</section>
<section>
<h2>Navigate</h2>
<p><a href="/sessions">Monitor → Sessions</a> · <a href="/zones">Security → Zone Matrix</a> · <a href="/network">Network</a> · <a href="/system">System</a> · <a href="/configuration">Configuration</a></p>
</section>`
	page := pageData{Title: "Dashboard", Snapshot: snap, User: user, CSRF: sess.CSRF, Owner: ownerFor(sess)}
	if provider, ok := s.engine.(interface{ WebCapabilities() []dataplane.Capability }); ok {
		page.Capabilities = provider.WebCapabilities()
	}
	s.render(w, body, page)
}

type sessionQuery struct {
	Zone    string `json:"zone"`
	Source  string `json:"source"`
	Dest    string `json:"dest"`
	Proto   string `json:"proto"`
	Port    string `json:"port"`
	Policy  string `json:"policy"`
	Page    int    `json:"page"`
	PerPage int    `json:"per_page"`
}

func parseSessionQuery(r *http.Request) sessionQuery {
	q := r.URL.Query()
	page, _ := strconv.Atoi(q.Get("page"))
	if page < 1 {
		page = 1
	}
	per, _ := strconv.Atoi(q.Get("per_page"))
	if per < 1 || per > 200 {
		per = 20
	}
	return sessionQuery{
		Zone: strings.TrimSpace(q.Get("zone")), Source: strings.TrimSpace(q.Get("source")),
		Dest: strings.TrimSpace(q.Get("destination")), Proto: strings.TrimSpace(q.Get("protocol")),
		Port: strings.TrimSpace(q.Get("port")), Policy: strings.TrimSpace(q.Get("policy")),
		Page: page, PerPage: per,
	}
}

func (q sessionQuery) match(s Session) bool {
	if q.Zone != "" && s.FromZone != q.Zone && s.ToZone != q.Zone {
		return false
	}
	if q.Source != "" && !strings.Contains(s.Src, q.Source) {
		return false
	}
	if q.Dest != "" && !strings.Contains(s.Dst, q.Dest) {
		return false
	}
	if q.Proto != "" && !strings.EqualFold(s.Protocol, q.Proto) {
		return false
	}
	if q.Port != "" && s.SrcPort != q.Port && s.DstPort != q.Port {
		return false
	}
	if q.Policy != "" && !strings.Contains(s.Rule, q.Policy) {
		return false
	}
	return true
}

func filterSessions(all []Session, q sessionQuery) ([]Session, int, int, int) {
	var out []Session
	for _, s := range all {
		if q.match(s) {
			out = append(out, s)
		}
	}
	total := len(out)
	pages := (total + q.PerPage - 1) / q.PerPage
	if pages < 1 {
		pages = 1
	}
	if q.Page > pages {
		q.Page = pages
	}
	start := (q.Page - 1) * q.PerPage
	if start > total {
		start = total
	}
	end := start + q.PerPage
	if end > total {
		end = total
	}
	return out[start:end], total, q.Page, pages
}

func findSession(all []Session, id string) *Session {
	for i := range all {
		if all[i].ID == id {
			return &all[i]
		}
	}
	return nil
}

func (s *Server) handleSessions(w http.ResponseWriter, r *http.Request, user string, sess *webSession) {
	snap, err := s.engine.WebSnapshot(user)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	q := parseSessionQuery(r)
	rows, total, page, pages := filterSessions(snap.Sessions, q)
	q.Page = page
	var selected *Session
	if id := r.URL.Query().Get("selected"); id != "" {
		selected = findSession(snap.Sessions, id)
	}
	// Preserve filters/selection in the return URL for policy/NAT views.
	cur := *r.URL
	cur.Path = "/sessions"
	if selected != nil {
		vals := cur.Query()
		vals.Set("selected", selected.ID)
		cur.RawQuery = vals.Encode()
	}
	body := `<h1>Monitor → Sessions</h1>
<section>
<form method="get" action="/sessions" class="inline">
<label>Zone <input name="zone" value="{{.Filter.Zone}}" size="8"></label>
<label>Source <input name="source" value="{{.Filter.Source}}" size="16"></label>
<label>Destination <input name="destination" value="{{.Filter.Dest}}" size="16"></label>
<label>Protocol <input name="protocol" value="{{.Filter.Proto}}" size="6"></label>
<label>Port <input name="port" value="{{.Filter.Port}}" size="6"></label>
<label>Policy <input name="policy" value="{{.Filter.Policy}}" size="12"></label>
<label>Per page <input name="per_page" value="{{.Filter.PerPage}}" size="4"></label>
<button type="submit">Search</button>
</form>
<p class="muted">{{.Total}} matching sessions · page {{.Page}} of {{.Pages}}</p>
<div class="panel">
<div>
<table><thead><tr><th>Source</th><th>Destination</th><th>Translated</th><th>Proto</th><th>Policy</th><th>NAT</th><th>Packets / Bytes</th><th>Expires</th><th>State</th></tr></thead><tbody>
{{range .Sessions}}
<tr>
<td><a href="/sessions?{{$.FilterQuery}}selected={{.ID}}">{{.Src}}{{if .SrcPort}}:{{.SrcPort}}{{end}}</a></td>
<td>{{.Dst}}{{if .DstPort}}:{{.DstPort}}{{end}}</td>
<td>{{if .TransSrc}}{{.TransSrc}}{{if .TransSrcPort}}:{{.TransSrcPort}}{{end}} → {{end}}{{if .TransDst}}{{.TransDst}}{{if .TransDstPort}}:{{.TransDstPort}}{{end}}{{else}}-{{end}}</td>
<td>{{.Protocol}}</td><td>{{.Rule}}</td><td>{{if .NATRule}}{{.NATRule}} ({{.NATKind}}){{else}}-{{end}}</td>
<td>{{.Packets}} / {{.Bytes}}</td><td>{{.Expires}}s</td><td>{{if .Ended}}ended ({{.EndedReason}}){{else}}active{{end}}</td>
</tr>
{{else}}<tr><td colspan="9" class="muted">No matching sessions.</td></tr>{{end}}
</tbody></table>
<div>Pages: {{range .PageLinks}}<a href="{{.URL}}">{{.N}}</a> {{end}}</div>
</div>
<div>
{{if .Selected}}
<article>
<h2>Session detail</h2>
<p><strong>State:</strong> {{if .Selected.Ended}}ended ({{.Selected.EndedReason}}){{else}}active{{end}}</p>
<p><strong>Original:</strong> {{.Selected.Src}}{{if .Selected.SrcPort}}:{{.Selected.SrcPort}}{{end}} → {{.Selected.Dst}}{{if .Selected.DstPort}}:{{.Selected.DstPort}}{{end}} ({{.Selected.Protocol}})</p>
<p><strong>Translated:</strong> {{if .Selected.TransSrc}}{{.Selected.TransSrc}}{{if .Selected.TransSrcPort}}:{{.Selected.TransSrcPort}}{{end}}{{else}}-{{end}} → {{if .Selected.TransDst}}{{.Selected.TransDst}}{{if .Selected.TransDstPort}}:{{.Selected.TransDstPort}}{{end}}{{else}}-{{end}}</p>
<p><strong>Policy:</strong> {{.Selected.Rule}} ({{.Selected.PolicyAction}}) {{.Selected.PolicyMatch}}</p>
<p><strong>Reason:</strong> {{.Selected.Reason}}</p>
<p><strong>NAT:</strong> {{if .Selected.NATRule}}{{.Selected.NATRule}} ({{.Selected.NATKind}}) {{.Selected.NATMatch}} → {{.Selected.NATTranslation}}{{else}}none{{end}}</p>
<p><strong>Volume:</strong> {{.Selected.Packets}} packets / {{.Selected.Bytes}} bytes</p>
<p><a class="button" href="/policies?key={{.Selected.Rule}}&return={{.ReturnURL}}">View Policy</a>
{{if .Selected.NATRule}}<a class="button" href="/nat?name={{.Selected.NATRule}}&return={{.ReturnURL}}">View NAT Rule</a>{{end}}
<a class="button" href="/trace?from_zone={{.Selected.FromZone}}&to_zone={{.Selected.ToZone}}&protocol={{.Selected.Protocol}}&source={{.Selected.Src}}&source_port={{.Selected.SrcPort}}&destination={{.Selected.Dst}}&destination_port={{.Selected.DstPort}}">Trace this flow</a></p>
</article>
{{else}}<article><p class="muted">Select a session row to inspect original/translated endpoints, policy, NAT rule and volume.</p></article>{{end}}
</div>
</div>
</section>`
	vals := url.Values{}
	if q.Zone != "" {
		vals.Set("zone", q.Zone)
	}
	if q.Source != "" {
		vals.Set("source", q.Source)
	}
	if q.Dest != "" {
		vals.Set("destination", q.Dest)
	}
	if q.Proto != "" {
		vals.Set("protocol", q.Proto)
	}
	if q.Port != "" {
		vals.Set("port", q.Port)
	}
	if q.Policy != "" {
		vals.Set("policy", q.Policy)
	}
	if q.PerPage != 20 {
		vals.Set("per_page", strconv.Itoa(q.PerPage))
	}
	filterQuery := ""
	if len(vals) > 0 {
		filterQuery = vals.Encode() + "&"
	}
	var pageLinks []PageLink
	for i := 1; i <= pages; i++ {
		pv := url.Values{}
		for k, v := range vals {
			pv[k] = v
		}
		pv.Set("page", strconv.Itoa(i))
		if selected != nil {
			pv.Set("selected", selected.ID)
		}
		pageLinks = append(pageLinks, PageLink{N: i, URL: "/sessions?" + pv.Encode()})
	}
	s.render(w, body, pageData{
		Title: "Sessions", Snapshot: snap, User: user, CSRF: sess.CSRF, Owner: ownerFor(sess),
		Sessions: rows, Total: total, Page: page, Pages: pages, Filter: q, Selected: selected,
		CurrentURL: cur.String(), ReturnURL: url.QueryEscape(cur.String()),
		FilterQuery: filterQuery, PageLinks: pageLinks,
	})
}

type policyQuery struct{ FromZone, ToZone, Q string }

func parsePolicyQuery(r *http.Request) policyQuery {
	q := r.URL.Query()
	return policyQuery{FromZone: strings.TrimSpace(q.Get("from_zone")), ToZone: strings.TrimSpace(q.Get("to_zone")), Q: strings.TrimSpace(q.Get("q"))}
}

func filterPolicies(all []Policy, q policyQuery) []Policy {
	var out []Policy
	for _, p := range all {
		if q.FromZone != "" && p.FromZone != q.FromZone {
			continue
		}
		if q.ToZone != "" && p.ToZone != q.ToZone {
			continue
		}
		if q.Q != "" && !strings.Contains(p.Key, q.Q) && !strings.Contains(p.Match, q.Q) {
			continue
		}
		out = append(out, p)
	}
	return out
}

func requestValues(r *http.Request) map[string]string {
	out := map[string]string{}
	for k, vs := range r.URL.Query() {
		if len(vs) > 0 {
			out[k] = vs[0]
		}
	}
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		var m map[string]any
		_ = json.NewDecoder(r.Body).Decode(&m)
		for k, v := range m {
			switch t := v.(type) {
			case string:
				out[k] = t
			case float64:
				out[k] = strconv.Itoa(int(t))
			case bool:
				out[k] = strconv.FormatBool(t)
			}
		}
		return out
	}
	_ = r.ParseForm()
	for k, vs := range r.PostForm {
		if len(vs) > 0 {
			out[k] = vs[0]
		}
	}
	return out
}

func traceQueryFromValues(vals map[string]string) (TraceQuery, error) {
	q := TraceQuery{
		FromZone:    strings.TrimSpace(vals["from_zone"]),
		ToZone:      strings.TrimSpace(vals["to_zone"]),
		Protocol:    strings.ToLower(strings.TrimSpace(vals["protocol"])),
		Source:      strings.TrimSpace(vals["source"]),
		Destination: strings.TrimSpace(vals["destination"]),
	}
	if q.Protocol == "" {
		q.Protocol = "tcp"
	}
	if s := strings.TrimSpace(vals["source_port"]); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 || n > 65535 {
			return q, fmt.Errorf("source_port must be 0..65535")
		}
		q.SourcePort = n
	}
	if s := strings.TrimSpace(vals["destination_port"]); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 || n > 65535 {
			return q, fmt.Errorf("destination_port must be 0..65535")
		}
		q.DestinationPort = n
	}
	if q.FromZone == "" || q.ToZone == "" || q.Source == "" || q.Destination == "" {
		return q, fmt.Errorf("from_zone, to_zone, source and destination are required")
	}
	return q, nil
}

func (s *Server) handleTrace(w http.ResponseWriter, r *http.Request, user string, sess *webSession) {
	snap, err := s.engine.WebSnapshot(user)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	vals := requestValues(r)
	q := TraceQuery{
		FromZone: vals["from_zone"], ToZone: vals["to_zone"],
		Protocol: vals["protocol"], Source: vals["source"],
		Destination: vals["destination"],
	}
	q.SourcePort, _ = strconv.Atoi(vals["source_port"])
	q.DestinationPort, _ = strconv.Atoi(vals["destination_port"])
	var trace *TraceResult
	traceErr := ""
	if q.FromZone != "" || q.ToZone != "" || q.Source != "" || q.Destination != "" {
		parsed, err := traceQueryFromValues(vals)
		if err != nil {
			traceErr = err.Error()
		} else {
			q = parsed
			res, err := s.engine.WebTrace(user, q)
			if err != nil {
				traceErr = err.Error()
			} else {
				trace = &res
			}
		}
	}
	body := `<h1>Traffic trace</h1>
<section>
<p class="muted">Trace a flow through committed and candidate policy/NAT decisions and correlate matching sessions and related events.</p>
<form method="get" action="/trace" class="inline">
<label>From zone <input name="from_zone" value="{{.TraceQuery.FromZone}}" size="8"></label>
<label>To zone <input name="to_zone" value="{{.TraceQuery.ToZone}}" size="8"></label>
<label>Protocol <input name="protocol" value="{{.TraceQuery.Protocol}}" size="6"></label>
<label>Source <input name="source" value="{{.TraceQuery.Source}}" size="16"></label>
<label>Source port <input name="source_port" value="{{if .TraceQuery.SourcePort}}{{.TraceQuery.SourcePort}}{{end}}" size="5"></label>
<label>Destination <input name="destination" value="{{.TraceQuery.Destination}}" size="16"></label>
<label>Destination port <input name="destination_port" value="{{if .TraceQuery.DestinationPort}}{{.TraceQuery.DestinationPort}}{{end}}" size="5"></label>
<button type="submit">Trace</button>
</form>
{{if .TraceError}}<p class="error">{{.TraceError}}</p>{{end}}
</section>
{{if .Trace}}
<section><h2>Decision</h2>
<div class="grid">
<div class="card"><div class="muted">Committed</div><div class="big">{{.Trace.Committed.Action}}</div><div>{{.Trace.Committed.Rule}}</div><div class="muted">{{.Trace.Committed.Reason}}</div>
{{if .Trace.Committed.NATRule}}<div>NAT: {{.Trace.Committed.NATRule}} ({{.Trace.Committed.NATKind}}) {{.Trace.Committed.TranslatedSource}}{{if .Trace.Committed.TranslatedSourcePort}}:{{.Trace.Committed.TranslatedSourcePort}}{{end}} → {{.Trace.Committed.TranslatedDestination}}{{if .Trace.Committed.TranslatedDestinationPort}}:{{.Trace.Committed.TranslatedDestinationPort}}{{end}}</div>{{end}}</div>
<div class="card"><div class="muted">Candidate</div><div class="big">{{.Trace.Candidate.Action}}</div><div>{{.Trace.Candidate.Rule}}</div><div class="muted">{{.Trace.Candidate.Reason}}</div>
{{if .Trace.Candidate.NATRule}}<div>NAT: {{.Trace.Candidate.NATRule}} ({{.Trace.Candidate.NATKind}}) {{.Trace.Candidate.TranslatedSource}}{{if .Trace.Candidate.TranslatedSourcePort}}:{{.Trace.Candidate.TranslatedSourcePort}}{{end}} → {{.Trace.Candidate.TranslatedDestination}}{{if .Trace.Candidate.TranslatedDestinationPort}}:{{.Trace.Candidate.TranslatedDestinationPort}}{{end}}</div>{{end}}</div>
</div>
</section>
<section><h2>Matching sessions</h2>
<table><thead><tr><th>Source</th><th>Destination</th><th>Translated</th><th>Proto</th><th>Policy</th><th>NAT</th><th>Packets / Bytes</th><th>State</th></tr></thead><tbody>
{{range .Trace.Sessions}}<tr><td><a href="/sessions?source={{.Src}}&selected={{.ID}}">{{.Src}}{{if .SrcPort}}:{{.SrcPort}}{{end}}</a></td><td>{{.Dst}}{{if .DstPort}}:{{.DstPort}}{{end}}</td><td>{{if .TransSrc}}{{.TransSrc}}{{if .TransSrcPort}}:{{.TransSrcPort}}{{end}} → {{end}}{{if .TransDst}}{{.TransDst}}{{if .TransDstPort}}:{{.TransDstPort}}{{end}}{{else}}-{{end}}</td><td>{{.Protocol}}</td><td>{{.Rule}}</td><td>{{if .NATRule}}{{.NATRule}} ({{.NATKind}}){{else}}-{{end}}</td><td>{{.Packets}} / {{.Bytes}}</td><td>{{if .Ended}}ended ({{.EndedReason}}){{else}}active{{end}}</td></tr>
{{else}}<tr><td colspan="8" class="muted">No matching sessions.</td></tr>{{end}}
</tbody></table>
</section>
<section><h2>Related events</h2>
<table><thead><tr><th>Kind</th><th>Time</th><th>Flow</th><th>Rule</th><th>Detail</th></tr></thead><tbody>
{{range .Trace.RelatedEvents}}<tr><td>{{.Kind}}</td><td>{{.Time}}</td><td>{{.Protocol}} {{.Source}}{{if .SourcePort}}:{{.SourcePort}}{{end}} → {{.Destination}}{{if .DestinationPort}}:{{.DestinationPort}}{{end}}</td><td>{{.Rule}}</td><td>{{.Reason}} {{.Detail}}</td></tr>
{{else}}<tr><td colspan="5" class="muted">No related events.</td></tr>{{end}}
</tbody></table>
</section>
{{end}}`
	s.render(w, body, pageData{Title: "Trace", Snapshot: snap, User: user, CSRF: sess.CSRF, Owner: ownerFor(sess), TraceQuery: q, Trace: trace, TraceError: traceErr})
}

func (s *Server) handlePolicies(w http.ResponseWriter, r *http.Request, user string, sess *webSession) {
	snap, err := s.engine.WebSnapshot(user)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	q := parsePolicyQuery(r)
	rows := filterPolicies(snap.Policies, q)
	key := r.URL.Query().Get("key")
	var selected *Policy
	for i := range snap.Policies {
		if snap.Policies[i].Key == key {
			selected = &snap.Policies[i]
			break
		}
	}
	body := `<h1>Security → Policies</h1>
<section>
<form method="get" action="/policies" class="inline">
<label>From zone <input name="from_zone" value="{{.PolicyFilter.FromZone}}"></label>
<label>To zone <input name="to_zone" value="{{.PolicyFilter.ToZone}}"></label>
<label>Search <input name="q" value="{{.PolicyFilter.Q}}"></label>
<button type="submit">Filter</button>
</form>
<table><thead><tr><th>Policy</th><th>From</th><th>To</th><th>Match</th><th>Action</th><th>Status</th><th>Hits</th></tr></thead><tbody>
{{range .Policies}}<tr><td><a href="/policies?key={{.Key}}{{if $.ReturnURL}}&return={{$.ReturnURL}}{{end}}">{{.Key}}</a></td><td>{{.FromZone}}</td><td>{{.ToZone}}</td><td>{{.Match}}</td><td>{{.Action}}</td><td>{{.Status}}</td><td>{{.Hits}}</td></tr>{{end}}
</tbody></table>
{{if .SelectedPolicy}}
<article><h2>Policy {{.SelectedPolicy.Key}}</h2>
<p><strong>Match:</strong> {{.SelectedPolicy.Match}}</p>
<p><strong>Action:</strong> {{.SelectedPolicy.Action}} · <strong>Status:</strong> {{.SelectedPolicy.Status}} · <strong>Hits:</strong> {{.SelectedPolicy.Hits}}</p>
<p><strong>Description:</strong> {{.SelectedPolicy.Description}} {{if .SelectedPolicy.Scheduler}}· <strong>Scheduler:</strong> {{.SelectedPolicy.Scheduler}}{{end}}</p>
{{if .SelectedPolicy.Diagnostic}}<p><strong>Diagnostic:</strong> {{.SelectedPolicy.Diagnostic}} {{.SelectedPolicy.ShadowedBy}}</p>{{end}}
<h3>Running configuration</h3><pre>{{.Snapshot.Committed}}</pre>
{{if .ReturnURL}}<p><a class="button" href="{{.ReturnURL}}">Back to sessions</a></p>{{end}}
</article>
{{end}}
</section>`
	s.render(w, body, pageData{Title: "Policies", Snapshot: snap, User: user, CSRF: sess.CSRF, Owner: ownerFor(sess), PolicyFilter: q, Policies: rows, SelectedPolicy: selected, ReturnURL: r.URL.Query().Get("return")})
}

type natQuery struct{ Q string }

func (s *Server) handleNAT(w http.ResponseWriter, r *http.Request, user string, sess *webSession) {
	snap, err := s.engine.WebSnapshot(user)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	q := natQuery{Q: strings.TrimSpace(r.URL.Query().Get("q"))}
	var rows []NATRule
	for _, n := range snap.NATRules {
		if q.Q != "" && !strings.Contains(n.Name, q.Q) && !strings.Contains(n.Translation, q.Q) {
			continue
		}
		rows = append(rows, n)
	}
	name := r.URL.Query().Get("name")
	var selected *NATRule
	for i := range snap.NATRules {
		if snap.NATRules[i].Name == name {
			selected = &snap.NATRules[i]
			break
		}
	}
	body := `<h1>Security → NAT</h1>
<section>
<form method="get" action="/nat" class="inline"><label>Search <input name="q" value="{{.NATFilter.Q}}"></label><button type="submit">Filter</button></form>
<table><thead><tr><th>Rule</th><th>Kind</th><th>Zones</th><th>Match</th><th>Translation</th><th>Attempts</th></tr></thead><tbody>
{{range .NATRules}}<tr><td><a href="/nat?name={{.Name}}{{if $.ReturnURL}}&return={{$.ReturnURL}}{{end}}">{{.Name}}</a></td><td>{{.Kind}}</td><td>{{.Zones}}</td><td>{{.Match}}</td><td>{{.Translation}}</td><td>{{.Attempts}}</td></tr>{{end}}
</tbody></table>
{{if .SelectedNAT}}
<article><h2>NAT rule {{.SelectedNAT.Name}}</h2>
<p><strong>Kind:</strong> {{.SelectedNAT.Kind}} · <strong>Zones:</strong> {{.SelectedNAT.Zones}}</p>
<p><strong>Match:</strong> {{.SelectedNAT.Match}}</p>
<p><strong>Translation:</strong> {{.SelectedNAT.Translation}} · <strong>Attempts:</strong> {{.SelectedNAT.Attempts}}</p>
<h3>Running configuration</h3><pre>{{.Snapshot.Committed}}</pre>
{{if .ReturnURL}}<p><a class="button" href="{{.ReturnURL}}">Back to sessions</a></p>{{end}}
</article>
{{end}}
</section>`
	s.render(w, body, pageData{Title: "NAT", Snapshot: snap, User: user, CSRF: sess.CSRF, Owner: ownerFor(sess), NATFilter: q, NATRules: rows, SelectedNAT: selected, ReturnURL: r.URL.Query().Get("return")})
}

func (s *Server) handleZones(w http.ResponseWriter, r *http.Request, user string, sess *webSession) {
	snap, err := s.engine.WebSnapshot(user)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	zones := map[string]bool{}
	for _, z := range snap.ZoneMatrix {
		zones[z.From] = true
		zones[z.To] = true
	}
	var names []string
	for z := range zones {
		names = append(names, z)
	}
	sort.Strings(names)
	// Build matrix lookup.
	cells := map[string]ZonePair{}
	for _, c := range snap.ZoneMatrix {
		cells[c.From+"/"+c.To] = c
	}
	var matrix [][]ZoneCell
	for _, from := range names {
		var row []ZoneCell
		for _, to := range names {
			row = append(row, ZoneCell{From: from, To: to, Pair: cells[from+"/"+to]})
		}
		matrix = append(matrix, row)
	}
	body := `<h1>Security → Zone Matrix</h1>
<section><p class="muted">Cells count enabled permit rules for each zone pair. Individual flow decisions are separate.</p>
<table><thead><tr><th>From \\ To</th>{{range .ZoneNames}}<th>{{.}}</th>{{end}}</tr></thead><tbody>
{{range $i, $row := .Matrix}}<tr><th>{{index $.ZoneNames $i}}</th>{{range $row}}<td><a href="/policies?from_zone={{.From}}&to_zone={{.To}}">{{.Pair.PermitRules}}</a></td>{{end}}</tr>{{end}}
</tbody></table></section>`
	s.render(w, body, pageData{Title: "Zone Matrix", Snapshot: snap, User: user, CSRF: sess.CSRF, Owner: ownerFor(sess), ZoneNames: names, Matrix: matrix})
}

func (s *Server) handleNetwork(w http.ResponseWriter, r *http.Request, user string, sess *webSession) {
	snap, err := s.engine.WebSnapshot(user)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	body := `<h1>Network</h1><section><h2>Interfaces</h2>
<table><thead><tr><th>Interface</th><th>Zone</th></tr></thead><tbody>
{{range .Snapshot.Interfaces}}<tr><td>{{.Name}}</td><td>{{.Zone}}</td></tr>{{else}}<tr><td colspan="2" class="muted">No interfaces configured.</td></tr>{{end}}
</tbody></table></section>`
	s.render(w, body, pageData{Title: "Network", Snapshot: snap, User: user, CSRF: sess.CSRF, Owner: ownerFor(sess)})
}

func (s *Server) handleSystem(w http.ResponseWriter, r *http.Request, user string, sess *webSession) {
	snap, err := s.engine.WebSnapshot(user)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	body := `<h1>System</h1><section>
<p><strong>Hostname:</strong> {{.Snapshot.System.Hostname}}</p>
<p><strong>Version:</strong> {{.Snapshot.System.Version}}</p>
<p><strong>Configuration:</strong> {{.Snapshot.System.ConfigStatus}}{{if .Snapshot.Pending}} (rollback at {{utc .Snapshot.Pending.Deadline}}, {{dur .Snapshot.Pending.RemainingSeconds}} left){{end}}</p>
<p><strong>Configuration lock:</strong> {{if .Snapshot.LockOwner}}{{.Snapshot.LockOwner}}{{else}}unlocked{{end}}</p>
<p><strong>HA:</strong> {{if .Snapshot.System.HAEnabled}}{{.Snapshot.System.HARole}}{{else}}standalone{{end}}</p>
<pre>{{.Snapshot.System.HAStatus}}</pre>
<p><strong>RBAC:</strong> {{if .Snapshot.RBACEnabled}}enabled (role {{.Snapshot.Role}}){{else}}disabled{{end}}</p>
<p><strong>Forwarding stopped (fail-closed):</strong> {{.Snapshot.System.FailClosed}}</p>
{{if .Snapshot.System.LastError}}<p class="error">{{.Snapshot.System.LastError}}</p>{{end}}
</section>`
	s.render(w, body, pageData{Title: "System", Snapshot: snap, User: user, CSRF: sess.CSRF, Owner: ownerFor(sess)})
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request, user string, sess *webSession) {
	snap, err := s.engine.WebSnapshot(user)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	body := `<h1>Audit</h1><section><table><thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Outcome</th><th>Detail</th></tr></thead><tbody>
{{range .Snapshot.Audit}}<tr><td>{{rfc .Timestamp}}</td><td>{{.Author}}</td><td>{{.Action}}</td><td>{{.Outcome}}</td><td>{{.Detail}}</td></tr>{{else}}<tr><td colspan="5" class="muted">No audit entries.</td></tr>{{end}}
</tbody></table></section>`
	s.render(w, body, pageData{Title: "Audit", Snapshot: snap, User: user, CSRF: sess.CSRF, Owner: ownerFor(sess)})
}

func (s *Server) handleConfiguration(w http.ResponseWriter, r *http.Request, user string, sess *webSession) {
	snap, err := s.engine.WebSnapshot(user)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.renderConfig(w, r, user, sess, snap, "", false, false)
}

func (s *Server) renderConfig(w http.ResponseWriter, r *http.Request, user string, sess *webSession, snap Snapshot, flash string, flashErr bool, showDiff bool) {
	owner := ownerFor(sess)
	lockedByMe := snap.LockOwner == owner
	body := `<h1>Configuration</h1>
<section>
<p><strong>Lock:</strong> {{if .Snapshot.LockOwner}}{{.Snapshot.LockOwner}}{{if eq .Snapshot.LockOwner .Owner}} (this session){{end}}{{else}}unlocked{{end}}</p>
{{if not .Snapshot.RBACEnabled}}<p class="error">Web configuration changes are disabled while RBAC is disabled. Read-only inspection remains available.</p>{{end}}
{{if .CanEdit}}
{{if not .LockedByMe}}
<form method="post" action="/configuration/lock"><input type="hidden" name="_csrf" value="{{.CSRF}}"><button type="submit">Acquire lock</button></form>
{{else}}
<form method="post" action="/configuration/unlock" class="inline"><input type="hidden" name="_csrf" value="{{.CSRF}}"><button class="secondary" type="submit">Release lock</button></form>
{{end}}
{{end}}
</section>
{{if .CanEdit}}
<section><h2>Structured editors</h2>
<p class="muted">Edit policy order, address entries and NAT rules. Edits apply to the candidate only and preserve unrelated configuration.</p>
<h3>Policy order</h3>
<form method="post" action="/configuration/policy-move">
<input type="hidden" name="_csrf" value="{{.CSRF}}"><input type="hidden" name="expected_hash" value="{{.Snapshot.CandidateHash}}">
<label>Policy <select name="policy">{{range .Snapshot.CandidatePolicies}}<option value="{{.Key}}">{{.Key}} · {{.Action}} · {{.Match}}</option>{{end}}</select></label>
<label>Direction <select name="direction"><option value="up">up</option><option value="down">down</option></select></label>
<button type="submit">Move policy</button>
</form>
<h3>Addresses</h3>
<form method="post" action="/configuration/address">
<input type="hidden" name="_csrf" value="{{.CSRF}}"><input type="hidden" name="expected_hash" value="{{.Snapshot.CandidateHash}}">
<label>Scope <select name="scope"><option value="book">address-book</option><option value="named">global named address</option></select></label>
<label>Action <select name="action"><option value="add">add</option><option value="delete">delete</option></select></label>
<label>Name <input name="name" size="14"></label>
<label>Value <input name="value" size="22" placeholder="192.0.2.0/24 or dns:example.com"></label>
<button type="submit">Apply address edit</button>
</form>
{{if .Snapshot.AddressBooks}}<p class="muted">Address books: {{range .Snapshot.AddressBooks}}<code>{{.Name}}={{.Entries}}</code> {{end}}</p>{{end}}
{{if .Snapshot.NamedAddresses}}<p class="muted">Named addresses: {{range .Snapshot.NamedAddresses}}<code>{{.Name}}={{.Addresses}} {{.DNSNames}}</code> {{end}}</p>{{end}}
<h3>NAT rule</h3>
<form method="post" action="/configuration/nat">
<input type="hidden" name="_csrf" value="{{.CSRF}}"><input type="hidden" name="expected_hash" value="{{.Snapshot.CandidateHash}}">
<label>Action <select name="action"><option value="save">save</option><option value="delete">delete</option></select></label>
<label>Kind <select name="kind"><option value="snat">snat</option><option value="dnat">dnat</option><option value="static">static</option><option value="twice">twice</option><option value="hairpin">hairpin</option></select></label>
<label>Name <input name="name" size="10"></label>
<label>From zone <input name="from_zone" size="8"></label>
<label>To zone <input name="to_zone" size="8"></label>
<label>Protocol <input name="protocol" size="5" placeholder="tcp"></label>
<label>Dst port <input name="destination_port" size="5"></label>
<label>Src addr <input name="source_address" size="12"></label>
<label>Dst addr <input name="destination_address" size="12"></label>
<label>Translate src <input name="translate_source" size="12"></label>
<label>Translate dst <input name="translate_destination" size="12"></label>
<label>Translate port <input name="translate_port" size="5"></label>
<label>Internal zone <input name="internal_zone" size="7"></label>
<label>External zone <input name="external_zone" size="7"></label>
<label>Internal addr <input name="internal_address" size="12"></label>
<label>External addr <input name="external_address" size="12"></label>
<button type="submit">Apply NAT edit</button>
</form>
{{if .Snapshot.CandidateNATRules}}<p class="muted">Candidate NAT: {{range .Snapshot.CandidateNATRules}}<code>{{.Name}} ({{.Kind}} {{.Zones}} {{.Match}} → {{.Translation}})</code> {{end}}</p>{{end}}
</section>
<section><h2>Edit candidate</h2>
<p class="muted">Apply SRX-style <code>set</code> / <code>delete</code> commands to the candidate. Saving edits does not change forwarding.</p>
<form method="post" action="/configuration/commands">
<input type="hidden" name="_csrf" value="{{.CSRF}}">
<textarea name="commands" placeholder="set security policies from-zone trust to-zone untrust policy allow-web match protocol tcp destination-port 443"></textarea>
<button type="submit">Apply to candidate</button>
</form>
<form method="post" action="/configuration/compare" class="inline"><input type="hidden" name="_csrf" value="{{.CSRF}}"><button class="secondary" type="submit">Compare</button></form>
<form method="post" action="/configuration/check" class="inline"><input type="hidden" name="_csrf" value="{{.CSRF}}"><input type="hidden" name="expected_hash" value="{{.Snapshot.CandidateHash}}"><button class="secondary" type="submit">Commit Check</button></form>
</section>
<section><h2>Commit</h2>
<p class="muted">Candidate hash: <code>{{.Snapshot.CandidateHash}}</code></p>
{{if .CanCommit}}
{{if .Snapshot.Pending}}
<p class="ok">Temporarily applied change pending confirmation. Committing will confirm this change.</p>
<form method="post" action="/configuration/commit" class="inline">
<input type="hidden" name="_csrf" value="{{.CSRF}}"><input type="hidden" name="action" value="confirm"><input type="hidden" name="expected_hash" value="{{.Snapshot.CandidateHash}}">
<button type="submit">Confirm temporarily applied change</button>
</form>
{{else}}
<form method="post" action="/configuration/commit" class="inline">
<input type="hidden" name="_csrf" value="{{.CSRF}}"><input type="hidden" name="action" value="commit"><input type="hidden" name="expected_hash" value="{{.Snapshot.CandidateHash}}">
<button type="submit">Commit</button>
</form>
{{end}}
<form method="post" action="/configuration/commit" class="inline">
<input type="hidden" name="_csrf" value="{{.CSRF}}"><input type="hidden" name="action" value="confirmed"><input type="hidden" name="expected_hash" value="{{.Snapshot.CandidateHash}}">
<label>Timeout minutes <input name="minutes" value="5" size="4"></label>
<button type="submit">Commit Confirmed</button>
</form>
{{else}}<p class="muted">Admin role is required to apply or confirm changes.</p>{{end}}
</section>
{{else}}
<p class="muted">Read-only or RBAC-disabled session: configuration changes, compare and validate are disabled.</p>
{{end}}
{{if .ShowDiff}}<section><h2>Candidate diff</h2><pre>{{.Diff}}</pre></section>{{end}}
{{if .Snapshot.Impact}}<section><h2>Candidate impact analysis</h2><pre>{{.Snapshot.Impact}}</pre></section>{{end}}
<section><h2>Candidate configuration (redacted)</h2><pre>{{.Snapshot.Candidate}}</pre></section>
<section><h2>Committed configuration (redacted)</h2><pre>{{.Snapshot.Committed}}</pre></section>`
	s.render(w, body, pageData{
		Title: "Configuration", Snapshot: snap, User: user, CSRF: sess.CSRF, Owner: owner,
		Flash: flash, FlashErr: flashErr, ShowDiff: showDiff, Diff: snap.Diff, CandidateHash: snap.CandidateHash,
		LockedByMe: lockedByMe,
	})
}

// ---------- Mutation handlers ----------

func formOrJSON(r *http.Request, key string) string {
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		var m map[string]any
		_ = json.NewDecoder(r.Body).Decode(&m)
		if v, ok := m[key]; ok {
			switch t := v.(type) {
			case string:
				return t
			case float64:
				return strconv.Itoa(int(t))
			}
		}
		return ""
	}
	_ = r.ParseForm()
	return r.PostFormValue(key)
}

func (s *Server) checkExpectedCandidateHash(w http.ResponseWriter, r *http.Request, snap Snapshot, vals map[string]string) bool {
	expected := strings.TrimSpace(vals["expected_hash"])
	if expected != "" && expected != snap.CandidateHash {
		err := fmt.Errorf("candidate changed since comparison")
		if isAPI(r) {
			s.writeAPIError(w, 409, err)
		} else {
			s.writeMutationError(w, r, 409, err)
		}
		return false
	}
	return true
}

func (s *Server) handlePolicyMove(w http.ResponseWriter, r *http.Request, user string, sess *webSession) {
	if !s.checkCSRF(w, r, sess) {
		return
	}
	vals := requestValues(r)
	snap, err := s.engine.WebSnapshot(user)
	if err != nil {
		s.writeMutationError(w, r, 500, err)
		return
	}
	if !roleCanEdit(snap) {
		s.deny(w, r, user, "configure", webChangeDenied(snap, user, "reorder policies"))
		return
	}
	if !s.checkExpectedCandidateHash(w, r, snap, vals) {
		return
	}
	key := strings.TrimSpace(vals["policy"])
	parts := strings.SplitN(key, "/", 3)
	if len(parts) != 3 {
		s.writeMutationError(w, r, 400, fmt.Errorf("policy must be from/to/name"))
		return
	}
	from, to, name := parts[0], parts[1], parts[2]
	direction := strings.ToLower(strings.TrimSpace(vals["direction"]))
	if direction != "up" && direction != "down" {
		s.writeMutationError(w, r, 400, fmt.Errorf("direction must be up or down"))
		return
	}
	var pair []string
	cur := -1
	for _, p := range snap.CandidatePolicies {
		if p.FromZone == from && p.ToZone == to {
			if p.Key == key {
				cur = len(pair)
			}
			pair = append(pair, p.Key)
		}
	}
	if cur < 0 {
		s.writeMutationError(w, r, 400, fmt.Errorf("policy %q not found in candidate", key))
		return
	}
	neighbor := -1
	pos := "before"
	if direction == "up" {
		neighbor = cur - 1
		pos = "before"
	} else {
		neighbor = cur + 1
		pos = "after"
	}
	if neighbor < 0 || neighbor >= len(pair) {
		s.writeMutationError(w, r, 400, fmt.Errorf("policy %q is already at the %s of zone pair %s->%s", name, map[bool]string{true: "top", false: "bottom"}[direction == "up"], from, to))
		return
	}
	neighborName := strings.SplitN(pair[neighbor], "/", 3)[2]
	cmd := fmt.Sprintf("insert security policies from-zone %s to-zone %s policy %s %s policy %s", from, to, name, pos, neighborName)
	out, err := s.engine.WebApply(ownerFor(sess), user, cmd)
	if err != nil {
		s.writeMutationError(w, r, 400, err)
		return
	}
	s.afterMutation(w, r, user, sess, out, nil)
}

func (s *Server) handleAddressEdit(w http.ResponseWriter, r *http.Request, user string, sess *webSession) {
	if !s.checkCSRF(w, r, sess) {
		return
	}
	vals := requestValues(r)
	snap, err := s.engine.WebSnapshot(user)
	if err != nil {
		s.writeMutationError(w, r, 500, err)
		return
	}
	if !roleCanEdit(snap) {
		s.deny(w, r, user, "configure", webChangeDenied(snap, user, "edit addresses"))
		return
	}
	if !s.checkExpectedCandidateHash(w, r, snap, vals) {
		return
	}
	scope := strings.ToLower(strings.TrimSpace(vals["scope"]))
	action := strings.ToLower(strings.TrimSpace(vals["action"]))
	name := strings.TrimSpace(vals["name"])
	value := strings.TrimSpace(vals["value"])
	if name == "" || value == "" {
		s.writeMutationError(w, r, 400, fmt.Errorf("name and value are required"))
		return
	}
	var cmd string
	switch scope {
	case "book":
		if action == "delete" {
			cmd = fmt.Sprintf("delete security address-book %s address %s", name, value)
		} else {
			cmd = fmt.Sprintf("set security address-book %s address %s", name, value)
		}
	case "named", "global":
		if strings.HasPrefix(value, "dns:") {
			fqdn := strings.TrimPrefix(value, "dns:")
			if action == "delete" {
				cmd = fmt.Sprintf("delete security address-book global address %s dns-name %s", name, fqdn)
			} else {
				cmd = fmt.Sprintf("set security address-book global address %s dns-name %s", name, fqdn)
			}
		} else if action == "delete" {
			cmd = fmt.Sprintf("delete security address-book global address %s address %s", name, value)
		} else {
			cmd = fmt.Sprintf("set security address-book global address %s address %s", name, value)
		}
	default:
		s.writeMutationError(w, r, 400, fmt.Errorf("scope must be book or named"))
		return
	}
	out, err := s.engine.WebApply(ownerFor(sess), user, cmd)
	if err != nil {
		s.writeMutationError(w, r, 400, err)
		return
	}
	s.afterMutation(w, r, user, sess, out, nil)
}

func buildNATEditCommands(vals map[string]string, existingKind string) (string, error) {
	action := strings.ToLower(strings.TrimSpace(vals["action"]))
	if action == "" {
		action = "save"
	}
	kind := strings.ToLower(strings.TrimSpace(vals["kind"]))
	name := strings.TrimSpace(vals["name"])
	if name == "" {
		return "", fmt.Errorf("NAT rule name is required")
	}
	if action == "delete" {
		if existingKind == "" {
			existingKind = kind
		}
		if existingKind == "" {
			return "", fmt.Errorf("NAT rule kind is required")
		}
		return fmt.Sprintf("delete security nat %s %s", existingKind, name), nil
	}
	if kind == "" {
		return "", fmt.Errorf("NAT rule kind is required")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "set security nat %s %s", kind, name)
	add := func(field, value string) {
		value = strings.TrimSpace(value)
		if value != "" {
			fmt.Fprintf(&b, " %s %s", field, value)
		}
	}
	if kind == "static" {
		add("internal-zone", vals["internal_zone"])
		add("external-zone", vals["external_zone"])
		add("internal-address", vals["internal_address"])
		add("external-address", vals["external_address"])
		return b.String(), nil
	}
	add("from-zone", vals["from_zone"])
	add("to-zone", vals["to_zone"])
	add("protocol", vals["protocol"])
	add("destination-port", vals["destination_port"])
	add("source-address", vals["source_address"])
	add("destination-address", vals["destination_address"])
	if v := strings.TrimSpace(vals["translate_source"]); v != "" {
		fmt.Fprintf(&b, " translate source %s", v)
	}
	if v := strings.TrimSpace(vals["translate_destination"]); v != "" {
		fmt.Fprintf(&b, " translate destination %s", v)
	}
	add("translate-port", vals["translate_port"])
	add("port-range", vals["port_range"])
	return b.String(), nil
}

func (s *Server) handleNATEdit(w http.ResponseWriter, r *http.Request, user string, sess *webSession) {
	if !s.checkCSRF(w, r, sess) {
		return
	}
	vals := requestValues(r)
	snap, err := s.engine.WebSnapshot(user)
	if err != nil {
		s.writeMutationError(w, r, 500, err)
		return
	}
	if !roleCanEdit(snap) {
		s.deny(w, r, user, "configure", webChangeDenied(snap, user, "edit NAT rules"))
		return
	}
	if !s.checkExpectedCandidateHash(w, r, snap, vals) {
		return
	}
	name := strings.TrimSpace(vals["name"])
	existingKind := ""
	for _, n := range snap.CandidateNATRules {
		if n.Name == name {
			existingKind = n.Kind
			break
		}
	}
	cmd, err := buildNATEditCommands(vals, existingKind)
	if err != nil {
		s.writeMutationError(w, r, 400, err)
		return
	}
	if existingKind != "" && strings.ToLower(strings.TrimSpace(vals["action"])) != "delete" {
		cmd = fmt.Sprintf("delete security nat %s %s\n%s", existingKind, name, cmd)
	}
	out, err := s.engine.WebApply(ownerFor(sess), user, cmd)
	if err != nil {
		s.writeMutationError(w, r, 400, err)
		return
	}
	s.afterMutation(w, r, user, sess, out, nil)
}

func (s *Server) handleLock(w http.ResponseWriter, r *http.Request, user string, sess *webSession) {
	if !s.checkCSRF(w, r, sess) {
		return
	}
	snap, err := s.engine.WebSnapshot(user)
	if err != nil {
		s.writeMutationError(w, r, 500, err)
		return
	}
	if !roleCanEdit(snap) {
		s.deny(w, r, user, "configure", webChangeDenied(snap, user, "acquire the configuration lock"))
		return
	}
	if err := s.engine.WebLock(ownerFor(sess), user); err != nil {
		s.writeMutationError(w, r, 409, err)
		return
	}
	s.afterMutation(w, r, user, sess, "configuration lock acquired", nil)
}

func (s *Server) handleUnlock(w http.ResponseWriter, r *http.Request, user string, sess *webSession) {
	if !s.checkCSRF(w, r, sess) {
		return
	}
	if err := s.engine.WebUnlock(ownerFor(sess), user); err != nil {
		s.writeMutationError(w, r, 409, err)
		return
	}
	s.afterMutation(w, r, user, sess, "configuration lock released", nil)
}

func (s *Server) handleCommands(w http.ResponseWriter, r *http.Request, user string, sess *webSession) {
	if !s.checkCSRF(w, r, sess) {
		return
	}
	content := formOrJSON(r, "commands")
	if strings.TrimSpace(content) == "" {
		content = formOrJSON(r, "content")
	}
	snap, err := s.engine.WebSnapshot(user)
	if err != nil {
		s.writeMutationError(w, r, 500, err)
		return
	}
	if !roleCanEdit(snap) {
		s.deny(w, r, user, "load merge", webChangeDenied(snap, user, "edit the candidate"))
		return
	}
	out, err := s.engine.WebApply(ownerFor(sess), user, content)
	if err != nil {
		s.writeMutationError(w, r, 400, err)
		return
	}
	s.afterMutation(w, r, user, sess, out, nil)
}

func (s *Server) handleCompare(w http.ResponseWriter, r *http.Request, user string, sess *webSession) {
	if !s.checkCSRF(w, r, sess) {
		return
	}
	snap, err := s.engine.WebSnapshot(user)
	if err != nil {
		s.writeMutationError(w, r, 500, err)
		return
	}
	if !roleCanEdit(snap) {
		s.deny(w, r, user, "compare", webChangeDenied(snap, user, "compare configuration"))
		return
	}
	if isAPI(r) {
		s.writeJSON(w, 200, map[string]any{"ok": true, "diff": snap.Diff, "candidate_hash": snap.CandidateHash, "committed_hash": snap.CommittedHash})
		return
	}
	s.renderConfig(w, r, user, sess, snap, "Candidate compared with committed configuration", false, true)
}

func (s *Server) handleCheck(w http.ResponseWriter, r *http.Request, user string, sess *webSession) {
	if !s.checkCSRF(w, r, sess) {
		return
	}
	snap, err := s.engine.WebSnapshot(user)
	if err != nil {
		s.writeMutationError(w, r, 500, err)
		return
	}
	if !roleCanEdit(snap) {
		s.deny(w, r, user, "validate", webChangeDenied(snap, user, "validate configuration"))
		return
	}
	expected := formOrJSON(r, "expected_hash")
	if expected == "" {
		expected = snap.CandidateHash
	}
	out, err := s.engine.WebCheck(ownerFor(sess), user, expected)
	if err != nil {
		s.writeMutationError(w, r, 400, err)
		return
	}
	if isAPI(r) {
		s.writeJSON(w, 200, map[string]any{"ok": true, "output": out, "candidate_hash": snap.CandidateHash})
		return
	}
	s.renderConfig(w, r, user, sess, snap, out, false, false)
}

func (s *Server) handleCommit(w http.ResponseWriter, r *http.Request, user string, sess *webSession) {
	if !s.checkCSRF(w, r, sess) {
		return
	}
	snap, err := s.engine.WebSnapshot(user)
	if err != nil {
		s.writeMutationError(w, r, 500, err)
		return
	}
	if !roleCanCommit(snap) {
		s.deny(w, r, user, "commit", webChangeDenied(snap, user, "apply configuration"))
		return
	}
	action := formOrJSON(r, "action")
	if action == "" {
		action = "commit"
	}
	minutes := 0
	if ms := formOrJSON(r, "minutes"); ms != "" {
		minutes, err = strconv.Atoi(ms)
		if err != nil {
			s.writeMutationError(w, r, 400, fmt.Errorf("minutes must be an integer"))
			return
		}
	}
	expected := formOrJSON(r, "expected_hash")
	out, err := s.engine.WebCommit(ownerFor(sess), user, action, minutes, expected)
	if err != nil {
		s.writeMutationError(w, r, 400, err)
		return
	}
	s.afterMutation(w, r, user, sess, out, nil)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request, user string, sess *webSession) {
	if !s.checkCSRF(w, r, sess) {
		return
	}
	_ = s.engine.WebUnlock(ownerFor(sess), user)
	s.mu.Lock()
	delete(s.sessions, sess.ID)
	s.mu.Unlock()
	s.clearSessionCookie(w)
	if isAPI(r) {
		s.writeJSON(w, 200, map[string]any{"ok": true})
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) writeMutationError(w http.ResponseWriter, r *http.Request, code int, err error) {
	if isAPI(r) {
		s.writeAPIError(w, code, err)
		return
	}
	// Re-render configuration with the error for HTML form submissions.
	user, sess, ok := s.authenticateCurrent(w, r)
	if !ok {
		return
	}
	snap, serr := s.engine.WebSnapshot(user)
	if serr != nil {
		http.Error(w, err.Error(), code)
		return
	}
	s.renderConfig(w, r, user, sess, snap, err.Error(), true, false)
}

func (s *Server) authenticateCurrent(w http.ResponseWriter, r *http.Request) (string, *webSession, bool) {
	user, ok := s.authenticate(r)
	if !ok {
		return "", nil, false
	}
	return user, s.getSession(r, user), true
}

func (s *Server) afterMutation(w http.ResponseWriter, r *http.Request, user string, sess *webSession, msg string, err error) {
	if isAPI(r) {
		if err != nil {
			s.writeAPIError(w, 400, err)
			return
		}
		snap, _ := s.engine.WebSnapshot(user)
		s.writeJSON(w, 200, map[string]any{"ok": true, "output": msg, "snapshot": snap})
		return
	}
	snap, serr := s.engine.WebSnapshot(user)
	if serr != nil {
		http.Error(w, serr.Error(), http.StatusInternalServerError)
		return
	}
	s.renderConfig(w, r, user, sess, snap, msg, err != nil, false)
}

// ---------- JSON API handlers ----------

func (s *Server) handleAPISession(w http.ResponseWriter, r *http.Request, user string, sess *webSession) {
	snap, err := s.engine.WebSnapshot(user)
	if err != nil {
		s.writeAPIError(w, 500, err)
		return
	}
	s.writeJSON(w, 200, map[string]any{
		"user": user, "role": snap.Role, "rbac_enabled": snap.RBACEnabled,
		"csrf": sess.CSRF, "owner": ownerFor(sess),
		"can_edit": roleCanEdit(snap), "can_commit": roleCanCommit(snap),
		"pending": snap.Pending,
	})
}

func (s *Server) handleAPISnapshot(w http.ResponseWriter, r *http.Request, user string, sess *webSession) {
	snap, err := s.engine.WebSnapshot(user)
	if err != nil {
		s.writeAPIError(w, 500, err)
		return
	}
	s.writeJSON(w, 200, snap)
}

func (s *Server) handleAPISessions(w http.ResponseWriter, r *http.Request, user string, sess *webSession) {
	snap, err := s.engine.WebSnapshot(user)
	if err != nil {
		s.writeAPIError(w, 500, err)
		return
	}
	q := parseSessionQuery(r)
	rows, total, page, pages := filterSessions(snap.Sessions, q)
	s.writeJSON(w, 200, map[string]any{"sessions": rows, "total": total, "page": page, "pages": pages})
}

func (s *Server) handleAPISessionDetail(w http.ResponseWriter, r *http.Request, user string, sess *webSession) {
	snap, err := s.engine.WebSnapshot(user)
	if err != nil {
		s.writeAPIError(w, 500, err)
		return
	}
	id := r.PathValue("id")
	row := findSession(snap.Sessions, id)
	if row == nil {
		s.writeAPIError(w, 404, fmt.Errorf("session not found"))
		return
	}
	s.writeJSON(w, 200, row)
}

func (s *Server) handleAPIPolicies(w http.ResponseWriter, r *http.Request, user string, sess *webSession) {
	snap, err := s.engine.WebSnapshot(user)
	if err != nil {
		s.writeAPIError(w, 500, err)
		return
	}
	s.writeJSON(w, 200, filterPolicies(snap.Policies, parsePolicyQuery(r)))
}

func (s *Server) handleAPINAT(w http.ResponseWriter, r *http.Request, user string, sess *webSession) {
	snap, err := s.engine.WebSnapshot(user)
	if err != nil {
		s.writeAPIError(w, 500, err)
		return
	}
	s.writeJSON(w, 200, snap.NATRules)
}

func (s *Server) handleAPIZones(w http.ResponseWriter, r *http.Request, user string, sess *webSession) {
	snap, err := s.engine.WebSnapshot(user)
	if err != nil {
		s.writeAPIError(w, 500, err)
		return
	}
	s.writeJSON(w, 200, snap.ZoneMatrix)
}

func (s *Server) handleAPINetwork(w http.ResponseWriter, r *http.Request, user string, sess *webSession) {
	snap, err := s.engine.WebSnapshot(user)
	if err != nil {
		s.writeAPIError(w, 500, err)
		return
	}
	s.writeJSON(w, 200, snap.Interfaces)
}

func (s *Server) handleAPISystem(w http.ResponseWriter, r *http.Request, user string, sess *webSession) {
	snap, err := s.engine.WebSnapshot(user)
	if err != nil {
		s.writeAPIError(w, 500, err)
		return
	}
	s.writeJSON(w, 200, snap.System)
}

func (s *Server) handleAPITrace(w http.ResponseWriter, r *http.Request, user string, sess *webSession) {
	vals := requestValues(r)
	q, err := traceQueryFromValues(vals)
	if err != nil {
		s.writeAPIError(w, 400, err)
		return
	}
	res, err := s.engine.WebTrace(user, q)
	if err != nil {
		s.writeAPIError(w, 400, err)
		return
	}
	s.writeJSON(w, 200, res)
}

func (s *Server) handleAPIConfiguration(w http.ResponseWriter, r *http.Request, user string, sess *webSession) {
	snap, err := s.engine.WebSnapshot(user)
	if err != nil {
		s.writeAPIError(w, 500, err)
		return
	}
	s.writeJSON(w, 200, map[string]any{
		"candidate": snap.Candidate, "committed": snap.Committed, "diff": snap.Diff,
		"candidate_hash": snap.CandidateHash, "committed_hash": snap.CommittedHash,
		"impact":  snap.Impact,
		"pending": snap.Pending, "lock_owner": snap.LockOwner,
		"rbac_enabled": snap.RBACEnabled, "role": snap.Role,
		"can_edit": roleCanEdit(snap), "can_commit": roleCanCommit(snap),
	})
}
