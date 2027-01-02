// Package restapi implements the authenticated HTTPS REST API for arca-firewall.
package restapi

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/akam1o/arca-firewall/internal/auth"
	"github.com/akam1o/arca-firewall/internal/config"
	"github.com/akam1o/arca-firewall/internal/webui"
)

// Engine is the daemon interface used by the REST API.
type Engine interface {
	RESTConfig(author string, includeSecrets bool) (ConfigResponse, error)
	RESTValidate(author string, cfg config.Config) (ValidateResult, error)
	RESTApply(author string, cfg config.Config, comment string) (ApplyResult, error)
	RESTPartialApply(author, expectedHash string, mutate func(*config.Config) error, comment string) (ApplyResult, error)
	RESTZoneGet(author, name string) (bool, string, int, error)
	RESTPolicyGet(author, from, to, name string) (*config.Policy, bool, string, int, error)
	WebSnapshot(author string) (webui.Snapshot, error)
	RecordAudit(author, action, detail string, err error)
}

// Server serves the REST API over HTTPS.
type Server struct {
	addr     string
	certFile string
	keyFile  string
	users    map[string]string
	engine   Engine
	logger   *log.Logger
	mux      *http.ServeMux
	httpSrv  *http.Server
	listener net.Listener
	authSvc  *auth.Service
	guard    *webui.LoginGuard
	tlsMu    sync.Mutex
	tlsCfg   *tls.Config
}

func NewServer(addr, certFile, keyFile string, users map[string]string, engine Engine, logger *log.Logger) *Server {
	if logger == nil {
		logger = log.New(os.Stderr, "arca-restapi: ", log.LstdFlags)
	}
	s := &Server{addr: addr, certFile: certFile, keyFile: keyFile, users: users, engine: engine, logger: logger, guard: webui.NewLoginGuard(users)}
	for _, warning := range webui.UserWarnings(users) {
		logger.Printf("REST API users file: %s", warning)
	}
	s.routes()
	return s
}

func (s *Server) Handler() http.Handler { return http.HandlerFunc(s.serveHTTP) }

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	s.mux.ServeHTTP(w, r)
}

// SetAuthService enables external authentication, API tokens and mTLS.
func (s *Server) SetAuthService(svc *auth.Service) { s.authSvc = svc }

func (s *Server) loadTLSConfig() (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(s.certFile, s.keyFile)
	if err != nil {
		return nil, err
	}
	tlsCfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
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

func (s *Server) Start() error {
	if strings.TrimSpace(s.addr) == "" {
		return fmt.Errorf("REST API address is empty")
	}
	if strings.TrimSpace(s.certFile) == "" || strings.TrimSpace(s.keyFile) == "" {
		return fmt.Errorf("REST API TLS certificate and key are required")
	}
	if len(s.users) == 0 && (s.authSvc == nil || !s.authSvc.Configured()) {
		return fmt.Errorf("REST API authentication users are required")
	}
	tlsCfg, err := s.loadTLSConfig()
	if err != nil {
		return fmt.Errorf("load REST API TLS certificate: %w", err)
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
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return err
	}
	tlsLn := tls.NewListener(ln, listenerCfg)
	s.listener = tlsLn
	s.httpSrv = &http.Server{
		Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 120 * time.Second,
	}
	go func() {
		s.logger.Printf("REST API listening on https://%s", tlsLn.Addr().String())
		if err := s.httpSrv.Serve(tlsLn); err != nil && err != http.ErrServerClosed {
			s.logger.Printf("REST API server error: %v", err)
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
	mux.HandleFunc("GET /api/v1/health", s.auth(s.handleHealth))
	mux.HandleFunc("GET /api/v1/status", s.auth(s.handleStatus))
	mux.HandleFunc("GET /api/v1/config", s.auth(s.handleGetConfig))
	mux.HandleFunc("PUT /api/v1/config", s.auth(s.handlePutConfig))
	mux.HandleFunc("POST /api/v1/validate", s.auth(s.handleValidate))
	mux.HandleFunc("GET /api/v1/config/zones/{name}", s.auth(s.handleGetZone))
	mux.HandleFunc("PUT /api/v1/config/zones/{name}", s.auth(s.handlePutZone))
	mux.HandleFunc("DELETE /api/v1/config/zones/{name}", s.auth(s.handleDeleteZone))
	mux.HandleFunc("GET /api/v1/config/policies/{from}/{to}/{name}", s.auth(s.handleGetPolicy))
	mux.HandleFunc("PUT /api/v1/config/policies/{from}/{to}/{name}", s.auth(s.handlePutPolicy))
	mux.HandleFunc("DELETE /api/v1/config/policies/{from}/{to}/{name}", s.auth(s.handleDeletePolicy))
	mux.HandleFunc("GET /api/v1/sessions", s.auth(s.handleSessions))
	mux.HandleFunc("GET /api/v1/policies", s.auth(s.handlePolicies))
	mux.HandleFunc("GET /api/v1/nat", s.auth(s.handleNAT))
	mux.HandleFunc("GET /api/v1/zones", s.auth(s.handleZones))
	mux.HandleFunc("GET /api/v1/network", s.auth(s.handleNetwork))
	mux.HandleFunc("GET /api/v1/system", s.auth(s.handleSystem))
	mux.HandleFunc("GET /api/v1/audit", s.auth(s.handleAudit))
	s.mux = mux
}

// throttledError reports a login attempt that was refused by the login
// throttle without being verified.
type throttledError struct{ retry time.Duration }

func (e throttledError) Error() string { return "too many failed login attempts; retry later" }

type externalIdentitySetter interface {
	SetExternalIdentity(author, role string, scopes []string)
}

func (s *Server) authenticateRequest(r *http.Request) (string, auth.Identity, error) {
	// mTLS client certificate (when configured and presented).
	if s.authSvc != nil && r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		if id, err := s.authSvc.AuthenticateMTLS(r.TLS.PeerCertificates[0]); err == nil {
			s.registerExternal(id)
			return id.User, id, nil
		} else if s.authSvc.Configured() && len(s.users) == 0 {
			return "", auth.Identity{}, err
		}
	}
	// Bearer API token or OIDC JWT.
	if token := auth.BasicHeaderToken(r.Header.Get("Authorization")); token != "" {
		if s.authSvc == nil {
			return "", auth.Identity{}, fmt.Errorf("bearer authentication not configured")
		}
		if wait := s.guard.Blocked(r.RemoteAddr); wait > 0 {
			return "", auth.Identity{}, throttledError{wait}
		}
		id, err := s.authSvc.AuthenticateBearer(token)
		if err != nil {
			s.loginFailed("", s.guard.Failed(r.RemoteAddr))
			return "", auth.Identity{}, err
		}
		if id.Provider != "api-token" {
			s.registerExternal(id)
		}
		return id.User, id, nil
	}
	// Local users file, then external RADIUS/TACACS+ Basic auth.
	if user, pass, ok := r.BasicAuth(); ok && user != "" {
		var external func() bool
		var id auth.Identity
		if s.authSvc != nil && s.authSvc.Configured() {
			external = func() bool {
				var err error
				id, err = s.authSvc.AuthenticateBasic(user, pass)
				return err == nil
			}
		}
		res := s.guard.Password(r.Context(), r.RemoteAddr, user, pass, external)
		switch res.Outcome {
		case webui.LoginLocal:
			return user, auth.Identity{User: user, Provider: "local"}, nil
		case webui.LoginExternal:
			s.registerExternal(id)
			return id.User, id, nil
		case webui.LoginThrottled:
			return "", auth.Identity{}, throttledError{res.RetryAfter}
		}
		s.loginFailed(user, res)
	}
	return "", auth.Identity{}, fmt.Errorf("authentication required")
}

func (s *Server) loginFailed(user string, res webui.LoginResult) {
	if res.Lockout == "" {
		return
	}
	s.logger.Printf("REST API login throttled: %s", res.Lockout)
	s.engine.RecordAudit(webui.AuditUser(user), "rest-login", res.Lockout, fmt.Errorf("too many failed logins"))
}

func (s *Server) registerExternal(id auth.Identity) {
	if id.Provider == "local" || id.Provider == "api-token" {
		return
	}
	if e, ok := s.engine.(externalIdentitySetter); ok {
		e.SetExternalIdentity(id.User, id.Role, id.Scopes)
	}
}

func (s *Server) auth(next func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user, id, err := s.authenticateRequest(r)
		if throttled, ok := err.(throttledError); ok {
			w.Header().Set("Retry-After", webui.RetryAfterSeconds(throttled.retry))
			s.writeError(w, http.StatusTooManyRequests, err)
			return
		}
		if err != nil || user == "" {
			w.Header().Set("WWW-Authenticate", `Basic realm="arca-firewall-rest", charset="UTF-8", Bearer`)
			s.writeError(w, http.StatusUnauthorized, fmt.Errorf("authentication required"))
			return
		}
		if len(id.Scopes) > 0 && !auth.ScopeAllows(id.Scopes, "show") {
			s.writeError(w, http.StatusForbidden, fmt.Errorf("permission denied: token scope does not allow read access"))
			return
		}
		// The engine decides between validate and commit; a token that holds
		// neither scope is refused before its request body is read.
		if r.Method != http.MethodGet && len(id.Scopes) > 0 && !auth.ScopeAllows(id.Scopes, "validate") && !auth.ScopeAllows(id.Scopes, "commit") {
			err := fmt.Errorf("permission denied: token scope does not allow configuration changes")
			s.engine.RecordAudit(user, "rest-"+strings.ToLower(r.Method), r.URL.Path, err)
			s.writeError(w, http.StatusForbidden, err)
			return
		}
		next(w, r, user)
	}
}

func (s *Server) writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) writeError(w http.ResponseWriter, code int, err error) {
	s.writeJSON(w, code, map[string]any{"ok": false, "error": err.Error()})
}

func errorStatus(err error) int {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "permission denied"), strings.Contains(msg, "RBAC"):
		return http.StatusForbidden
	case strings.Contains(msg, "candidate changed"), strings.Contains(msg, "conflict"):
		return http.StatusConflict
	case strings.Contains(msg, "apply failed"):
		return http.StatusInternalServerError
	default:
		return http.StatusBadRequest
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request, user string) {
	s.writeJSON(w, 200, map[string]any{"status": "ok"})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request, user string) {
	snap, err := s.engine.WebSnapshot(user)
	if err != nil {
		s.writeError(w, 500, err)
		return
	}
	cfg, err := s.engine.RESTConfig(user, false)
	if err != nil {
		s.writeError(w, errorStatus(err), err)
		return
	}
	s.writeJSON(w, 200, map[string]any{
		"system": snap.System, "dashboard": snap.Dashboard,
		"config_hash": cfg.Hash, "revision": cfg.Revision,
	})
}

func (s *Server) handleGetConfig(w http.ResponseWriter, r *http.Request, user string) {
	include := strings.EqualFold(r.URL.Query().Get("include_secrets"), "true") || r.URL.Query().Get("include_secrets") == "1"
	cfg, err := s.engine.RESTConfig(user, include)
	if err != nil {
		s.writeError(w, errorStatus(err), err)
		return
	}
	s.writeJSON(w, 200, cfg)
}

type applyRequest struct {
	Format  string          `json:"format"`
	Config  json.RawMessage `json:"config"`
	Content string          `json:"content"`
	Comment string          `json:"comment"`
	DryRun  bool            `json:"dry_run"`
}

func parseConfigRequest(body []byte) (config.Config, applyRequest, error) {
	var req applyRequest
	if len(strings.TrimSpace(string(body))) == 0 {
		return config.Config{}, req, fmt.Errorf("request body is required")
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(body, &top); err != nil {
		return config.Config{}, req, fmt.Errorf("invalid JSON request: %w", err)
	}
	wrapper := false
	for _, k := range []string{"format", "config", "content", "comment", "dry_run"} {
		if _, ok := top[k]; ok {
			wrapper = true
			break
		}
	}
	if wrapper {
		if err := json.Unmarshal(body, &req); err != nil {
			return config.Config{}, req, fmt.Errorf("invalid request: %w", err)
		}
	} else {
		req.Config = append(json.RawMessage(nil), body...)
	}
	format := strings.ToLower(strings.TrimSpace(req.Format))
	if format == "" {
		if len(req.Config) > 0 {
			format = "json"
		} else if req.Content != "" {
			format = "set"
		} else {
			return config.Config{}, req, fmt.Errorf("either config (JSON) or content (set commands) is required")
		}
	}
	var cfg config.Config
	switch format {
	case "json":
		raw := []byte(req.Config)
		if len(raw) == 0 {
			return config.Config{}, req, fmt.Errorf("config is required for format json")
		}
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return config.Config{}, req, fmt.Errorf("parse configuration: %w", err)
		}
		cfg.EnsureDefaults()
		cfg.Normalize()
	case "set", "cli":
		if strings.TrimSpace(req.Content) == "" {
			return config.Config{}, req, fmt.Errorf("content is required for format set")
		}
		cfg = config.NewDefault()
		if err := cfg.ApplyConfigContent(req.Content); err != nil {
			return config.Config{}, req, fmt.Errorf("parse configuration commands: %w", err)
		}
		cfg.EnsureDefaults()
		cfg.Normalize()
	default:
		return config.Config{}, req, fmt.Errorf("unsupported format %q (want json or set)", req.Format)
	}
	return cfg, req, nil
}

func (s *Server) readBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 8<<20+1))
	if err != nil {
		s.writeError(w, 400, fmt.Errorf("read request body: %w", err))
		return nil, false
	}
	if len(body) > 8<<20 {
		s.writeError(w, 413, fmt.Errorf("request body exceeds 8 MiB"))
		return nil, false
	}
	return body, true
}

func (s *Server) handleValidate(w http.ResponseWriter, r *http.Request, user string) {
	body, ok := s.readBody(w, r)
	if !ok {
		return
	}
	cfg, _, err := parseConfigRequest(body)
	if err != nil {
		s.writeError(w, 400, err)
		return
	}
	res, err := s.engine.RESTValidate(user, cfg)
	if err != nil {
		s.writeError(w, errorStatus(err), err)
		return
	}
	s.writeJSON(w, 200, res)
}

func (s *Server) handlePutConfig(w http.ResponseWriter, r *http.Request, user string) {
	body, ok := s.readBody(w, r)
	if !ok {
		return
	}
	cfg, req, err := parseConfigRequest(body)
	if err != nil {
		s.writeError(w, 400, err)
		return
	}
	dryRun := req.DryRun || r.URL.Query().Get("dry_run") == "true" || r.URL.Query().Get("dry_run") == "1"
	if dryRun {
		res, err := s.engine.RESTValidate(user, cfg)
		if err != nil {
			s.writeError(w, errorStatus(err), err)
			return
		}
		s.writeJSON(w, 200, res)
		return
	}
	res, err := s.engine.RESTApply(user, cfg, req.Comment)
	if err != nil {
		s.writeError(w, errorStatus(err), err)
		return
	}
	code := http.StatusOK
	if res.Changed {
		code = http.StatusOK
	}
	s.writeJSON(w, code, res)
}

func expectedHashFromRequest(r *http.Request, body string) string {
	if body != "" {
		return strings.TrimSpace(body)
	}
	if q := strings.TrimSpace(r.URL.Query().Get("expected_hash")); q != "" {
		return q
	}
	if h := strings.TrimSpace(r.Header.Get("If-Match")); h != "" {
		return strings.Trim(h, `"`)
	}
	return ""
}

func (s *Server) handleGetZone(w http.ResponseWriter, r *http.Request, user string) {
	name := r.PathValue("name")
	exists, hash, revision, err := s.engine.RESTZoneGet(user, name)
	if err != nil {
		s.writeError(w, errorStatus(err), err)
		return
	}
	s.writeJSON(w, 200, map[string]any{"name": name, "exists": exists, "hash": hash, "revision": revision})
}

func (s *Server) handlePutZone(w http.ResponseWriter, r *http.Request, user string) {
	name := r.PathValue("name")
	var req struct {
		Comment      string `json:"comment"`
		ExpectedHash string `json:"expected_hash"`
	}
	body, ok := s.readBody(w, r)
	if !ok {
		return
	}
	if len(strings.TrimSpace(string(body))) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			s.writeError(w, 400, fmt.Errorf("invalid request: %w", err))
			return
		}
	}
	expected := expectedHashFromRequest(r, req.ExpectedHash)
	res, err := s.engine.RESTPartialApply(user, expected, func(cfg *config.Config) error {
		for _, z := range cfg.Zones {
			if z == name {
				return nil
			}
		}
		cfg.Zones = append(cfg.Zones, name)
		return nil
	}, req.Comment)
	if err != nil {
		s.writeError(w, errorStatus(err), err)
		return
	}
	s.writeJSON(w, 200, res)
}

func (s *Server) handleDeleteZone(w http.ResponseWriter, r *http.Request, user string) {
	name := r.PathValue("name")
	var req struct {
		Comment      string `json:"comment"`
		ExpectedHash string `json:"expected_hash"`
	}
	body, ok := s.readBody(w, r)
	if !ok {
		return
	}
	if len(strings.TrimSpace(string(body))) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			s.writeError(w, 400, fmt.Errorf("invalid request: %w", err))
			return
		}
	}
	expected := expectedHashFromRequest(r, req.ExpectedHash)
	res, err := s.engine.RESTPartialApply(user, expected, func(cfg *config.Config) error {
		out := cfg.Zones[:0]
		for _, z := range cfg.Zones {
			if z != name {
				out = append(out, z)
			}
		}
		cfg.Zones = out
		return nil
	}, req.Comment)
	if err != nil {
		s.writeError(w, errorStatus(err), err)
		return
	}
	s.writeJSON(w, 200, res)
}

func (s *Server) handleGetPolicy(w http.ResponseWriter, r *http.Request, user string) {
	from, to, name := r.PathValue("from"), r.PathValue("to"), r.PathValue("name")
	p, exists, hash, revision, err := s.engine.RESTPolicyGet(user, from, to, name)
	if err != nil {
		s.writeError(w, errorStatus(err), err)
		return
	}
	resp := map[string]any{"from_zone": from, "to_zone": to, "name": name, "exists": exists, "hash": hash, "revision": revision}
	if exists && p != nil {
		resp["policy"] = p
	}
	s.writeJSON(w, 200, resp)
}

func (s *Server) handlePutPolicy(w http.ResponseWriter, r *http.Request, user string) {
	from, to, name := r.PathValue("from"), r.PathValue("to"), r.PathValue("name")
	var req struct {
		config.Policy
		Comment      string `json:"comment"`
		ExpectedHash string `json:"expected_hash"`
	}
	body, ok := s.readBody(w, r)
	if !ok {
		return
	}
	if len(strings.TrimSpace(string(body))) == 0 {
		s.writeError(w, 400, fmt.Errorf("policy body is required"))
		return
	}
	if err := json.Unmarshal(body, &req); err != nil {
		s.writeError(w, 400, fmt.Errorf("invalid policy request: %w", err))
		return
	}
	p := req.Policy
	p.Name, p.FromZone, p.ToZone = name, from, to
	if p.Action == "" {
		p.Action = "permit"
	}
	if p.Protocol == "" && p.Application == "" {
		p.Protocol = "any"
	}
	expected := expectedHashFromRequest(r, req.ExpectedHash)
	res, err := s.engine.RESTPartialApply(user, expected, func(cfg *config.Config) error {
		key := p.Key()
		for i, existing := range cfg.Policies {
			if existing.Key() == key {
				cfg.Policies[i] = p
				return nil
			}
		}
		cfg.Policies = append(cfg.Policies, p)
		return nil
	}, req.Comment)
	if err != nil {
		s.writeError(w, errorStatus(err), err)
		return
	}
	s.writeJSON(w, 200, res)
}

func (s *Server) handleDeletePolicy(w http.ResponseWriter, r *http.Request, user string) {
	from, to, name := r.PathValue("from"), r.PathValue("to"), r.PathValue("name")
	var req struct {
		Comment      string `json:"comment"`
		ExpectedHash string `json:"expected_hash"`
	}
	body, ok := s.readBody(w, r)
	if !ok {
		return
	}
	if len(strings.TrimSpace(string(body))) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			s.writeError(w, 400, fmt.Errorf("invalid request: %w", err))
			return
		}
	}
	key := from + "/" + to + "/" + name
	expected := expectedHashFromRequest(r, req.ExpectedHash)
	res, err := s.engine.RESTPartialApply(user, expected, func(cfg *config.Config) error {
		out := cfg.Policies[:0]
		for _, p := range cfg.Policies {
			if p.Key() != key {
				out = append(out, p)
			}
		}
		cfg.Policies = out
		return nil
	}, req.Comment)
	if err != nil {
		s.writeError(w, errorStatus(err), err)
		return
	}
	s.writeJSON(w, 200, res)
}

func (s *Server) handleSessions(w http.ResponseWriter, r *http.Request, user string) {
	snap, err := s.engine.WebSnapshot(user)
	if err != nil {
		s.writeError(w, 500, err)
		return
	}
	rows := snap.Sessions
	if src := r.URL.Query().Get("source"); src != "" {
		var out []webui.Session
		for _, row := range rows {
			if strings.Contains(row.Src, src) {
				out = append(out, row)
			}
		}
		rows = out
	}
	if proto := r.URL.Query().Get("protocol"); proto != "" {
		var out []webui.Session
		for _, row := range rows {
			if strings.EqualFold(row.Protocol, proto) {
				out = append(out, row)
			}
		}
		rows = out
	}
	if lim := r.URL.Query().Get("limit"); lim != "" {
		if n, err := strconv.Atoi(lim); err == nil && n >= 0 && n < len(rows) {
			rows = rows[:n]
		}
	}
	s.writeJSON(w, 200, map[string]any{"sessions": rows, "total": len(rows)})
}

func (s *Server) handlePolicies(w http.ResponseWriter, r *http.Request, user string) {
	snap, err := s.engine.WebSnapshot(user)
	if err != nil {
		s.writeError(w, 500, err)
		return
	}
	s.writeJSON(w, 200, map[string]any{"policies": snap.Policies})
}

func (s *Server) handleNAT(w http.ResponseWriter, r *http.Request, user string) {
	snap, err := s.engine.WebSnapshot(user)
	if err != nil {
		s.writeError(w, 500, err)
		return
	}
	s.writeJSON(w, 200, map[string]any{"nat_rules": snap.NATRules})
}

func (s *Server) handleZones(w http.ResponseWriter, r *http.Request, user string) {
	snap, err := s.engine.WebSnapshot(user)
	if err != nil {
		s.writeError(w, 500, err)
		return
	}
	s.writeJSON(w, 200, map[string]any{"zone_matrix": snap.ZoneMatrix})
}

func (s *Server) handleNetwork(w http.ResponseWriter, r *http.Request, user string) {
	snap, err := s.engine.WebSnapshot(user)
	if err != nil {
		s.writeError(w, 500, err)
		return
	}
	s.writeJSON(w, 200, map[string]any{"interfaces": snap.Interfaces})
}

func (s *Server) handleSystem(w http.ResponseWriter, r *http.Request, user string) {
	snap, err := s.engine.WebSnapshot(user)
	if err != nil {
		s.writeError(w, 500, err)
		return
	}
	s.writeJSON(w, 200, snap.System)
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request, user string) {
	snap, err := s.engine.WebSnapshot(user)
	if err != nil {
		s.writeError(w, 500, err)
		return
	}
	s.writeJSON(w, 200, map[string]any{"audit": snap.Audit})
}
