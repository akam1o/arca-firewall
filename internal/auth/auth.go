// Package auth implements external authentication (RADIUS, TACACS+, OIDC),
// mTLS client certificates and scoped API tokens mapped to RBAC roles.
package auth

import (
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/akam1o/arca-firewall/internal/config"
)

// Identity is an authenticated caller mapped to an RBAC role and optional
// scoped-token permissions.
type Identity struct {
	User     string
	Role     string
	Scopes   []string
	Provider string
	Groups   []string
}

// Service resolves the current committed configuration for authentication.
type Service struct {
	cfg    func() config.Config
	client *http.Client
	mu     sync.Mutex
	jwks   map[string]cachedJWKS
}

type cachedJWKS struct {
	keys    []jwkKey
	expires time.Time
}

// NewService creates an authentication service using cfgFn to read the active
// configuration (normally daemon Engine.ConfigForSync).
func NewService(cfgFn func() config.Config) *Service {
	return &Service{
		cfg:    cfgFn,
		client: &http.Client{Timeout: 5 * time.Second},
		jwks:   map[string]cachedJWKS{},
	}
}

// Configured reports whether any external/API authentication mechanism is
// configured.
func (s *Service) Configured() bool {
	if s == nil || s.cfg == nil {
		return false
	}
	cfg := s.cfg()
	a := cfg.Auth
	if a == nil {
		return false
	}
	if a.RADIUS != nil && len(a.RADIUS.Servers) > 0 {
		return true
	}
	if a.TACACS != nil && len(a.TACACS.Servers) > 0 {
		return true
	}
	if a.OIDC != nil && len(a.OIDC.Providers) > 0 {
		return true
	}
	if a.MTLS != nil && a.MTLS.CAFile != "" {
		return true
	}
	return len(a.APITokens) > 0
}

func resolveRole(cfg config.Config, user string, groups []string, users, groupRoles map[string]string) string {
	if r := users[user]; r != "" {
		return r
	}
	for _, g := range groups {
		if r := groupRoles[g]; r != "" {
			return r
		}
	}
	if cfg.RBAC != nil {
		if r := cfg.RBAC.Users[user]; r != "" {
			return r
		}
		if cfg.RBAC.DefaultRole != "" {
			return cfg.RBAC.DefaultRole
		}
	}
	return "read-only"
}

// ScopeForAction maps a CLI/API action to the token scope that permits it.
func ScopeForAction(action string) string {
	switch action {
	case "show", "run", "help", "exit", "quit", "save":
		return "read"
	case "configure", "set", "delete", "activate", "deactivate", "insert", "rename", "load", "rollback", "validate", "request":
		return "configure"
	case "commit":
		return "commit"
	case "restore", "backup":
		return "restore"
	default:
		return "configure"
	}
}

// ScopeAllows reports whether scopes permit action. Empty scopes mean the
// token role alone governs access.
func ScopeAllows(scopes []string, action string) bool {
	if len(scopes) == 0 {
		return true
	}
	need := ScopeForAction(action)
	for _, s := range scopes {
		if s == "*" || s == need {
			return true
		}
	}
	return false
}

// AuthenticateBasic authenticates a username/password against configured
// RADIUS and TACACS+ servers.
func (s *Service) AuthenticateBasic(user, pass string) (Identity, error) {
	if s == nil || s.cfg == nil {
		return Identity{}, errors.New("external authentication not configured")
	}
	cfg := s.cfg()
	a := cfg.Auth
	if a == nil {
		return Identity{}, errors.New("external authentication not configured")
	}
	var lastErr error
	if a.RADIUS != nil {
		for _, srv := range a.RADIUS.Servers {
			groups, err := radiusAuthenticate(srv, user, pass)
			if err != nil {
				lastErr = err
				continue
			}
			role := resolveRole(cfg, user, groups, a.RADIUS.UserRoles, a.RADIUS.GroupRoles)
			return Identity{User: user, Role: role, Provider: "radius", Groups: groups}, nil
		}
	}
	if a.TACACS != nil {
		for _, srv := range a.TACACS.Servers {
			groups, err := tacacsAuthenticate(srv, user, pass)
			if err != nil {
				lastErr = err
				continue
			}
			role := resolveRole(cfg, user, groups, a.TACACS.UserRoles, a.TACACS.GroupRoles)
			return Identity{User: user, Role: role, Provider: "tacacs", Groups: groups}, nil
		}
	}
	if lastErr != nil {
		return Identity{}, fmt.Errorf("authentication failed: %w", lastErr)
	}
	return Identity{}, errors.New("authentication failed")
}

// AuthenticateBearer authenticates a scoped API token or OIDC bearer JWT.
func (s *Service) AuthenticateBearer(token string) (Identity, error) {
	if s == nil || s.cfg == nil {
		return Identity{}, errors.New("bearer authentication not configured")
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return Identity{}, errors.New("missing bearer token")
	}
	cfg := s.cfg()
	a := cfg.Auth
	if a == nil {
		return Identity{}, errors.New("bearer authentication not configured")
	}
	names := make([]string, 0, len(a.APITokens))
	for name := range a.APITokens {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		t := a.APITokens[name]
		if t == nil {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(token), []byte(t.Token)) != 1 {
			continue
		}
		if t.Revoked {
			return Identity{}, fmt.Errorf("api token %q revoked", name)
		}
		if t.ExpiresAt != "" {
			exp, err := config.ParseAuthExpiry(t.ExpiresAt)
			if err != nil {
				return Identity{}, fmt.Errorf("api token %q expiry: %w", name, err)
			}
			if !exp.IsZero() && time.Now().After(exp) {
				return Identity{}, fmt.Errorf("api token %q expired", name)
			}
		}
		role := t.Role
		if role == "" {
			role = "read-only"
		}
		return Identity{User: "token:" + name, Role: role, Scopes: append([]string(nil), t.Scopes...), Provider: "api-token"}, nil
	}
	if a.OIDC != nil && len(a.OIDC.Providers) > 0 {
		names := make([]string, 0, len(a.OIDC.Providers))
		for name := range a.OIDC.Providers {
			names = append(names, name)
		}
		sort.Strings(names)
		var lastErr error
		for _, name := range names {
			p := a.OIDC.Providers[name]
			if p == nil {
				continue
			}
			id, err := s.oidcAuthenticate(cfg, name, p, token)
			if err == nil {
				return id, nil
			}
			lastErr = err
		}
		if lastErr != nil {
			return Identity{}, fmt.Errorf("invalid bearer token: %w", lastErr)
		}
	}
	return Identity{}, errors.New("invalid bearer token")
}

// AuthenticateMTLS authenticates a verified client certificate and checks the
// configured CRL for revocation.
func (s *Service) AuthenticateMTLS(cert *x509.Certificate) (Identity, error) {
	if s == nil || s.cfg == nil {
		return Identity{}, errors.New("mTLS authentication not configured")
	}
	if cert == nil {
		return Identity{}, errors.New("client certificate required")
	}
	cfg := s.cfg()
	a := cfg.Auth
	if a == nil || a.MTLS == nil || strings.TrimSpace(a.MTLS.CAFile) == "" {
		return Identity{}, errors.New("mTLS authentication not configured")
	}
	if err := verifyClientCert(cfg, cert); err != nil {
		return Identity{}, err
	}
	user := strings.TrimSpace(cert.Subject.CommonName)
	if user == "" && len(cert.EmailAddresses) > 0 {
		user = cert.EmailAddresses[0]
	}
	if user == "" {
		user = cert.Subject.SerialNumber
	}
	if user == "" {
		return Identity{}, errors.New("client certificate has no identity")
	}
	var groups []string
	groups = append(groups, cert.Subject.Organization...)
	groups = append(groups, cert.Subject.OrganizationalUnit...)
	for _, uri := range cert.URIs {
		if uri != nil && uri.Host != "" {
			groups = append(groups, uri.Host)
		}
	}
	role := resolveRole(cfg, user, groups, a.MTLS.UserRoles, a.MTLS.GroupRoles)
	return Identity{User: user, Role: role, Provider: "mtls", Groups: groups}, nil
}

// MTLSClientCAs returns the configured client CA pool and whether mTLS is
// configured. The server uses this to request/verify client certificates.
func (s *Service) MTLSClientCAs() (*x509.CertPool, bool, error) {
	if s == nil || s.cfg == nil {
		return nil, false, nil
	}
	cfg := s.cfg()
	if cfg.Auth == nil || cfg.Auth.MTLS == nil || strings.TrimSpace(cfg.Auth.MTLS.CAFile) == "" {
		return nil, false, nil
	}
	pool, err := loadCertPool(cfg.Auth.MTLS.CAFile)
	if err != nil {
		return nil, true, err
	}
	return pool, true, nil
}

func loadCertPool(path string) (*x509.CertPool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read CA file: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		return nil, fmt.Errorf("CA file %s contains no certificates", path)
	}
	return pool, nil
}

func verifyClientCert(cfg config.Config, cert *x509.Certificate) error {
	pool, err := loadCertPool(cfg.Auth.MTLS.CAFile)
	if err != nil {
		return err
	}
	opts := x509.VerifyOptions{
		Roots:         pool,
		Intermediates: x509.NewCertPool(),
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	if _, err := cert.Verify(opts); err != nil {
		return fmt.Errorf("client certificate verification failed: %w", err)
	}
	if cfg.Auth.MTLS.CRLFile != "" {
		data, err := os.ReadFile(cfg.Auth.MTLS.CRLFile)
		if err != nil {
			return fmt.Errorf("read CRL file: %w", err)
		}
		revoked, err := parseRevocationList(data)
		if err != nil {
			return err
		}
		if revoked(cert.SerialNumber) {
			return fmt.Errorf("client certificate serial %s is revoked", cert.SerialNumber.Text(16))
		}
	}
	return nil
}

// TLSClientAuthConfig configures a server TLS config to request and verify
// client certificates when mTLS is configured.
func TLSClientAuthConfig(base *tls.Config, pool *x509.CertPool) *tls.Config {
	if base == nil {
		base = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	if pool != nil {
		base.ClientCAs = pool
		base.ClientAuth = tls.VerifyClientCertIfGiven
	}
	return base
}

// BasicHeaderToken extracts a Bearer token from an Authorization header.
func BasicHeaderToken(header string) string {
	if strings.HasPrefix(strings.ToLower(header), "bearer ") {
		return strings.TrimSpace(header[7:])
	}
	return ""
}
