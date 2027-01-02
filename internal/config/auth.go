package config

import (
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// AuthConfig configures external authentication providers and scoped API
// tokens. External users are mapped to RBAC roles by user/group mappings.
type AuthConfig struct {
	RADIUS    *RadiusAuth          `json:"radius,omitempty"`
	TACACS    *TacacsAuth          `json:"tacacs,omitempty"`
	OIDC      *OIDCAuth            `json:"oidc,omitempty"`
	MTLS      *MTLSAuth            `json:"mtls,omitempty"`
	APITokens map[string]*APIToken `json:"api_tokens,omitempty"`
}

// AuthServer describes one RADIUS or TACACS+ server.
type AuthServer struct {
	Host    string `json:"host"`
	Port    int    `json:"port,omitempty"`
	Secret  string `json:"secret,omitempty"`
	Timeout int    `json:"timeout,omitempty"`
}

// RadiusAuth configures RADIUS servers and role mappings.
type RadiusAuth struct {
	Servers    []AuthServer      `json:"servers,omitempty"`
	UserRoles  map[string]string `json:"user_roles,omitempty"`
	GroupRoles map[string]string `json:"group_roles,omitempty"`
}

// TacacsAuth configures TACACS+ servers and role mappings.
type TacacsAuth struct {
	Servers    []AuthServer      `json:"servers,omitempty"`
	UserRoles  map[string]string `json:"user_roles,omitempty"`
	GroupRoles map[string]string `json:"group_roles,omitempty"`
}

// OIDCAuth configures OIDC providers.
type OIDCAuth struct {
	Providers map[string]*OIDCProvider `json:"providers,omitempty"`
}

// OIDCProvider describes one OIDC issuer and its RBAC mappings.
type OIDCProvider struct {
	Issuer        string            `json:"issuer"`
	ClientID      string            `json:"client_id,omitempty"`
	ClientSecret  string            `json:"client_secret,omitempty"`
	JWKSURL       string            `json:"jwks_url,omitempty"`
	UsernameClaim string            `json:"username_claim,omitempty"`
	GroupsClaim   string            `json:"groups_claim,omitempty"`
	UserRoles     map[string]string `json:"user_roles,omitempty"`
	GroupRoles    map[string]string `json:"group_roles,omitempty"`
}

// MTLSAuth configures client certificate authentication and revocation.
type MTLSAuth struct {
	CAFile     string            `json:"ca_file,omitempty"`
	CRLFile    string            `json:"crl_file,omitempty"`
	UserRoles  map[string]string `json:"user_roles,omitempty"`
	GroupRoles map[string]string `json:"group_roles,omitempty"`
}

// APIToken is a scoped bearer token mapped to an RBAC role.
type APIToken struct {
	Token     string   `json:"token"`
	Role      string   `json:"role"`
	Scopes    []string `json:"scopes,omitempty"`
	ExpiresAt string   `json:"expires_at,omitempty"`
	Revoked   bool     `json:"revoked,omitempty"`
}

var authScopes = []string{"read", "configure", "commit", "restore", "*"}

func validRole(role string) bool {
	for _, r := range rbacRoles {
		if r == role {
			return true
		}
	}
	return false
}

func normalizeAuthRoleMap(m map[string]string) map[string]string {
	if m == nil {
		return nil
	}
	for k, v := range m {
		m[k] = strings.ToLower(strings.TrimSpace(v))
	}
	return m
}

func (c *Config) ensureAuth() *AuthConfig {
	if c.Auth == nil {
		c.Auth = &AuthConfig{}
	}
	if c.Auth.APITokens == nil {
		c.Auth.APITokens = map[string]*APIToken{}
	}
	return c.Auth
}

func normalizeScopes(scopes []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, raw := range scopes {
		for _, part := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
			s := strings.ToLower(strings.TrimSpace(part))
			if s == "" || seen[s] {
				continue
			}
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func validScope(s string) bool {
	for _, x := range authScopes {
		if x == s {
			return true
		}
	}
	return false
}

func validPort(port int, def int) int {
	if port == 0 {
		return def
	}
	return port
}

func (c *Config) setSystemAuth(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: set system auth radius|tacacs|oidc|mtls|api-token ...")
	}
	kw, err := resolveKeyword(args[0], "radius", "tacacs", "oidc", "mtls", "api-token")
	if err != nil {
		return err
	}
	a := c.ensureAuth()
	switch kw {
	case "radius", "tacacs":
		if len(args) < 2 {
			return fmt.Errorf("usage: set system auth %s server <host> [port <n>] [secret <s>] [timeout <n>] | user-role <user> role <role> | group-role <group> role <role>", kw)
		}
		if kw == "radius" {
			if a.RADIUS == nil {
				a.RADIUS = &RadiusAuth{UserRoles: map[string]string{}, GroupRoles: map[string]string{}}
			}
		} else {
			if a.TACACS == nil {
				a.TACACS = &TacacsAuth{UserRoles: map[string]string{}, GroupRoles: map[string]string{}}
			}
		}
		if kw == "radius" {
			return setAuthServerAndMappings(args[1:], &a.RADIUS.Servers, a.RADIUS.UserRoles, a.RADIUS.GroupRoles, 1812)
		}
		return setAuthServerAndMappings(args[1:], &a.TACACS.Servers, a.TACACS.UserRoles, a.TACACS.GroupRoles, 49)
	case "oidc":
		if a.OIDC == nil {
			a.OIDC = &OIDCAuth{Providers: map[string]*OIDCProvider{}}
		}
		if a.OIDC.Providers == nil {
			a.OIDC.Providers = map[string]*OIDCProvider{}
		}
		if len(args) < 3 || args[1] != "provider" {
			return fmt.Errorf("usage: set system auth oidc provider <name> issuer <url> ... | user-role ... | group-role ...")
		}
		name := args[2]
		if !identRe.MatchString(name) {
			return fmt.Errorf("invalid oidc provider name %q", name)
		}
		p := a.OIDC.Providers[name]
		if p == nil {
			p = &OIDCProvider{UsernameClaim: "preferred_username", GroupsClaim: "groups", UserRoles: map[string]string{}, GroupRoles: map[string]string{}}
			a.OIDC.Providers[name] = p
		}
		if len(args) < 4 {
			return fmt.Errorf("usage: set system auth oidc provider <name> issuer <url> ...")
		}
		rest := args[3:]
		if len(rest) == 4 && rest[0] == "user-role" && rest[2] == "role" {
			role, err := resolveKeyword(rest[3], rbacRoles...)
			if err != nil {
				return err
			}
			p.UserRoles[rest[1]] = role
			return nil
		}
		if len(rest) == 4 && rest[0] == "group-role" && rest[2] == "role" {
			role, err := resolveKeyword(rest[3], rbacRoles...)
			if err != nil {
				return err
			}
			p.GroupRoles[rest[1]] = role
			return nil
		}
		for i := 0; i < len(rest); {
			key, err := resolveKeyword(rest[i], "issuer", "client-id", "client-secret", "jwks-url", "username-claim", "groups-claim")
			if err != nil {
				return err
			}
			if i+1 >= len(rest) {
				return fmt.Errorf("missing value for %s", key)
			}
			val := rest[i+1]
			i += 2
			switch key {
			case "issuer":
				p.Issuer = strings.TrimRight(val, "/")
			case "client-id":
				p.ClientID = val
			case "client-secret":
				p.ClientSecret = val
			case "jwks-url":
				p.JWKSURL = val
			case "username-claim":
				p.UsernameClaim = val
			case "groups-claim":
				p.GroupsClaim = val
			}
		}
		return nil
	case "mtls":
		if a.MTLS == nil {
			a.MTLS = &MTLSAuth{UserRoles: map[string]string{}, GroupRoles: map[string]string{}}
		}
		if len(args) < 2 {
			return fmt.Errorf("usage: set system auth mtls ca <file> [crl <file>] | user-role <user> role <role> | group-role <group> role <role>")
		}
		switch args[1] {
		case "ca":
			if len(args) != 3 && !(len(args) == 5 && args[3] == "crl") {
				return fmt.Errorf("usage: set system auth mtls ca <file> [crl <file>]")
			}
			a.MTLS.CAFile = args[2]
			if len(args) == 5 {
				a.MTLS.CRLFile = args[4]
			}
			return nil
		case "crl":
			if len(args) != 3 {
				return fmt.Errorf("usage: set system auth mtls crl <file>")
			}
			a.MTLS.CRLFile = args[2]
			return nil
		case "user-role", "group-role":
			if len(args) != 5 || args[3] != "role" {
				return fmt.Errorf("usage: set system auth mtls %s <name> role <role>", args[1])
			}
			role, err := resolveKeyword(args[4], rbacRoles...)
			if err != nil {
				return err
			}
			if args[1] == "user-role" {
				a.MTLS.UserRoles[args[2]] = role
			} else {
				a.MTLS.GroupRoles[args[2]] = role
			}
			return nil
		default:
			return fmt.Errorf("unknown mtls keyword %q", args[1])
		}
	case "api-token":
		if len(args) < 3 {
			return fmt.Errorf("usage: set system auth api-token <name> token <secret> role <role> [scope <scopes>] [expires-at <RFC3339>] [revoked]")
		}
		name := args[1]
		if !identRe.MatchString(name) {
			return fmt.Errorf("invalid api-token name %q", name)
		}
		t := a.APITokens[name]
		if t == nil {
			t = &APIToken{}
			a.APITokens[name] = t
		}
		rest := args[2:]
		for i := 0; i < len(rest); {
			key, err := resolveKeyword(rest[i], "token", "role", "scope", "scopes", "expires-at", "revoked")
			if err != nil {
				return err
			}
			if key == "revoked" {
				t.Revoked = true
				i++
				continue
			}
			if i+1 >= len(rest) {
				return fmt.Errorf("missing value for %s", key)
			}
			val := rest[i+1]
			i += 2
			switch key {
			case "token":
				t.Token = val
			case "role":
				role, err := resolveKeyword(val, rbacRoles...)
				if err != nil {
					return err
				}
				t.Role = role
			case "scope", "scopes":
				t.Scopes = append(t.Scopes, val)
			case "expires-at":
				t.ExpiresAt = val
			}
		}
		return nil
	}
	return fmt.Errorf("unknown auth target %q", kw)
}

func setAuthServerAndMappings(args []string, servers *[]AuthServer, userRoles, groupRoles map[string]string, defaultPort int) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: server <host> [port <n>] [secret <s>] [timeout <n>] | user-role <user> role <role> | group-role <group> role <role>")
	}
	if args[0] == "user-role" || args[0] == "group-role" {
		if len(args) != 4 || args[2] != "role" {
			return fmt.Errorf("usage: %s <name> role <role>", args[0])
		}
		role, err := resolveKeyword(args[3], rbacRoles...)
		if err != nil {
			return err
		}
		if args[0] == "user-role" {
			userRoles[args[1]] = role
		} else {
			groupRoles[args[1]] = role
		}
		return nil
	}
	if args[0] != "server" || len(args) < 2 {
		return fmt.Errorf("usage: server <host> [port <n>] [secret <s>] [timeout <n>]")
	}
	host := args[1]
	idx := -1
	for i := range *servers {
		if (*servers)[i].Host == host {
			idx = i
			break
		}
	}
	srv := AuthServer{Host: host, Port: defaultPort, Timeout: 3}
	if idx >= 0 {
		srv = (*servers)[idx]
	}
	for i := 2; i < len(args); {
		key, err := resolveKeyword(args[i], "port", "secret", "timeout")
		if err != nil {
			return err
		}
		if i+1 >= len(args) {
			return fmt.Errorf("missing value for %s", key)
		}
		val := args[i+1]
		i += 2
		switch key {
		case "port":
			n, err := parseIntRange(val, 1, 65535, "port")
			if err != nil {
				return err
			}
			srv.Port = n
		case "secret":
			srv.Secret = val
		case "timeout":
			n, err := parseIntRange(val, 1, 60, "timeout")
			if err != nil {
				return err
			}
			srv.Timeout = n
		}
	}
	if idx >= 0 {
		(*servers)[idx] = srv
	} else {
		*servers = append(*servers, srv)
	}
	return nil
}

func (c *Config) deleteSystemAuth(args []string) error {
	if c.Auth == nil {
		return nil
	}
	if len(args) == 0 {
		c.Auth = nil
		return nil
	}
	kw, err := resolveKeyword(args[0], "radius", "tacacs", "oidc", "mtls", "api-token")
	if err != nil {
		return err
	}
	a := c.Auth
	switch kw {
	case "radius":
		if a.RADIUS == nil {
			return nil
		}
		if len(args) == 1 {
			a.RADIUS = nil
			break
		}
		if args[1] == "server" && len(args) == 3 {
			var keep []AuthServer
			for _, s := range a.RADIUS.Servers {
				if s.Host != args[2] {
					keep = append(keep, s)
				}
			}
			a.RADIUS.Servers = keep
		} else if (args[1] == "user-role" || args[1] == "group-role") && len(args) == 3 {
			if args[1] == "user-role" {
				delete(a.RADIUS.UserRoles, args[2])
			} else {
				delete(a.RADIUS.GroupRoles, args[2])
			}
		} else {
			return fmt.Errorf("usage: delete system auth radius [server <host> | user-role|group-role <name>]")
		}
	case "tacacs":
		if a.TACACS == nil {
			return nil
		}
		if len(args) == 1 {
			a.TACACS = nil
			break
		}
		if args[1] == "server" && len(args) == 3 {
			var keep []AuthServer
			for _, s := range a.TACACS.Servers {
				if s.Host != args[2] {
					keep = append(keep, s)
				}
			}
			a.TACACS.Servers = keep
		} else if (args[1] == "user-role" || args[1] == "group-role") && len(args) == 3 {
			if args[1] == "user-role" {
				delete(a.TACACS.UserRoles, args[2])
			} else {
				delete(a.TACACS.GroupRoles, args[2])
			}
		} else {
			return fmt.Errorf("usage: delete system auth tacacs [server <host> | user-role|group-role <name>]")
		}
	case "oidc":
		if a.OIDC == nil {
			return nil
		}
		if len(args) == 1 {
			a.OIDC = nil
			break
		}
		if len(args) < 3 || args[1] != "provider" {
			return fmt.Errorf("usage: delete system auth oidc provider <name> ...")
		}
		name := args[2]
		if len(args) == 3 {
			delete(a.OIDC.Providers, name)
			break
		}
		p := a.OIDC.Providers[name]
		if p == nil {
			return nil
		}
		if len(args) == 4 && args[3] == "issuer" {
			p.Issuer = ""
		} else if len(args) == 6 && args[3] == "user-role" && args[5] == "role" {
			delete(p.UserRoles, args[4])
		} else if len(args) == 6 && args[3] == "group-role" && args[5] == "role" {
			delete(p.GroupRoles, args[4])
		} else {
			return fmt.Errorf("usage: delete system auth oidc provider <name> [issuer | user-role <name> role | group-role <name> role]")
		}
	case "mtls":
		if a.MTLS == nil {
			return nil
		}
		if len(args) == 1 {
			a.MTLS = nil
			break
		}
		switch args[1] {
		case "ca":
			a.MTLS.CAFile = ""
		case "crl":
			a.MTLS.CRLFile = ""
		case "user-role":
			if len(args) != 3 {
				return fmt.Errorf("usage: delete system auth mtls user-role <name>")
			}
			delete(a.MTLS.UserRoles, args[2])
		case "group-role":
			if len(args) != 3 {
				return fmt.Errorf("usage: delete system auth mtls group-role <name>")
			}
			delete(a.MTLS.GroupRoles, args[2])
		default:
			return fmt.Errorf("unknown mtls delete keyword %q", args[1])
		}
	case "api-token":
		if len(args) == 1 {
			a.APITokens = map[string]*APIToken{}
			break
		}
		if len(args) == 2 {
			delete(a.APITokens, args[1])
			break
		}
		if len(args) == 3 && args[2] == "revoked" {
			if t := a.APITokens[args[1]]; t != nil {
				t.Revoked = false
			}
			break
		}
		if len(args) == 3 && args[2] == "scope" {
			if t := a.APITokens[args[1]]; t != nil {
				t.Scopes = nil
			}
			break
		}
		return fmt.Errorf("usage: delete system auth api-token <name> [scope|revoked]")
	}
	if a.RADIUS == nil && a.TACACS == nil && a.OIDC == nil && a.MTLS == nil && len(a.APITokens) == 0 {
		c.Auth = nil
	}
	return nil
}

// ValidateOIDCURL checks an OIDC issuer or JWKS URL. Tokens are trusted on the
// strength of keys fetched from these URLs, so they must use https; http is
// accepted only for loopback hosts.
func ValidateOIDCURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("not an absolute URL")
	}
	if u.User != nil {
		return fmt.Errorf("must not contain credentials")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		host := u.Hostname()
		if ip := net.ParseIP(host); host == "localhost" || (ip != nil && ip.IsLoopback()) {
			return nil
		}
		return fmt.Errorf("http is allowed only for loopback hosts; use https")
	default:
		return fmt.Errorf("scheme must be https")
	}
}

func (c Config) validateAuth() error {
	if c.Auth == nil {
		return nil
	}
	validateMappings := func(where string, users, groups map[string]string) error {
		for u, role := range users {
			if !identRe.MatchString(u) {
				return fmt.Errorf("%s: invalid user-role name %q", where, u)
			}
			if !validRole(role) {
				return fmt.Errorf("%s: user-role %q has invalid role %q", where, u, role)
			}
		}
		for g, role := range groups {
			if strings.ContainsAny(g, " \t\r\n") {
				return fmt.Errorf("%s: invalid group-role name %q", where, g)
			}
			if !validRole(role) {
				return fmt.Errorf("%s: group-role %q has invalid role %q", where, g, role)
			}
		}
		return nil
	}
	validateServers := func(where string, servers []AuthServer) error {
		for _, s := range servers {
			if strings.TrimSpace(s.Host) == "" || strings.ContainsAny(s.Host, " \t\r\n") {
				return fmt.Errorf("%s: invalid server host %q", where, s.Host)
			}
			if s.Port < 1 || s.Port > 65535 {
				return fmt.Errorf("%s: server %s port must be 1..65535", where, s.Host)
			}
			if s.Timeout < 1 || s.Timeout > 60 {
				return fmt.Errorf("%s: server %s timeout must be 1..60", where, s.Host)
			}
			if s.Secret == "" {
				return fmt.Errorf("%s: server %s requires a shared secret", where, s.Host)
			}
		}
		return nil
	}
	if a := c.Auth.RADIUS; a != nil {
		if err := validateServers("radius", a.Servers); err != nil {
			return err
		}
		if err := validateMappings("radius", a.UserRoles, a.GroupRoles); err != nil {
			return err
		}
	}
	if a := c.Auth.TACACS; a != nil {
		if err := validateServers("tacacs", a.Servers); err != nil {
			return err
		}
		if err := validateMappings("tacacs", a.UserRoles, a.GroupRoles); err != nil {
			return err
		}
	}
	if a := c.Auth.OIDC; a != nil {
		for name, p := range a.Providers {
			if !identRe.MatchString(name) || p == nil {
				return fmt.Errorf("oidc provider %q: invalid provider", name)
			}
			if strings.TrimSpace(p.Issuer) == "" {
				return fmt.Errorf("oidc provider %q: issuer is required", name)
			}
			if err := ValidateOIDCURL(p.Issuer); err != nil {
				return fmt.Errorf("oidc provider %q: invalid issuer %q: %v", name, p.Issuer, err)
			}
			if p.JWKSURL != "" {
				if err := ValidateOIDCURL(p.JWKSURL); err != nil {
					return fmt.Errorf("oidc provider %q: invalid jwks-url %q: %v", name, p.JWKSURL, err)
				}
			}
			if strings.TrimSpace(p.ClientID) == "" {
				return fmt.Errorf("oidc provider %q: client-id is required", name)
			}
			if err := validateMappings("oidc provider "+name, p.UserRoles, p.GroupRoles); err != nil {
				return err
			}
		}
	}
	if a := c.Auth.MTLS; a != nil {
		if strings.TrimSpace(a.CAFile) == "" || strings.ContainsAny(a.CAFile, " \t\r\n") {
			return fmt.Errorf("mtls: ca file is required and must not contain whitespace")
		}
		if a.CRLFile != "" && strings.ContainsAny(a.CRLFile, " \t\r\n") {
			return fmt.Errorf("mtls: crl file must not contain whitespace")
		}
		if err := validateMappings("mtls", a.UserRoles, a.GroupRoles); err != nil {
			return err
		}
	}
	for name, t := range c.Auth.APITokens {
		if !identRe.MatchString(name) || t == nil {
			return fmt.Errorf("api-token %q: invalid token entry", name)
		}
		if len(t.Token) < 8 || strings.ContainsAny(t.Token, " \t\r\n") {
			return fmt.Errorf("api-token %q: token must be at least 8 characters without whitespace", name)
		}
		if !validRole(t.Role) {
			return fmt.Errorf("api-token %q: invalid role %q", name, t.Role)
		}
		for _, s := range t.Scopes {
			if !validScope(s) {
				return fmt.Errorf("api-token %q: invalid scope %q", name, s)
			}
		}
		if t.ExpiresAt != "" {
			if _, err := time.Parse(time.RFC3339, t.ExpiresAt); err != nil {
				return fmt.Errorf("api-token %q: expires-at must be RFC3339", name)
			}
		}
	}
	return nil
}

func (c *Config) normalizeAuth() {
	if c.Auth == nil {
		return
	}
	if c.Auth.APITokens == nil {
		c.Auth.APITokens = map[string]*APIToken{}
	}
	if c.Auth.RADIUS != nil {
		for i := range c.Auth.RADIUS.Servers {
			c.Auth.RADIUS.Servers[i].Port = validPort(c.Auth.RADIUS.Servers[i].Port, 1812)
			if c.Auth.RADIUS.Servers[i].Timeout == 0 {
				c.Auth.RADIUS.Servers[i].Timeout = 3
			}
		}
		c.Auth.RADIUS.UserRoles = normalizeAuthRoleMap(c.Auth.RADIUS.UserRoles)
		c.Auth.RADIUS.GroupRoles = normalizeAuthRoleMap(c.Auth.RADIUS.GroupRoles)
	}
	if c.Auth.TACACS != nil {
		for i := range c.Auth.TACACS.Servers {
			c.Auth.TACACS.Servers[i].Port = validPort(c.Auth.TACACS.Servers[i].Port, 49)
			if c.Auth.TACACS.Servers[i].Timeout == 0 {
				c.Auth.TACACS.Servers[i].Timeout = 3
			}
		}
		c.Auth.TACACS.UserRoles = normalizeAuthRoleMap(c.Auth.TACACS.UserRoles)
		c.Auth.TACACS.GroupRoles = normalizeAuthRoleMap(c.Auth.TACACS.GroupRoles)
	}
	if c.Auth.OIDC != nil {
		for _, p := range c.Auth.OIDC.Providers {
			if p == nil {
				continue
			}
			p.Issuer = strings.TrimRight(strings.TrimSpace(p.Issuer), "/")
			if p.UsernameClaim == "" {
				p.UsernameClaim = "preferred_username"
			}
			if p.GroupsClaim == "" {
				p.GroupsClaim = "groups"
			}
			p.UserRoles = normalizeAuthRoleMap(p.UserRoles)
			p.GroupRoles = normalizeAuthRoleMap(p.GroupRoles)
		}
	}
	if c.Auth.MTLS != nil {
		c.Auth.MTLS.UserRoles = normalizeAuthRoleMap(c.Auth.MTLS.UserRoles)
		c.Auth.MTLS.GroupRoles = normalizeAuthRoleMap(c.Auth.MTLS.GroupRoles)
	}
	for _, t := range c.Auth.APITokens {
		if t == nil {
			continue
		}
		t.Role = strings.ToLower(strings.TrimSpace(t.Role))
		t.Scopes = normalizeScopes(t.Scopes)
		t.ExpiresAt = strings.TrimSpace(t.ExpiresAt)
	}
}

// servers helper avoids nil dereference in normalizeAuth.
func (a *RadiusAuth) servers() []AuthServer {
	if a == nil {
		return nil
	}
	return a.Servers
}

func (c Config) RenderAuthSet() string {
	if c.Auth == nil {
		return ""
	}
	var b strings.Builder
	renderServers := func(kind string, servers []AuthServer, users, groups map[string]string) {
		for _, s := range servers {
			fmt.Fprintf(&b, "set system auth %s server %s", kind, s.Host)
			if s.Port != 0 {
				fmt.Fprintf(&b, " port %d", s.Port)
			}
			if s.Secret != "" {
				fmt.Fprintf(&b, " secret %s", s.Secret)
			}
			if s.Timeout != 0 {
				fmt.Fprintf(&b, " timeout %d", s.Timeout)
			}
			b.WriteString("\n")
		}
		userNames := make([]string, 0, len(users))
		for u := range users {
			userNames = append(userNames, u)
		}
		sort.Strings(userNames)
		for _, u := range userNames {
			fmt.Fprintf(&b, "set system auth %s user-role %s role %s\n", kind, u, users[u])
		}
		groupNames := make([]string, 0, len(groups))
		for g := range groups {
			groupNames = append(groupNames, g)
		}
		sort.Strings(groupNames)
		for _, g := range groupNames {
			fmt.Fprintf(&b, "set system auth %s group-role %s role %s\n", kind, g, groups[g])
		}
	}
	if c.Auth.RADIUS != nil {
		renderServers("radius", c.Auth.RADIUS.Servers, c.Auth.RADIUS.UserRoles, c.Auth.RADIUS.GroupRoles)
	}
	if c.Auth.TACACS != nil {
		renderServers("tacacs", c.Auth.TACACS.Servers, c.Auth.TACACS.UserRoles, c.Auth.TACACS.GroupRoles)
	}
	if c.Auth.OIDC != nil {
		names := make([]string, 0, len(c.Auth.OIDC.Providers))
		for name := range c.Auth.OIDC.Providers {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			p := c.Auth.OIDC.Providers[name]
			if p == nil {
				continue
			}
			fmt.Fprintf(&b, "set system auth oidc provider %s issuer %s", name, p.Issuer)
			if p.ClientID != "" {
				fmt.Fprintf(&b, " client-id %s", p.ClientID)
			}
			if p.ClientSecret != "" {
				fmt.Fprintf(&b, " client-secret %s", p.ClientSecret)
			}
			if p.JWKSURL != "" {
				fmt.Fprintf(&b, " jwks-url %s", p.JWKSURL)
			}
			if p.UsernameClaim != "" {
				fmt.Fprintf(&b, " username-claim %s", p.UsernameClaim)
			}
			if p.GroupsClaim != "" {
				fmt.Fprintf(&b, " groups-claim %s", p.GroupsClaim)
			}
			b.WriteString("\n")
			userNames := make([]string, 0, len(p.UserRoles))
			for u := range p.UserRoles {
				userNames = append(userNames, u)
			}
			sort.Strings(userNames)
			for _, u := range userNames {
				fmt.Fprintf(&b, "set system auth oidc provider %s user-role %s role %s\n", name, u, p.UserRoles[u])
			}
			groupNames := make([]string, 0, len(p.GroupRoles))
			for g := range p.GroupRoles {
				groupNames = append(groupNames, g)
			}
			sort.Strings(groupNames)
			for _, g := range groupNames {
				fmt.Fprintf(&b, "set system auth oidc provider %s group-role %s role %s\n", name, g, p.GroupRoles[g])
			}
		}
	}
	if c.Auth.MTLS != nil {
		fmt.Fprintf(&b, "set system auth mtls ca %s\n", c.Auth.MTLS.CAFile)
		if c.Auth.MTLS.CRLFile != "" {
			fmt.Fprintf(&b, "set system auth mtls crl %s\n", c.Auth.MTLS.CRLFile)
		}
		userNames := make([]string, 0, len(c.Auth.MTLS.UserRoles))
		for u := range c.Auth.MTLS.UserRoles {
			userNames = append(userNames, u)
		}
		sort.Strings(userNames)
		for _, u := range userNames {
			fmt.Fprintf(&b, "set system auth mtls user-role %s role %s\n", u, c.Auth.MTLS.UserRoles[u])
		}
		groupNames := make([]string, 0, len(c.Auth.MTLS.GroupRoles))
		for g := range c.Auth.MTLS.GroupRoles {
			groupNames = append(groupNames, g)
		}
		sort.Strings(groupNames)
		for _, g := range groupNames {
			fmt.Fprintf(&b, "set system auth mtls group-role %s role %s\n", g, c.Auth.MTLS.GroupRoles[g])
		}
	}
	names := make([]string, 0, len(c.Auth.APITokens))
	for name := range c.Auth.APITokens {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		t := c.Auth.APITokens[name]
		if t == nil {
			continue
		}
		fmt.Fprintf(&b, "set system auth api-token %s token %s role %s", name, t.Token, t.Role)
		for _, s := range t.Scopes {
			fmt.Fprintf(&b, " scope %s", s)
		}
		if t.ExpiresAt != "" {
			fmt.Fprintf(&b, " expires-at %s", t.ExpiresAt)
		}
		if t.Revoked {
			b.WriteString(" revoked")
		}
		b.WriteString("\n")
	}
	return b.String()
}

func (c Config) renderAuthHuman(b *strings.Builder) {
	if c.Auth == nil {
		return
	}
	b.WriteString("    auth {\n")
	render := func(name string, servers []AuthServer, users, groups map[string]string) {
		b.WriteString("        " + name + " {\n")
		for _, s := range servers {
			fmt.Fprintf(b, "            server %s {\n                port %d;\n                timeout %d;\n", s.Host, s.Port, s.Timeout)
			if s.Secret != "" {
				b.WriteString("                secret ********;\n")
			}
			b.WriteString("            }\n")
		}
		writeRoleMap := func(label string, m map[string]string) {
			keys := make([]string, 0, len(m))
			for k := range m {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				fmt.Fprintf(b, "            %s %s role %s;\n", label, k, m[k])
			}
		}
		writeRoleMap("user-role", users)
		writeRoleMap("group-role", groups)
		b.WriteString("        }\n")
	}
	if c.Auth.RADIUS != nil {
		render("radius", c.Auth.RADIUS.Servers, c.Auth.RADIUS.UserRoles, c.Auth.RADIUS.GroupRoles)
	}
	if c.Auth.TACACS != nil {
		render("tacacs", c.Auth.TACACS.Servers, c.Auth.TACACS.UserRoles, c.Auth.TACACS.GroupRoles)
	}
	if c.Auth.OIDC != nil {
		b.WriteString("        oidc {\n")
		names := make([]string, 0, len(c.Auth.OIDC.Providers))
		for name := range c.Auth.OIDC.Providers {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			p := c.Auth.OIDC.Providers[name]
			if p == nil {
				continue
			}
			fmt.Fprintf(b, "            provider %s {\n                issuer %s;\n", name, p.Issuer)
			if p.ClientID != "" {
				fmt.Fprintf(b, "                client-id %s;\n", p.ClientID)
			}
			if p.JWKSURL != "" {
				fmt.Fprintf(b, "                jwks-url %s;\n", p.JWKSURL)
			}
			if p.UsernameClaim != "" {
				fmt.Fprintf(b, "                username-claim %s;\n", p.UsernameClaim)
			}
			if p.GroupsClaim != "" {
				fmt.Fprintf(b, "                groups-claim %s;\n", p.GroupsClaim)
			}
			writeMap := func(label string, m map[string]string) {
				keys := make([]string, 0, len(m))
				for k := range m {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				for _, k := range keys {
					fmt.Fprintf(b, "                %s %s role %s;\n", label, k, m[k])
				}
			}
			writeMap("user-role", p.UserRoles)
			writeMap("group-role", p.GroupRoles)
			b.WriteString("            }\n")
		}
		b.WriteString("        }\n")
	}
	if c.Auth.MTLS != nil {
		b.WriteString("        mtls {\n")
		if c.Auth.MTLS.CAFile != "" {
			fmt.Fprintf(b, "            ca %s;\n", c.Auth.MTLS.CAFile)
		}
		if c.Auth.MTLS.CRLFile != "" {
			fmt.Fprintf(b, "            crl %s;\n", c.Auth.MTLS.CRLFile)
		}
		writeMap := func(label string, m map[string]string) {
			keys := make([]string, 0, len(m))
			for k := range m {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				fmt.Fprintf(b, "            %s %s role %s;\n", label, k, m[k])
			}
		}
		writeMap("user-role", c.Auth.MTLS.UserRoles)
		writeMap("group-role", c.Auth.MTLS.GroupRoles)
		b.WriteString("        }\n")
	}
	names := make([]string, 0, len(c.Auth.APITokens))
	for name := range c.Auth.APITokens {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		t := c.Auth.APITokens[name]
		if t == nil {
			continue
		}
		fmt.Fprintf(b, "        api-token %s {\n            token ********;\n            role %s;\n", name, t.Role)
		for _, s := range t.Scopes {
			fmt.Fprintf(b, "            scope %s;\n", s)
		}
		if t.ExpiresAt != "" {
			fmt.Fprintf(b, "            expires-at %s;\n", t.ExpiresAt)
		}
		if t.Revoked {
			b.WriteString("            revoked;\n")
		}
		b.WriteString("        }\n")
	}
	b.WriteString("    }\n")
}

func (c Config) cloneAuth() *AuthConfig {
	if c.Auth == nil {
		return nil
	}
	a := &AuthConfig{}
	if c.Auth.RADIUS != nil {
		r := *c.Auth.RADIUS
		r.Servers = append([]AuthServer(nil), c.Auth.RADIUS.Servers...)
		r.UserRoles = copyStringMap(c.Auth.RADIUS.UserRoles)
		r.GroupRoles = copyStringMap(c.Auth.RADIUS.GroupRoles)
		a.RADIUS = &r
	}
	if c.Auth.TACACS != nil {
		r := *c.Auth.TACACS
		r.Servers = append([]AuthServer(nil), c.Auth.TACACS.Servers...)
		r.UserRoles = copyStringMap(c.Auth.TACACS.UserRoles)
		r.GroupRoles = copyStringMap(c.Auth.TACACS.GroupRoles)
		a.TACACS = &r
	}
	if c.Auth.OIDC != nil {
		o := &OIDCAuth{Providers: map[string]*OIDCProvider{}}
		for name, p := range c.Auth.OIDC.Providers {
			if p != nil {
				cp := *p
				cp.UserRoles = copyStringMap(p.UserRoles)
				cp.GroupRoles = copyStringMap(p.GroupRoles)
				o.Providers[name] = &cp
			}
		}
		a.OIDC = o
	}
	if c.Auth.MTLS != nil {
		m := *c.Auth.MTLS
		m.UserRoles = copyStringMap(c.Auth.MTLS.UserRoles)
		m.GroupRoles = copyStringMap(c.Auth.MTLS.GroupRoles)
		a.MTLS = &m
	}
	if c.Auth.APITokens != nil {
		a.APITokens = map[string]*APIToken{}
		for name, t := range c.Auth.APITokens {
			if t != nil {
				cp := *t
				cp.Scopes = append([]string(nil), t.Scopes...)
				a.APITokens[name] = &cp
			}
		}
	}
	return a
}

func copyStringMap(m map[string]string) map[string]string {
	if m == nil {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// ParseAuthExpiry is a helper for callers validating API token expiry.
func ParseAuthExpiry(s string) (time.Time, error) {
	if strings.TrimSpace(s) == "" {
		return time.Time{}, nil
	}
	return time.Parse(time.RFC3339, strings.TrimSpace(s))
}

// FormatAuthServerPort returns a host:port string for a server.
func (s AuthServer) Address(defaultPort int) string {
	port := s.Port
	if port == 0 {
		port = defaultPort
	}
	return s.Host + ":" + strconv.Itoa(port)
}
