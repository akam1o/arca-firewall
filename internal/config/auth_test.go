package config

import (
	"strings"
	"testing"
)

func TestAuthConfigParseRenderRoundTripAndDelete(t *testing.T) {
	c := NewDefault()
	applyLines(t, &c,
		"set system rbac enabled true",
		"set system rbac default-role read-only",
		"set system rbac user alice role admin",
		"set system auth radius server 192.0.2.10 port 1812 secret radsecret timeout 3",
		"set system auth radius group-role netops role operator",
		"set system auth radius user-role alice role admin",
		"set system auth tacacs server 192.0.2.11 port 49 secret tacsecret timeout 2",
		"set system auth tacacs group-role netops role operator",
		"set system auth tacacs user-role bob role operator",
		"set system auth oidc provider corp issuer https://idp.example.com client-id arca-fw client-secret oidcsecret jwks-url https://idp.example.com/jwks username-claim preferred_username groups-claim groups",
		"set system auth oidc provider corp group-role netops role operator",
		"set system auth oidc provider corp user-role carol role admin",
		"set system auth mtls ca /etc/arca/client-ca.pem crl /etc/arca/client-ca.crl",
		"set system auth mtls group-role netops role operator",
		"set system auth mtls user-role dave role admin",
		"set system auth api-token ci token ci-token-secret-123 role operator scope read scope configure expires-at 2030-01-01T00:00:00Z",
	)
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	a := c.Auth
	if a == nil || a.RADIUS == nil || len(a.RADIUS.Servers) != 1 || a.RADIUS.Servers[0].Host != "192.0.2.10" || a.RADIUS.Servers[0].Port != 1812 || a.RADIUS.GroupRoles["netops"] != "operator" {
		t.Fatalf("radius config: %+v", a)
	}
	if a.TACACS == nil || len(a.TACACS.Servers) != 1 || a.TACACS.UserRoles["bob"] != "operator" {
		t.Fatalf("tacacs config: %+v", a.TACACS)
	}
	p := a.OIDC.Providers["corp"]
	if p == nil || p.Issuer != "https://idp.example.com" || p.ClientID != "arca-fw" || p.ClientSecret != "oidcsecret" || p.GroupRoles["netops"] != "operator" {
		t.Fatalf("oidc config: %+v", p)
	}
	if a.MTLS == nil || a.MTLS.CAFile != "/etc/arca/client-ca.pem" || a.MTLS.CRLFile != "/etc/arca/client-ca.crl" || a.MTLS.UserRoles["dave"] != "admin" {
		t.Fatalf("mtls config: %+v", a.MTLS)
	}
	tok := a.APITokens["ci"]
	if tok == nil || tok.Token != "ci-token-secret-123" || tok.Role != "operator" || strings.Join(tok.Scopes, ",") != "configure,read" || tok.ExpiresAt != "2030-01-01T00:00:00Z" {
		t.Fatalf("api token: %+v", tok)
	}
	human := c.Render()
	for _, secret := range []string{"radsecret", "tacsecret", "oidcsecret", "ci-token-secret-123"} {
		if strings.Contains(human, secret) {
			t.Fatalf("human render leaked %q:\n%s", secret, human)
		}
	}
	set := c.RenderSet()
	for _, want := range []string{
		"set system auth radius server 192.0.2.10 port 1812 secret radsecret timeout 3",
		"set system auth radius group-role netops role operator",
		"set system auth tacacs server 192.0.2.11 port 49 secret tacsecret timeout 2",
		"set system auth oidc provider corp issuer https://idp.example.com",
		"set system auth oidc provider corp group-role netops role operator",
		"set system auth mtls ca /etc/arca/client-ca.pem",
		"set system auth mtls crl /etc/arca/client-ca.crl",
		"set system auth mtls user-role dave role admin",
		"set system auth api-token ci token ci-token-secret-123 role operator scope configure scope read expires-at 2030-01-01T00:00:00Z",
	} {
		if !strings.Contains(set, want) {
			t.Errorf("RenderSet missing %q:\n%s", want, set)
		}
	}
	loaded := NewDefault()
	applyLines(t, &loaded, strings.Split(strings.TrimSpace(set), "\n")...)
	loaded.Normalize()
	if err := loaded.Validate(); err != nil {
		t.Fatalf("round-trip validate: %v\n%s", err, set)
	}
	if loaded.RenderSet() != set {
		t.Fatalf("round-trip changed RenderSet:\noriginal:\n%s\nloaded:\n%s", set, loaded.RenderSet())
	}
	// Clone must deep-copy auth maps/slices.
	cloned := c.Clone()
	cloned.Auth.RADIUS.UserRoles["alice"] = "read-only"
	cloned.Auth.APITokens["ci"].Scopes[0] = "restore"
	if c.Auth.RADIUS.UserRoles["alice"] != "admin" || c.Auth.APITokens["ci"].Scopes[0] != "configure" {
		t.Fatal("Clone shared auth maps/slices")
	}
	// Delete operations.
	applyLines(t, &c,
		"delete system auth radius server 192.0.2.10",
		"delete system auth tacacs user-role bob",
		"delete system auth oidc provider corp group-role netops role",
		"delete system auth mtls crl",
		"set system auth api-token ci revoked",
	)
	if len(c.Auth.RADIUS.Servers) != 0 || c.Auth.TACACS.UserRoles["bob"] != "" || c.Auth.OIDC.Providers["corp"].GroupRoles["netops"] != "" || c.Auth.MTLS.CRLFile != "" || !c.Auth.APITokens["ci"].Revoked {
		t.Fatalf("delete auth failed: %+v", c.Auth)
	}
	applyLines(t, &c, "delete system auth")
	if c.Auth != nil {
		t.Fatalf("delete system auth failed: %+v", c.Auth)
	}
}

func TestAuthConfigValidationFailures(t *testing.T) {
	base := NewDefault()
	applyLines(t, &base,
		"set system auth radius server 192.0.2.10 secret radsecret",
		"set system auth radius group-role netops role operator",
		"set system auth tacacs server 192.0.2.11 secret tacsecret",
		"set system auth oidc provider corp issuer https://idp.example.com client-id arca-fw jwks-url https://idp.example.com/jwks",
		"set system auth mtls ca /etc/arca/ca.pem",
		"set system auth api-token ci token ci-token-secret-123 role operator scope read",
	)
	base.Normalize()
	if err := base.Validate(); err != nil {
		t.Fatalf("base validate: %v", err)
	}
	cases := []struct {
		name string
		edit func(*Config)
	}{
		{"radius bad role", func(c *Config) { c.Auth.RADIUS.GroupRoles["netops"] = "root" }},
		{"radius missing secret", func(c *Config) { c.Auth.RADIUS.Servers[0].Secret = "" }},
		{"tacacs missing secret", func(c *Config) { c.Auth.TACACS.Servers[0].Secret = "" }},
		{"oidc bad issuer", func(c *Config) { c.Auth.OIDC.Providers["corp"].Issuer = "not-a-url" }},
		{"oidc http issuer", func(c *Config) { c.Auth.OIDC.Providers["corp"].Issuer = "http://idp.example.com" }},
		{"oidc http jwks-url", func(c *Config) { c.Auth.OIDC.Providers["corp"].JWKSURL = "http://idp.example.com/jwks" }},
		{"oidc issuer with credentials", func(c *Config) { c.Auth.OIDC.Providers["corp"].Issuer = "https://user:pw@idp.example.com" }},
		{"oidc missing client-id", func(c *Config) { c.Auth.OIDC.Providers["corp"].ClientID = "" }},
		{"mtls missing ca", func(c *Config) { c.Auth.MTLS.CAFile = "" }},
		{"token short", func(c *Config) { c.Auth.APITokens["ci"].Token = "short" }},
		{"token bad role", func(c *Config) { c.Auth.APITokens["ci"].Role = "root" }},
		{"token bad scope", func(c *Config) { c.Auth.APITokens["ci"].Scopes = []string{"bogus"} }},
		{"token bad expiry", func(c *Config) { c.Auth.APITokens["ci"].ExpiresAt = "tomorrow" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := base.Clone()
			tc.edit(&c)
			if err := c.Validate(); err == nil {
				t.Fatal("expected validation failure")
			}
		})
	}
}

func TestOIDCURLRequiresHTTPSExceptLoopback(t *testing.T) {
	for _, raw := range []string{
		"https://idp.example.com",
		"https://idp.example.com/realms/corp",
		"https://192.0.2.1:8443/jwks",
		"http://127.0.0.1:8080",
		"http://[::1]:8080/jwks",
		"http://localhost:8080",
	} {
		if err := ValidateOIDCURL(raw); err != nil {
			t.Errorf("%s rejected: %v", raw, err)
		}
	}
	for _, raw := range []string{
		"http://idp.example.com",
		"http://192.0.2.1/jwks",
		"http://localhost.example.com",
		"http://127.0.0.1.example.com",
		"https://user:pw@idp.example.com",
		"ftp://idp.example.com",
		"idp.example.com",
		"https://",
		"",
	} {
		if err := ValidateOIDCURL(raw); err == nil {
			t.Errorf("%q accepted", raw)
		}
	}
	c := NewDefault()
	applyLines(t, &c, "set system auth oidc provider lab issuer http://127.0.0.1:8080 client-id arca-fw")
	c.Normalize()
	if err := c.Validate(); err != nil {
		t.Fatalf("loopback http issuer rejected: %v", err)
	}
	applyLines(t, &c, "set system auth oidc provider lab issuer http://idp.example.com")
	c.Normalize()
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("http issuer on a non-loopback host accepted: %v", err)
	}
}
