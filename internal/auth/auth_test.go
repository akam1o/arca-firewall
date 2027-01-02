package auth

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/akam1o/arca-firewall/internal/config"
)

func testConfig() config.Config {
	c := config.NewDefault()
	c.RBAC = &config.RBACConfig{Enabled: true, DefaultRole: "read-only", Users: map[string]string{"localadmin": "admin"}}
	return c
}

func mustAtoi(t *testing.T, s string) int {
	t.Helper()
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			t.Fatalf("bad port %q", s)
		}
		n = n*10 + int(c-'0')
	}
	return n
}

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// oidcTestIssuer is an identity provider serving a JWKS and, optionally, a
// discovery document on a loopback http listener.
type oidcTestIssuer struct {
	url       string
	key       *rsa.PrivateKey
	jwksHits  atomic.Int32
	discovery func(issuer string) map[string]any
	jwks      http.HandlerFunc
}

func newOIDCTestIssuer(t *testing.T) *oidcTestIssuer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	iss := &oidcTestIssuer{key: key}
	mux := http.NewServeMux()
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		iss.jwksHits.Add(1)
		if iss.jwks != nil {
			iss.jwks(w, r)
			return
		}
		pub := &key.PublicKey
		n := b64u(pub.N.Bytes())
		e := b64u(big.NewInt(int64(pub.E)).Bytes())
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{{"kty": "RSA", "kid": "k1", "alg": "RS256", "n": n, "e": e}}})
	})
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		if iss.discovery == nil {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(iss.discovery(iss.url))
	})
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	iss.url = ts.URL
	return iss
}

func (iss *oidcTestIssuer) sign(t *testing.T, claims map[string]any) string {
	t.Helper()
	head, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT", "kid": "k1"})
	payload, _ := json.Marshal(claims)
	signing := b64u(head) + "." + b64u(payload)
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, iss.key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return signing + "." + b64u(sig)
}

func (iss *oidcTestIssuer) service(p config.OIDCProvider) *Service {
	cfg := testConfig()
	p.Issuer = iss.url
	if p.UsernameClaim == "" {
		p.UsernameClaim = "preferred_username"
	}
	p.GroupRoles = map[string]string{"netops": "operator"}
	cfg.Auth = &config.AuthConfig{OIDC: &config.OIDCAuth{Providers: map[string]*config.OIDCProvider{"corp": &p}}}
	return NewService(func() config.Config { return cfg })
}

func TestOIDCBearerClaimValidation(t *testing.T) {
	iss := newOIDCTestIssuer(t)
	svc := iss.service(config.OIDCProvider{ClientID: "arca-fw", JWKSURL: iss.url + "/jwks", GroupsClaim: "groups"})
	now := time.Now()
	claims := func(edit func(map[string]any)) map[string]any {
		c := map[string]any{
			"iss": iss.url, "aud": "arca-fw", "exp": now.Add(time.Hour).Unix(),
			"preferred_username": "carol", "groups": []string{"netops"},
		}
		if edit != nil {
			edit(c)
		}
		return c
	}
	accepted := []struct {
		name string
		edit func(map[string]any)
	}{
		{"valid", nil},
		{"audience list containing the client id", func(c map[string]any) { c["aud"] = []string{"other", "arca-fw"} }},
		{"nbf and iat within the clock skew", func(c map[string]any) {
			c["nbf"] = now.Add(30 * time.Second).Unix()
			c["iat"] = now.Add(30 * time.Second).Unix()
		}},
		{"nbf and iat in the past", func(c map[string]any) {
			c["nbf"] = now.Add(-time.Minute).Unix()
			c["iat"] = now.Add(-time.Minute).Unix()
		}},
	}
	for _, tc := range accepted {
		t.Run(tc.name, func(t *testing.T) {
			id, err := svc.AuthenticateBearer(iss.sign(t, claims(tc.edit)))
			if err != nil {
				t.Fatalf("oidc auth: %v", err)
			}
			if id.User != "carol" || id.Role != "operator" || id.Provider != "oidc:corp" {
				t.Fatalf("unexpected oidc identity: %+v", id)
			}
		})
	}
	rejected := []struct {
		name    string
		edit    func(map[string]any)
		wantErr string
	}{
		{"no exp", func(c map[string]any) { delete(c, "exp") }, "no exp claim"},
		{"exp is not a number", func(c map[string]any) { c["exp"] = "never" }, "invalid exp claim"},
		{"expired", func(c map[string]any) { c["exp"] = now.Add(-time.Hour).Unix() }, "expired"},
		{"expired one second ago", func(c map[string]any) { c["exp"] = now.Add(-time.Second).Unix() }, "expired"},
		{"wrong audience", func(c map[string]any) { c["aud"] = "other" }, "audience mismatch"},
		{"no audience", func(c map[string]any) { delete(c, "aud") }, "audience mismatch"},
		{"audience list without the client id", func(c map[string]any) { c["aud"] = []string{"other", "another"} }, "audience mismatch"},
		{"client id inside a longer audience string", func(c map[string]any) { c["aud"] = "other arca-fw" }, "audience mismatch"},
		{"not yet valid", func(c map[string]any) { c["nbf"] = now.Add(10 * time.Minute).Unix() }, "not yet valid"},
		{"nbf is not a number", func(c map[string]any) { c["nbf"] = "soon" }, "invalid nbf claim"},
		{"issued in the future", func(c map[string]any) { c["iat"] = now.Add(10 * time.Minute).Unix() }, "issued in the future"},
		{"wrong issuer", func(c map[string]any) { c["iss"] = "https://idp.example.com" }, "issuer mismatch"},
	}
	for _, tc := range rejected {
		t.Run(tc.name, func(t *testing.T) {
			id, err := svc.AuthenticateBearer(iss.sign(t, claims(tc.edit)))
			if err == nil {
				t.Fatalf("token accepted: %+v", id)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want it to contain %q", err, tc.wantErr)
			}
		})
	}
	t.Run("signed by another key", func(t *testing.T) {
		other := newOIDCTestIssuer(t)
		if id, err := svc.AuthenticateBearer(other.sign(t, claims(nil))); err == nil {
			t.Fatalf("token accepted: %+v", id)
		}
	})
	t.Run("provider without client id", func(t *testing.T) {
		svc := iss.service(config.OIDCProvider{JWKSURL: iss.url + "/jwks"})
		id, err := svc.AuthenticateBearer(iss.sign(t, claims(func(c map[string]any) { delete(c, "aud") })))
		if err == nil {
			t.Fatalf("token accepted without an audience check: %+v", id)
		}
	})
}

func TestOIDCKeysAreFetchedOnlyFromTrustedURLs(t *testing.T) {
	token := func(iss *oidcTestIssuer) string {
		return iss.sign(t, map[string]any{
			"iss": iss.url, "aud": "arca-fw", "exp": time.Now().Add(time.Hour).Unix(), "preferred_username": "carol",
		})
	}
	t.Run("discovered jwks_uri on loopback", func(t *testing.T) {
		iss := newOIDCTestIssuer(t)
		iss.discovery = func(issuer string) map[string]any {
			return map[string]any{"issuer": issuer, "jwks_uri": issuer + "/jwks"}
		}
		svc := iss.service(config.OIDCProvider{ClientID: "arca-fw"})
		if _, err := svc.AuthenticateBearer(token(iss)); err != nil {
			t.Fatalf("oidc auth through discovery: %v", err)
		}
	})
	t.Run("discovered jwks_uri over http on another host", func(t *testing.T) {
		iss := newOIDCTestIssuer(t)
		iss.discovery = func(issuer string) map[string]any {
			return map[string]any{"issuer": issuer, "jwks_uri": "http://192.0.2.1/jwks"}
		}
		svc := iss.service(config.OIDCProvider{ClientID: "arca-fw"})
		_, err := svc.AuthenticateBearer(token(iss))
		if err == nil || !strings.Contains(err.Error(), "use https") {
			t.Fatalf("http jwks_uri on a non-loopback host was not refused: %v", err)
		}
	})
	t.Run("discovery document for another issuer", func(t *testing.T) {
		iss := newOIDCTestIssuer(t)
		iss.discovery = func(issuer string) map[string]any {
			return map[string]any{"issuer": "https://idp.example.com", "jwks_uri": issuer + "/jwks"}
		}
		svc := iss.service(config.OIDCProvider{ClientID: "arca-fw"})
		_, err := svc.AuthenticateBearer(token(iss))
		if err == nil || !strings.Contains(err.Error(), "another issuer") {
			t.Fatalf("discovery document for another issuer was not refused: %v", err)
		}
		if iss.jwksHits.Load() != 0 {
			t.Fatal("keys were fetched from a mismatched discovery document")
		}
	})
	t.Run("jwks redirect to http on another host", func(t *testing.T) {
		iss := newOIDCTestIssuer(t)
		iss.jwks = func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://192.0.2.1/jwks", http.StatusFound)
		}
		svc := iss.service(config.OIDCProvider{ClientID: "arca-fw", JWKSURL: iss.url + "/jwks"})
		_, err := svc.AuthenticateBearer(token(iss))
		if err == nil || !strings.Contains(err.Error(), "use https") {
			t.Fatalf("redirect to http on a non-loopback host was not refused: %v", err)
		}
	})
	t.Run("configured http issuer on another host", func(t *testing.T) {
		iss := newOIDCTestIssuer(t)
		cfg := testConfig()
		cfg.Auth = &config.AuthConfig{OIDC: &config.OIDCAuth{Providers: map[string]*config.OIDCProvider{
			"corp": {Issuer: "http://192.0.2.1", ClientID: "arca-fw"},
		}}}
		svc := NewService(func() config.Config { return cfg })
		_, err := svc.AuthenticateBearer(token(iss))
		if err == nil || !strings.Contains(err.Error(), "use https") {
			t.Fatalf("http issuer on a non-loopback host was not refused: %v", err)
		}
	})
}

func TestAPITokenScopesRevocationAndExpiry(t *testing.T) {
	cfg := testConfig()
	tok := &config.APIToken{Token: "ci-token-secret-123", Role: "operator", Scopes: []string{"read", "configure"}, ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}
	cfg.Auth = &config.AuthConfig{APITokens: map[string]*config.APIToken{"ci": tok}}
	svc := NewService(func() config.Config { return cfg })
	id, err := svc.AuthenticateBearer("ci-token-secret-123")
	if err != nil {
		t.Fatal(err)
	}
	if id.User != "token:ci" || id.Role != "operator" || id.Provider != "api-token" {
		t.Fatalf("unexpected token identity: %+v", id)
	}
	if !ScopeAllows(id.Scopes, "show") || !ScopeAllows(id.Scopes, "set") || ScopeAllows(id.Scopes, "commit") {
		t.Fatalf("scope mapping wrong: %+v", id.Scopes)
	}
	if _, err := svc.AuthenticateBearer("wrong-token"); err == nil {
		t.Fatal("wrong token accepted")
	}
	tok.Revoked = true
	if _, err := svc.AuthenticateBearer("ci-token-secret-123"); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("revoked token accepted: %v", err)
	}
	tok.Revoked = false
	tok.ExpiresAt = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	if _, err := svc.AuthenticateBearer("ci-token-secret-123"); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired token accepted: %v", err)
	}
}

func makeTestCAAndClient(t *testing.T) (*x509.Certificate, *rsa.PrivateKey, *x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "arca-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	clientKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	clientTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "dave", OrganizationalUnit: []string{"netops"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	clientDER, err := x509.CreateCertificate(rand.Reader, clientTmpl, caCert, &clientKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	clientCert, err := x509.ParseCertificate(clientDER)
	if err != nil {
		t.Fatal(err)
	}
	return caCert, caKey, clientCert, clientKey
}

func TestMTLSAuthenticationAndCRLRevocation(t *testing.T) {
	caCert, caKey, clientCert, _ := makeTestCAAndClient(t)
	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.pem")
	crlFile := filepath.Join(dir, "ca.crl")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caCert.Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := testConfig()
	cfg.Auth = &config.AuthConfig{MTLS: &config.MTLSAuth{
		CAFile: caFile, GroupRoles: map[string]string{"netops": "operator"},
	}}
	svc := NewService(func() config.Config { return cfg })
	id, err := svc.AuthenticateMTLS(clientCert)
	if err != nil {
		t.Fatalf("mtls auth: %v", err)
	}
	if id.User != "dave" || id.Role != "operator" || id.Provider != "mtls" {
		t.Fatalf("unexpected mtls identity: %+v", id)
	}
	// Revoke client serial via CRL and verify access is rejected.
	crlTmpl := &x509.RevocationList{
		Number:                    big.NewInt(1),
		ThisUpdate:                time.Now().Add(-time.Minute),
		NextUpdate:                time.Now().Add(time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{{SerialNumber: clientCert.SerialNumber, RevocationTime: time.Now().Add(-time.Minute)}},
	}
	crlDER, err := x509.CreateRevocationList(rand.Reader, crlTmpl, caCert, caKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(crlFile, pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: crlDER}), 0600); err != nil {
		t.Fatal(err)
	}
	cfg.Auth.MTLS.CRLFile = crlFile
	if _, err := svc.AuthenticateMTLS(clientCert); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("revoked client certificate accepted: %v", err)
	}
}
