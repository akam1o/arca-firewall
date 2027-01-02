package restapi

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/akam1o/arca-firewall/internal/auth"
	"github.com/akam1o/arca-firewall/internal/config"
	"github.com/akam1o/arca-firewall/internal/webui"
)

// unreachableEngine fails the test when a request gets past authentication.
type unreachableEngine struct {
	t *testing.T
	fakeEngine
}

func (e *unreachableEngine) reached(what string) { e.t.Errorf("engine reached: %s", what) }

func (e *unreachableEngine) RESTConfig(string, bool) (ConfigResponse, error) {
	e.reached("RESTConfig")
	return ConfigResponse{}, nil
}
func (e *unreachableEngine) RESTValidate(string, config.Config) (ValidateResult, error) {
	e.reached("RESTValidate")
	return ValidateResult{}, nil
}
func (e *unreachableEngine) RESTApply(string, config.Config, string) (ApplyResult, error) {
	e.reached("RESTApply")
	return ApplyResult{}, nil
}
func (e *unreachableEngine) RESTPartialApply(string, string, func(*config.Config) error, string) (ApplyResult, error) {
	e.reached("RESTPartialApply")
	return ApplyResult{}, nil
}
func (e *unreachableEngine) RESTZoneGet(string, string) (bool, string, int, error) {
	e.reached("RESTZoneGet")
	return false, "", 0, nil
}
func (e *unreachableEngine) RESTPolicyGet(string, string, string, string) (*config.Policy, bool, string, int, error) {
	e.reached("RESTPolicyGet")
	return nil, false, "", 0, nil
}
func (e *unreachableEngine) WebSnapshot(string) (webui.Snapshot, error) {
	e.reached("WebSnapshot")
	return webui.Snapshot{}, nil
}

const validConfigBody = `{"config":{"hostname":"fw1","zones":["trust"],"interfaces":{"eth1":"trust"}},"comment":"change"}`

var restRoutes = []struct{ method, path, body string }{
	{"GET", "/api/v1/health", ""},
	{"GET", "/api/v1/status", ""},
	{"GET", "/api/v1/config", ""},
	{"PUT", "/api/v1/config", validConfigBody},
	{"POST", "/api/v1/validate", validConfigBody},
	{"GET", "/api/v1/config/zones/trust", ""},
	{"PUT", "/api/v1/config/zones/dmz", `{}`},
	{"DELETE", "/api/v1/config/zones/trust", ""},
	{"GET", "/api/v1/config/policies/trust/untrust/allow-web", ""},
	{"PUT", "/api/v1/config/policies/trust/untrust/allow-web", `{"protocol":"tcp","destination_port":443,"action":"permit"}`},
	{"DELETE", "/api/v1/config/policies/trust/untrust/allow-web", ""},
	{"GET", "/api/v1/sessions", ""},
	{"GET", "/api/v1/policies", ""},
	{"GET", "/api/v1/nat", ""},
	{"GET", "/api/v1/zones", ""},
	{"GET", "/api/v1/network", ""},
	{"GET", "/api/v1/system", ""},
	{"GET", "/api/v1/audit", ""},
}

func restRequest(t *testing.T, client *http.Client, method, u, authorization, body string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, u, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func basicAuth(user, pass string) string {
	req, _ := http.NewRequest("GET", "/", nil)
	req.SetBasicAuth(user, pass)
	return req.Header.Get("Authorization")
}

func tokenService(tokens map[string]*config.APIToken) *auth.Service {
	cfg := config.NewDefault()
	cfg.Auth = &config.AuthConfig{APITokens: tokens}
	return auth.NewService(func() config.Config { return cfg })
}

func TestRequestsWithoutValidCredentialsNeverReachEngine(t *testing.T) {
	for name, authorization := range map[string]string{
		"no credentials":       "",
		"wrong password":       basicAuth("admin", "wrong"),
		"unknown user":         basicAuth("nobody", "pw"),
		"empty user":           basicAuth("", "pw"),
		"empty password":       basicAuth("admin", ""),
		"stored hash as input": basicAuth("hashed", "sha256:5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"),
		"wrong bearer token":   "Bearer not-the-token",
		"password as bearer":   "Bearer pw",
		"unsupported scheme":   "Digest username=\"admin\"",
		"malformed basic":      "Basic !!!not-base64!!!",
	} {
		t.Run(name, func(t *testing.T) {
			eng := &unreachableEngine{t: t}
			users := map[string]string{"admin": "pw", "hashed": "sha256:5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"}
			srv := NewServer("127.0.0.1:0", "", "", users, eng, log.New(io.Discard, "", 0))
			srv.SetAuthService(tokenService(map[string]*config.APIToken{"ci": {Token: "api-token-secret-123", Role: "admin"}}))
			client, ts := newRESTClient(t, srv)
			defer ts.Close()
			unauthorized := 0
			for _, route := range restRoutes {
				resp := restRequest(t, client, route.method, ts.URL+route.path, authorization, route.body)
				var body map[string]any
				_ = json.NewDecoder(resp.Body).Decode(&body)
				resp.Body.Close()
				switch resp.StatusCode {
				case http.StatusUnauthorized:
					unauthorized++
					if !strings.Contains(resp.Header.Get("WWW-Authenticate"), "Basic") || body["error"] != "authentication required" {
						t.Errorf("%s %s: challenge %q body %v", route.method, route.path, resp.Header.Get("WWW-Authenticate"), body)
					}
				case http.StatusTooManyRequests:
					// Repeated failures are answered by the login throttle.
					if unauthorized < 5 || resp.Header.Get("Retry-After") == "" {
						t.Errorf("%s %s: throttled after %d failures, Retry-After %q", route.method, route.path, unauthorized, resp.Header.Get("Retry-After"))
					}
				default:
					t.Errorf("%s %s: status %d body %v", route.method, route.path, resp.StatusCode, body)
				}
			}
			if unauthorized == 0 {
				t.Fatal("no request was answered with 401")
			}
		})
	}
}

func TestReadScopeTokenCannotChangeConfiguration(t *testing.T) {
	base := config.NewDefault()
	base.Zones = []string{"trust", "untrust"}
	base.Interfaces = map[string]string{"eth1": "trust", "eth2": "untrust"}
	base.Policies = []config.Policy{{Name: "allow-web", FromZone: "trust", ToZone: "untrust", Protocol: "tcp", DestinationPort: 80, Action: "permit"}}
	base.Normalize()
	eng := &fakeEngine{
		configResp:   ConfigResponse{Hash: "abc", Revision: 1},
		validateResp: ValidateResult{Valid: true},
		applyResp:    ApplyResult{Changed: true},
		lastConfig:   base,
	}
	srv := NewServer("127.0.0.1:0", "", "", nil, eng, log.New(io.Discard, "", 0))
	srv.SetAuthService(tokenService(map[string]*config.APIToken{
		"reader":    {Token: "read-token-secret-0001", Role: "admin", Scopes: []string{"read"}},
		"validator": {Token: "conf-token-secret-0002", Role: "admin", Scopes: []string{"read", "configure"}},
		"unscoped":  {Token: "role-token-secret-0003", Role: "admin"},
	}))
	client, ts := newRESTClient(t, srv)
	defer ts.Close()

	changes := 0
	for _, route := range restRoutes {
		resp := restRequest(t, client, route.method, ts.URL+route.path, "Bearer read-token-secret-0001", route.body)
		var body map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&body)
		resp.Body.Close()
		if route.method == "GET" {
			if resp.StatusCode != http.StatusOK {
				t.Errorf("read token GET %s: status %d", route.path, resp.StatusCode)
			}
			continue
		}
		changes++
		if resp.StatusCode != http.StatusForbidden || body["error"] != "permission denied: token scope does not allow configuration changes" {
			t.Errorf("read token %s %s: status %d body %v", route.method, route.path, resp.StatusCode, body)
		}
	}
	eng.mu.Lock()
	applyCalls, validateCalls, audit := eng.applyCalls, eng.validateCalls, strings.Join(eng.audit, "\n")
	eng.mu.Unlock()
	if applyCalls != 0 || validateCalls != 0 {
		t.Fatalf("read token reached the engine: apply=%d validate=%d", applyCalls, validateCalls)
	}
	if changes != 6 || strings.Count(audit, "token:reader:rest-") != changes || !strings.Contains(audit, "token:reader:rest-delete:/api/v1/config/zones/trust") {
		t.Fatalf("%d denied changes, audit:\n%s", changes, audit)
	}

	// Tokens whose scope covers the request are passed to the engine.
	resp := restRequest(t, client, "POST", ts.URL+"/api/v1/validate", "Bearer conf-token-secret-0002", validConfigBody)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || eng.validateCalls != 1 || eng.lastAuthor != "token:validator" {
		t.Fatalf("configure token validate: status %d calls %d author %q", resp.StatusCode, eng.validateCalls, eng.lastAuthor)
	}
	resp = restRequest(t, client, "PUT", ts.URL+"/api/v1/config", "Bearer role-token-secret-0003", validConfigBody)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || eng.applyCalls != 1 || eng.lastAuthor != "token:unscoped" {
		t.Fatalf("unscoped token apply: status %d calls %d author %q", resp.StatusCode, eng.applyCalls, eng.lastAuthor)
	}
}

func TestRequestBodyLimit(t *testing.T) {
	eng := &fakeEngine{validateResp: ValidateResult{Valid: true}, applyResp: ApplyResult{Changed: true}}
	srv := NewServer("127.0.0.1:0", "", "", map[string]string{"admin": "pw"}, eng, log.New(io.Discard, "", 0))
	client, ts := newRESTClient(t, srv)
	defer ts.Close()
	const limit = 8 << 20
	pad := func(size int) string {
		return validConfigBody + strings.Repeat(" ", size-len(validConfigBody))
	}
	for _, route := range restRoutes {
		if route.body == "" {
			continue
		}
		resp := doReq(t, client, route.method, ts.URL+route.path, "admin", "pw", pad(limit+1))
		var body map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusRequestEntityTooLarge || body["error"] != "request body exceeds 8 MiB" {
			t.Errorf("%s %s over the limit: status %d body %v", route.method, route.path, resp.StatusCode, body)
		}
	}
	if eng.applyCalls != 0 || eng.validateCalls != 0 {
		t.Fatalf("oversized body reached the engine: apply=%d validate=%d", eng.applyCalls, eng.validateCalls)
	}
	resp := doReq(t, client, "PUT", ts.URL+"/api/v1/config", "admin", "pw", pad(limit))
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || eng.applyCalls != 1 || eng.lastConfig.Hostname != "fw1" {
		t.Fatalf("body at the limit: status %d apply=%d", resp.StatusCode, eng.applyCalls)
	}
}

func TestLoginThrottleAndResponseHeaders(t *testing.T) {
	eng := &fakeEngine{}
	hash, err := webui.HashPassword("pw")
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer("127.0.0.1:0", "", "", map[string]string{"admin": hash}, eng, log.New(io.Discard, "", 0))
	srv.SetAuthService(tokenService(map[string]*config.APIToken{"ci": {Token: "api-token-secret-123", Role: "admin"}}))
	client, ts := newRESTClient(t, srv)
	defer ts.Close()
	check := func(name string, resp *http.Response, status int) {
		t.Helper()
		resp.Body.Close()
		if resp.StatusCode != status {
			t.Fatalf("%s: status %d, want %d", name, resp.StatusCode, status)
		}
		if resp.Header.Get("X-Content-Type-Options") != "nosniff" || resp.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: headers %v", name, resp.Header)
		}
		if len(resp.Cookies()) != 0 {
			t.Fatalf("%s: cookies %v", name, resp.Cookies())
		}
	}
	check("bcrypt login", doReq(t, client, "GET", ts.URL+"/api/v1/health", "admin", "pw", ""), http.StatusOK)
	check("token login", restRequest(t, client, "GET", ts.URL+"/api/v1/health", "Bearer api-token-secret-123", ""), http.StatusOK)
	check("unknown path", doReq(t, client, "GET", ts.URL+"/api/v2/health", "admin", "pw", ""), http.StatusNotFound)
	check("no credentials", restRequest(t, client, "GET", ts.URL+"/api/v1/health", "", ""), http.StatusUnauthorized)

	// Wrong tokens and wrong passwords from one source share a counter.
	for i := 0; i < 2; i++ {
		check("wrong token", restRequest(t, client, "GET", ts.URL+"/api/v1/health", "Bearer wrong", ""), http.StatusUnauthorized)
	}
	for i := 0; i < 3; i++ {
		check("wrong password", doReq(t, client, "GET", ts.URL+"/api/v1/health", "other", "wrong", ""), http.StatusUnauthorized)
	}
	resp := restRequest(t, client, "GET", ts.URL+"/api/v1/health", "Bearer api-token-secret-123", "")
	if resp.Header.Get("Retry-After") != "30" || resp.Header.Get("WWW-Authenticate") != "" {
		t.Fatalf("throttled token: Retry-After %q", resp.Header.Get("Retry-After"))
	}
	check("valid token while locked out", resp, http.StatusTooManyRequests)
	resp = doReq(t, client, "PUT", ts.URL+"/api/v1/config", "admin", "pw", validConfigBody)
	if resp.Header.Get("Retry-After") != "30" {
		t.Fatalf("throttled password: Retry-After %q", resp.Header.Get("Retry-After"))
	}
	check("valid password while locked out", resp, http.StatusTooManyRequests)
	eng.mu.Lock()
	applyCalls, audit := eng.applyCalls, strings.Join(eng.audit, "\n")
	eng.mu.Unlock()
	if applyCalls != 0 {
		t.Fatal("locked-out request reached the engine")
	}
	if !strings.Contains(audit, "other:rest-login:source 127.0.0.1 locked out for 30s") {
		t.Fatalf("lockout not audited: %q", audit)
	}
}

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newTestCA(t *testing.T, cn string) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCA{cert: cert, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func (ca *testCA) clientCert(t *testing.T, cn string, serial int64) *tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func (ca *testCA) crl(t *testing.T, revoked ...int64) []byte {
	t.Helper()
	tmpl := &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: time.Now().Add(-time.Minute), NextUpdate: time.Now().Add(time.Hour)}
	for _, serial := range revoked {
		tmpl.RevokedCertificateEntries = append(tmpl.RevokedCertificateEntries, x509.RevocationListEntry{SerialNumber: big.NewInt(serial), RevocationTime: time.Now().Add(-time.Minute)})
	}
	der, err := x509.CreateRevocationList(rand.Reader, tmpl, ca.cert, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der})
}

func TestRESTClientCertificateAuthentication(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "rest.pem"), filepath.Join(dir, "rest.key")
	writeServerCert(t, certPath, keyPath, "rest", 1)
	ca := newTestCA(t, "client-ca")
	otherCA := newTestCA(t, "other-ca")
	caFile, crlFile := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "crl.pem")
	if err := os.WriteFile(caFile, ca.pem, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(crlFile, ca.crl(t, 200), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := config.NewDefault()
	cfg.Auth = &config.AuthConfig{MTLS: &config.MTLSAuth{CAFile: caFile, CRLFile: crlFile}}

	for name, users := range map[string]map[string]string{"with local users": {"admin": "pw"}, "certificates only": nil} {
		t.Run(name, func(t *testing.T) {
			eng := &fakeEngine{configResp: ConfigResponse{Hash: "abc", Revision: 1}}
			srv := NewServer("127.0.0.1:0", certPath, keyPath, users, eng, log.New(io.Discard, "", 0))
			srv.SetAuthService(auth.NewService(func() config.Config { return cfg }))
			if err := srv.Start(); err != nil {
				t.Fatal(err)
			}
			defer srv.Close()
			get := func(cert *tls.Certificate, authorization string) (*http.Response, error) {
				tlsCfg := &tls.Config{InsecureSkipVerify: true}
				if cert != nil {
					// Present the certificate even when the server does not list its CA.
					tlsCfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return cert, nil }
				}
				client := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsCfg}, Timeout: 10 * time.Second}
				defer client.CloseIdleConnections()
				req, err := http.NewRequest("GET", "https://"+srv.Addr()+"/api/v1/config", nil)
				if err != nil {
					t.Fatal(err)
				}
				if authorization != "" {
					req.Header.Set("Authorization", authorization)
				}
				return client.Do(req)
			}
			status := func(what string, cert *tls.Certificate, authorization string, want int) {
				t.Helper()
				resp, err := get(cert, authorization)
				if err != nil {
					t.Fatalf("%s: %v", what, err)
				}
				resp.Body.Close()
				if resp.StatusCode != want {
					t.Fatalf("%s: status %d, want %d", what, resp.StatusCode, want)
				}
			}

			status("valid client certificate", ca.clientCert(t, "alice", 100), "", http.StatusOK)
			eng.mu.Lock()
			author := eng.lastAuthor
			eng.lastAuthor = ""
			eng.mu.Unlock()
			if author != "alice" {
				t.Fatalf("request ran as %q, want the certificate's common name", author)
			}

			if resp, err := get(otherCA.clientCert(t, "alice", 100), ""); err == nil {
				resp.Body.Close()
				t.Fatalf("certificate from another CA: status %d", resp.StatusCode)
			} else if !strings.Contains(err.Error(), "tls:") {
				t.Fatalf("certificate from another CA: unexpected error %v", err)
			}

			revoked := ca.clientCert(t, "alice", 200)
			status("revoked client certificate", revoked, "", http.StatusUnauthorized)
			status("revoked client certificate with a guessed password", revoked, basicAuth("alice", "pw"), http.StatusUnauthorized)
			status("no client certificate", nil, "", http.StatusUnauthorized)
			eng.mu.Lock()
			author = eng.lastAuthor
			eng.mu.Unlock()
			if author != "" {
				t.Fatalf("rejected request reached the engine as %q", author)
			}
		})
	}
}
