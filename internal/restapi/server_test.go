package restapi

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/akam1o/arca-firewall/internal/auth"
	"github.com/akam1o/arca-firewall/internal/config"
	"github.com/akam1o/arca-firewall/internal/webui"
)

type fakeEngine struct {
	mu            sync.Mutex
	configResp    ConfigResponse
	validateResp  ValidateResult
	applyResp     ApplyResult
	err           error
	lastConfig    config.Config
	lastComment   string
	lastAuthor    string
	lastInclude   bool
	validateCalls int
	applyCalls    int
	audit         []string
	snapshot      webui.Snapshot
}

func (f *fakeEngine) RESTConfig(author string, includeSecrets bool) (ConfigResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastAuthor = author
	f.lastInclude = includeSecrets
	return f.configResp, f.err
}
func (f *fakeEngine) RESTValidate(author string, cfg config.Config) (ValidateResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.validateCalls++
	f.lastAuthor = author
	f.lastConfig = cfg
	return f.validateResp, f.err
}
func (f *fakeEngine) RESTApply(author string, cfg config.Config, comment string) (ApplyResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.applyCalls++
	f.lastAuthor = author
	f.lastConfig = cfg
	f.lastComment = comment
	return f.applyResp, f.err
}
func (f *fakeEngine) WebSnapshot(author string) (webui.Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.snapshot, nil
}
func (f *fakeEngine) RecordAudit(author, action, detail string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.audit = append(f.audit, author+":"+action+":"+detail)
}

func newRESTClient(t *testing.T, srv *Server) (*http.Client, *httptest.Server) {
	t.Helper()
	ts := httptest.NewTLSServer(srv.Handler())
	jar, _ := cookiejar.New(nil)
	client := ts.Client()
	client.Jar = jar
	client.Transport = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	return client, ts
}

func doReq(t *testing.T, client *http.Client, method, u, user, pass, body string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, u, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth(user, pass)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestRESTAPIAuthAndConfigEndpoints(t *testing.T) {
	eng := &fakeEngine{
		configResp:   ConfigResponse{Hash: "abc", Revision: 3, Set: "set zone trust"},
		validateResp: ValidateResult{Valid: true, Changed: true, Diff: "+set zone trust"},
		applyResp:    ApplyResult{Changed: true, Hash: "def", Revision: 4, Message: "configuration applied"},
		snapshot:     webui.Snapshot{System: webui.System{Hostname: "fw"}, Dashboard: webui.Dashboard{Hostname: "fw"}},
	}
	srv := NewServer("127.0.0.1:0", "", "", map[string]string{"admin": "pw"}, eng, log.New(io.Discard, "", 0))
	client, ts := newRESTClient(t, srv)
	defer ts.Close()
	// Auth required.
	resp, err := client.Get(ts.URL + "/api/v1/health")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth status %d", resp.StatusCode)
	}
	resp = doReq(t, client, "GET", ts.URL+"/api/v1/health", "admin", "wrong", "")
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong password status %d", resp.StatusCode)
	}
	resp = doReq(t, client, "GET", ts.URL+"/api/v1/health", "admin", "pw", "")
	var health map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&health)
	resp.Body.Close()
	if resp.StatusCode != 200 || health["status"] != "ok" {
		t.Fatalf("health: %d %v", resp.StatusCode, health)
	}
	resp = doReq(t, client, "GET", ts.URL+"/api/v1/config?include_secrets=true", "admin", "pw", "")
	var cfgResp ConfigResponse
	_ = json.NewDecoder(resp.Body).Decode(&cfgResp)
	resp.Body.Close()
	if resp.StatusCode != 200 || cfgResp.Hash != "abc" || !eng.lastInclude || eng.lastAuthor != "admin" {
		t.Fatalf("get config: %d %+v include=%v", resp.StatusCode, cfgResp, eng.lastInclude)
	}
	resp = doReq(t, client, "GET", ts.URL+"/api/v1/status", "admin", "pw", "")
	var status map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&status)
	resp.Body.Close()
	if resp.StatusCode != 200 || status["config_hash"] != "abc" {
		t.Fatalf("status: %d %v", resp.StatusCode, status)
	}
	// PUT JSON config calls RESTApply with comment and parsed config.
	body := `{"config":{"hostname":"fw1","zones":["trust"],"interfaces":{"eth1":"trust"},"flow":{"session_limit":1000}},"comment":"tf apply"}`
	resp = doReq(t, client, "PUT", ts.URL+"/api/v1/config", "admin", "pw", body)
	var applied ApplyResult
	_ = json.NewDecoder(resp.Body).Decode(&applied)
	resp.Body.Close()
	if resp.StatusCode != 200 || !applied.Changed || eng.applyCalls != 1 || eng.lastComment != "tf apply" || eng.lastConfig.Hostname != "fw1" {
		t.Fatalf("put json: %d %+v calls=%d cfg=%+v", resp.StatusCode, applied, eng.applyCalls, eng.lastConfig)
	}
	// PUT raw config JSON also works.
	resp = doReq(t, client, "PUT", ts.URL+"/api/v1/config", "admin", "pw", `{"hostname":"fw2","zones":["trust"],"interfaces":{"eth1":"trust"}}`)
	resp.Body.Close()
	if resp.StatusCode != 200 || eng.applyCalls != 2 || eng.lastConfig.Hostname != "fw2" {
		t.Fatalf("put raw: %d calls=%d cfg=%+v", resp.StatusCode, eng.applyCalls, eng.lastConfig)
	}
	// PUT set format.
	resp = doReq(t, client, "PUT", ts.URL+"/api/v1/config", "admin", "pw", `{"format":"set","content":"set system hostname fw3\nset zone trust\nset interface eth1 zone trust"}`)
	resp.Body.Close()
	if resp.StatusCode != 200 || eng.applyCalls != 3 || eng.lastConfig.Hostname != "fw3" {
		t.Fatalf("put set: %d calls=%d cfg=%+v", resp.StatusCode, eng.applyCalls, eng.lastConfig)
	}
	// Dry-run calls validate, not apply.
	beforeApply := eng.applyCalls
	resp = doReq(t, client, "PUT", ts.URL+"/api/v1/config?dry_run=true", "admin", "pw", body)
	var val ValidateResult
	_ = json.NewDecoder(resp.Body).Decode(&val)
	resp.Body.Close()
	if resp.StatusCode != 200 || !val.Valid || !val.Changed || eng.applyCalls != beforeApply || eng.validateCalls != 1 {
		t.Fatalf("dry run: %d %+v apply=%d validate=%d", resp.StatusCode, val, eng.applyCalls, eng.validateCalls)
	}
	// Invalid JSON returns 400 without calling engine.
	resp = doReq(t, client, "PUT", ts.URL+"/api/v1/config", "admin", "pw", `{"config":`)
	resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Fatalf("invalid json status %d", resp.StatusCode)
	}
	// Engine permission error maps to 403.
	eng.err = fmt.Errorf("permission denied: denied")
	resp = doReq(t, client, "PUT", ts.URL+"/api/v1/config", "admin", "pw", body)
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("permission error status %d", resp.StatusCode)
	}
	eng.err = nil
	// Validate endpoint returns validation result.
	resp = doReq(t, client, "POST", ts.URL+"/api/v1/validate", "admin", "pw", body)
	var vres ValidateResult
	_ = json.NewDecoder(resp.Body).Decode(&vres)
	resp.Body.Close()
	if resp.StatusCode != 200 || !vres.Valid {
		t.Fatalf("validate: %d %+v", resp.StatusCode, vres)
	}
	// Read monitoring endpoints.
	for _, path := range []string{"/api/v1/sessions", "/api/v1/policies", "/api/v1/nat", "/api/v1/zones", "/api/v1/network", "/api/v1/system", "/api/v1/audit"} {
		resp = doReq(t, client, "GET", ts.URL+path, "admin", "pw", "")
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("%s status %d", path, resp.StatusCode)
		}
	}
}

func TestRESTAPIStartRequiresTLSAndUsers(t *testing.T) {
	eng := &fakeEngine{}
	if err := NewServer("127.0.0.1:0", "", "", map[string]string{"a": "b"}, eng, nil).Start(); err == nil {
		t.Fatal("missing TLS should fail")
	}
	if err := NewServer("127.0.0.1:0", "cert", "key", nil, eng, nil).Start(); err == nil {
		t.Fatal("missing users should fail")
	}
}

func TestRESTAPIBearerTokenScopeAndRevocation(t *testing.T) {
	cfg := config.NewDefault()
	tok := &config.APIToken{Token: "api-token-secret-123", Role: "operator", Scopes: []string{"read"}}
	cfg.Auth = &config.AuthConfig{APITokens: map[string]*config.APIToken{"ci": tok}}
	svc := auth.NewService(func() config.Config { return cfg })
	eng := &fakeEngine{
		configResp: ConfigResponse{Hash: "abc", Revision: 1, Set: "set zone trust"},
		snapshot:   webui.Snapshot{System: webui.System{Hostname: "fw"}, Dashboard: webui.Dashboard{Hostname: "fw"}},
	}
	srv := NewServer("127.0.0.1:0", "", "", nil, eng, log.New(io.Discard, "", 0))
	srv.SetAuthService(svc)
	client, ts := newRESTClient(t, srv)
	defer ts.Close()
	doBearer := func(path, token string) *http.Response {
		req, err := http.NewRequest("GET", ts.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	resp := doBearer("/api/v1/health", "api-token-secret-123")
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("scoped read token status %d", resp.StatusCode)
	}
	// A token without read scope cannot read API endpoints.
	tok.Scopes = []string{"configure"}
	resp = doBearer("/api/v1/health", "api-token-secret-123")
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("configure-only token read status %d", resp.StatusCode)
	}
	tok.Scopes = []string{"read"}
	tok.Revoked = true
	resp = doBearer("/api/v1/health", "api-token-secret-123")
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked token status %d", resp.StatusCode)
	}
}
