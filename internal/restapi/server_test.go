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
	lastExpected  string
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
func (f *fakeEngine) RESTPartialApply(author, expectedHash string, mutate func(*config.Config) error, comment string) (ApplyResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.applyCalls++
	f.lastAuthor = author
	f.lastComment = comment
	f.lastExpected = expectedHash
	if f.err != nil {
		return ApplyResult{}, f.err
	}
	cfg := f.lastConfig.Clone()
	if mutate != nil {
		if err := mutate(&cfg); err != nil {
			return ApplyResult{}, err
		}
	}
	f.lastConfig = cfg
	return f.applyResp, nil
}
func (f *fakeEngine) RESTZoneGet(author, name string) (bool, string, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, z := range f.lastConfig.Zones {
		if z == name {
			return true, f.configResp.Hash, f.configResp.Revision, nil
		}
	}
	return false, f.configResp.Hash, f.configResp.Revision, nil
}
func (f *fakeEngine) RESTPolicyGet(author, from, to, name string) (*config.Policy, bool, string, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := from + "/" + to + "/" + name
	for _, p := range f.lastConfig.Policies {
		if p.Key() == key {
			cp := p
			return &cp, true, f.configResp.Hash, f.configResp.Revision, nil
		}
	}
	return nil, false, f.configResp.Hash, f.configResp.Revision, nil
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

func TestRESTIndividualZoneAndPolicyEndpoints(t *testing.T) {
	base := config.NewDefault()
	base.Zones = []string{"trust", "untrust"}
	base.Interfaces = map[string]string{"eth1": "trust", "eth2": "untrust"}
	base.Policies = []config.Policy{{Name: "allow-web", FromZone: "trust", ToZone: "untrust", Protocol: "tcp", DestinationPort: 80, Action: "permit"}}
	base.Normalize()
	eng := &fakeEngine{
		configResp: ConfigResponse{Hash: "hash-1", Revision: 1},
		applyResp:  ApplyResult{Changed: true, Hash: "hash-2", Revision: 2, Message: "configuration applied"},
		lastConfig: base,
	}
	srv := NewServer("127.0.0.1:0", "", "", map[string]string{"admin": "pw"}, eng, log.New(io.Discard, "", 0))
	client, ts := newRESTClient(t, srv)
	defer ts.Close()

	resp := doReq(t, client, "PUT", ts.URL+"/api/v1/config/zones/dmz", "admin", "pw", `{"comment":"add dmz","expected_hash":"hash-1"}`)
	var applied ApplyResult
	_ = json.NewDecoder(resp.Body).Decode(&applied)
	resp.Body.Close()
	if resp.StatusCode != 200 || !applied.Changed || eng.lastExpected != "hash-1" || eng.lastComment != "add dmz" {
		t.Fatalf("put zone: %d %+v expected=%q comment=%q", resp.StatusCode, applied, eng.lastExpected, eng.lastComment)
	}
	foundZone := false
	for _, z := range eng.lastConfig.Zones {
		if z == "dmz" {
			foundZone = true
		}
	}
	if !foundZone {
		t.Fatalf("zone not added: %v", eng.lastConfig.Zones)
	}
	resp = doReq(t, client, "GET", ts.URL+"/api/v1/config/zones/dmz", "admin", "pw", "")
	var zr map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&zr)
	resp.Body.Close()
	if resp.StatusCode != 200 || zr["exists"] != true {
		t.Fatalf("get zone: %d %v", resp.StatusCode, zr)
	}
	// Policy PUT with fields; action defaults to permit.
	policyBody := `{"protocol":"tcp","destination_port":443,"source_address":"192.0.2.0/24","action":"permit","inspect":true,"comment":"add policy"}`
	resp = doReq(t, client, "PUT", ts.URL+"/api/v1/config/policies/trust/dmz/allow-dmz", "admin", "pw", policyBody)
	_ = json.NewDecoder(resp.Body).Decode(&applied)
	resp.Body.Close()
	if resp.StatusCode != 200 || !applied.Changed || eng.lastComment != "add policy" {
		t.Fatalf("put policy: %d %+v", resp.StatusCode, applied)
	}
	foundPolicy := false
	for _, p := range eng.lastConfig.Policies {
		if p.Key() == "trust/dmz/allow-dmz" && p.DestinationPort == 443 && p.SourceAddress == "192.0.2.0/24" && p.Inspect {
			foundPolicy = true
		}
	}
	if !foundPolicy {
		t.Fatalf("policy not added correctly: %+v", eng.lastConfig.Policies)
	}
	resp = doReq(t, client, "GET", ts.URL+"/api/v1/config/policies/trust/dmz/allow-dmz", "admin", "pw", "")
	var pr map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&pr)
	resp.Body.Close()
	if resp.StatusCode != 200 || pr["exists"] != true {
		t.Fatalf("get policy: %d %v", resp.StatusCode, pr)
	}
	// Conflict error maps to HTTP 409.
	eng.err = fmt.Errorf("configuration conflict: expected hash stale, current hash hash-2")
	resp = doReq(t, client, "PUT", ts.URL+"/api/v1/config/zones/other", "admin", "pw", `{"expected_hash":"stale"}`)
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("conflict status = %d, want 409", resp.StatusCode)
	}
	eng.err = nil
	// Delete policy and zone endpoints.
	resp = doReq(t, client, "DELETE", ts.URL+"/api/v1/config/policies/trust/dmz/allow-dmz", "admin", "pw", `{"comment":"del policy"}`)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("delete policy status %d", resp.StatusCode)
	}
	for _, p := range eng.lastConfig.Policies {
		if p.Key() == "trust/dmz/allow-dmz" {
			t.Fatalf("policy not deleted: %+v", eng.lastConfig.Policies)
		}
	}
	resp = doReq(t, client, "DELETE", ts.URL+"/api/v1/config/zones/dmz", "admin", "pw", "")
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("delete zone status %d", resp.StatusCode)
	}
	for _, z := range eng.lastConfig.Zones {
		if z == "dmz" {
			t.Fatalf("zone not deleted: %v", eng.lastConfig.Zones)
		}
	}
}
