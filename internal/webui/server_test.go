package webui

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeEngine struct {
	mu        sync.Mutex
	snap      Snapshot
	lockOwner string
	calls     []string
	audit     []string
	failNext  error
	trace     TraceResult
	traceErr  error
}

func (f *fakeEngine) WebSnapshot(author string) (Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.snap
	s.LockOwner = f.lockOwner
	s.System.LockOwner = f.lockOwner
	return s, nil
}
func (f *fakeEngine) WebLock(owner, author string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "lock:"+owner+":"+author)
	if f.lockOwner != "" && f.lockOwner != owner {
		return fmt.Errorf("configuration is locked by %s", f.lockOwner)
	}
	f.lockOwner = owner
	return nil
}
func (f *fakeEngine) WebUnlock(owner, author string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "unlock:"+owner+":"+author)
	if f.lockOwner == owner {
		f.lockOwner = ""
	}
	return nil
}
func (f *fakeEngine) WebApply(owner, author, content string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "apply:"+content)
	if f.snap.CandidateHash == "" {
		f.snap.CandidateHash = "hash-initial"
	}
	f.snap.CandidateHash = fmt.Sprintf("hash-%d", len(f.calls))
	f.snap.Candidate = f.snap.Candidate + "\n" + content
	f.snap.Diff = "--- committed\n+++ candidate\n+" + content
	return "load complete", nil
}
func (f *fakeEngine) WebCheck(owner, author, expectedHash string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "check:"+author)
	if expectedHash != "" && expectedHash != f.snap.CandidateHash {
		return "", fmt.Errorf("candidate changed since comparison")
	}
	return "configuration check succeeds", nil
}
func (f *fakeEngine) WebCommit(owner, author, action string, minutes int, expectedHash string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, fmt.Sprintf("commit:%s:%s:%d:%s", author, action, minutes, expectedHash))
	if expectedHash == "" || expectedHash != f.snap.CandidateHash {
		return "", fmt.Errorf("candidate changed since comparison")
	}
	if action == "confirmed" {
		f.snap.Pending = &Pending{Minutes: minutes, Deadline: time.Now().Add(time.Duration(minutes) * time.Minute), RemainingSeconds: minutes * 60}
		f.snap.CandidateHash = "hash-confirmed"
		return "commit confirmed applied", nil
	}
	f.snap.Pending = nil
	f.snap.CandidateHash = "hash-committed"
	return "commit complete", nil
}
func (f *fakeEngine) WebTrace(author string, q TraceQuery) (TraceResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "trace:"+q.FromZone+":"+q.ToZone+":"+q.Source+":"+q.Destination)
	if f.traceErr != nil {
		return TraceResult{}, f.traceErr
	}
	res := f.trace
	res.Query = q
	return res, nil
}
func (f *fakeEngine) RecordAudit(author, action, detail string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.audit = append(f.audit, author+":"+action+":"+detail)
}

func testSnapshot(role string, rbac bool) Snapshot {
	sessions := []Session{
		{ID: "s1", Protocol: "tcp", Src: "192.0.2.10", SrcPort: "40000", Dst: "198.51.100.10", DstPort: "443",
			TransSrc: "198.51.100.1", TransSrcPort: "40000", FromZone: "trust", ToZone: "untrust",
			Rule: "trust/untrust/allow-web", Reason: "first-match (1 rules matched)",
			PolicyAction: "permit", PolicyMatch: "protocol tcp destination-port 443",
			NATRule: "snat1", NATKind: "snat", NATMatch: "trust->untrust tcp 443", NATTranslation: "source 198.51.100.1",
			Expires: 120, Packets: 10, Bytes: 1000},
		{ID: "s2", Protocol: "udp", Src: "192.0.2.20", SrcPort: "5353", Dst: "198.51.100.53", DstPort: "53",
			FromZone: "trust", ToZone: "untrust", Rule: "trust/untrust/allow-dns",
			PolicyAction: "deny", Expires: 30, Packets: 1, Bytes: 50},
		{ID: "ended1", Protocol: "tcp", Src: "192.0.2.30", SrcPort: "50000", Dst: "198.51.100.20", DstPort: "443",
			FromZone: "trust", ToZone: "untrust", Rule: "trust/untrust/allow-web",
			Ended: true, EndedReason: "tcp-close"},
	}
	zoneMatrix := []ZonePair{}
	for _, from := range []string{"trust", "untrust"} {
		for _, to := range []string{"trust", "untrust"} {
			p := ZonePair{From: from, To: to}
			if from == "trust" && to == "untrust" {
				p.PermitRules = 1
				p.TotalRules = 2
			}
			zoneMatrix = append(zoneMatrix, p)
		}
	}
	pending := (*Pending)(nil)
	if role == "admin" {
		// leave pending nil unless a test sets it
	}
	_ = pending
	return Snapshot{
		System: System{Hostname: "fw-test", Version: "test", ConfigStatus: "committed", RBACEnabled: rbac, Role: role},
		Dashboard: Dashboard{
			Hostname: "fw-test", Version: "test", SessionsActive: 2, SessionLimit: 100, SessionUtilization: 2,
			PermitHits: 5, DenyHits: 1, TrafficPackets: 11, TrafficBytes: 1050,
			SuricataAlerts: 1, ThreatFeeds: 1, ThreatEntries: 3,
			TopSources: []TopSource{{Source: "192.0.2.10", Sessions: 1, Packets: 10, Bytes: 1000}},
		},
		Sessions: sessions,
		Policies: []Policy{
			{Key: "trust/untrust/allow-web", FromZone: "trust", ToZone: "untrust", Match: "protocol tcp destination-port 443", Action: "permit", Status: "active", Hits: 5},
			{Key: "trust/untrust/allow-dns", FromZone: "trust", ToZone: "untrust", Match: "protocol udp destination-port 53", Action: "deny", Status: "active", Hits: 1},
		},
		NATRules:       []NATRule{{Name: "snat1", Kind: "snat", Zones: "trust->untrust", Match: "trust->untrust tcp 443", Translation: "source 198.51.100.1", Attempts: 3}},
		ZoneMatrix:     zoneMatrix,
		Interfaces:     []Interface{{Name: "eth1", Zone: "trust"}, {Name: "eth2", Zone: "untrust"}},
		AddressBooks:   []AddressBook{{Name: "corp", Entries: []string{"192.0.2.0/24"}}},
		NamedAddresses: []NamedAddress{{Name: "web", Addresses: []string{"198.51.100.10"}}},
		CandidatePolicies: []Policy{
			{Key: "trust/untrust/allow-web", FromZone: "trust", ToZone: "untrust", Match: "protocol tcp destination-port 443", Action: "permit", Status: "active"},
			{Key: "trust/untrust/allow-dns", FromZone: "trust", ToZone: "untrust", Match: "protocol udp destination-port 53", Action: "deny", Status: "active"},
		},
		CandidateNATRules: []NATRule{{Name: "snat1", Kind: "snat", Zones: "trust->untrust", Match: "trust->untrust tcp 443", Translation: "source 198.51.100.1"}},
		Impact:            "Policy impact analysis (committed -> candidate)\nTest flows: 1 evaluated, 0 decision change(s)\nManagement access: OK",
		Candidate:         "set zone trust", Committed: "set zone trust",
		CandidateHash: "hash-initial", CommittedHash: "hash-initial",
		RBACEnabled: rbac, Role: role,
	}
}

func newTLSClient(t *testing.T, srv *Server) (*http.Client, *httptest.Server) {
	t.Helper()
	ts := httptest.NewTLSServer(srv.Handler())
	jar, _ := cookiejar.New(nil)
	client := ts.Client()
	client.Jar = jar
	client.Transport = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	return client, ts
}

func authReq(t *testing.T, client *http.Client, method, u, user, pass string, body io.Reader, csrf string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, u, body)
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth(user, pass)
	if csrf != "" {
		req.Header.Set("X-CSRF-Token", csrf)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func getSessionInfo(t *testing.T, client *http.Client, base, user, pass string) map[string]any {
	t.Helper()
	resp := authReq(t, client, "GET", base+"/api/session", user, pass, nil, "")
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("session status %d", resp.StatusCode)
	}
	var m map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestWebUIAuthHTTPSAndReadOnly(t *testing.T) {
	eng := &fakeEngine{snap: testSnapshot("read-only", true)}
	sum := sha256.Sum256([]byte("pw"))
	srv := NewServer("127.0.0.1:0", "", "", map[string]string{"alice": "secret", "hashuser": "sha256:" + fmt.Sprintf("%x", sum)}, eng, log.New(io.Discard, "", 0))
	client, ts := newTLSClient(t, srv)
	defer ts.Close()
	if !strings.HasPrefix(ts.URL, "https://") {
		t.Fatalf("expected https test server, got %s", ts.URL)
	}
	// Unauthenticated is denied.
	resp, err := client.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status %d", resp.StatusCode)
	}
	// Wrong password denied; sha256 user works.
	resp = authReq(t, client, "GET", ts.URL+"/", "alice", "wrong", nil, "")
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong password status %d", resp.StatusCode)
	}
	resp = authReq(t, client, "GET", ts.URL+"/api/snapshot", "hashuser", "pw", nil, "")
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("sha256 user status %d", resp.StatusCode)
	}
	info := getSessionInfo(t, client, ts.URL, "alice", "secret")
	csrf := info["csrf"].(string)
	if info["role"] != "read-only" || info["can_edit"] != false || info["can_commit"] != false {
		t.Fatalf("unexpected read-only session: %v", info)
	}
	// Read pages work and show tracing links/fields.
	for _, path := range []string{"/", "/sessions", "/sessions?source=192.0.2.10&selected=s1", "/policies?key=trust%2Funtrust%2Fallow-web", "/nat?name=snat1", "/zones", "/network", "/system", "/audit", "/configuration"} {
		resp = authReq(t, client, "GET", ts.URL+path, "alice", "secret", nil, "")
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("%s status %d body %s", path, resp.StatusCode, b)
		}
		if path == "/sessions?source=192.0.2.10&selected=s1" {
			for _, want := range []string{"Session detail", "View Policy", "View NAT Rule", "snat1", "trust/untrust/allow-web"} {
				if !strings.Contains(string(b), want) {
					t.Fatalf("session page missing %q", want)
				}
			}
		}
		if path == "/zones" && !strings.Contains(string(b), "Zone Matrix") {
			t.Fatalf("zones page missing matrix")
		}
	}
	// Read-only cannot mutate, even with a valid CSRF token.
	resp = authReq(t, client, "POST", ts.URL+"/api/lock", "alice", "secret", strings.NewReader(""), csrf)
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(b), "permission denied") {
		t.Fatalf("read-only lock status %d body %s", resp.StatusCode, b)
	}
	resp = authReq(t, client, "POST", ts.URL+"/api/candidate", "alice", "secret", strings.NewReader("commands=set+zone+x"), csrf)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("read-only candidate status %d", resp.StatusCode)
	}
	if len(eng.audit) == 0 {
		t.Fatal("denied web action should be audited")
	}
}

func TestWebUICSRFAndRBACDisabled(t *testing.T) {
	eng := &fakeEngine{snap: testSnapshot("admin", false)}
	srv := NewServer("127.0.0.1:0", "", "", map[string]string{"admin": "pw"}, eng, log.New(io.Discard, "", 0))
	client, ts := newTLSClient(t, srv)
	defer ts.Close()
	info := getSessionInfo(t, client, ts.URL, "admin", "pw")
	csrf := info["csrf"].(string)
	if info["rbac_enabled"] != false || info["can_edit"] != false {
		t.Fatalf("RBAC-disabled session should deny changes: %v", info)
	}
	// Missing CSRF is rejected even for admin.
	resp := authReq(t, client, "POST", ts.URL+"/api/lock", "admin", "pw", strings.NewReader(""), "")
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("missing csrf status %d", resp.StatusCode)
	}
	// RBAC disabled denies Web changes even with admin-like snapshot role.
	resp = authReq(t, client, "POST", ts.URL+"/api/lock", "admin", "pw", strings.NewReader(""), csrf)
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(b), "RBAC") {
		t.Fatalf("rbac-disabled lock status %d body %s", resp.StatusCode, b)
	}
}

func TestWebUIOperatorCanEditCompareValidateButNotCommit(t *testing.T) {
	eng := &fakeEngine{snap: testSnapshot("operator", true)}
	srv := NewServer("127.0.0.1:0", "", "", map[string]string{"bob": "pw"}, eng, log.New(io.Discard, "", 0))
	client, ts := newTLSClient(t, srv)
	defer ts.Close()
	info := getSessionInfo(t, client, ts.URL, "bob", "pw")
	csrf := info["csrf"].(string)
	if info["can_edit"] != true || info["can_commit"] != false {
		t.Fatalf("operator capabilities: %v", info)
	}
	resp := authReq(t, client, "POST", ts.URL+"/api/lock", "bob", "pw", strings.NewReader(""), csrf)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("lock status %d", resp.StatusCode)
	}
	form := url.Values{"commands": {"set zone dmz"}}
	resp = authReq(t, client, "POST", ts.URL+"/api/candidate", "bob", "pw", strings.NewReader(form.Encode()), csrf)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("candidate status %d", resp.StatusCode)
	}
	resp = authReq(t, client, "POST", ts.URL+"/api/compare", "bob", "pw", strings.NewReader(""), csrf)
	var cmp map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&cmp)
	resp.Body.Close()
	if resp.StatusCode != 200 || cmp["candidate_hash"] == "" {
		t.Fatalf("compare status %d %v", resp.StatusCode, cmp)
	}
	form = url.Values{"expected_hash": {cmp["candidate_hash"].(string)}}
	resp = authReq(t, client, "POST", ts.URL+"/api/check", "bob", "pw", strings.NewReader(form.Encode()), csrf)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("check status %d", resp.StatusCode)
	}
	form = url.Values{"action": {"commit"}, "expected_hash": {cmp["candidate_hash"].(string)}}
	resp = authReq(t, client, "POST", ts.URL+"/api/commit", "bob", "pw", strings.NewReader(form.Encode()), csrf)
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(b), "permission denied") {
		t.Fatalf("operator commit status %d body %s", resp.StatusCode, b)
	}
	// Ensure lock is not released by logout until requested; test logout releases it.
	resp = authReq(t, client, "POST", ts.URL+"/api/logout", "bob", "pw", strings.NewReader(""), csrf)
	resp.Body.Close()
	if resp.StatusCode != 200 || eng.lockOwner != "" {
		t.Fatalf("logout did not release lock: %d owner=%q", resp.StatusCode, eng.lockOwner)
	}
}

func TestWebUIAdminCompareStaleCommitConfirmedAndPendingBanner(t *testing.T) {
	eng := &fakeEngine{snap: testSnapshot("admin", true)}
	srv := NewServer("127.0.0.1:0", "", "", map[string]string{"root": "pw"}, eng, log.New(io.Discard, "", 0))
	client, ts := newTLSClient(t, srv)
	defer ts.Close()
	info := getSessionInfo(t, client, ts.URL, "root", "pw")
	csrf := info["csrf"].(string)
	resp := authReq(t, client, "POST", ts.URL+"/api/lock", "root", "pw", strings.NewReader(""), csrf)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("lock status %d", resp.StatusCode)
	}
	// Edit candidate, compare to get reviewed hash.
	form := url.Values{"commands": {"set policy trust untrust allow-test match protocol tcp destination-port 8443 then permit"}}
	resp = authReq(t, client, "POST", ts.URL+"/api/candidate", "root", "pw", strings.NewReader(form.Encode()), csrf)
	resp.Body.Close()
	resp = authReq(t, client, "POST", ts.URL+"/api/compare", "root", "pw", strings.NewReader(""), csrf)
	var cmp map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&cmp)
	resp.Body.Close()
	reviewed := cmp["candidate_hash"].(string)
	// Another session changes the candidate; stale hash must be rejected.
	eng.mu.Lock()
	eng.snap.CandidateHash = "changed-elsewhere"
	eng.mu.Unlock()
	form = url.Values{"action": {"commit"}, "expected_hash": {reviewed}}
	resp = authReq(t, client, "POST", ts.URL+"/api/commit", "root", "pw", strings.NewReader(form.Encode()), csrf)
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 400 || !strings.Contains(string(b), "candidate changed since comparison") {
		t.Fatalf("stale commit status %d body %s", resp.StatusCode, b)
	}
	// Re-compare and commit confirmed with timeout.
	resp = authReq(t, client, "POST", ts.URL+"/api/compare", "root", "pw", strings.NewReader(""), csrf)
	_ = json.NewDecoder(resp.Body).Decode(&cmp)
	resp.Body.Close()
	hash := cmp["candidate_hash"].(string)
	form = url.Values{"action": {"confirmed"}, "minutes": {"5"}, "expected_hash": {hash}}
	resp = authReq(t, client, "POST", ts.URL+"/api/commit", "root", "pw", strings.NewReader(form.Encode()), csrf)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("confirmed status %d", resp.StatusCode)
	}
	// Pending banner is shown on every page with deadline/countdown and confirm action.
	for _, path := range []string{"/", "/sessions", "/system", "/configuration"} {
		resp = authReq(t, client, "GET", ts.URL+path, "root", "pw", nil, "")
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if !strings.Contains(string(body), "Pending confirmation") || !strings.Contains(string(body), "Automatic rollback at") || !strings.Contains(string(body), `action="/configuration/commit"`) {
			t.Fatalf("%s missing pending banner/confirm action:\n%s", path, body)
		}
		if path == "/configuration" && !strings.Contains(string(body), "Confirm temporarily applied change") {
			t.Fatalf("%s missing explicit pending confirm label:\n%s", path, body)
		}
	}
	// Confirm pending with the current candidate hash returned by snapshot after confirmed.
	snapResp := authReq(t, client, "GET", ts.URL+"/api/snapshot", "root", "pw", nil, "")
	var snap Snapshot
	_ = json.NewDecoder(snapResp.Body).Decode(&snap)
	snapResp.Body.Close()
	form = url.Values{"action": {"confirm"}, "expected_hash": {snap.CandidateHash}}
	resp = authReq(t, client, "POST", ts.URL+"/api/commit", "root", "pw", strings.NewReader(form.Encode()), csrf)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("confirm status %d", resp.StatusCode)
	}
	// HTML configuration page shows diff after compare and commit controls.
	form = url.Values{"_csrf": {csrf}}
	resp = authReq(t, client, "POST", ts.URL+"/configuration/compare", "root", "pw", strings.NewReader(form.Encode()), "")
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), "Candidate diff") {
		t.Fatalf("compare html status %d body %s", resp.StatusCode, body)
	}
}

func TestWebUIStartRequiresTLSAndUsers(t *testing.T) {
	eng := &fakeEngine{snap: testSnapshot("admin", true)}
	if err := NewServer("127.0.0.1:0", "", "", map[string]string{"a": "b"}, eng, nil).Start(); err == nil {
		t.Fatal("missing TLS cert/key should fail")
	}
	if err := NewServer("127.0.0.1:0", "cert", "key", nil, eng, nil).Start(); err == nil {
		t.Fatal("missing users should fail")
	}
	// Start with a temporary self-signed certificate and verify HTTPS.
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	writeSelfSigned(t, certPath, keyPath)
	srv := NewServer("127.0.0.1:0", certPath, keyPath, map[string]string{"a": "b"}, eng, log.New(io.Discard, "", 0))
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	if srv.Addr() == "" {
		t.Fatal("server address empty")
	}
}

func writeSelfSigned(t *testing.T, certPath, keyPath string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	if err := os.WriteFile(certPath, certPEM, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestWebUIStructuredEditorsImpactAndTrace(t *testing.T) {
	eng := &fakeEngine{snap: testSnapshot("admin", true)}
	eng.trace = TraceResult{
		Committed:     TraceDecision{Action: "permit", Rule: "trust/untrust/allow-web", Reason: "first-match", NATRule: "snat1", NATKind: "snat", TranslatedSource: "198.51.100.1"},
		Candidate:     TraceDecision{Action: "deny", Rule: "", Reason: "default deny"},
		Sessions:      []Session{{ID: "s1", Protocol: "tcp", Src: "192.0.2.10", SrcPort: "40000", Dst: "198.51.100.10", DstPort: "443", Rule: "trust/untrust/allow-web", NATRule: "snat1", NATKind: "snat", Packets: 2, Bytes: 200}},
		RelatedEvents: []TraceEvent{{Kind: "session-start", Time: "2026-01-01T00:00:00Z", Protocol: "tcp", Source: "192.0.2.10", Destination: "198.51.100.10", Rule: "trust/untrust/allow-web"}, {Kind: "audit", Detail: "admin commit ok"}},
	}
	srv := NewServer("127.0.0.1:0", "", "", map[string]string{"root": "pw"}, eng, log.New(io.Discard, "", 0))
	client, ts := newTLSClient(t, srv)
	defer ts.Close()
	info := getSessionInfo(t, client, ts.URL, "root", "pw")
	csrf := info["csrf"].(string)
	// Acquire lock first.
	resp := authReq(t, client, "POST", ts.URL+"/api/lock", "root", "pw", nil, csrf)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("lock status %d", resp.StatusCode)
	}
	// Configuration page shows structured editors and impact analysis.
	resp = authReq(t, client, "GET", ts.URL+"/configuration", "root", "pw", nil, "")
	body := readBodyString(t, resp)
	if resp.StatusCode != 200 || !strings.Contains(body, "Structured editors") || !strings.Contains(body, "Candidate impact analysis") || !strings.Contains(body, "Policy order") || !strings.Contains(body, "NAT rule") || !strings.Contains(body, "Addresses") {
		t.Fatalf("configuration page missing editors/impact: status=%d\n%s", resp.StatusCode, body)
	}
	// Policy move up (allow-dns is second, moves before allow-web).
	form := url.Values{"policy": {"trust/untrust/allow-dns"}, "direction": {"up"}, "expected_hash": {eng.snap.CandidateHash}}
	resp = authReq(t, client, "POST", ts.URL+"/api/configuration/policy-move", "root", "pw", strings.NewReader(form.Encode()), csrf)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("policy move status %d", resp.StatusCode)
	}
	foundMove := false
	for _, c := range eng.calls {
		if strings.HasPrefix(c, "apply:insert security policies from-zone trust to-zone untrust policy allow-dns before policy allow-web") {
			foundMove = true
		}
	}
	if !foundMove {
		t.Fatalf("policy move command not generated: %v", eng.calls)
	}
	// Address book add and global named dns delete.
	form = url.Values{"scope": {"book"}, "action": {"add"}, "name": {"corp"}, "value": {"198.51.100.0/24"}}
	resp = authReq(t, client, "POST", ts.URL+"/api/configuration/address", "root", "pw", strings.NewReader(form.Encode()), csrf)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("address add status %d", resp.StatusCode)
	}
	form = url.Values{"scope": {"named"}, "action": {"delete"}, "name": {"web"}, "value": {"dns:example.com"}}
	resp = authReq(t, client, "POST", ts.URL+"/api/configuration/address", "root", "pw", strings.NewReader(form.Encode()), csrf)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("address delete status %d", resp.StatusCode)
	}
	// NAT save new and update existing (delete+set), then delete.
	form = url.Values{"action": {"save"}, "kind": {"snat"}, "name": {"snat2"}, "from_zone": {"trust"}, "to_zone": {"untrust"}, "protocol": {"tcp"}, "destination_port": {"443"}, "translate_source": {"198.51.100.2"}}
	resp = authReq(t, client, "POST", ts.URL+"/api/configuration/nat", "root", "pw", strings.NewReader(form.Encode()), csrf)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("nat save status %d", resp.StatusCode)
	}
	form = url.Values{"action": {"save"}, "kind": {"snat"}, "name": {"snat1"}, "from_zone": {"trust"}, "to_zone": {"untrust"}, "protocol": {"tcp"}, "destination_port": {"8443"}, "translate_source": {"198.51.100.9"}}
	resp = authReq(t, client, "POST", ts.URL+"/api/configuration/nat", "root", "pw", strings.NewReader(form.Encode()), csrf)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("nat update status %d", resp.StatusCode)
	}
	form = url.Values{"action": {"delete"}, "kind": {"snat"}, "name": {"snat2"}}
	resp = authReq(t, client, "POST", ts.URL+"/api/configuration/nat", "root", "pw", strings.NewReader(form.Encode()), csrf)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("nat delete status %d", resp.StatusCode)
	}
	joined := strings.Join(eng.calls, "\n")
	for _, want := range []string{
		"apply:set security address-book corp address 198.51.100.0/24",
		"apply:delete security address-book global address web dns-name example.com",
		"apply:set security nat snat snat2 from-zone trust to-zone untrust protocol tcp destination-port 443 translate source 198.51.100.2",
		"apply:delete security nat snat snat1\nset security nat snat snat1 from-zone trust to-zone untrust protocol tcp destination-port 8443 translate source 198.51.100.9",
		"apply:delete security nat snat snat2",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing generated command %q in:\n%s", want, joined)
		}
	}
	// Stale expected hash is rejected with 409 and no apply.
	beforeCalls := len(eng.calls)
	form = url.Values{"policy": {"trust/untrust/allow-dns"}, "direction": {"up"}, "expected_hash": {"stale"}}
	resp = authReq(t, client, "POST", ts.URL+"/api/configuration/policy-move", "root", "pw", strings.NewReader(form.Encode()), csrf)
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict || len(eng.calls) != beforeCalls {
		t.Fatalf("stale hash status=%d calls=%d->%d", resp.StatusCode, beforeCalls, len(eng.calls))
	}
	// Trace page with query and API.
	resp = authReq(t, client, "GET", ts.URL+"/trace?from_zone=trust&to_zone=untrust&protocol=tcp&source=192.0.2.10&destination=198.51.100.10&destination_port=443", "root", "pw", nil, "")
	traceBody := readBodyString(t, resp)
	if resp.StatusCode != 200 || !strings.Contains(traceBody, "Traffic trace") || !strings.Contains(traceBody, "Committed") || !strings.Contains(traceBody, "Candidate") || !strings.Contains(traceBody, "session-start") || !strings.Contains(traceBody, "snat1") {
		t.Fatalf("trace page: status=%d\n%s", resp.StatusCode, traceBody)
	}
	form = url.Values{"from_zone": {"trust"}, "to_zone": {"untrust"}, "protocol": {"tcp"}, "source": {"192.0.2.10"}, "destination": {"198.51.100.10"}, "destination_port": {"443"}}
	req, _ := http.NewRequest("POST", ts.URL+"/api/trace", strings.NewReader(form.Encode()))
	req.SetBasicAuth("root", "pw")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var tr TraceResult
	_ = json.NewDecoder(resp.Body).Decode(&tr)
	resp.Body.Close()
	if resp.StatusCode != 200 || tr.Committed.Action != "permit" || tr.Candidate.Action != "deny" || len(tr.Sessions) != 1 || len(tr.RelatedEvents) != 2 {
		t.Fatalf("trace API: %d %+v", resp.StatusCode, tr)
	}
}

func readBodyString(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
