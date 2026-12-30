package ha

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/akam1o/arca-firewall/internal/config"
	"github.com/akam1o/arca-firewall/internal/daemon"
	"github.com/akam1o/arca-firewall/internal/dataplane"
	"github.com/akam1o/arca-firewall/internal/routing"
)

type fakeDP struct {
	mu       sync.Mutex
	lease    int
	exported string
	imported string
	synced   []string
	blocked  []string
}

func (f *fakeDP) Apply(cfg, prev config.Config) error                   { return nil }
func (f *fakeDP) InstallFailClosed() error                              { return nil }
func (f *fakeDP) ClearFailClosed() error                                { return nil }
func (f *fakeDP) Counters() (map[string]uint64, error)                  { return nil, nil }
func (f *fakeDP) Sessions(c config.Config) ([]dataplane.Session, error) { return nil, nil }
func (f *fakeDP) ConntrackStats() (dataplane.ConntrackStats, error) {
	return dataplane.ConntrackStats{}, nil
}
func (f *fakeDP) DrainEvents() ([]dataplane.SessionEvent, error) { return nil, nil }
func (f *fakeDP) SetLease(seconds int) error {
	f.mu.Lock()
	f.lease = seconds
	f.mu.Unlock()
	return nil
}
func (f *fakeDP) ExportSessions() (string, error) { return f.exported, nil }
func (f *fakeDP) ImportSessions(text string) error {
	f.mu.Lock()
	f.imported = text
	f.mu.Unlock()
	return nil
}
func (f *fakeDP) SyncSessions(text string) error {
	f.mu.Lock()
	f.synced = append(f.synced, text)
	f.mu.Unlock()
	return nil
}
func (f *fakeDP) IPsecStatus(details bool) (string, error) { return "No active IPsec SAs.\n", nil }
func (f *fakeDP) SetBlockedSources(sources []string) error {
	f.mu.Lock()
	f.blocked = append([]string(nil), sources...)
	f.mu.Unlock()
	return nil
}
func (f *fakeDP) SetFlowBlocks(blocks []dataplane.FlowBlock) error { return nil }
func (f *fakeDP) SetInspectionPolicy(drop bool) error              { return nil }
func (f *fakeDP) ReadRoutes() ([]routing.RouteEntry, error)        { return nil, nil }
func (f *fakeDP) SyncRoutes(routes []routing.RouteEntry) error     { return nil }
func (f *fakeDP) Lease() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lease
}

type fakeIfaces struct {
	mu       sync.Mutex
	up       bool
	promotes int
	demotes  int
}

func (f *fakeIfaces) Promote() error {
	f.mu.Lock()
	f.up = true
	f.promotes++
	f.mu.Unlock()
	return nil
}
func (f *fakeIfaces) Demote() error {
	f.mu.Lock()
	f.up = false
	f.demotes++
	f.mu.Unlock()
	return nil
}

type testWitness struct {
	mu      sync.Mutex
	holder  string
	expires time.Time
	deny    bool
}

func (w *testWitness) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(rw, "bad method", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Node string `json:"node"`
		TTL  int    `json:"ttl_seconds"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	ttl := time.Duration(req.TTL) * time.Second
	if ttl <= 0 {
		ttl = time.Second
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	now := time.Now()
	switch r.URL.Path {
	case "/lease/acquire":
		if w.deny {
			http.Error(rw, `{"error":"denied"}`, http.StatusConflict)
			return
		}
		if w.holder == "" || now.After(w.expires) || w.holder == req.Node {
			w.holder = req.Node
			w.expires = now.Add(ttl)
			_ = json.NewEncoder(rw).Encode(leaseResponse{Holder: w.holder, ExpiresUnix: w.expires.UnixMilli()})
			return
		}
		rw.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(rw).Encode(leaseResponse{Holder: w.holder, Error: "held"})
	case "/lease/renew":
		if w.deny || w.holder != req.Node || now.After(w.expires) {
			rw.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(rw).Encode(leaseResponse{Error: "not held"})
			return
		}
		w.expires = now.Add(ttl)
		_ = json.NewEncoder(rw).Encode(leaseResponse{Holder: w.holder, ExpiresUnix: w.expires.UnixMilli()})
	case "/lease/release":
		if w.holder == req.Node {
			w.holder = ""
		}
		_ = json.NewEncoder(rw).Encode(leaseResponse{})
	default:
		http.NotFound(rw, r)
	}
}

func newTestEngine(t *testing.T, dp *fakeDP) *daemon.Engine {
	t.Helper()
	dir := t.TempDir()
	e, err := daemon.NewEngine(filepath.Join(dir, "config.json"), filepath.Join(dir, "state.json"), dir, dp, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestManagerPromotesAndDemotesOnLeaseFailure(t *testing.T) {
	w := &testWitness{}
	ts := httptest.NewServer(w)
	defer ts.Close()
	dp := &fakeDP{}
	engine := newTestEngine(t, dp)
	ifaces := &fakeIfaces{}
	m := NewManager(Config{
		Enabled:        true,
		NodeID:         "fw-a",
		Preferred:      "active",
		ListenAddr:     "127.0.0.1:0",
		WitnessURL:     ts.URL,
		IfacesConf:     filepath.Join(t.TempDir(), "none"),
		Heartbeat:      50 * time.Millisecond,
		StandbyTimeout: 100 * time.Millisecond,
		LeaseTTL:       time.Second,
		PluginLease:    2,
	}, engine, ifaces, log.New(io.Discard, "", 0))
	if err := m.Start(); err != nil {
		t.Fatal(err)
	}
	defer m.Stop()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		_, _, active := m.Status()
		if active && dp.Lease() == 2 && ifaces.up {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, _, active := m.Status(); !active {
		t.Fatal("manager did not become active")
	}
	if dp.Lease() != 2 || !ifaces.up {
		t.Fatalf("promotion state: lease=%d ifaces.up=%v", dp.Lease(), ifaces.up)
	}
	w.mu.Lock()
	w.deny = true
	w.mu.Unlock()
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, _, active := m.Status(); !active {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, _, active := m.Status(); active {
		t.Fatal("manager did not demote after lease failure")
	}
	if dp.Lease() != 0 || ifaces.up {
		t.Fatalf("demotion state: lease=%d ifaces.up=%v", dp.Lease(), ifaces.up)
	}
}

func TestManagerSyncConfigAndSessionsOnStandby(t *testing.T) {
	w := &testWitness{holder: "fw-a", expires: time.Now().Add(time.Hour)}
	ts := httptest.NewServer(w)
	defer ts.Close()
	dp := &fakeDP{}
	engine := newTestEngine(t, dp)
	ifaces := &fakeIfaces{}
	m := NewManager(Config{
		Enabled:        true,
		NodeID:         "fw-b",
		Preferred:      "standby",
		ListenAddr:     "127.0.0.1:0",
		WitnessURL:     ts.URL,
		IfacesConf:     filepath.Join(t.TempDir(), "none"),
		Heartbeat:      50 * time.Millisecond,
		StandbyTimeout: 5 * time.Second,
		LeaseTTL:       time.Second,
		PluginLease:    2,
	}, engine, ifaces, log.New(io.Discard, "", 0))
	req := httptest.NewRequest(http.MethodPost, "/ha/sync", strings.NewReader(`{"node":"fw-a","config":{},"sessions":"SYNC tcp 10.0.0.1 1234 10.0.0.2 443 10.0.0.1 1234 10.0.0.2 443 rule 60 1\nEND\n"}`))
	rec := httptest.NewRecorder()
	m.handleSync(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("sync status %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(dp.imported, "SYNC tcp") {
		t.Fatalf("sessions not imported: %q", dp.imported)
	}
	if _, _, active := m.Status(); active {
		t.Fatal("standby became active unexpectedly")
	}
}

func TestConfigFromEnv(t *testing.T) {
	t.Setenv("ARCA_HA_ENABLED", "1")
	t.Setenv("ARCA_HA_NODE_ID", "fw-b")
	t.Setenv("ARCA_HA_PREFERRED", "standby")
	t.Setenv("ARCA_HA_PEER", "http://peer:9443/")
	t.Setenv("ARCA_HA_HEARTBEAT_MS", "500")
	cfg := ConfigFromEnv()
	if !cfg.Enabled || cfg.NodeID != "fw-b" || cfg.Preferred != "standby" || cfg.PeerURL != "http://peer:9443" || cfg.Heartbeat != 500*time.Millisecond {
		t.Fatalf("unexpected config: %+v", cfg)
	}
}

func TestManagerIncrementalSyncAndFullResync(t *testing.T) {
	var mu sync.Mutex
	var payloads []syncPayload
	fail := false
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ha/sync" {
			http.NotFound(w, r)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if fail {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		var p syncPayload
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		payloads = append(payloads, p)
		w.Write([]byte(`{"ok":true}`))
	}))
	defer peer.Close()
	dp := &fakeDP{}
	engine := newTestEngine(t, dp)
	ifaces := &fakeIfaces{}
	m := NewManager(Config{
		Enabled: true, NodeID: "fw-a", Preferred: "active",
		PeerURL: peer.URL, Heartbeat: 50 * time.Millisecond, StandbyTimeout: 100 * time.Millisecond,
		LeaseTTL: time.Second, PluginLease: 2, FullSyncInterval: time.Hour,
	}, engine, ifaces, log.New(io.Discard, "", 0))
	snapA := "SYNC tcp 10.0.0.1 1234 10.0.0.2 443 10.0.0.1 1234 10.0.0.2 443 trust|untrust|p 60 1 0 0\nEND\n"
	snapAChangedTimeout := "SYNC tcp 10.0.0.1 1234 10.0.0.2 443 10.0.0.1 1234 10.0.0.2 443 trust|untrust|p 55 1 0 0\nEND\n"
	snapAB := snapA + "SYNC tcp 10.0.0.3 2000 10.0.0.4 80 10.0.0.3 2000 10.0.0.4 80 trust|untrust|q 30 0 0 0\nEND\n"
	snapB := "SYNC tcp 10.0.0.3 2000 10.0.0.4 80 10.0.0.3 2000 10.0.0.4 80 trust|untrust|q 30 0 0 0\nEND\n"
	dp.exported = snapA
	m.sendSync()
	dp.exported = snapAChangedTimeout
	m.sendSync()
	dp.exported = snapAB
	m.sendSync()
	dp.exported = snapB
	m.sendSync()
	// Config change only.
	if _, err := engine.Execute("set zone trust", "configure"); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	m.sendSync()
	// Link failure forces full resync on the next successful heartbeat.
	mu.Lock()
	fail = true
	mu.Unlock()
	m.sendSync()
	mu.Lock()
	fail = false
	mu.Unlock()
	m.sendSync()
	mu.Lock()
	defer mu.Unlock()
	if len(payloads) < 6 {
		t.Fatalf("expected at least 6 successful payloads, got %d", len(payloads))
	}
	if !payloads[0].Full || payloads[0].Config == nil || !strings.Contains(payloads[0].Sessions, "10.0.0.1") {
		t.Fatalf("initial sync not full: %+v", payloads[0])
	}
	if payloads[1].Full || payloads[1].Config != nil || payloads[1].SessionsDelta != "" {
		t.Fatalf("timeout-only change should not send delta: %+v", payloads[1])
	}
	if payloads[2].Full || payloads[2].Config != nil || !strings.Contains(payloads[2].SessionsDelta, "10.0.0.3") || strings.Contains(payloads[2].SessionsDelta, "10.0.0.1") {
		t.Fatalf("incremental add delta wrong: %+v", payloads[2])
	}
	if !strings.Contains(payloads[3].SessionsDelta, "DEL tcp 10.0.0.1 1234 10.0.0.2 443 0") || strings.Contains(payloads[3].SessionsDelta, "SYNC") {
		t.Fatalf("incremental delete delta wrong: %+v", payloads[3])
	}
	if payloads[4].Config == nil || payloads[4].SessionsDelta != "" {
		t.Fatalf("config-only sync wrong: %+v", payloads[4])
	}
	if !payloads[5].Full || payloads[5].Config == nil || !strings.Contains(payloads[5].Sessions, "10.0.0.3") {
		t.Fatalf("failed sync did not trigger full resync: %+v", payloads[5])
	}
}

func TestManagerPathMonitorDemotesAndMeasuresInterruption(t *testing.T) {
	w := &testWitness{}
	ts := httptest.NewServer(w)
	defer ts.Close()
	dp := &fakeDP{}
	engine := newTestEngine(t, dp)
	ifaces := &fakeIfaces{}
	m := NewManager(Config{
		Enabled: true, NodeID: "fw-a", Preferred: "active",
		WitnessURL: ts.URL, IfacesConf: filepath.Join(t.TempDir(), "none"),
		Heartbeat: 50 * time.Millisecond, StandbyTimeout: 100 * time.Millisecond,
		LeaseTTL: time.Second, PluginLease: 2,
		PathTargets: []string{"192.0.2.1"}, PathInterval: 10 * time.Millisecond, PathFailures: 2,
	}, engine, ifaces, log.New(io.Discard, "", 0))
	if !m.tryAcquire() {
		t.Fatal("initial acquire failed")
	}
	probeErr := fmt.Errorf("path down")
	m.Probe = func(target string) error { return probeErr }
	now := time.Now()
	m.probePath(now)
	m.mu.Lock()
	active := m.active
	fails := m.pathFails
	m.mu.Unlock()
	if !active || fails != 1 {
		t.Fatalf("should stay active after first path failure: active=%v fails=%d", active, fails)
	}
	m.probePath(now.Add(time.Second))
	if _, _, active := m.Status(); active {
		t.Fatal("active node did not demote after path failures")
	}
	if dp.Lease() != 0 || ifaces.up {
		t.Fatalf("demotion state: lease=%d ifaces.up=%v", dp.Lease(), ifaces.up)
	}
	status, _, _ := m.Status()
	if !strings.Contains(status, "HA path monitor: unhealthy") {
		t.Fatalf("status missing path failure: %s", status)
	}
	// Path recovers; re-acquire and verify interruption duration is recorded.
	time.Sleep(5 * time.Millisecond)
	m.Probe = func(target string) error { return nil }
	m.probePath(now.Add(2 * time.Second))
	if !m.tryAcquire() {
		t.Fatal("re-acquire failed")
	}
	status, _, _ = m.Status()
	if !strings.Contains(status, "HA last interruption:") {
		t.Fatalf("status missing interruption duration: %s", status)
	}
}
