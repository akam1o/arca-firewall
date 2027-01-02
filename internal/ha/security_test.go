package ha

import (
	"bytes"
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
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/akam1o/arca-firewall/internal/config"
	"github.com/akam1o/arca-firewall/internal/daemon"
)

// heldWitness keeps the lease with another node so the manager under test
// stays on standby.
func heldWitness(t *testing.T) string {
	t.Helper()
	ts := httptest.NewServer(&testWitness{holder: "other", expires: time.Now().Add(time.Hour)})
	t.Cleanup(ts.Close)
	return ts.URL
}

func startStandby(t *testing.T, engine *daemon.Engine, mutate func(*Config)) *Manager {
	t.Helper()
	m, _ := startStoppableStandby(t, engine, mutate)
	return m
}

func startStoppableStandby(t *testing.T, engine *daemon.Engine, mutate func(*Config)) (*Manager, func()) {
	t.Helper()
	cfg := Config{
		Enabled: true, Token: testToken, NodeID: "fw-b", Preferred: "standby",
		ListenAddr: "127.0.0.1:0", WitnessURL: heldWitness(t),
		IfacesConf: filepath.Join(t.TempDir(), "none"),
		Heartbeat:  50 * time.Millisecond, StandbyTimeout: time.Hour,
		LeaseTTL: time.Second, PluginLease: 2,
	}
	if mutate != nil {
		mutate(&cfg)
	}
	m := NewManager(cfg, engine, &fakeIfaces{}, log.New(io.Discard, "", 0))
	if err := m.Start(); err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	stop := func() { once.Do(m.Stop) }
	t.Cleanup(stop)
	return m, stop
}

func committedConfig(t *testing.T, zones ...string) config.Config {
	t.Helper()
	e := newTestEngine(t, &fakeDP{})
	commitZones(t, e, zones...)
	return e.ConfigForSync()
}

func commitZones(t *testing.T, e *daemon.Engine, zones ...string) {
	t.Helper()
	for _, z := range zones {
		if _, err := e.Execute("set zone "+z, "configure"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
}

func postSync(t *testing.T, client *http.Client, url, auth string, payload syncPayload) (int, syncReply) {
	t.Helper()
	data, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, url+"/ha/sync", bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var reply syncReply
	body, _ := io.ReadAll(resp.Body)
	_ = json.Unmarshal(body, &reply)
	return resp.StatusCode, reply
}

func TestSyncServerRequiresToken(t *testing.T) {
	dp := &fakeDP{}
	engine := newTestEngine(t, dp)
	m := startStandby(t, engine, nil)
	url := "http://" + m.listener.Addr().String()
	before := configHash(engine.ConfigForSync())
	payload := syncPayload{Node: "fw-a", Full: true, Sessions: "SYNC tcp 10.0.0.1 1234 10.0.0.2 443 10.0.0.1 1234 10.0.0.2 443 rule 60 1\nEND\n"}
	cfg := committedConfig(t, "trust")
	payload.Config = &cfg
	payload.ConfigSeq = 1
	for name, auth := range map[string]string{
		"no token":       "",
		"wrong token":    "Bearer not-the-token",
		"token prefix":   "Bearer " + testToken[:len(testToken)-1],
		"missing scheme": testToken,
	} {
		if code, _ := postSync(t, http.DefaultClient, url, auth, payload); code != http.StatusUnauthorized {
			t.Fatalf("%s: status %d, want 401", name, code)
		}
	}
	for _, auth := range []string{"", "Bearer not-the-token"} {
		req, _ := http.NewRequest(http.MethodGet, url+"/ha/status", nil)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("status endpoint with %q: status %d, want 401", auth, resp.StatusCode)
		}
	}
	dp.mu.Lock()
	imported := dp.imported
	dp.mu.Unlock()
	if imported != "" || configHash(engine.ConfigForSync()) != before {
		t.Fatal("unauthenticated sync changed the standby")
	}
	if code, _ := postSync(t, http.DefaultClient, url, "Bearer "+testToken, payload); code != http.StatusOK {
		t.Fatalf("authenticated sync: status %d", code)
	}
	if configHash(engine.ConfigForSync()) == before {
		t.Fatal("authenticated sync did not apply the configuration")
	}
}

func TestStartRefusesUnusableToken(t *testing.T) {
	for name, token := range map[string]string{"empty": "", "blank": "  ", "placeholder": placeholderToken} {
		// The node was forwarding without HA before HA was enabled.
		ifaces := &fakeIfaces{up: true}
		dp := &fakeDP{lease: -1}
		m := NewManager(Config{
			Enabled: true, Token: token, NodeID: "fw-a", Preferred: "active",
			ListenAddr: "127.0.0.1:0", WitnessURL: heldWitness(t),
			IfacesConf: filepath.Join(t.TempDir(), "none"),
			Heartbeat:  50 * time.Millisecond, StandbyTimeout: 100 * time.Millisecond,
			LeaseTTL: time.Second, PluginLease: 2,
		}, newTestEngine(t, dp), ifaces, log.New(io.Discard, "", 0))
		err := m.Start()
		if err == nil {
			m.Stop()
			t.Fatalf("%s token: manager started", name)
		}
		if !strings.Contains(err.Error(), "ARCA_HA_TOKEN") {
			t.Fatalf("%s token: error does not name the setting: %v", name, err)
		}
		if m.listener != nil {
			t.Fatalf("%s token: sync listener was opened", name)
		}
		if dp.Lease() != 0 || ifaces.isUp() {
			t.Fatalf("%s token: refused node keeps forwarding: lease=%d ifaces.up=%v", name, dp.Lease(), ifaces.isUp())
		}
	}
}

func TestStartRefusesPlaintextBeyondLoopback(t *testing.T) {
	cases := map[string]func(*Config){
		"listener":       func(c *Config) { c.ListenAddr = "0.0.0.0:0" },
		"wildcard":       func(c *Config) { c.ListenAddr = ":0" },
		"peer":           func(c *Config) { c.PeerURL = "http://192.0.2.1:9443" },
		"witness":        func(c *Config) { c.WitnessURLs = []string{"http://192.0.2.2:9500"} },
		"https listener": func(c *Config) { c.PeerURL = "https://192.0.2.1:9443"; c.ListenAddr = "0.0.0.0:0" },
	}
	for name, mutate := range cases {
		cfg := Config{
			Enabled: true, Token: testToken, NodeID: "fw-a", Preferred: "standby",
			ListenAddr: "127.0.0.1:0", WitnessURL: heldWitness(t),
			IfacesConf: filepath.Join(t.TempDir(), "none"),
			Heartbeat:  50 * time.Millisecond, StandbyTimeout: time.Hour,
			LeaseTTL: time.Second, PluginLease: 2,
		}
		mutate(&cfg)
		m := NewManager(cfg, newTestEngine(t, &fakeDP{}), &fakeIfaces{}, log.New(io.Discard, "", 0))
		err := m.Start()
		if err == nil {
			m.Stop()
			t.Fatalf("%s: manager started without TLS", name)
		}
		if !strings.Contains(err.Error(), "ARCA_HA_INSECURE_PLAINTEXT") {
			t.Fatalf("%s: error does not name the opt-out: %v", name, err)
		}
	}

	var logs lockedBuffer
	m := NewManager(Config{
		Enabled: true, Token: testToken, NodeID: "fw-a", Preferred: "standby",
		ListenAddr: "127.0.0.1:0", WitnessURL: heldWitness(t), PeerURL: "http://192.0.2.1:9443",
		IfacesConf: filepath.Join(t.TempDir(), "none"),
		Heartbeat:  50 * time.Millisecond, StandbyTimeout: time.Hour,
		LeaseTTL: time.Second, PluginLease: 2, InsecurePlaintext: true,
	}, newTestEngine(t, &fakeDP{}), &fakeIfaces{}, log.New(&logs, "", 0))
	if err := m.Start(); err != nil {
		t.Fatalf("explicit opt-out: %v", err)
	}
	m.Stop()
	if out := logs.String(); !strings.Contains(out, "WARNING") || !strings.Contains(out, "http://192.0.2.1:9443") {
		t.Fatalf("plaintext opt-out did not warn about the endpoint: %q", out)
	}
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestSyncRejectsReplayedConfiguration(t *testing.T) {
	dp := &fakeDP{}
	engine := newTestEngine(t, dp)
	m, stop := startStoppableStandby(t, engine, nil)
	url := "http://" + m.listener.Addr().String()
	auth := "Bearer " + testToken
	older := committedConfig(t, "trust")
	newer := committedConfig(t, "trust", "untrust")
	send := func(seq uint64, cfg config.Config, sessions string) (int, syncReply) {
		return postSync(t, http.DefaultClient, url, auth, syncPayload{Node: "fw-a", Config: &cfg, ConfigSeq: seq, Full: sessions != "", Sessions: sessions})
	}
	applied := func() string { return configHash(engine.ConfigForSync()) }

	if code, _ := send(2, newer, ""); code != http.StatusOK {
		t.Fatalf("first sync: status %d", code)
	}
	want := applied()

	code, reply := send(1, older, "SYNC tcp 10.0.0.1 1234 10.0.0.2 443 10.0.0.1 1234 10.0.0.2 443 rule 60 1\nEND\n")
	if code != http.StatusConflict || reply.ConfigSeq != 2 {
		t.Fatalf("older sync: status %d reply %+v, want 409 reporting sequence 2", code, reply)
	}
	if applied() != want {
		t.Fatal("older sync replaced the configuration")
	}
	dp.mu.Lock()
	imported := dp.imported
	dp.mu.Unlock()
	if imported != "" {
		t.Fatal("sessions of a rejected sync were imported")
	}
	if code, _ := send(2, older, ""); code != http.StatusConflict || applied() != want {
		t.Fatalf("different configuration under the applied sequence: status %d", code)
	}
	if code, _ := send(0, older, ""); code != http.StatusConflict || applied() != want {
		t.Fatalf("unsequenced sync after a sequenced one: status %d", code)
	}
	// The active node repeats the current configuration on every full sync.
	if code, _ := send(2, newer, ""); code != http.StatusOK {
		t.Fatalf("repeat of the applied sync: status %d", code)
	}
	if code, _ := send(3, older, ""); code != http.StatusOK {
		t.Fatalf("newer sync: status %d", code)
	}
	if applied() == want {
		t.Fatal("newer sync was not applied")
	}
	want = applied()

	// The applied sequence survives a daemon restart.
	stop()
	restarted := startStandby(t, engine, nil)
	url = "http://" + restarted.listener.Addr().String()
	if code, reply := send(2, newer, ""); code != http.StatusConflict || reply.ConfigSeq != 3 || applied() != want {
		t.Fatalf("replay after restart: status %d reply %+v", code, reply)
	}
	if code, _ := send(4, newer, ""); code != http.StatusOK {
		t.Fatalf("newer sync after restart: status %d", code)
	}
}

func TestSyncAcceptsUnsequencedPeerUntilSequenced(t *testing.T) {
	engine := newTestEngine(t, &fakeDP{})
	m := startStandby(t, engine, nil)
	url := "http://" + m.listener.Addr().String()
	cfg := committedConfig(t, "trust")
	before := configHash(engine.ConfigForSync())
	if code, _ := postSync(t, http.DefaultClient, url, "Bearer "+testToken, syncPayload{Node: "fw-a", Config: &cfg}); code != http.StatusOK {
		t.Fatalf("unsequenced sync on a node without a sequence: status %d", code)
	}
	if configHash(engine.ConfigForSync()) == before {
		t.Fatal("unsequenced sync was not applied")
	}
}

type syncNode struct {
	m      *Manager
	engine *daemon.Engine
	down   bool
	mu     sync.Mutex
}

func (n *syncNode) setActive(active bool) {
	n.m.mu.Lock()
	n.m.active = active
	n.m.mu.Unlock()
}

func (n *syncNode) setDown(down bool) {
	n.mu.Lock()
	n.down = down
	n.mu.Unlock()
}

func (n *syncNode) seq() uint64 {
	n.m.mu.Lock()
	defer n.m.mu.Unlock()
	return n.m.seq.ConfigSeq
}

// newSyncPair returns two managers whose peer URLs point at each other's
// sync handler. Roles are driven by the test instead of a witness.
func newSyncPair(t *testing.T) (*syncNode, *syncNode) {
	t.Helper()
	a, b := &syncNode{}, &syncNode{}
	serve := func(n *syncNode) *httptest.Server {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n.mu.Lock()
			down := n.down
			n.mu.Unlock()
			if down {
				http.Error(w, "unavailable", http.StatusServiceUnavailable)
				return
			}
			n.m.handleSync(w, r)
		}))
		t.Cleanup(ts.Close)
		return ts
	}
	sa, sb := serve(a), serve(b)
	build := func(n *syncNode, id, peer string) {
		n.engine = newTestEngine(t, &fakeDP{})
		n.m = NewManager(Config{
			Enabled: true, Token: testToken, NodeID: id, PeerURL: peer,
			Heartbeat: 50 * time.Millisecond, StandbyTimeout: time.Hour,
			LeaseTTL: time.Second, PluginLease: 2, FullSyncInterval: time.Hour,
		}, n.engine, &fakeIfaces{}, log.New(io.Discard, "", 0))
	}
	build(a, "fw-a", sb.URL)
	build(b, "fw-b", sa.URL)
	return a, b
}

func sameConfig(a, b *syncNode) bool {
	return configHash(a.engine.ConfigForSync()) == configHash(b.engine.ConfigForSync())
}

func TestSyncSequenceAcrossRoleSwap(t *testing.T) {
	a, b := newSyncPair(t)
	a.setActive(true)
	commitZones(t, a.engine, "trust")
	a.m.sendSync()
	if a.m.SyncState() != "current" || !sameConfig(a, b) || b.seq() != a.seq() || a.seq() == 0 {
		t.Fatalf("initial sync: state=%s a=%d b=%d", a.m.SyncState(), a.seq(), b.seq())
	}

	// Failover while both nodes hold the same configuration.
	a.setActive(false)
	b.setActive(true)
	b.m.sendSync()
	if b.m.SyncState() != "current" {
		t.Fatalf("first sync after an in-sync role swap was rejected: %s", b.m.SyncState())
	}
	commitZones(t, b.engine, "untrust")
	b.m.sendSync()
	if b.m.SyncState() != "current" || !sameConfig(a, b) || a.seq() != b.seq() {
		t.Fatalf("sync after role swap: state=%s a=%d b=%d", b.m.SyncState(), a.seq(), b.seq())
	}

	// B commits twice while A is unreachable, then A takes over without
	// those commits and changes the configuration itself.
	a.setDown(true)
	commitZones(t, b.engine, "dmz")
	b.m.sendSync()
	commitZones(t, b.engine, "guest")
	b.m.sendSync()
	ahead := b.seq()
	if b.m.SyncState() != "full-sync-pending" || ahead <= a.seq() {
		t.Fatalf("unreachable peer: state=%s a=%d b=%d", b.m.SyncState(), a.seq(), b.seq())
	}
	a.setDown(false)
	b.setActive(false)
	a.setActive(true)
	commitZones(t, a.engine, "lab")
	a.m.sendSync()
	if a.m.SyncState() != "full-sync-pending" || sameConfig(a, b) {
		t.Fatalf("sync below the peer's sequence was not rejected: state=%s", a.m.SyncState())
	}
	if a.seq() != ahead+1 {
		t.Fatalf("active did not advance past the peer: a=%d peer=%d", a.seq(), ahead)
	}
	a.m.sendSync()
	if a.m.SyncState() != "current" || !sameConfig(a, b) || b.seq() != ahead+1 {
		t.Fatalf("active configuration did not win after advancing: state=%s a=%d b=%d", a.m.SyncState(), a.seq(), b.seq())
	}
}

func TestSyncSequenceRecoversAfterActiveLosesState(t *testing.T) {
	a, b := newSyncPair(t)
	a.setActive(true)
	commitZones(t, a.engine, "trust")
	a.m.sendSync()
	commitZones(t, a.engine, "untrust")
	a.m.sendSync()
	if b.seq() != 2 {
		t.Fatalf("standby sequence %d, want 2", b.seq())
	}
	// A restarts as the active node without its sequence file.
	a.m.mu.Lock()
	a.m.seq = syncState{}
	a.m.needsFull = true
	a.m.mu.Unlock()
	commitZones(t, a.engine, "dmz")
	a.m.sendSync()
	if sameConfig(a, b) {
		t.Fatal("sequence 1 was accepted over applied sequence 2")
	}
	a.m.sendSync()
	if a.m.SyncState() != "current" || !sameConfig(a, b) || b.seq() != 3 {
		t.Fatalf("recovery: state=%s a=%d b=%d", a.m.SyncState(), a.seq(), b.seq())
	}
}

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "arca-ha-test-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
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

func (ca *testCA) file(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, ca.pem, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

// issue writes a server certificate for 127.0.0.1 and returns the certificate
// and key paths.
func (ca *testCA) issue(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "arca-ha-test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

func TestSyncAndWitnessOverTLS(t *testing.T) {
	ca := newTestCA(t)
	certPath, keyPath := ca.issue(t)
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	witness := httptest.NewUnstartedServer(&testWitness{})
	witness.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
	witness.StartTLS()
	defer witness.Close()

	standbyEngine := newTestEngine(t, &fakeDP{})
	standby := startStandby(t, standbyEngine, func(c *Config) {
		c.TLSCert, c.TLSKey = certPath, keyPath
	})
	peerURL := "https://" + standby.listener.Addr().String()

	// A plain HTTP request to the TLS listener must not reach the handler.
	plain, err := http.Post("http://"+standby.listener.Addr().String()+"/ha/sync", "application/json", strings.NewReader("{}"))
	if err == nil {
		plain.Body.Close()
		if plain.StatusCode == http.StatusOK || plain.StatusCode == http.StatusUnauthorized {
			t.Fatalf("TLS listener answered plain HTTP with status %d", plain.StatusCode)
		}
	}

	activeEngine := newTestEngine(t, &fakeDP{})
	commitZones(t, activeEngine, "trust")
	active := NewManager(Config{
		Enabled: true, Token: testToken, NodeID: "fw-a", Preferred: "active",
		ListenAddr: "127.0.0.1:0", PeerURL: peerURL, WitnessURL: witness.URL,
		TLSCert: certPath, TLSKey: keyPath, TLSCA: ca.file(t),
		IfacesConf: filepath.Join(t.TempDir(), "none"),
		Heartbeat:  50 * time.Millisecond, StandbyTimeout: 100 * time.Millisecond,
		LeaseTTL: time.Second, PluginLease: 2,
	}, activeEngine, &fakeIfaces{}, log.New(io.Discard, "", 0))
	if err := active.Start(); err != nil {
		t.Fatal(err)
	}
	defer active.Stop()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, _, isActive := active.Status(); isActive && active.SyncState() == "current" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, _, isActive := active.Status(); !isActive {
		t.Fatal("node did not acquire the lease from the HTTPS witness")
	}
	if active.SyncState() != "current" {
		t.Fatalf("sync over HTTPS: %s", active.SyncState())
	}
	if configHash(standbyEngine.ConfigForSync()) != configHash(activeEngine.ConfigForSync()) {
		t.Fatal("standby did not receive the configuration over HTTPS")
	}
}

func TestTLSRejectsUntrustedCertificate(t *testing.T) {
	ca := newTestCA(t)
	certPath, keyPath := ca.issue(t)
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	witness := httptest.NewUnstartedServer(&testWitness{})
	witness.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
	witness.Config.ErrorLog = log.New(io.Discard, "", 0)
	witness.StartTLS()
	defer witness.Close()

	standbyEngine := newTestEngine(t, &fakeDP{})
	standby := startStandby(t, standbyEngine, func(c *Config) {
		c.TLSCert, c.TLSKey = certPath, keyPath
	})
	before := configHash(standbyEngine.ConfigForSync())

	otherCA := newTestCA(t)
	for name, caFile := range map[string]string{"system roots": "", "another CA": otherCA.file(t)} {
		engine := newTestEngine(t, &fakeDP{})
		commitZones(t, engine, "trust")
		ifaces := &fakeIfaces{}
		m := NewManager(Config{
			Enabled: true, Token: testToken, NodeID: "fw-a", Preferred: "active",
			PeerURL: "https://" + standby.listener.Addr().String(), WitnessURL: witness.URL,
			TLSCA: caFile, LeaseTTL: time.Second, PluginLease: 2,
			Heartbeat: 50 * time.Millisecond, StandbyTimeout: 100 * time.Millisecond,
			ListenAddr: "127.0.0.1:0", IfacesConf: filepath.Join(t.TempDir(), "none"),
		}, engine, ifaces, log.New(io.Discard, "", 0))
		if err := m.prepare(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if m.tryAcquire() {
			t.Fatalf("%s: lease acquired from a witness with an untrusted certificate", name)
		}
		if ifaces.isUp() {
			t.Fatalf("%s: interfaces promoted", name)
		}
		m.mu.Lock()
		m.active = true
		m.mu.Unlock()
		m.sendSync()
		if m.SyncState() != "full-sync-pending" {
			t.Fatalf("%s: sync to a peer with an untrusted certificate reported %s", name, m.SyncState())
		}
		if configHash(standbyEngine.ConfigForSync()) != before {
			t.Fatalf("%s: configuration reached the peer", name)
		}
	}
}

func TestStartRefusesIncompleteTLSSettings(t *testing.T) {
	ca := newTestCA(t)
	certPath, keyPath := ca.issue(t)
	empty := filepath.Join(t.TempDir(), "empty.pem")
	if err := os.WriteFile(empty, nil, 0600); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*Config){
		"certificate without key": func(c *Config) { c.TLSCert = certPath },
		"key without certificate": func(c *Config) { c.TLSKey = keyPath },
		"missing certificate":     func(c *Config) { c.TLSCert, c.TLSKey = filepath.Join(t.TempDir(), "absent"), keyPath },
		"CA without certificates": func(c *Config) { c.TLSCA = empty },
	}
	for name, mutate := range cases {
		cfg := Config{
			Enabled: true, Token: testToken, NodeID: "fw-a", Preferred: "standby",
			ListenAddr: "127.0.0.1:0", WitnessURL: heldWitness(t),
			IfacesConf: filepath.Join(t.TempDir(), "none"),
			Heartbeat:  50 * time.Millisecond, StandbyTimeout: time.Hour,
			LeaseTTL: time.Second, PluginLease: 2,
		}
		mutate(&cfg)
		m := NewManager(cfg, newTestEngine(t, &fakeDP{}), &fakeIfaces{}, log.New(io.Discard, "", 0))
		if err := m.Start(); err == nil {
			m.Stop()
			t.Fatalf("%s: manager started", name)
		}
	}
}

func TestSyncServerLimitsRequestBody(t *testing.T) {
	m := startStandby(t, newTestEngine(t, &fakeDP{}), nil)
	body := io.MultiReader(strings.NewReader(`{"node":"`), io.LimitReader(zeroReader{}, maxSyncBody), strings.NewReader(`"}`))
	req, err := http.NewRequest(http.MethodPost, "http://"+m.listener.Addr().String()+"/ha/sync", body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+testToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		// The server may close the connection while the client is still writing.
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized sync: status %d, want 413", resp.StatusCode)
	}
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'a'
	}
	return len(p), nil
}
