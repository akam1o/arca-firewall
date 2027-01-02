package ha

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/akam1o/arca-firewall/internal/config"
	"github.com/akam1o/arca-firewall/internal/daemon"
)

// Config holds node-local HA settings, normally read from the environment.
type Config struct {
	Enabled          bool
	NodeID           string
	Preferred        string // active or standby
	ListenAddr       string
	PeerURL          string
	WitnessURL       string
	WitnessURLs      []string
	Token            string
	IfacesConf       string
	Heartbeat        time.Duration
	StandbyTimeout   time.Duration
	LeaseTTL         time.Duration
	PluginLease      int
	FullSyncInterval time.Duration
	PathTargets      []string
	PathInterval     time.Duration
	PathFailures     int
	VirtualMAC       string
	MaintenanceFile  string
	Maintenance      bool
	// TLSCert and TLSKey serve the peer sync listener over HTTPS. TLSCA
	// verifies https:// peer and witness URLs instead of the system roots.
	TLSCert string
	TLSKey  string
	TLSCA   string
	// InsecurePlaintext accepts unencrypted HA traffic beyond loopback.
	InsecurePlaintext bool
	// StateFile holds the configuration sync sequence. Empty places it next
	// to the engine state file.
	StateFile string
}

func envDurationMS(name string, def time.Duration) time.Duration {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return time.Duration(n) * time.Millisecond
		}
	}
	return def
}

func envInt(name string, def int) int {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return def
}

// ConfigFromEnv reads ARCA_HA_* environment variables.
func ConfigFromEnv() Config {
	cfg := Config{
		Enabled:          strings.TrimSpace(os.Getenv("ARCA_HA_ENABLED")) == "1",
		NodeID:           strings.TrimSpace(os.Getenv("ARCA_HA_NODE_ID")),
		Preferred:        strings.ToLower(strings.TrimSpace(os.Getenv("ARCA_HA_PREFERRED"))),
		ListenAddr:       strings.TrimSpace(os.Getenv("ARCA_HA_LISTEN")),
		PeerURL:          strings.TrimRight(strings.TrimSpace(os.Getenv("ARCA_HA_PEER")), "/"),
		WitnessURL:       strings.TrimRight(strings.TrimSpace(os.Getenv("ARCA_HA_WITNESS")), "/"),
		Token:            os.Getenv("ARCA_HA_TOKEN"),
		IfacesConf:       os.Getenv("ARCA_HA_IFACES_CONF"),
		Heartbeat:        envDurationMS("ARCA_HA_HEARTBEAT_MS", time.Second),
		StandbyTimeout:   envDurationMS("ARCA_HA_STANDBY_TIMEOUT_MS", 3*time.Second),
		LeaseTTL:         time.Duration(envInt("ARCA_HA_LEASE_TTL_SECONDS", 5)) * time.Second,
		PluginLease:      envInt("ARCA_HA_PLUGIN_LEASE_SECONDS", 3),
		FullSyncInterval: time.Duration(envInt("ARCA_HA_FULL_SYNC_SECONDS", 30)) * time.Second,
		PathInterval:     envDurationMS("ARCA_HA_PATH_INTERVAL_MS", time.Second),
		PathFailures:     envInt("ARCA_HA_PATH_FAILURES", 3),
		VirtualMAC:       strings.TrimSpace(os.Getenv("ARCA_HA_VIRTUAL_MAC")),
		TLSCert:          strings.TrimSpace(os.Getenv("ARCA_HA_TLS_CERT")),
		TLSKey:           strings.TrimSpace(os.Getenv("ARCA_HA_TLS_KEY")),
		TLSCA:            strings.TrimSpace(os.Getenv("ARCA_HA_TLS_CA")),
	}
	cfg.InsecurePlaintext = strings.TrimSpace(os.Getenv("ARCA_HA_INSECURE_PLAINTEXT")) == "1"
	for _, raw := range strings.Split(cfg.WitnessURL, ",") {
		u := strings.TrimRight(strings.TrimSpace(raw), "/")
		if u != "" {
			cfg.WitnessURLs = append(cfg.WitnessURLs, u)
		}
	}
	if len(cfg.WitnessURLs) > 0 {
		cfg.WitnessURL = cfg.WitnessURLs[0]
	}
	cfg.MaintenanceFile = strings.TrimSpace(os.Getenv("ARCA_HA_MAINTENANCE_FILE"))
	if cfg.MaintenanceFile == "" {
		cfg.MaintenanceFile = "/var/lib/arca-firewall/ha-maintenance"
	}
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ARCA_HA_MAINTENANCE"))) {
	case "1", "true", "yes", "on":
		cfg.Maintenance = true
	}
	if raw := strings.TrimSpace(os.Getenv("ARCA_HA_PATH_TARGETS")); raw != "" {
		for _, t := range strings.Split(raw, ",") {
			t = strings.TrimSpace(t)
			if t != "" {
				cfg.PathTargets = append(cfg.PathTargets, t)
			}
		}
	}
	if cfg.NodeID == "" {
		cfg.NodeID = "fw"
	}
	if cfg.Preferred == "" {
		cfg.Preferred = "active"
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = ":9443"
	}
	if cfg.IfacesConf == "" {
		cfg.IfacesConf = "/etc/arca-firewall/vpp-ifaces.conf"
	}
	return cfg
}

type leaseResponse struct {
	Holder      string `json:"holder"`
	ExpiresUnix int64  `json:"expires_unix_ms"`
	RemainingMS int64  `json:"remaining_ms,omitempty"`
	Error       string `json:"error,omitempty"`
}

type syncPayload struct {
	Node          string         `json:"node"`
	Config        *config.Config `json:"config,omitempty"`
	ConfigSeq     uint64         `json:"config_seq,omitempty"`
	Sessions      string         `json:"sessions,omitempty"`
	SessionsDelta string         `json:"sessions_delta,omitempty"`
	Full          bool           `json:"full,omitempty"`
}

// Manager runs the HA state machine and peer synchronization HTTP server.
type Manager struct {
	cfg      Config
	engine   *daemon.Engine
	ifaces   InterfaceController
	logger   *log.Logger
	client   *http.Client
	mu       sync.Mutex
	active   bool
	start    time.Time
	lastHB   time.Time
	lastTry  time.Time
	leaseExp time.Time
	stopCh   chan struct{}
	stopOnce sync.Once
	server   *http.Server
	listener net.Listener

	tlsConfig *tls.Config
	applyMu   sync.Mutex
	seq       syncState

	lastSent             map[string]sessionSyncRecord
	lastConfigHash       string
	needsFull            bool
	lastAck, lastApplied time.Time
	lastFullSync         time.Time
	lastDown             time.Time
	lastInterruption     time.Duration
	pathFails            int
	pathHealthy          bool
	pathLastError        string
	lastPathCheck        time.Time
	Probe                func(target string) error
	quorum               int
	witnessHeld          int
	maintenance          bool
}

// NewManager creates an HA manager.
func NewManager(cfg Config, engine *daemon.Engine, ifaces InterfaceController, logger *log.Logger) *Manager {
	if logger == nil {
		logger = log.New(os.Stderr, "arca-fw-ha: ", log.LstdFlags)
	}
	if cfg.FullSyncInterval <= 0 {
		cfg.FullSyncInterval = 30 * time.Second
	}
	if cfg.PathInterval <= 0 {
		cfg.PathInterval = time.Second
	}
	if cfg.PathFailures <= 0 {
		cfg.PathFailures = 3
	}
	if v, ok := ifaces.(*VPPInterfaceController); ok && cfg.VirtualMAC != "" && v.VirtualMAC == "" {
		v.VirtualMAC = cfg.VirtualMAC
	}
	if len(cfg.WitnessURLs) == 0 {
		for _, raw := range strings.Split(cfg.WitnessURL, ",") {
			u := strings.TrimRight(strings.TrimSpace(raw), "/")
			if u != "" {
				cfg.WitnessURLs = append(cfg.WitnessURLs, u)
			}
		}
	} else {
		var cleaned []string
		seen := map[string]bool{}
		for _, raw := range cfg.WitnessURLs {
			u := strings.TrimRight(strings.TrimSpace(raw), "/")
			if u != "" && !seen[u] {
				seen[u] = true
				cleaned = append(cleaned, u)
			}
		}
		cfg.WitnessURLs = cleaned
	}
	if len(cfg.WitnessURLs) > 0 {
		cfg.WitnessURL = cfg.WitnessURLs[0]
	}
	if cfg.MaintenanceFile == "" {
		cfg.MaintenanceFile = "/var/lib/arca-firewall/ha-maintenance"
	}
	quorum := 0
	if len(cfg.WitnessURLs) > 0 {
		quorum = len(cfg.WitnessURLs)/2 + 1
	}
	return &Manager{
		cfg:         cfg,
		engine:      engine,
		ifaces:      ifaces,
		logger:      logger,
		client:      newPeerClient(),
		stopCh:      make(chan struct{}),
		lastSent:    map[string]sessionSyncRecord{},
		needsFull:   true,
		pathHealthy: true,
		Probe:       defaultPathProbe,
		quorum:      quorum,
		maintenance: cfg.Maintenance,
	}
}

func defaultPathProbe(target string) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	args := []string{"-c", "1", "-W", "1", target}
	cmdName := "ping"
	if strings.Contains(target, ":") {
		cmdName = "ping"
		args = []string{"-6", "-c", "1", "-W", "1", target}
	}
	if err := exec.CommandContext(ctx, cmdName, args...).Run(); err != nil {
		return fmt.Errorf("ping %s: %w", target, err)
	}
	return nil
}

type sessionSyncRecord struct {
	key    string
	line   string
	del    string
	stable string
}

func parseSessionSnapshot(text string) map[string]sessionSyncRecord {
	out := map[string]sessionSyncRecord{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line == "END" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 13 || fields[0] != "SYNC" {
			continue
		}
		fromVRF := "0"
		if len(fields) >= 15 {
			fromVRF = fields[13]
		}
		key := strings.Join([]string{fields[1], fields[2], fields[3], fields[4], fields[5], fromVRF}, "|")
		stableParts := make([]string, 0, len(fields))
		for i, f := range fields {
			if i == 11 { // remaining timeout decreases naturally on the standby
				continue
			}
			stableParts = append(stableParts, f)
		}
		del := "DEL " + strings.Join([]string{fields[1], fields[2], fields[3], fields[4], fields[5], fromVRF}, " ")
		out[key] = sessionSyncRecord{key: key, line: line, del: del, stable: strings.Join(stableParts, " ")}
	}
	return out
}

func configHash(cfg config.Config) string {
	data, _ := cfg.Marshal()
	sum := sha256.Sum256(data)
	return fmt.Sprintf("%x", sum[:])
}

func (m *Manager) authOK(r *http.Request) bool {
	return bearerOK(r.Header.Get("Authorization"), m.cfg.Token)
}

// Start starts the peer sync server and HA loop. It is a no-op when disabled.
func (m *Manager) Start() error {
	if !m.cfg.Enabled {
		return nil
	}
	m.start = time.Now()
	// Fence before validating so a node whose HA settings are refused does
	// not keep forwarding without a lease.
	if err := m.engine.SetLease(0); err != nil {
		m.logger.Printf("set initial lease: %v", err)
	}
	if err := m.ifaces.Demote(); err != nil {
		m.logger.Printf("initial demote: %v", err)
	}
	if err := m.prepare(); err != nil {
		return err
	}
	ln, err := net.Listen("tcp", m.cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", m.cfg.ListenAddr, err)
	}
	m.mu.Lock()
	m.maintenance = m.maintenanceRequested()
	m.mu.Unlock()

	mux := http.NewServeMux()
	mux.HandleFunc("/ha/sync", m.handleSync)
	mux.HandleFunc("/ha/status", func(w http.ResponseWriter, r *http.Request) {
		if !m.authOK(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		m.mu.Lock()
		resp := map[string]any{
			"node":         m.cfg.NodeID,
			"active":       m.active,
			"last_hb_unix": m.lastHB.Unix(),
			"sync":         m.syncStateLocked(),
			"config_seq":   m.seq.ConfigSeq,
		}
		m.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})
	m.server = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          m.logger,
	}
	scheme := "http"
	if m.tlsConfig != nil {
		scheme = "https"
		ln = tls.NewListener(ln, m.tlsConfig)
	}
	m.listener = ln
	go func() {
		m.logger.Printf("HA sync server listening on %s://%s (node=%s preferred=%s)", scheme, ln.Addr(), m.cfg.NodeID, m.cfg.Preferred)
		if err := m.server.Serve(ln); err != nil && err != http.ErrServerClosed {
			m.logger.Printf("HA sync server error: %v", err)
		}
	}()
	go m.loop()
	return nil
}

// Stop releases leadership and stops the HA loop.
func (m *Manager) Stop() {
	if !m.cfg.Enabled {
		return
	}
	m.stopOnce.Do(func() { close(m.stopCh) })
	if m.server != nil {
		_ = m.server.Close()
	}
	m.mu.Lock()
	active := m.active
	m.active = false
	m.witnessHeld = 0
	m.mu.Unlock()
	if active {
		// Stop forwarding before releasing witness leases so a peer cannot be
		// promoted while this node is still forwarding.
		_ = m.engine.SetLease(0)
		_ = m.ifaces.Demote()
		m.releaseLeases()
	}
	m.client.CloseIdleConnections()
}

type syncReply struct {
	OK        bool   `json:"ok"`
	Error     string `json:"error,omitempty"`
	ConfigSeq uint64 `json:"config_seq,omitempty"`
}

func (m *Manager) handleSync(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !m.authOK(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxSyncBody))
	if err != nil {
		code := http.StatusBadRequest
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			code = http.StatusRequestEntityTooLarge
		}
		http.Error(w, err.Error(), code)
		return
	}
	var payload syncPayload
	if err := json.Unmarshal(body, &payload); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	m.applyMu.Lock()
	defer m.applyMu.Unlock()
	m.mu.Lock()
	active := m.active
	have := m.seq
	m.mu.Unlock()
	if active {
		http.Error(w, "node is active", http.StatusConflict)
		return
	}
	if payload.Config != nil {
		hash := configHash(*payload.Config)
		// An equal sequence must describe the same configuration: a node that
		// was behind when it took over may have reused numbers the peer
		// already holds. A peer that predates sequencing sends zero, which is
		// accepted only until this node has recorded a sequence.
		if payload.ConfigSeq < have.ConfigSeq || (payload.ConfigSeq == have.ConfigSeq && have.ConfigSeq != 0 && hash != have.ConfigHash) {
			m.logger.Printf("rejected configuration sync from %q: sequence %d is not newer than applied sequence %d", payload.Node, payload.ConfigSeq, have.ConfigSeq)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(syncReply{Error: "stale configuration sequence", ConfigSeq: have.ConfigSeq})
			return
		}
		if err := m.engine.SyncConfig(*payload.Config); err != nil {
			http.Error(w, "sync config: "+err.Error(), http.StatusInternalServerError)
			return
		}
		if next := (syncState{ConfigSeq: payload.ConfigSeq, ConfigHash: hash}); payload.ConfigSeq != 0 && next != have {
			m.mu.Lock()
			m.seq = next
			m.mu.Unlock()
			m.saveSyncState(next)
		}
	}
	if payload.Full {
		if err := m.engine.ImportSessions(payload.Sessions); err != nil {
			http.Error(w, "sync sessions: "+err.Error(), http.StatusInternalServerError)
			return
		}
	} else if payload.SessionsDelta != "" {
		if err := m.engine.SyncSessions(payload.SessionsDelta); err != nil {
			http.Error(w, "sync session delta: "+err.Error(), http.StatusInternalServerError)
			return
		}
	} else if payload.Sessions != "" {
		// Backward compatibility with older active nodes that always send a full snapshot.
		if err := m.engine.ImportSessions(payload.Sessions); err != nil {
			http.Error(w, "sync sessions: "+err.Error(), http.StatusInternalServerError)
			return
		}
	}
	m.mu.Lock()
	m.lastHB = time.Now()
	m.lastApplied = m.lastHB
	m.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"ok":true}`))
}

func (m *Manager) witnessCallURL(base, path string, req any, respOut *leaseResponse) error {
	if base == "" {
		return fmt.Errorf("witness URL not configured")
	}
	data, err := json.Marshal(req)
	if err != nil {
		return err
	}
	reqHTTP, err := http.NewRequest(http.MethodPost, base+path, bytes.NewReader(data))
	if err != nil {
		return err
	}
	reqHTTP.Header.Set("Content-Type", "application/json")
	reqHTTP.Header.Set("Authorization", "Bearer "+m.cfg.Token)
	resp, err := m.client.Do(reqHTTP)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var lr leaseResponse
	_ = json.NewDecoder(io.LimitReader(resp.Body, maxResponseBody)).Decode(&lr)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("witness %s: %s", path, lr.Error)
	}
	if respOut != nil {
		*respOut = lr
	}
	return nil
}

func (m *Manager) releaseLeases() {
	if len(m.cfg.WitnessURLs) == 0 {
		return
	}
	req := map[string]any{"node": m.cfg.NodeID}
	for _, base := range m.cfg.WitnessURLs {
		_ = m.witnessCallURL(base, "/lease/release", req, nil)
	}
	m.mu.Lock()
	m.witnessHeld = 0
	m.mu.Unlock()
}

func (m *Manager) maintenanceRequested() bool {
	if m.cfg.Maintenance {
		return true
	}
	if m.cfg.MaintenanceFile == "" {
		return false
	}
	if _, err := os.Stat(m.cfg.MaintenanceFile); err == nil {
		return true
	}
	return false
}

func leaseExpiry(lr leaseResponse, now time.Time, ttl time.Duration) time.Time {
	if lr.ExpiresUnix > 0 {
		return time.UnixMilli(lr.ExpiresUnix)
	}
	return now.Add(ttl)
}

func earliestTime(cur, next time.Time) time.Time {
	if cur.IsZero() || next.Before(cur) {
		return next
	}
	return cur
}

func (m *Manager) tryAcquire() bool {
	if m.maintenanceRequested() {
		m.mu.Lock()
		m.maintenance = true
		m.mu.Unlock()
		return false
	}
	if len(m.cfg.WitnessURLs) == 0 {
		m.logger.Printf("witness acquire failed: witness URL not configured")
		return false
	}
	req := map[string]any{"node": m.cfg.NodeID, "ttl_seconds": int(m.cfg.LeaseTTL.Seconds())}
	now := time.Now()
	granted := 0
	var grantedURLs []string
	var leaseExp time.Time
	for _, base := range m.cfg.WitnessURLs {
		var lr leaseResponse
		if err := m.witnessCallURL(base, "/lease/acquire", req, &lr); err != nil {
			m.logger.Printf("witness acquire failed (%s): %v", base, err)
			continue
		}
		if lr.Holder != "" && lr.Holder != m.cfg.NodeID {
			continue
		}
		granted++
		grantedURLs = append(grantedURLs, base)
		leaseExp = earliestTime(leaseExp, leaseExpiry(lr, now, m.cfg.LeaseTTL))
	}
	if granted < m.quorum {
		m.logger.Printf("witness acquire quorum not met: %d/%d (need %d)", granted, len(m.cfg.WitnessURLs), m.quorum)
		// Release any partial leases so they do not block the peer.
		releaseReq := map[string]any{"node": m.cfg.NodeID}
		for _, base := range grantedURLs {
			_ = m.witnessCallURL(base, "/lease/release", releaseReq, nil)
		}
		m.mu.Lock()
		m.witnessHeld = 0
		m.mu.Unlock()
		return false
	}
	m.mu.Lock()
	m.active = true
	m.lastAck = time.Time{}
	m.witnessHeld = granted
	if !m.lastDown.IsZero() {
		m.lastInterruption = now.Sub(m.lastDown)
		m.lastDown = time.Time{}
	} else if !m.lastHB.IsZero() {
		m.lastInterruption = now.Sub(m.lastHB)
	}
	m.leaseExp = leaseExp
	m.mu.Unlock()
	if err := m.ifaces.Promote(); err != nil {
		m.logger.Printf("CRITICAL: promote interfaces failed: %v; demoting", err)
		m.demote("promote failed")
		return false
	}
	if err := m.engine.SetLease(m.cfg.PluginLease); err != nil {
		m.logger.Printf("CRITICAL: set plugin lease failed: %v; demoting", err)
		m.demote("lease set failed")
		return false
	}
	m.logger.Printf("promoted to ACTIVE (lease until %s, witnesses %d/%d)", m.leaseExp.Format(time.RFC3339), granted, len(m.cfg.WitnessURLs))
	m.sendSync()
	return true
}

func (m *Manager) demote(reason string) {
	m.mu.Lock()
	wasActive := m.active
	m.active = false
	m.witnessHeld = 0
	m.lastHB = time.Now()
	if wasActive {
		m.lastDown = m.lastHB
		m.lastApplied = time.Time{}
	}
	m.mu.Unlock()
	if wasActive {
		m.logger.Printf("demoting from ACTIVE: %s", reason)
	}
	// Stop forwarding before releasing witness leases so the peer cannot be
	// promoted while this node is still forwarding.
	_ = m.engine.SetLease(0)
	_ = m.ifaces.Demote()
	if wasActive {
		m.releaseLeases()
	}
}

func (m *Manager) renewLease() bool {
	if len(m.cfg.WitnessURLs) == 0 {
		return false
	}
	req := map[string]any{"node": m.cfg.NodeID, "ttl_seconds": int(m.cfg.LeaseTTL.Seconds())}
	now := time.Now()
	granted := 0
	var leaseExp time.Time
	for _, base := range m.cfg.WitnessURLs {
		var lr leaseResponse
		err := m.witnessCallURL(base, "/lease/renew", req, &lr)
		if err != nil {
			// The witness may have restarted or lost the lease; try to acquire
			// it again so a recovered witness rejoins the quorum.
			var lr2 leaseResponse
			if err2 := m.witnessCallURL(base, "/lease/acquire", req, &lr2); err2 != nil {
				m.logger.Printf("witness renew failed (%s): %v", base, err)
				continue
			}
			lr = lr2
		}
		if lr.Holder != "" && lr.Holder != m.cfg.NodeID {
			continue
		}
		granted++
		leaseExp = earliestTime(leaseExp, leaseExpiry(lr, now, m.cfg.LeaseTTL))
	}
	if granted < m.quorum {
		m.logger.Printf("witness renew quorum lost: %d/%d (need %d)", granted, len(m.cfg.WitnessURLs), m.quorum)
		return false
	}
	m.mu.Lock()
	m.witnessHeld = granted
	m.leaseExp = leaseExp
	m.mu.Unlock()
	return true
}

func (m *Manager) sendSync() {
	if m.cfg.PeerURL == "" {
		return
	}
	sessions, err := m.engine.ExportSessions()
	if err != nil {
		m.logger.Printf("export sessions: %v", err)
		m.mu.Lock()
		m.needsFull = true
		m.mu.Unlock()
		return
	}
	cfg := m.engine.ConfigForSync()
	now := time.Now()
	hash := configHash(cfg)
	m.mu.Lock()
	full := m.needsFull || len(m.lastSent) == 0 || (m.cfg.FullSyncInterval > 0 && now.Sub(m.lastFullSync) >= m.cfg.FullSyncInterval)
	payload := syncPayload{Node: m.cfg.NodeID}
	var issued *syncState
	if full || hash != m.lastConfigHash {
		if m.seq.ConfigSeq == 0 || hash != m.seq.ConfigHash {
			m.seq = syncState{ConfigSeq: m.seq.ConfigSeq + 1, ConfigHash: hash}
			st := m.seq
			issued = &st
		}
		payload.Config = &cfg
		payload.ConfigSeq = m.seq.ConfigSeq
		m.lastConfigHash = hash
	}
	if full {
		payload.Full = true
		payload.Sessions = sessions
		m.lastSent = parseSessionSnapshot(sessions)
		m.lastFullSync = now
	} else {
		cur := parseSessionSnapshot(sessions)
		var lines []string
		for key, rec := range cur {
			old, ok := m.lastSent[key]
			if !ok || old.stable != rec.stable {
				lines = append(lines, rec.line)
			}
		}
		var dels []string
		for key, old := range m.lastSent {
			if _, ok := cur[key]; !ok {
				dels = append(dels, old.del)
			}
		}
		sort.Strings(lines)
		sort.Strings(dels)
		if len(lines)+len(dels) > 0 {
			// Release retired NAT bindings before another flow reuses the port.
			payload.SessionsDelta = strings.Join(append(dels, lines...), "\n") + "\n"
		}
		m.lastSent = cur
	}
	m.mu.Unlock()
	if issued != nil {
		m.saveSyncState(*issued)
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return
	}
	req, err := http.NewRequest(http.MethodPost, m.cfg.PeerURL+"/ha/sync", bytes.NewReader(data))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+m.cfg.Token)
	resp, err := m.client.Do(req)
	if err != nil {
		m.mu.Lock()
		m.needsFull = true
		m.mu.Unlock()
		return
	}
	reply, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody))
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		m.mu.Lock()
		m.needsFull = true
		m.mu.Unlock()
		if resp.StatusCode == http.StatusConflict && payload.Config != nil {
			m.advancePast(reply)
		}
		return
	}
	m.mu.Lock()
	m.needsFull = false
	m.lastAck = time.Now()
	m.mu.Unlock()
}

// advancePast handles a standby that already holds this sequence or a later
// one, which happens when this node took over without the peer's newest
// configuration or lost its sequence file. The lease holder's configuration
// wins, so it is reissued above the peer's sequence on the next heartbeat.
func (m *Manager) advancePast(reply []byte) {
	var r syncReply
	if json.Unmarshal(reply, &r) != nil || r.ConfigSeq == 0 || r.ConfigSeq == math.MaxUint64 {
		return
	}
	m.mu.Lock()
	if r.ConfigSeq < m.seq.ConfigSeq {
		m.mu.Unlock()
		return
	}
	m.seq.ConfigSeq = r.ConfigSeq + 1
	st := m.seq
	m.mu.Unlock()
	m.logger.Printf("peer holds configuration sequence %d; reissuing the active configuration as sequence %d", r.ConfigSeq, st.ConfigSeq)
	m.saveSyncState(st)
}

// SyncState uses successful peer exchanges, not role changes or lease renewal.
func (m *Manager) SyncState() string {
	if m == nil || !m.cfg.Enabled {
		return "disabled"
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.syncStateLocked()
}

func (m *Manager) syncStateLocked() string {
	last := m.lastApplied
	if m.active {
		if m.cfg.PeerURL == "" {
			return "no-peer"
		}
		if m.needsFull {
			return "full-sync-pending"
		}
		last = m.lastAck
	}
	if last.IsZero() {
		return "never"
	}
	if time.Since(last) >= m.cfg.StandbyTimeout {
		return "stale"
	}
	return "current"
}

// Status returns a human-readable HA status block plus enabled/active flags.
func (m *Manager) Status() (string, bool, bool) {
	if m == nil || !m.cfg.Enabled {
		return "", false, false
	}
	m.mu.Lock()
	active := m.active
	leaseExp := m.leaseExp
	lastHB := m.lastHB
	pathHealthy := m.pathHealthy
	pathFails := m.pathFails
	pathErr := m.pathLastError
	lastInterruption := m.lastInterruption
	m.mu.Unlock()
	role := "standby"
	if active {
		role = "active"
	}
	m.mu.Lock()
	witnessHeld := m.witnessHeld
	maintenance := m.maintenance
	m.mu.Unlock()
	var b strings.Builder
	fmt.Fprintf(&b, "HA: enabled (node=%s preferred=%s role=%s)\n", m.cfg.NodeID, m.cfg.Preferred, role)
	fmt.Fprintf(&b, "HA witnesses: %d quorum=%d held=%d\n", len(m.cfg.WitnessURLs), m.quorum, witnessHeld)
	if maintenance {
		fmt.Fprintf(&b, "HA maintenance: enabled (no promotion; file=%s)\n", m.cfg.MaintenanceFile)
	}
	if active {
		fmt.Fprintf(&b, "HA lease expires: %s\n", leaseExp.Format(time.RFC3339))
	} else if !lastHB.IsZero() {
		fmt.Fprintf(&b, "HA last peer sync: %s\n", lastHB.Format(time.RFC3339))
	} else {
		b.WriteString("HA last peer sync: never\n")
	}
	if len(m.cfg.PathTargets) > 0 {
		state := "healthy"
		if !pathHealthy {
			state = fmt.Sprintf("unhealthy (%d/%d failures", pathFails, m.cfg.PathFailures)
			if pathErr != "" {
				state += ": " + pathErr
			}
			state += ")"
		}
		fmt.Fprintf(&b, "HA path monitor: %s targets=%s\n", state, strings.Join(m.cfg.PathTargets, ","))
	}
	if lastInterruption > 0 {
		fmt.Fprintf(&b, "HA last interruption: %s\n", lastInterruption.Round(time.Millisecond))
	}
	return b.String(), true, active
}

func (m *Manager) probePath(now time.Time) {
	if len(m.cfg.PathTargets) == 0 {
		return
	}
	healthy := false
	var lastErr error
	for _, target := range m.cfg.PathTargets {
		if err := m.Probe(target); err == nil {
			healthy = true
			break
		} else {
			lastErr = err
		}
	}
	m.mu.Lock()
	m.lastPathCheck = now
	m.pathHealthy = healthy
	if healthy {
		m.pathFails = 0
		m.pathLastError = ""
	} else {
		m.pathFails++
		if lastErr != nil {
			m.pathLastError = lastErr.Error()
		}
	}
	fails := m.pathFails
	active := m.active
	m.mu.Unlock()
	if !healthy && fails >= m.cfg.PathFailures && active {
		m.logger.Printf("path monitor failed (%d consecutive failures): demoting", fails)
		m.demote("path monitor failed")
	}
}

func (m *Manager) loop() {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-m.stopCh:
			return
		case now := <-ticker.C:
			maint := m.maintenanceRequested()
			m.mu.Lock()
			m.maintenance = maint
			wasActive := m.active
			lastPathCheck := m.lastPathCheck
			m.mu.Unlock()
			if maint {
				if wasActive {
					m.demote("maintenance mode")
				}
				continue
			}
			if len(m.cfg.PathTargets) > 0 && (lastPathCheck.IsZero() || now.Sub(lastPathCheck) >= m.cfg.PathInterval) {
				m.probePath(now)
			}
			m.mu.Lock()
			active := m.active
			leaseExp := m.leaseExp
			lastHB := m.lastHB
			lastTry := m.lastTry
			pathHealthy := m.pathHealthy
			pathFails := m.pathFails
			m.mu.Unlock()

			if active {
				if now.After(leaseExp.Add(-500 * time.Millisecond)) {
					if !m.renewLease() {
						m.demote("witness lease renewal failed")
						continue
					}
				}
				// Keep the data plane lease short so a frozen daemon stops forwarding.
				if err := m.engine.SetLease(m.cfg.PluginLease); err != nil {
					m.logger.Printf("set plugin lease failed: %v", err)
				}
				if now.Sub(lastTry) >= m.cfg.Heartbeat {
					m.mu.Lock()
					m.lastTry = now
					m.mu.Unlock()
					m.sendSync()
				}
				continue
			}

			shouldTry := false
			if lastHB.IsZero() {
				if m.cfg.Preferred == "active" {
					shouldTry = true
				} else if now.Sub(m.start) >= m.cfg.StandbyTimeout {
					shouldTry = true
				}
			} else if now.Sub(lastHB) >= m.cfg.StandbyTimeout {
				shouldTry = true
			}
			if len(m.cfg.PathTargets) > 0 && (!pathHealthy || pathFails >= m.cfg.PathFailures) {
				shouldTry = false
			}
			if shouldTry && now.Sub(lastTry) >= m.cfg.Heartbeat {
				m.mu.Lock()
				m.lastTry = now
				m.mu.Unlock()
				m.tryAcquire()
			}
		}
	}
}
