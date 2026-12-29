package ha

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/akam1o/arca-firewall/internal/config"
	"github.com/akam1o/arca-firewall/internal/daemon"
)

// Config holds node-local HA settings, normally read from the environment.
type Config struct {
	Enabled        bool
	NodeID         string
	Preferred      string // active or standby
	ListenAddr     string
	PeerURL        string
	WitnessURL     string
	Token          string
	IfacesConf     string
	Heartbeat      time.Duration
	StandbyTimeout time.Duration
	LeaseTTL       time.Duration
	PluginLease    int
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
		Enabled:        strings.TrimSpace(os.Getenv("ARCA_HA_ENABLED")) == "1",
		NodeID:         strings.TrimSpace(os.Getenv("ARCA_HA_NODE_ID")),
		Preferred:      strings.ToLower(strings.TrimSpace(os.Getenv("ARCA_HA_PREFERRED"))),
		ListenAddr:     strings.TrimSpace(os.Getenv("ARCA_HA_LISTEN")),
		PeerURL:        strings.TrimRight(strings.TrimSpace(os.Getenv("ARCA_HA_PEER")), "/"),
		WitnessURL:     strings.TrimRight(strings.TrimSpace(os.Getenv("ARCA_HA_WITNESS")), "/"),
		Token:          os.Getenv("ARCA_HA_TOKEN"),
		IfacesConf:     os.Getenv("ARCA_HA_IFACES_CONF"),
		Heartbeat:      envDurationMS("ARCA_HA_HEARTBEAT_MS", time.Second),
		StandbyTimeout: envDurationMS("ARCA_HA_STANDBY_TIMEOUT_MS", 3*time.Second),
		LeaseTTL:       time.Duration(envInt("ARCA_HA_LEASE_TTL_SECONDS", 5)) * time.Second,
		PluginLease:    envInt("ARCA_HA_PLUGIN_LEASE_SECONDS", 3),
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
	Node     string        `json:"node"`
	Config   config.Config `json:"config"`
	Sessions string        `json:"sessions"`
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
	server   *http.Server
}

// NewManager creates an HA manager.
func NewManager(cfg Config, engine *daemon.Engine, ifaces InterfaceController, logger *log.Logger) *Manager {
	if logger == nil {
		logger = log.New(os.Stderr, "arca-fw-ha: ", log.LstdFlags)
	}
	return &Manager{
		cfg:    cfg,
		engine: engine,
		ifaces: ifaces,
		logger: logger,
		client: &http.Client{Timeout: 2 * time.Second},
		stopCh: make(chan struct{}),
	}
}

func (m *Manager) authOK(r *http.Request) bool {
	if m.cfg.Token == "" {
		return true
	}
	return r.Header.Get("Authorization") == "Bearer "+m.cfg.Token
}

// Start starts the peer sync server and HA loop. It is a no-op when disabled.
func (m *Manager) Start() error {
	if !m.cfg.Enabled {
		return nil
	}
	m.start = time.Now()
	if err := m.engine.SetLease(0); err != nil {
		m.logger.Printf("set initial lease: %v", err)
	}
	if err := m.ifaces.Demote(); err != nil {
		m.logger.Printf("initial demote: %v", err)
	}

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
		}
		m.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})
	m.server = &http.Server{Addr: m.cfg.ListenAddr, Handler: mux}
	go func() {
		m.logger.Printf("HA sync server listening on %s (node=%s preferred=%s)", m.cfg.ListenAddr, m.cfg.NodeID, m.cfg.Preferred)
		if err := m.server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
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
	close(m.stopCh)
	if m.server != nil {
		_ = m.server.Close()
	}
	m.mu.Lock()
	active := m.active
	m.active = false
	m.mu.Unlock()
	if active {
		_ = m.witnessCall("/lease/release", map[string]any{"node": m.cfg.NodeID}, nil)
		_ = m.engine.SetLease(0)
		_ = m.ifaces.Demote()
	}
}

func (m *Manager) handleSync(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || !m.authOK(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 32<<20))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var payload syncPayload
	if err := json.Unmarshal(body, &payload); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	m.mu.Lock()
	active := m.active
	m.mu.Unlock()
	if active {
		http.Error(w, "node is active", http.StatusConflict)
		return
	}
	if err := m.engine.SyncConfig(payload.Config); err != nil {
		http.Error(w, "sync config: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if err := m.engine.ImportSessions(payload.Sessions); err != nil {
		http.Error(w, "sync sessions: "+err.Error(), http.StatusInternalServerError)
		return
	}
	m.mu.Lock()
	m.lastHB = time.Now()
	m.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"ok":true}`))
}

func (m *Manager) witnessCall(path string, req any, respOut *leaseResponse) error {
	if m.cfg.WitnessURL == "" {
		return fmt.Errorf("witness URL not configured")
	}
	data, err := json.Marshal(req)
	if err != nil {
		return err
	}
	reqHTTP, err := http.NewRequest(http.MethodPost, m.cfg.WitnessURL+path, bytes.NewReader(data))
	if err != nil {
		return err
	}
	reqHTTP.Header.Set("Content-Type", "application/json")
	if m.cfg.Token != "" {
		reqHTTP.Header.Set("Authorization", "Bearer "+m.cfg.Token)
	}
	resp, err := m.client.Do(reqHTTP)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var lr leaseResponse
	_ = json.NewDecoder(resp.Body).Decode(&lr)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("witness %s: %s", path, lr.Error)
	}
	if respOut != nil {
		*respOut = lr
	}
	return nil
}

func (m *Manager) tryAcquire() bool {
	req := map[string]any{"node": m.cfg.NodeID, "ttl_seconds": int(m.cfg.LeaseTTL.Seconds())}
	var lr leaseResponse
	if err := m.witnessCall("/lease/acquire", req, &lr); err != nil {
		m.logger.Printf("witness acquire failed: %v", err)
		return false
	}
	m.mu.Lock()
	m.active = true
	if lr.ExpiresUnix > 0 {
		m.leaseExp = time.UnixMilli(lr.ExpiresUnix)
	} else {
		m.leaseExp = time.Now().Add(m.cfg.LeaseTTL)
	}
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
	m.logger.Printf("promoted to ACTIVE (lease until %s)", m.leaseExp.Format(time.RFC3339))
	m.sendSync()
	return true
}

func (m *Manager) demote(reason string) {
	m.mu.Lock()
	wasActive := m.active
	m.active = false
	m.lastHB = time.Now()
	m.mu.Unlock()
	if wasActive {
		m.logger.Printf("demoting from ACTIVE: %s", reason)
	}
	_ = m.engine.SetLease(0)
	_ = m.ifaces.Demote()
}

func (m *Manager) renewLease() bool {
	req := map[string]any{"node": m.cfg.NodeID, "ttl_seconds": int(m.cfg.LeaseTTL.Seconds())}
	var lr leaseResponse
	if err := m.witnessCall("/lease/renew", req, &lr); err != nil {
		m.logger.Printf("witness renew failed: %v", err)
		return false
	}
	m.mu.Lock()
	if lr.ExpiresUnix > 0 {
		m.leaseExp = time.UnixMilli(lr.ExpiresUnix)
	} else {
		m.leaseExp = time.Now().Add(m.cfg.LeaseTTL)
	}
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
		return
	}
	payload := syncPayload{
		Node:     m.cfg.NodeID,
		Config:   m.engine.ConfigForSync(),
		Sessions: sessions,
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
	if m.cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+m.cfg.Token)
	}
	resp, err := m.client.Do(req)
	if err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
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
	m.mu.Unlock()
	role := "standby"
	if active {
		role = "active"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "HA: enabled (node=%s preferred=%s role=%s)\n", m.cfg.NodeID, m.cfg.Preferred, role)
	if active {
		fmt.Fprintf(&b, "HA lease expires: %s\n", leaseExp.Format(time.RFC3339))
	} else if !lastHB.IsZero() {
		fmt.Fprintf(&b, "HA last peer sync: %s\n", lastHB.Format(time.RFC3339))
	} else {
		b.WriteString("HA last peer sync: never\n")
	}
	return b.String(), true, active
}

func (m *Manager) loop() {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-m.stopCh:
			return
		case now := <-ticker.C:
			m.mu.Lock()
			active := m.active
			leaseExp := m.leaseExp
			lastHB := m.lastHB
			lastTry := m.lastTry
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
			if shouldTry && now.Sub(lastTry) >= m.cfg.Heartbeat {
				m.mu.Lock()
				m.lastTry = now
				m.mu.Unlock()
				m.tryAcquire()
			}
		}
	}
}
