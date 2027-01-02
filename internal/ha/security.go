package ha

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// placeholderToken is the value shipped in ha.env.example and witness.env.example.
const placeholderToken = "replace-with-a-shared-secret"

const (
	maxSyncBody     = 32 << 20
	maxResponseBody = 1 << 20
)

func checkToken(token string) error {
	switch strings.TrimSpace(token) {
	case "":
		return fmt.Errorf("ARCA_HA_TOKEN is not set; HA peer sync and witness requests require a shared secret")
	case placeholderToken:
		return fmt.Errorf("ARCA_HA_TOKEN is still the example placeholder; generate a secret, for example with `openssl rand -hex 32`")
	}
	return nil
}

// bearerOK compares digests so the comparison time does not depend on the
// position of the first differing byte or on the token length.
func bearerOK(header, token string) bool {
	const prefix = "Bearer "
	if token == "" || !strings.HasPrefix(header, prefix) {
		return false
	}
	got := sha256.Sum256([]byte(header[len(prefix):]))
	want := sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare(got[:], want[:]) == 1
}

func loopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func loopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	return err == nil && loopbackHost(host)
}

func parseEndpoint(name, raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%s %q: %w", name, raw, err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return nil, fmt.Errorf("%s %q: expected an http:// or https:// URL", name, raw)
	}
	return u, nil
}

// plaintextEndpoints lists the configured endpoints that would carry the
// token and the configuration unencrypted beyond the local host.
func (m *Manager) plaintextEndpoints() ([]string, error) {
	var out []string
	if m.cfg.TLSCert == "" && !loopbackListen(m.cfg.ListenAddr) {
		out = append(out, "listener "+m.cfg.ListenAddr)
	}
	check := func(name, raw string) error {
		u, err := parseEndpoint(name, raw)
		if err != nil {
			return err
		}
		if u.Scheme == "http" && !loopbackHost(u.Hostname()) {
			out = append(out, name+" "+raw)
		}
		return nil
	}
	if m.cfg.PeerURL != "" {
		if err := check("peer", m.cfg.PeerURL); err != nil {
			return nil, err
		}
	}
	for _, w := range m.cfg.WitnessURLs {
		if err := check("witness", w); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// prepare validates the security settings and builds the TLS configuration.
func (m *Manager) prepare() error {
	if err := checkToken(m.cfg.Token); err != nil {
		return err
	}
	if (m.cfg.TLSCert == "") != (m.cfg.TLSKey == "") {
		return fmt.Errorf("ARCA_HA_TLS_CERT and ARCA_HA_TLS_KEY must be set together")
	}
	plain, err := m.plaintextEndpoints()
	if err != nil {
		return err
	}
	if len(plain) > 0 {
		if !m.cfg.InsecurePlaintext {
			return fmt.Errorf("%s would carry the HA token and the configuration without TLS; configure ARCA_HA_TLS_CERT, ARCA_HA_TLS_KEY and https:// URLs, or set ARCA_HA_INSECURE_PLAINTEXT=1 only on a link where every host is trusted", strings.Join(plain, ", "))
		}
		for _, p := range plain {
			m.logger.Printf("WARNING: HA %s is NOT encrypted: the token and the full configuration including secrets cross the network in cleartext (ARCA_HA_INSECURE_PLAINTEXT=1)", p)
		}
	}
	m.tlsConfig = nil
	if m.cfg.TLSCert != "" {
		cert, err := tls.LoadX509KeyPair(m.cfg.TLSCert, m.cfg.TLSKey)
		if err != nil {
			return fmt.Errorf("load HA TLS certificate: %w", err)
		}
		m.tlsConfig = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	}
	if m.cfg.TLSCA != "" {
		data, err := os.ReadFile(m.cfg.TLSCA)
		if err != nil {
			return fmt.Errorf("load HA TLS CA: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(data) {
			return fmt.Errorf("load HA TLS CA: no certificate found in %s", m.cfg.TLSCA)
		}
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
		m.client.Transport = transport
	}
	return m.loadSyncState()
}

func newPeerClient() *http.Client {
	return &http.Client{
		Timeout: 2 * time.Second,
		// A redirect could move the bearer token to another scheme or port.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// syncState is the newest configuration this node has issued as the active
// node or applied as the standby. It survives restarts so that an older sync
// captured earlier cannot be replayed after the daemon comes back.
type syncState struct {
	ConfigSeq  uint64 `json:"config_seq"`
	ConfigHash string `json:"config_hash,omitempty"`
}

func (m *Manager) syncStatePath() string {
	if m.cfg.StateFile != "" {
		return m.cfg.StateFile
	}
	if m.engine == nil || m.engine.StatePath == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(m.engine.StatePath), "ha-sync.json")
}

func (m *Manager) loadSyncState() error {
	path := m.syncStatePath()
	if path == "" {
		return nil
	}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read HA sync state: %w", err)
	}
	var st syncState
	if err := json.Unmarshal(data, &st); err != nil {
		return fmt.Errorf("parse HA sync state %s: %w (remove the file to reset the sequence)", path, err)
	}
	m.mu.Lock()
	m.seq = st
	m.mu.Unlock()
	return nil
}

func (m *Manager) saveSyncState(st syncState) {
	path := m.syncStatePath()
	if path == "" {
		return
	}
	data, err := json.Marshal(st)
	if err == nil {
		err = os.MkdirAll(filepath.Dir(path), 0750)
	}
	if err == nil {
		tmp := path + ".tmp"
		if err = os.WriteFile(tmp, append(data, '\n'), 0600); err == nil {
			err = os.Rename(tmp, path)
		}
	}
	if err != nil {
		m.logger.Printf("persist HA sync state: %v", err)
	}
}
