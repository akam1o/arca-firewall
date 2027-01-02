// Package netconf implements a NETCONF over SSH server for arca-firewall.
package netconf

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/akam1o/arca-firewall/internal/config"
	"github.com/akam1o/arca-firewall/internal/webui"
	"github.com/akam1o/arca-firewall/internal/yang"
)

const BaseNamespace = "urn:ietf:params:xml:ns:netconf:base:1.0"

const (
	maxAuthTries                   = 3
	maxChannelsPerConnection       = 4
	defaultHandshakeTimeout        = 20 * time.Second
	defaultIdleTimeout             = 30 * time.Minute
	defaultMaxConnections          = 64
	defaultMaxConnectionsPerSource = 8
	defaultMaxSessions             = 32
	defaultMaxMessageBytes         = 16 << 20
	refusalLogInterval             = 10 * time.Second
	// framingSlack covers a chunk header or an end-of-message marker read
	// after the message itself has reached the size limit.
	framingSlack = 16
)

// Engine is the daemon interface used by the NETCONF server.
type Engine interface {
	GetDatastore(name string) (config.Config, error)
	EditCandidateAs(owner, author string, edit func(config.Config) (config.Config, error)) error
	ValidateCandidate() error
	Commit(owner string) error
	CommitConfirmed(owner string, minutes int) error
	DiscardCandidate(owner string) error
	CancelCommit(owner string) error
	AcquireLock(owner string) error
	ReleaseLock(owner string) error
	AllowedManagementSources() []string
	Authorize(author, action string) error
	RecordAudit(author, action, detail string, err error)
}

// Config configures the NETCONF over SSH server. Zero limits select the
// defaults.
type Config struct {
	Addr               string
	HostKeyPath        string
	AuthorizedKeysPath string
	Password           string

	HandshakeTimeout        time.Duration
	IdleTimeout             time.Duration
	MaxConnections          int
	MaxConnectionsPerSource int
	MaxSessions             int
	MaxMessageBytes         int
}

func (c Config) handshakeTimeout() time.Duration {
	if c.HandshakeTimeout > 0 {
		return c.HandshakeTimeout
	}
	return defaultHandshakeTimeout
}

func (c Config) idleTimeout() time.Duration {
	if c.IdleTimeout > 0 {
		return c.IdleTimeout
	}
	return defaultIdleTimeout
}

func (c Config) maxConnections() int {
	if c.MaxConnections > 0 {
		return c.MaxConnections
	}
	return defaultMaxConnections
}

func (c Config) maxConnectionsPerSource() int {
	if c.MaxConnectionsPerSource > 0 {
		return c.MaxConnectionsPerSource
	}
	return defaultMaxConnectionsPerSource
}

func (c Config) maxSessions() int {
	if c.MaxSessions > 0 {
		return c.MaxSessions
	}
	return defaultMaxSessions
}

func (c Config) maxMessageBytes() int {
	if c.MaxMessageBytes > 0 {
		return c.MaxMessageBytes
	}
	return defaultMaxMessageBytes
}

// Server serves NETCONF RPCs over SSH subsystem "netconf".
type Server struct {
	cfg      Config
	engine   Engine
	logger   *log.Logger
	listener net.Listener
	signer   ssh.Signer
	sessions atomic.Uint64
	guard    *webui.LoginGuard

	mu          sync.Mutex
	closed      bool
	conns       map[net.Conn]string
	sources     map[string]int
	active      int
	lastRefusal time.Time
}

// NewServer creates a NETCONF server.
func NewServer(cfg Config, engine Engine, logger *log.Logger) *Server {
	if logger == nil {
		logger = log.New(os.Stderr, "arca-netconf: ", log.LstdFlags)
	}
	return &Server{
		cfg:     cfg,
		engine:  engine,
		logger:  logger,
		guard:   webui.NewLoginGuard(nil),
		conns:   map[net.Conn]string{},
		sources: map[string]int{},
	}
}

// Start loads the host key, listens and accepts SSH connections.
func (s *Server) Start() error {
	signer, err := loadOrCreateHostKey(s.cfg.HostKeyPath)
	if err != nil {
		return fmt.Errorf("netconf host key: %w", err)
	}
	s.signer = signer
	s.warnAuthorizedKeys()
	ln, err := net.Listen("tcp", s.cfg.Addr)
	if err != nil {
		return err
	}
	s.listener = ln
	go s.acceptLoop()
	return nil
}

// Addr returns the listening address after Start.
func (s *Server) Addr() string {
	if s.listener == nil {
		return ""
	}
	return s.listener.Addr().String()
}

// Close stops accepting connections and ends the open ones.
func (s *Server) Close() error {
	s.mu.Lock()
	s.closed = true
	conns := make([]net.Conn, 0, len(s.conns))
	for conn := range s.conns {
		conns = append(conns, conn)
	}
	s.mu.Unlock()
	var err error
	if s.listener != nil {
		err = s.listener.Close()
	}
	for _, conn := range conns {
		_ = conn.Close()
	}
	return err
}

func (s *Server) acceptLoop() {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}
		go s.handleConn(conn)
	}
}

func connSource(addr net.Addr) string {
	if tcp, ok := addr.(*net.TCPAddr); ok {
		return tcp.IP.String()
	}
	return addr.String()
}

// track admits conn unless the server is closing or a connection limit is
// reached.
func (s *Server) track(conn net.Conn) error {
	src := connSource(conn.RemoteAddr())
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("server is closing")
	}
	if len(s.conns) >= s.cfg.maxConnections() {
		return fmt.Errorf("limit of %d connections reached", s.cfg.maxConnections())
	}
	if s.sources[src] >= s.cfg.maxConnectionsPerSource() {
		return fmt.Errorf("limit of %d connections per source reached", s.cfg.maxConnectionsPerSource())
	}
	s.conns[conn] = src
	s.sources[src]++
	return nil
}

func (s *Server) untrack(conn net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	src, ok := s.conns[conn]
	if !ok {
		return
	}
	delete(s.conns, conn)
	if s.sources[src]--; s.sources[src] <= 0 {
		delete(s.sources, src)
	}
}

func (s *Server) beginSession() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active >= s.cfg.maxSessions() {
		return false
	}
	s.active++
	return true
}

func (s *Server) endSession() {
	s.mu.Lock()
	s.active--
	s.mu.Unlock()
}

// logRefusal reports connections and sessions refused by a limit without
// letting a flood of them fill the log.
func (s *Server) logRefusal(format string, args ...any) {
	s.mu.Lock()
	now := time.Now()
	quiet := now.Sub(s.lastRefusal) < refusalLogInterval
	if !quiet {
		s.lastRefusal = now
	}
	s.mu.Unlock()
	if !quiet {
		s.logger.Printf(format, args...)
	}
}

// idleTimer closes a connection that sends no request for a while.
type idleTimer struct {
	mu    sync.Mutex
	after time.Duration
	timer *time.Timer
	done  bool
}

func newIdleTimer(after time.Duration, expire func()) *idleTimer {
	t := &idleTimer{after: after}
	t.timer = time.AfterFunc(after, func() {
		t.mu.Lock()
		done := t.done
		t.done = true
		t.mu.Unlock()
		if !done {
			expire()
		}
	})
	return t
}

func (t *idleTimer) touch() {
	t.mu.Lock()
	if !t.done {
		t.timer.Reset(t.after)
	}
	t.mu.Unlock()
}

func (t *idleTimer) stop() {
	t.mu.Lock()
	t.done = true
	t.timer.Stop()
	t.mu.Unlock()
}

func loadOrCreateHostKey(path string) (ssh.Signer, error) {
	if path != "" {
		if data, err := os.ReadFile(path); err == nil {
			return ssh.ParsePrivateKey(data)
		} else if !os.IsNotExist(err) {
			return nil, err
		}
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, err
	}
	if path != "" {
		block, err := ssh.MarshalPrivateKey(priv, "arca-firewall netconf host key")
		if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(path), 0750); err != nil {
			return nil, err
		}
		if err := os.WriteFile(path, pem.EncodeToMemory(block), 0600); err != nil {
			return nil, err
		}
	}
	return signer, nil
}

func sourceAllowed(addr net.Addr, allowed []string) bool {
	if len(allowed) == 0 {
		return true
	}
	tcp, ok := addr.(*net.TCPAddr)
	if !ok {
		return false
	}
	ip := tcp.IP
	for _, entry := range allowed {
		if !strings.Contains(entry, "/") {
			if parsed := net.ParseIP(entry); parsed != nil && parsed.Equal(ip) {
				return true
			}
			continue
		}
		_, network, err := net.ParseCIDR(entry)
		if err == nil && network.Contains(ip) {
			return true
		}
	}
	return false
}

func (s *Server) handleConn(conn net.Conn) {
	defer conn.Close()
	remote := conn.RemoteAddr()
	if !sourceAllowed(remote, s.engine.AllowedManagementSources()) {
		s.logger.Printf("netconf connection from %s rejected by management allowed-sources", remote)
		return
	}
	if err := s.track(conn); err != nil {
		s.logRefusal("netconf connection from %s refused: %v", remote, err)
		return
	}
	defer s.untrack(conn)
	user := ""
	sshCfg := &ssh.ServerConfig{
		ServerVersion: "SSH-2.0-arca-firewall",
		MaxAuthTries:  maxAuthTries,
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			user = c.User()
			if err := s.authenticateKey(user, key); err != nil {
				return nil, err
			}
			return &ssh.Permissions{}, nil
		},
	}
	if s.cfg.Password != "" {
		sshCfg.PasswordCallback = func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			user = c.User()
			if err := s.authenticatePassword(remote.String(), user, pass); err != nil {
				return nil, err
			}
			return &ssh.Permissions{}, nil
		}
	}
	sshCfg.AddHostKey(s.signer)
	timeout := s.cfg.handshakeTimeout()
	started := time.Now()
	_ = conn.SetDeadline(started.Add(timeout))
	sconn, chans, reqs, err := ssh.NewServerConn(conn, sshCfg)
	if err != nil {
		var authErr *ssh.ServerAuthError
		switch {
		case time.Since(started) >= timeout:
			s.logger.Printf("netconf connection from %s closed: SSH handshake not completed within %s", remote, timeout)
		case errors.As(err, &authErr):
			s.logger.Printf("netconf login as %q from %s failed: %v", webui.AuditUser(user), remote, err)
		}
		return
	}
	defer sconn.Close()
	_ = conn.SetDeadline(time.Time{})
	idle := newIdleTimer(s.cfg.idleTimeout(), func() {
		s.logger.Printf("netconf connection from %s (%s) closed after %s without a request", remote, sconn.User(), s.cfg.idleTimeout())
		_ = sconn.Close()
	})
	defer idle.stop()
	go ssh.DiscardRequests(reqs)
	var channels atomic.Int32
	for newChan := range chans {
		if newChan.ChannelType() != "session" {
			_ = newChan.Reject(ssh.UnknownChannelType, "only session channels are supported")
			continue
		}
		if channels.Load() >= maxChannelsPerConnection {
			_ = newChan.Reject(ssh.ResourceShortage, "too many session channels")
			continue
		}
		ch, chReqs, err := newChan.Accept()
		if err != nil {
			continue
		}
		channels.Add(1)
		go func() {
			defer channels.Add(-1)
			s.handleSession(ch, chReqs, sconn.User(), idle)
		}()
	}
}

func (s *Server) handleSession(ch ssh.Channel, reqs <-chan *ssh.Request, user string, idle *idleTimer) {
	defer ch.Close()
	for req := range reqs {
		var payload struct{ Name string }
		if req.Type != "subsystem" || ssh.Unmarshal(req.Payload, &payload) != nil || payload.Name != "netconf" {
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
			continue
		}
		if !s.beginSession() {
			s.logRefusal("netconf session for %s refused: limit of %d sessions reached", user, s.cfg.maxSessions())
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
			return
		}
		defer s.endSession()
		if req.WantReply {
			_ = req.Reply(true, nil)
		}
		go ssh.DiscardRequests(reqs)
		s.serveNETCONF(ch, user, idle)
		return
	}
}

var serverHelloPrefix = `<?xml version="1.0" encoding="UTF-8"?>
<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
  <capabilities>
    <capability>urn:ietf:params:netconf:base:1.0</capability>
    <capability>urn:ietf:params:netconf:base:1.1</capability>
    <capability>urn:ietf:params:netconf:capability:candidate:1.0</capability>
    <capability>urn:ietf:params:netconf:capability:confirmed-commit:1.0</capability>
    <capability>urn:ietf:params:netconf:capability:validate:1.1</capability>
    <capability>` + yang.Capability() + `</capability>
  </capabilities>
</hello>`

func (s *Server) serveNETCONF(ch ssh.Channel, user string, idle *idleTimer) {
	reader := bufio.NewReader(ch)
	writer := bufio.NewWriter(ch)
	limit := s.cfg.maxMessageBytes()
	sid := s.sessions.Add(1)
	owner := fmt.Sprintf("netconf-%d", sid)
	defer func() { _ = s.engine.ReleaseLock(owner) }()
	// A message over the size limit cannot be skipped, so the session ends
	// after the error is reported.
	tooBig := func(err error) {
		var big messageTooBigError
		if errors.As(err, &big) {
			s.logger.Printf("netconf session %d of %s closed: %v", sid, user, err)
			_ = writeMessage(writer, rpcError("", "rpc", "too-big", err.Error()))
		}
	}
	hello := strings.Replace(serverHelloPrefix, "</capabilities>", fmt.Sprintf("</capabilities>\n  <session-id>%d</session-id>", sid), 1)
	if err := writeMessage(writer, hello); err != nil {
		return
	}
	clientHello, err := readMessageLimit(reader, limit)
	if err != nil {
		tooBig(err)
		return
	}
	if !strings.Contains(clientHello, "<hello") {
		s.logger.Printf("netconf session from %s: expected client hello", user)
		return
	}
	idle.touch()
	s.logger.Printf("netconf session %d opened by %s", sid, user)
	defer s.logger.Printf("netconf session %d closed", sid)
	for {
		msg, err := readMessageLimit(reader, limit)
		if err != nil {
			tooBig(err)
			return
		}
		idle.touch()
		reply, closeSession := s.handleRPC(owner, user, msg)
		if reply != "" {
			if err := writeMessage(writer, reply); err != nil {
				return
			}
		}
		idle.touch()
		if closeSession {
			return
		}
	}
}

type messageTooBigError struct{ limit int }

func (e messageTooBigError) Error() string {
	return fmt.Sprintf("message exceeds the limit of %d bytes", e.limit)
}

// readLine reads one line of at most budget bytes plus framing.
func readLine(r *bufio.Reader, budget, limit int) (string, error) {
	var line []byte
	for {
		part, err := r.ReadSlice('\n')
		if len(line)+len(part) > budget+framingSlack {
			return "", messageTooBigError{limit}
		}
		if err == nil && line == nil {
			return string(part), nil
		}
		line = append(line, part...)
		if err == nil {
			return string(line), nil
		}
		if err != bufio.ErrBufferFull {
			return "", err
		}
	}
}

func readMessage(r *bufio.Reader) (string, error) {
	return readMessageLimit(r, defaultMaxMessageBytes)
}

// readMessageLimit reads one message in chunked or end-of-message framing.
// The declared chunk size is checked before any of the chunk is stored.
func readMessageLimit(r *bufio.Reader, limit int) (string, error) {
	var out strings.Builder
	for {
		line, err := readLine(r, limit-out.Len(), limit)
		if err != nil {
			return "", err
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "" {
			continue
		}
		if trimmed == "##" {
			return out.String(), nil
		}
		if strings.HasPrefix(trimmed, "#") {
			n, err := strconv.ParseUint(strings.TrimSpace(trimmed[1:]), 10, 32)
			if err != nil {
				return "", fmt.Errorf("invalid NETCONF chunk header")
			}
			if n > uint64(limit-out.Len()) {
				return "", messageTooBigError{limit}
			}
			if _, err := io.CopyN(&out, r, int64(n)); err != nil {
				return "", err
			}
			continue
		}
		// Fallback for endpoints using EOM framing (]]>]]>).
		for {
			if idx := strings.Index(line, "]]>]]>"); idx >= 0 {
				if out.Len()+idx > limit {
					return "", messageTooBigError{limit}
				}
				out.WriteString(line[:idx])
				return out.String(), nil
			}
			if out.Len()+len(line) > limit {
				return "", messageTooBigError{limit}
			}
			out.WriteString(line)
			if line, err = readLine(r, limit-out.Len(), limit); err != nil {
				return "", err
			}
		}
	}
}

func writeMessage(w *bufio.Writer, msg string) error {
	if _, err := fmt.Fprintf(w, "\n#%d\n%s\n##\n", len(msg), msg); err != nil {
		return err
	}
	return w.Flush()
}

type rpcDatastore struct {
	Running   []struct{} `xml:"running"`
	Candidate []struct{} `xml:"candidate"`
	Startup   []struct{} `xml:"startup"`
}

func (d rpcDatastore) name() (string, error) {
	count := 0
	name := ""
	if len(d.Running) > 0 {
		count++
		name = "running"
	}
	if len(d.Candidate) > 0 {
		count++
		name = "candidate"
	}
	if len(d.Startup) > 0 {
		count++
		name = "startup"
	}
	if count != 1 {
		return "", fmt.Errorf("exactly one datastore must be specified")
	}
	return name, nil
}

type rpcGetConfig struct {
	Source rpcDatastore `xml:"source"`
}

type rpcConfig struct {
	XMLName xml.Name
	Attrs   []xml.Attr
	Inner   string
}

func (c *rpcConfig) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	c.XMLName = start.Name
	c.Attrs = append([]xml.Attr(nil), start.Attr...)
	var inner struct {
		Inner string `xml:",innerxml"`
	}
	if err := d.DecodeElement(&inner, &start); err != nil {
		return err
	}
	c.Inner = inner.Inner
	return nil
}

func (c *rpcConfig) rawXML() string {
	var b strings.Builder
	b.WriteString("<config")
	for _, a := range c.Attrs {
		b.WriteString(" ")
		b.WriteString(a.Name.Local)
		b.WriteString(`="`)
		_ = xml.EscapeText(&b, []byte(a.Value))
		b.WriteString(`"`)
	}
	b.WriteString(">")
	b.WriteString(c.Inner)
	b.WriteString("</config>")
	return b.String()
}

type rpcEditConfig struct {
	Target           rpcDatastore `xml:"target"`
	Config           *rpcConfig   `xml:"config"`
	DefaultOperation string       `xml:"default-operation"`
}

type rpcValidate struct {
	Source rpcDatastore `xml:"source"`
}

type rpcCommit struct {
	Confirmed      []struct{} `xml:"confirmed"`
	ConfirmTimeout *int       `xml:"confirm-timeout"`
}

type rpcLock struct {
	Target rpcDatastore `xml:"target"`
}

type rpcMessage struct {
	XMLName        xml.Name       `xml:"rpc"`
	MessageID      string         `xml:"message-id,attr"`
	GetConfig      *rpcGetConfig  `xml:"get-config"`
	Get            []struct{}     `xml:"get"`
	EditConfig     *rpcEditConfig `xml:"edit-config"`
	Validate       *rpcValidate   `xml:"validate"`
	Commit         *rpcCommit     `xml:"commit"`
	DiscardChanges []struct{}     `xml:"discard-changes"`
	CancelCommit   []struct{}     `xml:"cancel-commit"`
	Lock           *rpcLock       `xml:"lock"`
	Unlock         *rpcLock       `xml:"unlock"`
	CloseSession   []struct{}     `xml:"close-session"`
}

func xmlEscape(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func rpcOK(id string) string {
	return fmt.Sprintf(`<rpc-reply xmlns="%s" message-id="%s"><ok/></rpc-reply>`, BaseNamespace, xmlEscape(id))
}

func rpcError(id, typ, tag, msg string) string {
	return fmt.Sprintf(`<rpc-reply xmlns="%s" message-id="%s"><rpc-error><error-type>%s</error-type><error-tag>%s</error-tag><error-severity>error</error-severity><error-message>%s</error-message></rpc-error></rpc-reply>`,
		BaseNamespace, xmlEscape(id), xmlEscape(typ), xmlEscape(tag), xmlEscape(msg))
}

func rpcOpError(id string, err error) string {
	if strings.Contains(err.Error(), "locked by") {
		return rpcError(id, "protocol", "lock-denied", err.Error())
	}
	return rpcError(id, "application", "operation-failed", err.Error())
}

func marshalConfigXML(c config.Config) (string, error) {
	b, err := xml.Marshal(ConfigToXML(c))
	if err != nil {
		return "", err
	}
	s := string(b)
	if strings.HasPrefix(s, "<config>") {
		s = `<config xmlns="` + ConfigNamespace + `">` + strings.TrimPrefix(s, "<config>")
	}
	return s, nil
}

func rpcData(id string, c config.Config) (string, error) {
	cfgXML, err := marshalConfigXML(c.RedactedClone())
	if err != nil {
		return "", err
	}
	return fmt.Sprintf(`<rpc-reply xmlns="%s" message-id="%s"><data>%s</data></rpc-reply>`, BaseNamespace, xmlEscape(id), cfgXML), nil
}

func (s *Server) handleRPC(owner, user, msg string) (string, bool) {
	var req rpcMessage
	if err := xml.Unmarshal([]byte(msg), &req); err != nil {
		return rpcError("", "rpc", "malformed-message", err.Error()), false
	}
	id := req.MessageID
	authorize := func(action string) (string, bool) {
		if err := s.engine.Authorize(user, action); err != nil {
			s.engine.RecordAudit(user, action, "netconf", err)
			return rpcError(id, "protocol", "access-denied", err.Error()), false
		}
		return "", true
	}
	if req.GetConfig != nil {
		if reply, ok := authorize("show"); !ok {
			return reply, false
		}
		name, err := req.GetConfig.Source.name()
		if err != nil {
			return rpcError(id, "protocol", "bad-element", err.Error()), false
		}
		if name != "running" && name != "candidate" {
			return rpcError(id, "protocol", "operation-not-supported", "datastore "+name+" is not supported"), false
		}
		cfg, err := s.engine.GetDatastore(name)
		if err != nil {
			return rpcError(id, "application", "operation-failed", err.Error()), false
		}
		reply, err := rpcData(id, cfg)
		if err != nil {
			return rpcError(id, "application", "operation-failed", err.Error()), false
		}
		return reply, false
	}
	if len(req.Get) > 0 {
		if reply, ok := authorize("show"); !ok {
			return reply, false
		}
		cfg, err := s.engine.GetDatastore("running")
		if err != nil {
			return rpcError(id, "application", "operation-failed", err.Error()), false
		}
		reply, err := rpcData(id, cfg)
		if err != nil {
			return rpcError(id, "application", "operation-failed", err.Error()), false
		}
		return reply, false
	}
	if req.EditConfig != nil {
		if reply, ok := authorize("set"); !ok {
			return reply, false
		}
		name, err := req.EditConfig.Target.name()
		if err != nil {
			return rpcError(id, "protocol", "bad-element", err.Error()), false
		}
		if name != "candidate" {
			return rpcError(id, "protocol", "operation-not-supported", "edit-config target must be candidate"), false
		}
		if req.EditConfig.Config == nil {
			return rpcError(id, "protocol", "missing-element", "edit-config requires config element"), false
		}
		raw := req.EditConfig.Config.rawXML()
		defaultOp := strings.ToLower(strings.TrimSpace(req.EditConfig.DefaultOperation))
		if defaultOp != "" && defaultOp != "merge" && defaultOp != "replace" && defaultOp != "none" {
			return rpcError(id, "protocol", "bad-element", "unsupported default-operation "+req.EditConfig.DefaultOperation), false
		}
		partial := HasPartialOperations(raw) || (defaultOp != "" && defaultOp != "replace")
		err = s.engine.EditCandidateAs(owner, user, func(base config.Config) (config.Config, error) {
			if partial {
				return ApplyPartialEdit(base, []byte(raw), defaultOp)
			}
			var xcfg XMLConfig
			if err := xml.Unmarshal([]byte(raw), &xcfg); err != nil {
				return config.Config{}, err
			}
			return ConfigFromXML(xcfg), nil
		})
		if err != nil {
			s.engine.RecordAudit(user, "set", "netconf edit-config", err)
			if strings.Contains(err.Error(), "configuration conflict:") {
				return rpcOpError(id, err), false
			}
			if strings.Contains(err.Error(), "conflict") && partial {
				return rpcError(id, "application", "data-exists", err.Error()), false
			}
			if strings.Contains(err.Error(), "locked by") {
				return rpcError(id, "protocol", "lock-denied", err.Error()), false
			}
			return rpcError(id, "application", "invalid-value", err.Error()), false
		}
		s.engine.RecordAudit(user, "set", "netconf edit-config", nil)
		return rpcOK(id), false
	}
	if req.Validate != nil {
		if reply, ok := authorize("validate"); !ok {
			return reply, false
		}
		name, err := req.Validate.Source.name()
		if err != nil {
			return rpcError(id, "protocol", "bad-element", err.Error()), false
		}
		if name == "candidate" {
			if err := s.engine.ValidateCandidate(); err != nil {
				return rpcError(id, "application", "operation-failed", err.Error()), false
			}
		} else if name != "running" {
			return rpcError(id, "protocol", "operation-not-supported", "validate source must be candidate or running"), false
		}
		return rpcOK(id), false
	}
	if req.Commit != nil {
		if reply, ok := authorize("commit"); !ok {
			return reply, false
		}
		if len(req.Commit.Confirmed) > 0 {
			minutes := 5
			if req.Commit.ConfirmTimeout != nil {
				minutes = *req.Commit.ConfirmTimeout
			}
			var err error
			if ca, ok := s.engine.(interface {
				CommitConfirmedAs(string, string, int) error
			}); ok {
				err = ca.CommitConfirmedAs(owner, user, minutes)
			} else {
				err = s.engine.CommitConfirmed(owner, minutes)
			}
			if err != nil {
				s.engine.RecordAudit(user, "commit", "netconf commit confirmed", err)
				return rpcOpError(id, err), false
			}
			s.engine.RecordAudit(user, "commit", "netconf commit confirmed", nil)
		} else {
			var err error
			if ca, ok := s.engine.(interface{ CommitAs(string, string) error }); ok {
				err = ca.CommitAs(owner, user)
			} else {
				err = s.engine.Commit(owner)
			}
			if err != nil {
				s.engine.RecordAudit(user, "commit", "netconf commit", err)
				return rpcOpError(id, err), false
			}
			s.engine.RecordAudit(user, "commit", "netconf commit", nil)
		}
		return rpcOK(id), false
	}
	if len(req.DiscardChanges) > 0 {
		if reply, ok := authorize("rollback"); !ok {
			return reply, false
		}
		if err := s.engine.DiscardCandidate(owner); err != nil {
			s.engine.RecordAudit(user, "rollback", "netconf discard-changes", err)
			return rpcOpError(id, err), false
		}
		s.engine.RecordAudit(user, "rollback", "netconf discard-changes", nil)
		return rpcOK(id), false
	}
	if len(req.CancelCommit) > 0 {
		if reply, ok := authorize("rollback"); !ok {
			return reply, false
		}
		if err := s.engine.CancelCommit(owner); err != nil {
			s.engine.RecordAudit(user, "rollback", "netconf cancel-commit", err)
			return rpcOpError(id, err), false
		}
		s.engine.RecordAudit(user, "rollback", "netconf cancel-commit", nil)
		return rpcOK(id), false
	}
	if req.Lock != nil {
		if reply, ok := authorize("configure"); !ok {
			return reply, false
		}
		name, err := req.Lock.Target.name()
		if err != nil {
			return rpcError(id, "protocol", "bad-element", err.Error()), false
		}
		if name != "candidate" {
			return rpcError(id, "protocol", "operation-not-supported", "lock target must be candidate"), false
		}
		if err := s.engine.AcquireLock(owner); err != nil {
			return rpcError(id, "protocol", "lock-denied", err.Error()), false
		}
		return rpcOK(id), false
	}
	if req.Unlock != nil {
		if reply, ok := authorize("exit"); !ok {
			return reply, false
		}
		name, err := req.Unlock.Target.name()
		if err != nil {
			return rpcError(id, "protocol", "bad-element", err.Error()), false
		}
		if name != "candidate" {
			return rpcError(id, "protocol", "operation-not-supported", "unlock target must be candidate"), false
		}
		if err := s.engine.ReleaseLock(owner); err != nil {
			return rpcError(id, "protocol", "operation-failed", err.Error()), false
		}
		return rpcOK(id), false
	}
	if len(req.CloseSession) > 0 {
		return rpcOK(id), true
	}
	return rpcError(id, "protocol", "operation-not-supported", "unsupported RPC operation"), false
}
