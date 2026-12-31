// Package netconf implements a NETCONF over SSH server for arca-firewall.
package netconf

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/pem"
	"encoding/xml"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"

	"golang.org/x/crypto/ssh"

	"github.com/akam1o/arca-firewall/internal/config"
	"github.com/akam1o/arca-firewall/internal/yang"
)

const BaseNamespace = "urn:ietf:params:xml:ns:netconf:base:1.0"

// Engine is the daemon interface used by the NETCONF server.
type Engine interface {
	GetDatastore(name string) (config.Config, error)
	GetDatastoreForEdit(owner string) (config.Config, error)
	SetCandidate(owner string, cfg config.Config) error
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

// Config configures the NETCONF over SSH server.
type Config struct {
	Addr               string
	HostKeyPath        string
	AuthorizedKeysPath string
	Password           string
}

// Server serves NETCONF RPCs over SSH subsystem "netconf".
type Server struct {
	cfg      Config
	engine   Engine
	logger   *log.Logger
	listener net.Listener
	signer   ssh.Signer
	sessions atomic.Uint64
}

// NewServer creates a NETCONF server.
func NewServer(cfg Config, engine Engine, logger *log.Logger) *Server {
	if logger == nil {
		logger = log.New(os.Stderr, "arca-netconf: ", log.LstdFlags)
	}
	return &Server{cfg: cfg, engine: engine, logger: logger}
}

// Start loads the host key, listens and accepts SSH connections.
func (s *Server) Start() error {
	signer, err := loadOrCreateHostKey(s.cfg.HostKeyPath)
	if err != nil {
		return fmt.Errorf("netconf host key: %w", err)
	}
	s.signer = signer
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

// Close stops accepting connections.
func (s *Server) Close() error {
	if s.listener != nil {
		return s.listener.Close()
	}
	return nil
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
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			return nil, err
		}
		if err := os.WriteFile(path, pem.EncodeToMemory(block), 0600); err != nil {
			return nil, err
		}
	}
	return signer, nil
}

func (s *Server) authorizedKey(key ssh.PublicKey) bool {
	if s.cfg.AuthorizedKeysPath == "" {
		return false
	}
	data, err := os.ReadFile(s.cfg.AuthorizedKeysPath)
	if err != nil {
		return false
	}
	for len(data) > 0 {
		pub, _, _, rest, err := ssh.ParseAuthorizedKey(data)
		if err != nil {
			break
		}
		if bytes.Equal(pub.Marshal(), key.Marshal()) {
			return true
		}
		data = rest
	}
	return false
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
	if !sourceAllowed(conn.RemoteAddr(), s.engine.AllowedManagementSources()) {
		s.logger.Printf("netconf connection from %s rejected by management allowed-sources", conn.RemoteAddr())
		_ = conn.Close()
		return
	}
	sshCfg := &ssh.ServerConfig{
		ServerVersion: "SSH-2.0-arca-firewall",
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if s.authorizedKey(key) {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("unauthorized key")
		},
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if s.cfg.Password != "" && subtle.ConstantTimeCompare(pass, []byte(s.cfg.Password)) == 1 {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("unauthorized password")
		},
	}
	sshCfg.AddHostKey(s.signer)
	sconn, chans, reqs, err := ssh.NewServerConn(conn, sshCfg)
	if err != nil {
		_ = conn.Close()
		return
	}
	defer sconn.Close()
	go ssh.DiscardRequests(reqs)
	for newChan := range chans {
		if newChan.ChannelType() != "session" {
			_ = newChan.Reject(ssh.UnknownChannelType, "only session channels are supported")
			continue
		}
		ch, chReqs, err := newChan.Accept()
		if err != nil {
			continue
		}
		go s.handleSession(ch, chReqs, sconn.User())
	}
}

func (s *Server) handleSession(ch ssh.Channel, reqs <-chan *ssh.Request, user string) {
	started := false
	for req := range reqs {
		switch req.Type {
		case "subsystem":
			var payload struct{ Name string }
			if err := ssh.Unmarshal(req.Payload, &payload); err == nil && payload.Name == "netconf" {
				if req.WantReply {
					_ = req.Reply(true, nil)
				}
				started = true
				go s.serveNETCONF(ch, user)
				return
			}
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		default:
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}
	if !started {
		_ = ch.Close()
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

func (s *Server) serveNETCONF(ch ssh.Channel, user string) {
	defer ch.Close()
	reader := bufio.NewReader(ch)
	writer := bufio.NewWriter(ch)
	sid := s.sessions.Add(1)
	owner := fmt.Sprintf("netconf-%d", sid)
	defer func() { _ = s.engine.ReleaseLock(owner) }()
	hello := strings.Replace(serverHelloPrefix, "</capabilities>", fmt.Sprintf("</capabilities>\n  <session-id>%d</session-id>", sid), 1)
	if err := writeMessage(writer, hello); err != nil {
		return
	}
	clientHello, err := readMessage(reader)
	if err != nil {
		return
	}
	if !strings.Contains(clientHello, "<hello") {
		s.logger.Printf("netconf session from %s: expected client hello", user)
		return
	}
	s.logger.Printf("netconf session %d opened by %s", sid, user)
	defer s.logger.Printf("netconf session %d closed", sid)
	for {
		msg, err := readMessage(reader)
		if err != nil {
			return
		}
		reply, closeSession := s.handleRPC(owner, user, msg)
		if reply != "" {
			if err := writeMessage(writer, reply); err != nil {
				return
			}
		}
		if closeSession {
			return
		}
	}
}

func readMessage(r *bufio.Reader) (string, error) {
	var out strings.Builder
	for {
		line, err := r.ReadString('\n')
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
			n, err := strconv.Atoi(strings.TrimSpace(trimmed[1:]))
			if err != nil || n < 0 {
				return "", fmt.Errorf("invalid NETCONF chunk header %q", trimmed)
			}
			buf := make([]byte, n)
			if _, err := io.ReadFull(r, buf); err != nil {
				return "", err
			}
			out.Write(buf)
			continue
		}
		// Fallback for endpoints using EOM framing (]]>]]>).
		if idx := strings.Index(trimmed, "]]>]]>"); idx >= 0 {
			out.WriteString(trimmed[:idx])
			return out.String(), nil
		}
		out.WriteString(line)
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return "", err
			}
			if idx := strings.Index(line, "]]>]]>"); idx >= 0 {
				out.WriteString(line[:idx])
				return out.String(), nil
			}
			out.WriteString(line)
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
		var cfg config.Config
		partial := HasPartialOperations(raw) || (defaultOp != "" && defaultOp != "replace")
		if partial {
			base, err := s.engine.GetDatastoreForEdit(owner)
			if err != nil {
				return rpcOpError(id, err), false
			}
			cfg, err = ApplyPartialEdit(base, []byte(raw), defaultOp)
			if err != nil {
				s.engine.RecordAudit(user, "set", "netconf edit-config", err)
				if strings.Contains(err.Error(), "locked by") {
					return rpcError(id, "protocol", "lock-denied", err.Error()), false
				}
				if strings.Contains(err.Error(), "conflict") {
					return rpcError(id, "application", "data-exists", err.Error()), false
				}
				return rpcError(id, "application", "invalid-value", err.Error()), false
			}
		} else {
			var xcfg XMLConfig
			if err := xml.Unmarshal([]byte(raw), &xcfg); err != nil {
				s.engine.RecordAudit(user, "set", "netconf edit-config", err)
				return rpcError(id, "application", "invalid-value", err.Error()), false
			}
			cfg = ConfigFromXML(xcfg)
		}
		if err := s.engine.SetCandidate(owner, cfg); err != nil {
			s.engine.RecordAudit(user, "set", "netconf edit-config", err)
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
